"""Every check script must be called by some workflow, or it rots.

M8 already happened once: eight product checks were listed in the `paths`
filter ("re-include") but no step ever ran them, so they rotted silently
(check_memfd.py and check_supervisor.py crashed on import). This script is
the tripwire for the next one: it scans tools/check_*.py and
tools/check_*.js and fails if any of them is not actually invoked in a
workflow step.

A mention does not count as a call (bug-hunt6 team 16): the `paths`
filters, YAML comments, shell comments, echo strings and heredoc bodies
name these files all over both workflows. Only a real invocation counts
-- `python3 tools/<name>.py` or `node tools/<name>.js` in a step's
`run:` block, outside comments/quotes/heredocs. All workflow files
under .github/workflows/ are enumerated, not just main/launcher.

Execution semantics count too (bug-hunt7/8 teams 14/16): a call that
cannot fail the step is not a gate. `check || true`, `! check`,
`check &`, `check | tee`, condition position (`if check; then`),
dead code (`exit 0`/`exec true` before it, `if false`/`while false`/
`if ! true` branches, `if true; then exit 0; fi` before it),
`set +e`/`set +o errexit`/`eval 'set +e'` regions, function bodies
that are never called, interpreter shadowing
(`python3() { return 0; }`), `trap 'exit 0' ERR`, line-continuation
swallowing (`check \\` + `|| true`), chained swallowing
(`check && true || true`, and `check && true` with more script after
it -- bash -e does not exit for a non-final && list member, verified
locally), unquoted `echo python3 tools/check_x.py`, step/job `if:`
that is not provably true (a conditional gate step may be skipped on
the push path), `continue-on-error` in any truthy spelling, publish
jobs whose `if: always()` runs despite a red gate, and orphan jobs
outside the publish needs closure all do NOT count. Conversely
`python3 ./tools/check_x.py`, `python3 -u tools/check_x.py` and
`cd tools && python3 check_x.py` are real calls and count, as does a
`check && next` chain that is the script's last statement (its
failure is the script's exit status).

Exemptions (explicit, with reasons -- add to this table, do not silently
skip a file):
  check_supervisor.py   DEPRECATED, header says "do not run, do not wire
                        into CI": the supervisor it tested was removed in
                        the Dec-10 launcher rewrite. It fails loudly on
                        purpose if run.
  check_fresh_deploy.py Manual, header says "手动运行，不进 CI": it runs
                        against a live deployment by hand, not in CI.

Run: python3 tools/ci_check_coverage.py
"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# name -> why it is intentionally not called by any workflow.
EXEMPT = {
    "check_supervisor.py": "DEPRECATED (supervisor removed in the Dec-10 rewrite; header says do not run)",
    "check_fresh_deploy.py": "manual (header says 手动运行，不进 CI: runs against a live deployment by hand)",
}

# A call at command position: start of a segment, optionally after
# `cd tools &&` (then the bare check_ name) -- handled by rewriting
# that segment prefix before matching. Interpreter flags (-u etc.)
# and ./ prefix are real calls. The generic form also matches
# non-check tools (shadow_ledger.py, ci_check_coverage.py) so the
# topology gate can reuse the exact same execution semantics.
CALL_RE = re.compile(
    r"^(?:python3|node)(?:\s+-[A-Za-z]+)*\s+(?:\./)?tools/"
    r"([A-Za-z0-9_]+\.(?:py|js))\b")
BARE_CALL_RE = re.compile(
    r"^(?:python3|node)(?:\s+-[A-Za-z]+)*\s+"
    r"([A-Za-z0-9_]+\.(?:py|js))\b")
# Segment separators, keeping the operator: && || ; | & (but not
# the & of && or a trailing redirect like 2>&1 -- those lines keep
# the call at segment start and the redirect in its arguments).
SEGMENT_RE = re.compile(r"(&&|\|\||;|\||(?<!&)&(?!&))")
# Provably-false / provably-true shell conditions.
FALSE_COND = r"(?:false|:|0|!\s*(?:true|:)|test\s+false|\[\s*false\s*\])"
TRUE_COND = r"(?:true|:|!\s*(?:false|:)|test\s+true|\[\s*true\s*\])"
FUNC_DEF_RE = re.compile(
    r"^(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{"
    r"|^function\s+([A-Za-z_][A-Za-z0-9_]*)\b")
# 括号体函数定义 python3() ( return 0 )（hunt9 第14队 P2-4）：
# 只认 { 体的旧正则不毒化，影子解释器照样生效。
FUNC_PAREN_RE = re.compile(
    r"^(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\(")
# run 内换执行环境的赋值/export 键（hunt9 第14队 P2-4）：
# PATH/PYTHONPATH 换解释器、LD_*/NODE_OPTIONS 注入、GOFLAGS
# 换测试执行器。与 workflow env 黑名单同族，run 内同判毒化。
POISON_ENV_RE = re.compile(
    r"^(?:export\s+|declare\s+(?:-\w+\s+)*|local\s+|readonly\s+)?"
    r"(PATH|PYTHONPATH|PYTHONHOME|PYTHONSTARTUP|LD_PRELOAD"
    r"|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|NODE_OPTIONS"
    r"|BASH_ENV|ENV|ZDOTDIR|GOFLAGS|GOTOOLCHAIN|CC|CXX"
    r"|GH_HOST|GIT_CONFIG[A-Z_]*)\s*(?:=|$)")


def _set_errexit(seg):
    """set 段对 errexit 的作用：False=关、True=开、None=无关。

    认 set +ex / set +euo pipefail / builtin set +e / set +o
    errexit（hunt9 第14队 P2-4：旧正则 \\+[A-Za-z]*e\\b 在
    +ex 上无词界、段首 builtin 也不认）。"""
    match = re.match(r"^(?:builtin\s+|command\s+)?set\b(.*)$", seg)
    if not match:
        return None
    result = None
    args = match.group(1).split()
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-o", "+o") and i + 1 < len(args):
            if args[i + 1] == "errexit":
                result = arg == "-o"
            i += 2
            continue
        if re.fullmatch(r"-[A-Za-z]+", arg) and "e" in arg:
            result = True
        elif re.fullmatch(r"\+[A-Za-z]+", arg) and "e" in arg:
            result = False
        i += 1
    return result


def _strip_shell_noise(run):
    """去掉 shell 注释、引号串与 heredoc 体，只留真命令面。

    echo "python3 tools/check_x.py"、# python3 tools/check_x.py、
    heredoc 里提一句都不是调用。行内注释只剥命令之后的 # 段
    （# 前须有空白，避免误剥 URL fragment 等）。
    """
    lines = run.splitlines()
    kept = []
    heredoc = None
    for line in lines:
        if heredoc is not None:
            if line.strip() == heredoc:
                heredoc = None
            continue
        match = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?",
                          line)
        if match:
            heredoc = match.group(1)
            line = line[:match.start()]
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        line = re.sub(r"\s+#.*$", "", line)
        line = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", "''", line)
        kept.append(line)
    return "\n".join(kept)


def _segments(line):
    """[(preceding_operator_or_None, segment_text)] for one line."""
    parts = SEGMENT_RE.split(line)
    segments = [(None, parts[0])]
    for i in range(1, len(parts) - 1, 2):
        segments.append((parts[i], parts[i + 1]))
    return segments


def _norm_expr(cond):
    """归一 if/coe 表达式：去 ${{ }}、空白、引号大小写。"""
    if cond is True:
        return "true"
    if cond is False:
        return "false"
    text = str(cond or "").strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    text = text.replace('"', "'")
    return re.sub(r"\s+", "", text).lower()


def _step_disabled(node):
    """step/job 永不执行或失败不红：if 恒假 / coe 恒真（归一后）。

    hunt8 第16队：`${{  false  }}`、`False`、`0`、`${{ !true }}`、
    `continue-on-error: ${{ true }}` 旧版全不识。
    """
    if not isinstance(node, dict):
        return True
    if _norm_expr(node.get("if")) in (
            "false", "0", "!true", "nottrue", "!(true)"):
        return True
    if _norm_expr(node.get("continue-on-error")) in (
            "true", "1", "!false"):
        return True
    return False


def _matrix_has_leg(matrix, dim, value):
    """扣 exclude 后矩阵是否仍有 dim==value 的腿。

    hunt9 第14队 P2-3：只查维度值表含 full 时，加
    exclude: [{variant: full}] 后该步永不执行仍计数。
    按 GitHub 语义枚举笛卡尔积、扣 exclude（全键匹配）、
    再并 include（include 在 exclude 后处理，可加回腿）。"""
    if not isinstance(matrix, dict):
        return False
    dims = {k: [str(v) for v in vals]
            for k, vals in matrix.items()
            if k not in ("include", "exclude")
            and isinstance(vals, list)}
    combos = [{}]
    for key, values in dims.items():
        combos = [dict(combo, **{key: v})
                  for combo in combos for v in values]
        if len(combos) > 512:
            return False  # 枚举失控 fail-closed 不计数
    excludes = [e for e in matrix.get("exclude") or []
                if isinstance(e, dict)]
    combos = [c for c in combos if not any(
        all(str(c.get(k)) == str(v) for k, v in e.items())
        for e in excludes)]
    for entry in matrix.get("include") or []:
        if isinstance(entry, dict):
            combos.append({k: str(v) for k, v in entry.items()})
    return any(c.get(dim) == value for c in combos)


def _step_gating(node, job=None):
    """step/job 的调用是否真拦发布：无 if 或 if 恒真、无 coe。

    条件 if（event_name/inputs/vars/matrix…）在 push 发布路径上
    可能跳过，调用不计数（hunt8 第14队 P2-1）；coe 表达式形
    同样不计数。job 级同理：条件 job 被跳过时 needs 它的
    publish 也跳过（fail-closed），但其内调用不能冒充门禁。
    """
    if not isinstance(node, dict):
        return False
    cond = node.get("if")
    if cond is not None and _norm_expr(cond) not in ("true", "1"):
        # matrix 维度条件：矩阵里有满足的腿时该步真跑且
        # needs 全腿通过才发布，算门禁（合影 full 变体步）。
        match = re.fullmatch(
            r"matrix\.([A-Za-z0-9_]+)=='([^']+)'",
            _norm_expr(cond))
        if not match or not isinstance(job, dict):
            return False
        matrix = ((job.get("strategy") or {}).get("matrix")
                  or {})
        if not _matrix_has_leg(matrix, match.group(1),
                               match.group(2)):
            return False
    coe = node.get("continue-on-error")
    if coe is not None and _norm_expr(coe) not in ("false", "0"):
        return False
    return True


def _for_literal_list(line):
    """for x in a b; do ... 字面非空列表（必迭代）。

    for i in;（空）/ for f in $files（可空展开）/ 命令替换
    列表都可能零迭代，不算。"""
    match = re.match(r"^for\s+[A-Za-z_][A-Za-z0-9_]*\s+in\s+"
                     r"([^;$`]+?)\s*(?:;|\bdo\b|$)", line)
    return bool(match and match.group(1).strip()
                and "$" not in match.group(1))


def gating_calls_in_run(run):
    """一个 run 块里真会执行且失败会红的 tools 脚本名集合。

    hunt9 第14队 P2-3/P2-4：条件块（if/for/while/until/case）
    体内调用在 push 路径上可零执行，不计数（恒真 if 体除外）；
    cond && check 链尾调用同理；set 变体/source/export 危险
    键/cd/hash/trap 任意信号/括号体函数定义毒化后续计数。
    状态变异在条件块内出现同样毒化（执行与否不确定，
    fail-closed）。"""
    called = set()
    # 行续接先拼：check \ 换行 || true 是同一命令（hunt8 P2-2）。
    text = re.sub(r"\\\n[ \t]*", " ", _strip_shell_noise(run or ""))
    lines = [line.strip() for line in text.splitlines()]
    lines = [line for line in lines if line]
    dead = False        # unconditional exit/exec seen at top level
    set_e = True        # GitHub runs bash -e by default
    poisoned = False    # eval/trap/interpreter-shadow seen
    # Block stack: dict(dead=provably-dead branch,
    # conditional=body may not run, true_branch=if-true body,
    # exit_seen=exit/exec inside, exit_ok=exit 0/裸 exit inside).
    blocks = []
    func_depth = 0      # inside a function definition body
    func_paren = 0      # inside a paren-body function definition

    def block(dead_=False, conditional=False, true_branch=False):
        return {"dead": dead_, "conditional": conditional,
                "true_branch": true_branch, "exit_seen": False,
                "exit_ok": False}

    for pos, line in enumerate(lines):
        last = pos == len(lines) - 1
        if func_paren:
            func_paren += line.count("(") - line.count(")")
            if func_paren <= 0:
                func_paren = 0
            continue
        if func_depth:
            func_depth += line.count("{") - line.count("}")
            if func_depth <= 0:
                func_depth = 0
                # `}` 后同行还有命令时继续解析余部。
                rest = line.rsplit("}", 1)[-1].strip(" ;")
                if not rest:
                    continue
                line = rest
            else:
                continue
        if re.match(r"^(fi|done|esac)\b", line):
            if blocks:
                closed = blocks.pop()
                if closed["true_branch"] and closed["exit_seen"]:
                    dead = True
                elif closed["conditional"] and closed["exit_ok"] \
                        and not closed["dead"]:
                    # if cond; then exit 0; fi 之后调用可被
                    # 条件跳过（exit 非零是失败路径，不毒化）。
                    poisoned = True
            continue
        if re.match(r"^(else|elif)\b", line):
            if blocks:
                was = blocks[-1]
                if was["conditional"] and was["exit_ok"] \
                        and not was["dead"]:
                    poisoned = True
                # else of a dead branch is conditional-live;
                # else of a true branch is dead; else of
                # conditional is conditional.
                blocks[-1] = block(
                    dead_=was["true_branch"],
                    conditional=not was["true_branch"])
            continue
        # Function definition: body calls are not executions.
        func = FUNC_DEF_RE.match(line)
        paren = FUNC_PAREN_RE.match(line)
        if func or paren:
            name = (func.group(1) or func.group(2)) if func \
                else paren.group(1)
            if name in ("python3", "node"):
                poisoned = True
            if paren and not func:
                depth = line.count("(") - line.count(")")
                if depth > 0:
                    func_paren = depth
            else:
                depth = line.count("{") - line.count("}")
                if depth > 0:
                    func_depth = depth
            continue
        # Track if/for/while/until/case blocks opening here.
        opens = None
        if re.match(r"^(?:if|while)\s+" + FALSE_COND + r"\b", line) \
                or re.match(r"^until\s+" + TRUE_COND + r"\b", line):
            opens = block(dead_=True)
        elif re.match(r"^(?:if|while)\s+" + TRUE_COND + r"\b", line) \
                or re.match(r"^until\s+" + FALSE_COND + r"\b", line) \
                or _for_literal_list(line):
            # 恒真条件体、字面非空 for 列表体必跑至少一次。
            opens = block(true_branch=True)
        elif re.match(r"^(if|for|while|until|case)\b", line):
            opens = block(conditional=True)
        in_dead = dead or any(b["dead"] for b in blocks) \
            or (opens is not None and opens["dead"])
        in_conditional = any(b["conditional"] for b in blocks) \
            or (opens is not None and opens["conditional"])
        # 同行开块又关块（if c; then check; fi）：体在同行，
        # 条件性对同行段同样生效；关块后毒化规则同 fi 行。
        closes_same_line = opens is not None and bool(
            re.search(r"\b(fi|done|esac)\b", line))
        segments = _segments(line)
        for idx, (operator, segment) in enumerate(segments):
            seg = segment.strip()
            seg = re.sub(r"^(then|do)\s+", "", seg)
            if operator == "||":
                continue
            if in_dead:
                continue
            # Shell-state mutations poison/swallow what follows,
            # including inside conditional blocks.
            errexit = _set_errexit(seg)
            if errexit is not None:
                if errexit is False:
                    set_e = False
                elif not in_conditional:
                    set_e = True
                continue
            if re.match(r"^(eval|trap)\b", seg) \
                    or re.match(r"^(\.|source)\s", seg) \
                    or re.match(r"^alias\s+(python3|node)=", seg) \
                    or re.match(r"^hash\b", seg) \
                    or POISON_ENV_RE.match(seg):
                # eval/source 可改 set +e/重定义解释器；trap
                # 任意信号（0/err/exit 小写形同判）可吞失败；
                # hash -p 换命令解析；export PATH/PYTHONPATH
                # 等换执行环境。此后调用一律不计数。
                poisoned = True
                continue
            cd = re.match(r"^(cd|pushd)\s+(.+)$", seg)
            if cd and not re.fullmatch(
                    r"(?:\./)?tools|\.|\"?\$GITHUB_WORKSPACE\"?"
                    r"|\$\{GITHUB_WORKSPACE\}",
                    cd.group(2).strip()):
                # cd 到别处后 tools/ 相对解析已换面；cd tools
                # 是裸调用合法形态（BARE_CALL_RE），不毒化。
                poisoned = True
                continue
            if re.match(r"^(exit|exec)\b", seg) \
                    and operator in (None, ";", "&&"):
                exit_ok = bool(re.match(
                    r"^exit\s*(0\s*)?$", seg)) or \
                    seg.startswith("exec")
                if blocks or opens is not None:
                    target = blocks[-1] if blocks else opens
                    target["exit_seen"] = True
                    target["exit_ok"] = target["exit_ok"] or exit_ok
                    if target["true_branch"]:
                        target["dead"] = True
                        in_dead = True
                else:
                    dead = True
                    in_dead = True
                break
            if poisoned or not set_e or in_conditional:
                continue
            match = CALL_RE.match(seg)
            bare_cd = False
            if not match and idx > 0:
                prev = segments[idx - 1][1].strip()
                if operator == "&&" and re.fullmatch(
                        r"cd\s+(?:\./)?tools", prev):
                    match = BARE_CALL_RE.match(seg)
                    bare_cd = True
            if not match:
                continue
            if operator == "&&" and not bare_cd:
                # cond && check：条件不成立时调用零执行且
                # bash -e 不退出（hunt9 P2-3）。前段本身是
                # 已计数调用时链式 check && check2 的 check2
                # 在 check 成功后必跑、失败时步已红，计数；
                # 前段是 cd tools 已在 bare_cd 放行。
                prev = segments[idx - 1][1].strip()
                prev = re.sub(r"^(then|do)\s+", "", prev)
                if not CALL_RE.match(prev):
                    continue
            # What follows decides whether failure still fails:
            # `|| anything` handles it; `&` backgrounds; `|`
            # makes pipe status the last command's; `&& next`
            # under bash -e does NOT exit when this call fails
            # (non-final list member) unless the chain is the
            # script's last top-level statement, whose status
            # is the script's exit code.
            if idx + 1 < len(segments):
                next_operator = segments[idx + 1][0]
                if next_operator in ("&", "|", "||"):
                    continue
                if next_operator == "&&":
                    later_ops = [op for op, _ in segments[idx + 1:]]
                    if "||" in later_ops or not last or blocks \
                            or opens is not None:
                        continue
            called.add(match.group(1))
        if opens is not None and not closes_same_line:
            blocks.append(opens)
        elif opens is not None:
            if opens["true_branch"] and opens["exit_seen"]:
                dead = True
            elif opens["conditional"] and opens["exit_ok"] \
                    and not opens["dead"]:
                poisoned = True
    return called


def called_in_run(run):
    """check_* 子集（coverage 门口径）。"""
    return {name for name in gating_calls_in_run(run)
            if name.startswith("check_")}


def workflow_files(root=ROOT):
    """枚举 workflow 文件；大小写变体一律收进来判红（见
    check_workflow_secrets.workflow_variant_files），此处只认
    标准名做覆盖计数，变体文件由秘密门拒。"""
    directory = os.path.join(root, ".github", "workflows")
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    return [os.path.join(directory, name) for name in sorted(names)
            if name.endswith((".yml", ".yaml"))]


def _publish_closure(jobs):
    """发布 job + 其 needs 闭包；无发布 job 的 workflow 里任何
    job 红了都不拦发布，调用一律不计数（孤儿 job 假绿）。
    publish 的 if 含 always() 时 gate 红也发布，闭包不计数
    （hunt8 第16队 P2-4）。"""
    publish = [name for name in jobs
               if name in ("release", "publish")]
    if not publish:
        return set()
    for name in publish:
        cond = _norm_expr((jobs.get(name) or {}).get("if"))
        if "always()" in cond:
            return set()
    seen, stack = set(publish), list(publish)
    while stack:
        job = jobs.get(stack.pop()) or {}
        needs = job.get("needs") or []
        if isinstance(needs, str):
            needs = [needs]
        for need in needs:
            if need not in seen:
                seen.add(need)
                stack.append(need)
    return seen


def called_scripts(root=ROOT):
    """全部 workflow 发布闭包内真调用的 check 脚本。"""
    import yaml
    called = set()
    for path in workflow_files(root):
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        jobs = doc.get("jobs") or {}
        if not isinstance(jobs, dict):
            continue
        closure = _publish_closure(jobs)
        for job_name, job in jobs.items():
            if job_name not in closure or not isinstance(job, dict):
                continue
            if not _step_gating(job):
                continue
            for step in job.get("steps") or []:
                if isinstance(step, dict) \
                        and _step_gating(step, job):
                    called.update(called_in_run(step.get("run")))
    return called


def _p2_audit_names():
    """P2 audit-tier scripts (tools/gate_tiers.json) run nightly in
    audit.yml and must not block release, so they are exempt from the
    publish-closure requirement here; check_gate_tiers.py verifies
    they really are called by audit.yml and nowhere in a publish
    closure. Missing/unreadable tier file = no exemption."""
    try:
        import json
        with open(os.path.join(ROOT, "tools", "gate_tiers.json"),
                  encoding="utf-8") as fh:
            return set(json.load(fh).get("P2") or [])
    except (OSError, ValueError):
        return set()


def main():
    called = called_scripts()
    p2 = _p2_audit_names()
    missing = []
    # 枚举面（hunt9 第14队 P3-5）：子目录 check、check_x.sh、
    # 大写扩展名同样入枚举——新增此类脚本不接线即红，
    # 不许靠换后缀/挪子目录躲覆盖门。
    paths = sorted(
        glob.glob(os.path.join(ROOT, "tools", "check_*"))
        + glob.glob(os.path.join(ROOT, "tools", "*", "check_*")))
    for path in paths:
        if not os.path.isfile(path) \
                or "__pycache__" in path.split(os.sep) \
                or path.endswith(".pyc"):
            continue
        name = os.path.basename(path)
        if name in EXEMPT:
            print("EXEMPT  %-32s %s" % (name, EXEMPT[name]))
            continue
        if name in p2:
            print("TIER-P2 %-32s audit tier, called by audit.yml "
                  "(check_gate_tiers.py enforces)" % name)
            continue
        if name not in called:
            missing.append(name)
        else:
            print("CALLED  %s" % name)
    if missing:
        for name in missing:
            print("FAIL: %s is never invoked by any workflow step" % name)
        print("%d check script(s) are not called anywhere; wire one in or "
              "exempt it in tools/ci_check_coverage.py with a reason"
              % len(missing))
        return 1
    print("PASS: every check script is called by a workflow step")
    return 0


if __name__ == "__main__":
    sys.exit(main())
