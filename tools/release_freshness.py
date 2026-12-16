#!/usr/bin/env python3
"""发布新鲜度门：旧 run 重跑/排队落后的 run 不许降级发布。

bug-hunt6 第14队：旧 run 重跑时 rollback_counter 用
max(pack+1, run_id*100+attempt) 仍铸新高计数，但内容是旧
的——降级发布还把回滚计数锁死在旧内容上。main/launcher
两个 workflow 同抢 latest 也有同族竞态。

本门在任何 latest/pack 变更之前查：本 run 的 GITHUB_SHA
是否仍是分支头；不是头时用 compare API 看中间提交改了
哪些文件——只改了不触发本 workflow 的文件（如文档）则
产物内容不变，仍可发布；改了触发面文件则已被新 run
取代，跳过发布（fresh=false，workflow 写 summary）；
compare 失败/分叉/文件数截断一律 fail-closed 跳过。
rename 取 filename+previous_filename 双名判定（中间提交把
触发文件改名走不能误判 fresh，bug-hunt7 第14队）；空文件名
条目 fail-closed。路径表解析认单/双/无引号、尾注释、流式
列表与任意缩进，且 check_workflow_secrets 把解析结果与
YAML push.paths 逐项对账，部分丢失即红。发布 job 在 pack
步前以 fresh2 复查一次，堵 TOCTOU 窗口。

用法（workflow release/publish job 内，GH_TOKEN 只在该
job 出现）：
  python3 tools/release_freshness.py main.yml
输出 fresh=true|false 到 $GITHUB_OUTPUT（无则 stdout）。
退出码恒 0：跳过发布不是构建失败，新 run 会发布；查不
清时 fresh=false 并 ::warning:: 明说。
"""
import fnmatch
import json
import os
import re
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _unquote(item):
    item = item.strip().rstrip(",").strip()
    if len(item) >= 2 and item[0] == item[-1] and item[0] in "'\"":
        return item[1:-1]
    return item


def load_patterns(workflow, root=ROOT):
    """push.paths 清单（极简文本解析：release job 在 pip 安装
    前就要跑本门，不依赖 PyYAML）。

    认本仓形态的合理变体：单/双/无引号、行尾注释、任意缩进、
    流式 paths: [...]。旧版只认 6 空格+单引号+无注释，改个
    引号或加注释 pattern 就静默消失、旧 run 误判 fresh
    （hunt7 P2-1）。解析结果另由 check_workflow_secrets 与
    YAML 真 paths 对账，漂移即红；解析不出返回空表，
    decide 侧 fail-closed 由调用方查空。"""
    path = os.path.join(root, ".github", "workflows", workflow)
    patterns = []
    in_push = in_paths = False
    push_indent = paths_indent = None
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())
            if re.match(r"^push:\s*(#.*)?$", stripped) and indent <= 2:
                in_push, in_paths = True, False
                push_indent = indent
                continue
            if in_push and stripped and indent <= push_indent \
                    and not stripped.startswith("-"):
                in_push = in_paths = False
            if not in_push:
                continue
            flow = re.match(r"^paths:\s*\[(.*)\]\s*(#.*)?$",
                            stripped)
            if flow:
                for item in flow.group(1).split(","):
                    value = _unquote(item)
                    if value:
                        patterns.append(value)
                in_paths = False
                continue
            if re.match(r"^paths:\s*(#.*)?$", stripped):
                in_paths, paths_indent = True, indent
                continue
            if in_paths:
                if stripped.startswith("-"):
                    item = stripped[1:].strip()
                    # 尾注释：引号外 " #..."（pattern 本身不含 #）。
                    item = re.split(r"\s+#", item, maxsplit=1)[0]
                    value = _unquote(item)
                    if value:
                        patterns.append(value)
                    continue
                if stripped and indent <= paths_indent:
                    in_paths = False
    return patterns


def _glob_body(pattern):
    """GitHub/minimatch glob -> regex：* 不跨 /，** 跨 /，
    ? 单字符不跨 /，+ 为前一字符量词（config+.json 匹配
    configg.json，hunt8 第14队 P3-5 欠匹配修复）。"""
    out = []
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if pattern.startswith("**/", i):
            out.append(r"(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(r".*")
            i += 2
        elif char == "*":
            out.append(r"[^/]*")
            i += 1
        elif char == "?":
            out.append(r"[^/]")
            i += 1
        elif char == "[":
            # 字符类（hunt9 第14队 P2-8）：旧版把 [ 转义成
            # 字面，config[0-9].json 在 GitHub 真触发、
            # 新鲜度却判不触发，旧 run 降级发布。minimatch
            # [!...] 与 [^...] 同为否定，类内不跨 /。
            end = pattern.find("]", i + 1)
            if end > i + 1:
                body = pattern[i + 1:end]
                negated = body.startswith(("!", "^"))
                if negated:
                    body = body[1:]
                body = body.replace("\\", "\\\\")
                out.append("[%s%s]" % ("^/" if negated else "",
                                       body))
                i = end + 1
            else:
                out.append(re.escape(char))
                i += 1
        elif char == "+" and out:
            out.append("+")
            i += 1
        else:
            out.append(re.escape(char))
            i += 1
    return "".join(out) + r"\Z"


def _expand_braces(pattern):
    """minimatch 花括号交替 {a,b} 展开（无嵌套时）。"""
    match = re.search(r"\{([^{}]*,[^{}]*)\}", pattern)
    if not match:
        return [pattern]
    expanded = []
    for alt in match.group(1).split(","):
        expanded += _expand_braces(
            pattern[:match.start()] + alt + pattern[match.end():])
    return expanded


def _matches(patterns, path):
    """GitHub paths 语义子集（与 check_workflow_paths 同口径）。"""
    result = None
    for raw in patterns:
        negated = raw.startswith("!")
        pattern = raw[1:] if negated else raw
        for expanded in _expand_braces(pattern):
            if "/" not in expanded:
                body = r"(?:^|.*/)" + _glob_body(expanded)
            else:
                body = _glob_body(expanded)
            if re.match(body, path):
                result = not negated
    return bool(result)


def decide(sha, head, compare_status, changed_files, patterns,
           raw_count=None):
    """(fresh, reason) 纯判定，自测钉住。"""
    if not sha or not head:
        return False, "missing sha/head"
    if not patterns:
        # 空路径表无法判定触发面，fail-closed（纯函数边角，
        # hunt8 第14队 P3-5：旧版 sha!=head+空表判 fresh）。
        return False, "empty patterns"
    if sha == head:
        return True, "branch head"
    if compare_status not in ("ahead", "identical"):
        # diverged/behind/未知：本 run 不在分支历史前进线上。
        return False, "compare status %s" % compare_status
    # 截断按 compare 原始条目数判：rename 双名展开后 150 条
    # 变 300 名，旧版误判截断跳过发布（hunt9 第14队 P3-6）。
    if changed_files is None or (
            raw_count if raw_count is not None
            else len(changed_files)) >= 300:
        return False, "compare file list truncated/unknown"
    if any(not f for f in changed_files):
        # 空文件名条目无法判定是否触发，fail-closed（旧版按
        # 非触发放行）。
        return False, "compare entry with empty filename"
    triggering = [f for f in changed_files if _matches(patterns, f)]
    if triggering:
        return False, "superseded by newer triggering change: %s" % (
            ", ".join(triggering[:3]))
    return True, "head moved only in non-triggering files"


def changed_files(compare):
    """compare 文件清单双名：rename 的 previous_filename 是
    旧名（触发面文件改名走时 filename 是新名、不触发，旧
    run 会误判 fresh 继续发布旧内容，hunt7 P2-1）。"""
    files = []
    for entry in compare.get("files") or []:
        files.append(entry.get("filename", ""))
        previous = entry.get("previous_filename")
        if previous:
            files.append(previous)
    return files


def _api(path, token):
    request = urllib.request.Request(
        "https://api.github.com" + path,
        headers={"Authorization": "Bearer " + token,
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))


def main(argv):
    workflow = argv[1] if len(argv) > 1 else "main.yml"
    sha = os.environ.get("GITHUB_SHA", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    ref = os.environ.get("GITHUB_REF_NAME", "")
    token = os.environ.get("GH_TOKEN", "")
    fresh, reason = False, "not checked"
    try:
        if not (sha and repo and ref and token):
            raise ValueError("GITHUB_SHA/REPOSITORY/REF_NAME/"
                             "GH_TOKEN incomplete")
        if not load_patterns(workflow):
            raise ValueError("no push paths parsed for %s" % workflow)
        head = _api("/repos/%s/commits/%s" % (repo, ref),
                    token)["sha"]
        if sha == head:
            fresh, reason = decide(sha, head, "identical", [],
                                   load_patterns(workflow))
        else:
            compare = _api(
                "/repos/%s/compare/%s...%s" % (repo, sha, head),
                token)
            if len(compare.get("files") or []) >= 300:
                raise ValueError("compare file list truncated")
            files = changed_files(compare)
            fresh, reason = decide(
                sha, head, compare.get("status", ""), files,
                load_patterns(workflow),
                raw_count=len(compare.get("files") or []))
    except Exception as exc:  # 查不清 fail-closed 跳过发布
        fresh, reason = False, "freshness check failed: %s" % (
            type(exc).__name__)
    print("release freshness: fresh=%s (%s)"
          % (str(fresh).lower(), reason))
    if not fresh:
        print("::warning::release superseded or unverifiable; "
              "skipping latest/pack publish (%s)" % reason)
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as fh:
            fh.write("fresh=%s\n" % str(fresh).lower())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
