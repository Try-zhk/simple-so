"""Which workflow does a change trigger?

GitHub evaluates `paths` server-side, so a mistake there is invisible until the
wrong workflow runs -- or, worse, until nothing runs and a stale artifact is
shipped. This replays both workflows' filters against a list of paths and
reports the matrix.

The matching rules are GitHub's: a pattern with no slash matches the basename at
any depth, `**` spans directories, and for a path list the last matching pattern
wins -- which is what makes the `!` exclusions work.

Run: python3 tools/check_workflow_paths.py
"""
import fnmatch
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")


def compile_pattern(pattern):
    """Translate a GitHub path pattern into a regex."""
    negated = pattern.startswith("!")
    if negated:
        pattern = pattern[1:]

    # `**.go` in this repository means "any .go file at any depth", and a
    # pattern without a slash matches the basename wherever it lives.
    if "/" not in pattern:
        body = r"(?:^|.*/)" + fnmatch.translate(pattern)
    else:
        body = fnmatch.translate(pattern)
        # fnmatch already turns ** into .*, which is close enough for these
        # patterns; the only difference is that ** should also match nothing.
        body = body.replace("[^/]*", ".*")

    return negated, re.compile(body)


def matches(patterns, path):
    """True when path is selected, applying GitHub's last-match-wins rule.

    patterns 为 None 表示无 paths 过滤（docs.yml 全量轻门，
    hunt9 第20队 P2-4），任何路径都触发。"""
    if patterns is None:
        return True
    result = None
    for raw in patterns:
        negated, rx = compile_pattern(raw)
        if rx.match(path):
            result = not negated
    return bool(result)


def load_paths(name):
    with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    # PyYAML turns the bare key `on` into True.
    triggers = doc.get("on", doc.get(True))
    push = triggers.get("push") or {}
    if not isinstance(push, dict) or "paths" not in push:
        return None  # 无 paths 过滤 = 全触发
    return push.get("paths") or []


def check_no_duplicate_keys(name):
    """一个顶层键只能出现一次。

    PyYAML 遇到重复键会静默用后一个，GitHub 直接拒绝整个文件——run 的
    name 变成文件路径，jobs 是 0，没有任何报错信息。我往一个已经有
    concurrency 的文件里又加了一个 concurrency，就是这样把构建搞挂的。
    """
    path = os.path.join(WORKFLOWS, name)
    seen = {}
    dups = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip() or line.startswith((" ", "\t", "#", "-")):
                continue
            if ":" not in line:
                continue
            key = line.split(":", 1)[0].strip()
            if key in seen:
                dups.append((key, seen[key], n))
            else:
                seen[key] = n
    return dups


def check_jobs_parse(name):
    """每个 workflow 都要能解析出至少一个 job。"""
    path = os.path.join(WORKFLOWS, name)
    try:
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
    except Exception as exc:
        return "YAML error: %s" % exc
    if not isinstance(doc, dict):
        return "top level is not a mapping"
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return "no jobs"
    return None


CASES = [
    # 路径, 应该触发的 workflow（{'main.yml', 'launcher.yml'} 的子集）
    ("envresolve.go", {"main.yml"}),
    ("retire.go", {"main.yml"}),
    ("go.mod", {"main.yml"}),
    ("tunnelwrap/main.go", {"main.yml"}),
    ("third_party/mbedtls/x.c", {"main.yml"}),
    ("pack.sh", {"main.yml"}),
    ("build.sh", {"main.yml"}),
    # 任意 workflow（含新增文件）双触发门禁，秘密门枚举全查。
    (".github/workflows/main.yml", {"main.yml", "launcher.yml"}),
    (".github/workflows/launcher.yml", {"main.yml", "launcher.yml"}),
    (".github/workflows/evil.yml", {"main.yml", "launcher.yml"}),
    ("tools/shadow_ledger.py", {"main.yml", "launcher.yml"}),
    ("tools/golden/probe_golden.json", {"main.yml", "launcher.yml"}),
    ("tools/release_freshness.py", {"main.yml", "launcher.yml"}),

    # 编进产物里：必须重新构建。
    ("tools/guard.c", {"main.yml"}),
    ("tools/guard.h", {"main.yml"}),
    ("tools/seal_module.py", {"main.yml"}),
    ("tools/gen_guard_strings.py", {"main.yml"}),
    ("tools/publish_pack.py", {"main.yml"}),

    # 手动工具（文件头写着“手动运行，不进 CI”）：路径收窄后改它们
    # 不再触发任何构建——这正是收窄的目的。
    ("tools/audit_disguise.py", set()),
    ("tools/audit_egress.py", set()),
    ("tools/e2e_http.py", set()),
    ("tools/measure_lowmem.sh", set()),
    ("tools/failure_test.py", set()),
    # 进产物/流水线真跑的工具：必须触发 main。
    ("tools/loader.c", {"main.yml"}),
    ("tools/clean_engine.c", {"main.yml"}),
    ("tools/pack3.py", {"main.yml"}),
    ("tools/make_overlay.py", {"main.yml"}),
    ("tools/check_plain_engine.py", {"main.yml"}),
    ("tools/check_binary_hygiene.py", {"main.yml"}),
    ("tools/requirements-ci.txt", {"main.yml"}),
    # gate 覆盖率脚本：launcher 秒级门禁负责，不全量构建。
    ("tools/ci_check_coverage.py", {"main.yml", "launcher.yml"}),
    # 要加载 cache-*.bin 才能跑的检查：main.yml 重新包含进来。
    ("tools/check_assets.py", {"main.yml"}),
    ("tools/check_disk_secrets.py", {"main.yml"}),
    ("tools/check_memfd.py", {"main.yml"}),
    ("tools/check_no_false_positive.py", {"main.yml"}),
    ("tools/check_recovery.py", {"main.yml"}),
    # check_supervisor.py 已废弃（测的 supervisor 在 12-10 改写里被删了），
    # 哪个 workflow 都不触发。
    ("tools/check_supervisor.py", set()),
    ("tools/check_tls_not_rate_limited.py", {"main.yml"}),
    ("tools/check_woff2.py", {"main.yml"}),

    # 只碰启动器的检查：launcher.yml，不构建。
    ("tools/check_launcher_key.py", {"launcher.yml"}),
    ("tools/check_disk_names.py", {"launcher.yml"}),
    ("tools/check_key_fetch.py", {"launcher.yml"}),
    ("tools/check_tunnel_default.py", {"launcher.yml"}),
    ("tools/check_node_stdio.js", {"launcher.yml"}),
    ("tools/check_tunnel_node.js", {"launcher.yml"}),
    ("tools/check_workflow_paths.py", {"launcher.yml", "main.yml"}),
    ("tools/check_workflow_secrets.py", {"launcher.yml", "main.yml"}),
    ("tools/check_comments_zh.py", {"launcher.yml"}),
    # 新写的检查脚本默认不构建——main.yml 的通配排除会接住它。
    ("tools/check_something_new.py", {"launcher.yml"}),

    # 调试工具：哪个都不跑。
    ("tools/dump_woff2.py", set()),

    # 部署要上传的文件：不构建。
    ("launcher/python/classic/app.py", {"launcher.yml"}),
    ("launcher/python/thin/app.py", {"launcher.yml"}),
    ("launcher/node/classic/index.js", {"launcher.yml"}),
    ("launcher/node/thin/index.js", {"launcher.yml"}),
    ("tools/check_thin_launcher.py", {"launcher.yml", "main.yml"}),
    ("tools/selftest.py", {"main.yml"}),
    ("launcher/python/classic/requirements.txt", {"launcher.yml"}),
    # 签名策略/依赖哈希锁/门禁自测（bug-hunt4 第14队）：
    # 策略与哈希锁进 main 发布链，launcher 秒级门禁也查。
    ("tools/signing_policy.json", {"main.yml", "launcher.yml"}),
    ("tools/requirements-classic-ci.txt", {"main.yml", "launcher.yml"}),
    ("tools/check_dependency_pins.py", {"main.yml", "launcher.yml"}),
    ("tools/check_tracked_files.py",
     {"main.yml", "launcher.yml", "docs.yml"}),
    ("tools/check_probe_face.py", {"main.yml", "launcher.yml"}),
    ("tools/test_publish_pack.py", {"launcher.yml"}),
    ("tools/validate_dispatch_inputs.py", {"main.yml"}),
    ("launcher/python/thin/requirements.txt", {"launcher.yml"}),
    ("launcher/node/classic/package.json", {"launcher.yml"}),
    ("launcher/node/thin/package.json", {"launcher.yml"}),

    # 文档：纯文档轻门 docs.yml 跑凭据扫描（hunt8 第20队
    # P2-2），不构建不发布。
    ("DEPLOY.md", {"docs.yml"}),
    ("README.md", {"docs.yml"}),
    ("docs/guide.rst", {"docs.yml"}),
    ("tools/check_console_plain.py", {"main.yml", "launcher.yml"}),
    ("tools/tracked_manifest.txt",
     {"main.yml", "launcher.yml", "docs.yml"}),
    (".github/workflows/docs.yml",
     {"main.yml", "launcher.yml", "docs.yml"}),
    # 非 md 文档/配置面（hunt9 第20队 P2-4）：docs 无 paths
    # 过滤后纯 txt/yaml/sh/env/Dockerfile/无后缀提交也扫。
    ("notes.txt", {"docs.yml"}),
    ("config.yaml", {"docs.yml"}),
    ("docker-compose.yaml", {"docs.yml"}),
    (".env.example", {"docs.yml"}),
    ("deploy.sh", {"docs.yml"}),
    ("Dockerfile", {"docs.yml"}),
    ("settings.ini", {"docs.yml"}),
    ("x.toml", {"docs.yml"}),
    ("LICENSE", {"docs.yml"}),
    ("notes", {"docs.yml"}),
]


def main():
    fails = []

    # 先检查文件本身：重复键会让 GitHub 整个拒绝，后面所有路径判断都没意义。
    for name in ("main.yml", "launcher.yml", "docs.yml"):
        for key, first, again in check_no_duplicate_keys(name):
            print("FAIL  %s: '%s' 出现两次（第 %d 行和第 %d 行）" % (
                name, key, first, again))
            fails.append("%s:%s" % (name, key))
        err = check_jobs_parse(name)
        if err:
            print("FAIL  %s: %s" % (name, err))
            fails.append("%s:jobs" % name)
        else:
            print("PASS  %-40s %s" % (name, "唯一顶层键 + jobs 可解析"))

    paths_by_name = {name: load_paths(name) for name in
                     ("main.yml", "launcher.yml", "docs.yml")}

    for path, want in CASES:
        # docs.yml 无 paths 过滤（全量轻门）：每条用例都
        # 额外触发 docs，期望集统一并入。
        if paths_by_name.get("docs.yml") is None:
            want = want | {"docs.yml"}
        got = {name for name, patterns in paths_by_name.items()
               if matches(patterns, path)}

        ok = got == want
        mark = "PASS" if ok else "FAIL"
        detail = "" if ok else "  got %s, want %s" % (
            sorted(got) or "nothing", sorted(want) or "nothing")
        print("%s  %-40s %-20s%s" % (
            mark, path, ",".join(sorted(got)) or "-", detail))
        if not ok:
            fails.append(path)

    print("\n%d case(s) failed" % len(fails))
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
