#!/usr/bin/env python3
"""未跟踪文件入仓门禁（hunt7 第16队 P2-4 / hunt8 P2-2）。

旧版两条与快照推送流程不兼容：本地 91 未跟踪恒红只能被
忽略，CI 里未跟踪恒空、快照漏带非引用文件（测试钉/docs）
静默绿。本版以仓内清单 tools/tracked_manifest.txt 为锚：

  * 清单必须存在且每项都在磁盘上：快照漏带任何文件
    （含测试钉/docs/golden），CI checkout 里清单项缺失
    即红；清单本身漏带同样红（fail-closed）。
  * 磁盘上 git 可见文件（跟踪+未跟踪未忽略）必须全在
    清单里：新文件不入清单即红，提示 --update 刷新；
    本地 91 未跟踪入清单后本地可绿，不再恒红被忽略。
  * workflow 引用路径（./ 前缀、${{ github.workspace }}/
    前缀、-m tools.test_* 模块、reusable workflow、
    docs/**）必须在清单+磁盘上。
  * ignored 产品面审计：被 .gitignore 隐藏的 tools/
    launcher/docs/.github 下产品形文件（tools/assets.json
    这类无斜杠模式任意深度生效的静默漏仓通道）即红；
    运行垃圾（__pycache__/.local/assets 图库/settings）
    白名单放行。

清单刷新：python3 tools/check_tracked_files.py --update
（集成/快照前跑，清单随快照一起入仓）。

Run: python3 tools/check_tracked_files.py
自测: python3 -m unittest tools.test_check_tracked_files
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = "tools/tracked_manifest.txt"
# workflow 里引用的仓内路径：tools/launcher/docs/.github
# 开头，容忍 ./ 与 ${{ github.workspace }}/ 前缀。
REF_RE = re.compile(
    r"(?:\$\{\{\s*github\.workspace\s*\}\}/|\./)?"
    r"((?:tools|launcher|docs|\.github/workflows)/"
    r"[A-Za-z0-9_./-]+\."
    r"(?:py|js|sh|json|txt|c|h|map|md|yml|yaml|rst|toml|ini|cfg))"
    r"(?![\w./-])")
# 本地 action 目录引用 ./.github/actions/<name>（hunt9
# 第16队 P2-3：REF 形式漏收，action.yml 不入清单也绿）。
LOCAL_ACTION_RE = re.compile(
    r"uses:\s*\./(\.github/actions/[A-Za-z0-9_.-]+)")
# -m tools.<任意模块>（旧版只认 tools.test_*）。
MODULE_RE = re.compile(
    r"(?:-m\s+)?\b(tools\.[A-Za-z_][A-Za-z0-9_]*)"
    r"(?![\w./-])")
# ignored 运行垃圾白名单（路径片段/后缀）。
IGNORED_OK_PARTS = ("__pycache__", ".local", "assets/gallery",
                    "node_modules")
IGNORED_OK_SUFFIXES = (".pyc", ".dat", ".dat.bak", ".png",
                       ".so", ".bin")
IGNORED_OK_NAMES = {"driftline-settings.dat",
                    "driftline-settings.dat.bak",
                    "driftline.json", "index-cache.json"}


def _git(root, *args):
    out = subprocess.check_output(
        ["git", "-C", root, "ls-files"] + list(args),
        text=True, stderr=subprocess.DEVNULL)
    return [line for line in out.splitlines() if line]


def referenced_paths(root=ROOT):
    """全部 workflow 文本引用的仓内路径集合。"""
    refs = set()
    directory = os.path.join(root, ".github", "workflows")
    try:
        names = os.listdir(directory)
    except OSError:
        return refs
    for name in names:
        if not name.lower().endswith((".yml", ".yaml")):
            continue
        with open(os.path.join(directory, name),
                  encoding="utf-8") as fh:
            text = fh.read()
        refs.update(REF_RE.findall(text))
        for module in MODULE_RE.findall(text):
            refs.add(module.replace(".", "/") + ".py")
        for action in LOCAL_ACTION_RE.findall(text):
            refs.add(action + "/action.yml")
    return refs


def load_manifest(root=ROOT):
    path = os.path.join(root, MANIFEST)
    try:
        with open(path, encoding="utf-8") as fh:
            return [line.strip() for line in fh
                    if line.strip() and not line.startswith("#")]
    except OSError:
        return None


def manifest_declared_count(root=ROOT):
    """清单头声明条数（共删锚，hunt9 第16队 P2-3）。

    文件与清单行同时消失旧版全绿，而 sanctioned 流程正是
    快照前 --update 重生清单：误删测试钉再刷新即静默丢钉。
    头部 count 与实际行数对账后，共删必须同时改 count，
    diff 可见；--update 净减少另行拒绝（见 update）。"""
    path = os.path.join(root, MANIFEST)
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                match = re.match(r"# count: (\d+)", line)
                if match:
                    return int(match.group(1))
                if not line.startswith("#"):
                    break
    except OSError:
        return None
    return None


# 根目录产品形后缀（hunt9 第16队 P2-3：ignored 审计旧版
# 只看四个前缀，根目录 new_product.go/go.mod/evil.sh 被
# 无斜杠 ignore 模式隐藏全绿）。
ROOT_PRODUCT_SUFFIXES = (".go", ".py", ".sh", ".mod", ".sum",
                         ".js", ".json", ".yml", ".yaml",
                         ".toml", ".c", ".h", ".md")
ROOT_PRODUCT_NAMES = {"Dockerfile", "Makefile", "go.mod",
                      "go.sum"}


def _ignored_ok(rel):
    """运行垃圾白名单：路径段精确匹配（hunt9 P2-3）。

    旧版子串匹配：tools/node_modules/evil.py、
    tools/x.local/evil.py、tools/__pycache__evil.py、
    tools/assets/gallery_evil.py 及 tools 下 .png/.bin
    后缀文件被忽略全绿。段精确后只有真垃圾目录放行；
    后缀白名单只在 tools/launcher/docs/.github 之外或
    gallery 段内生效。"""
    parts = rel.split("/")
    if os.path.basename(rel) in IGNORED_OK_NAMES:
        return True
    if "__pycache__" in parts or ".local" in parts \
            or "node_modules" in parts:
        # 垃圾目录只放行其内运行产物后缀/无后缀状态文件，
        # 塞 .py 产品文件进 node_modules 仍判。
        return not rel.endswith(
            (".py", ".go", ".sh", ".js", ".json", ".yml",
             ".yaml", ".toml", ".c", ".h"))
    if "gallery" in parts and "assets" in parts:
        return True
    # launcher 生成资产（arena.json/game.js 等运行时生成）。
    if parts[0] == "launcher" and "assets" in parts:
        return True
    if os.path.basename(rel) in IGNORED_OK_NAMES:
        return True
    if rel.endswith(IGNORED_OK_SUFFIXES) and not rel.startswith(
            ("tools/", "docs/", ".github/")):
        return True
    return False


def ignored_product_files(ignored):
    """被 ignore 隐藏的产品形文件（静默漏仓通道）。"""
    bad = []
    for rel in ignored:
        if _ignored_ok(rel):
            continue
        if rel.startswith(("tools/", "launcher/", "docs/",
                           ".github/")):
            bad.append(rel)
        elif "/" not in rel and (
                rel.endswith(ROOT_PRODUCT_SUFFIXES)
                or rel in ROOT_PRODUCT_NAMES):
            bad.append(rel)
        elif rel.endswith(ROOT_PRODUCT_SUFFIXES) and not \
                rel.startswith(("third_party/",)):
            # 任意深度产品形被无斜杠模式隐藏（work/x.go 类）。
            bad.append(rel)
    return bad


def check(root=ROOT, tracked=None, untracked=None, refs=None,
          manifest=None, on_disk=None, ignored=None):
    """违规清单（空=过）；参数可注入供自测变异。"""
    fails = []
    _manifest_from_disk = manifest is None
    if manifest is None:
        manifest = load_manifest(root)
    if manifest is None:
        return ["%s 缺失：入仓清单不存在，快照完整性无锚"
                "（fail-closed）" % MANIFEST]
    manifest_set = set(manifest)
    if len(manifest) != len(manifest_set):
        fails.append("%s 有重复项" % MANIFEST)
    declared = manifest_declared_count(root) \
        if _manifest_from_disk else None
    if declared is not None and declared != len(manifest_set):
        fails.append(
            "%s 头部 count=%d 与实际 %d 项不一致"
            "（文件+清单行共删静默丢钉通道）"
            % (MANIFEST, declared, len(manifest_set)))
    if on_disk is None:
        on_disk = {rel for rel in manifest_set
                   if os.path.isfile(os.path.join(root, rel))}
    missing_disk = sorted(manifest_set - set(on_disk))
    if missing_disk:
        fails.append(
            "清单文件磁盘缺失 %d 个（快照漏带/未入仓）：%s%s"
            % (len(missing_disk), ", ".join(missing_disk[:10]),
               " …" if len(missing_disk) > 10 else ""))
    if tracked is None:
        tracked = _git(root, "--cached")
    if untracked is None:
        untracked = _git(root, "--others", "--exclude-standard")
    visible = set(tracked) | set(untracked)
    unlisted = sorted(visible - manifest_set)
    if unlisted:
        fails.append(
            "git 可见文件未入清单 %d 个（跑 --update 刷新后"
            "随快照入仓）：%s%s"
            % (len(unlisted), ", ".join(unlisted[:10]),
               " …" if len(unlisted) > 10 else ""))
    if refs is None:
        refs = referenced_paths(root)
    missing_refs = sorted(set(refs) - manifest_set)
    if missing_refs:
        fails.append(
            "workflow 引用的文件不在清单 %d 个：%s"
            % (len(missing_refs), ", ".join(missing_refs)))
    if ignored is None:
        try:
            ignored = _git(root, "--others", "--ignored",
                           "--exclude-standard")
        except (OSError, subprocess.CalledProcessError):
            ignored = []
    bad_ignored = ignored_product_files(ignored)
    if bad_ignored:
        fails.append(
            "被 .gitignore 隐藏的产品文件 %d 个（无斜杠模式"
            "静默漏仓）：%s" % (len(bad_ignored),
                               ", ".join(bad_ignored[:10])))
    return fails


def update_manifest(root=ROOT, allow_shrink=False):
    files = sorted(set(_git(root, "--cached"))
                   | set(_git(root, "--others",
                              "--exclude-standard"))
                   | {MANIFEST})
    old = load_manifest(root) or []
    removed = sorted(set(old) - set(files))
    if removed and not allow_shrink:
        # 净减少拒绝（hunt9 P2-3）：误删文件后 --update
        # 把清单行一起抹掉是静默丢钉入口。真删文件须
        # 显式 --update --allow-shrink 并在 diff 里可见。
        raise ValueError(
            "清单净减少 %d 项拒绝刷新（误删丢钉通道）：%s；"
            "确认真删请加 --allow-shrink"
            % (len(removed), ", ".join(removed[:10])))
    path = os.path.join(root, MANIFEST)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# 入仓清单：快照必须带齐的全部文件。\n"
                 "# 刷新: python3 tools/check_tracked_files.py"
                 " --update\n"
                 "# count: %d\n" % len(files))
        fh.write("\n".join(files) + "\n")
    return len(files)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        if "--update" in argv:
            print("manifest updated: %d files"
                  % update_manifest(
                      allow_shrink="--allow-shrink" in argv))
            return 0
        fails = check()
    except ValueError as exc:
        print("FAIL:", exc)
        return 1
    except (OSError, subprocess.CalledProcessError) as exc:
        print("FAIL: git ls-files 不可用（%s），入仓状态查不清，"
              "fail-closed" % type(exc).__name__)
        return 1
    for fail in fails:
        print("FAIL:", fail)
    if fails:
        return 1
    print("PASS: 入仓清单齐全（磁盘/git 可见/workflow 引用/"
          "ignored 产品面四对账）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
