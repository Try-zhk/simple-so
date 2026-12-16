#!/usr/bin/env python3
"""依赖钉版门禁（bug-hunt4 第14队）。

  * classic/thin/offline 启动器 requirements.txt：每行必须
    == 精确钉版（thin/offline 现为纯标准库注释，加依赖不钉
    版同样红；bug-hunt6 第14队旧门只查 classic）。部署面
    不带哈希——面板 Python/架构组合太多，哈希表覆盖不全会把部署
    装死）；CI 侧用 tools/requirements-classic-ci.txt 哈希锁安装，
    本门禁保证两份文件的版本逐项一致，CI 测的就是部署装的。
  * Node 启动器 package.json：dependencies/devDependencies/
    optionalDependencies 必须精确版本（无 ^~/范围/标签），
    install 生命周期脚本（preinstall/install/postinstall/
    prepare 等）一律拒——npm install 时任意代码执行不在
    钉版面内；锁文件根包的依赖表必须与 package.json 一致。
    且同目录 package-lock.json 存在、lockfileVersion>=2、每个直接
    依赖在锁里有 resolved+integrity、版本与 package.json 一致；
    传递依赖（koffi 的平台可选包）一并在锁里钉死完整性。
  * tools/requirements-ci.txt：每包 == 钉版且带 --hash。
  * lockfile 随行：launcher.yml 的 release job 发布的
    launcher-bundle 必须逐形态带上 package-lock.json（部署
    只上传启动器文件时锁随行，npm 不现场解析未钉传递依赖）；
    合影 publish_heying.js 随 pack 分发 thin lockfile 同查。
    随行清单删一行即红，不靠口头声明。

Run: python3 tools/check_dependency_pins.py
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def parse_requirements(text):
    """{包名小写: 版本}；非 == 钉版的行记进 bad。"""
    pins, bad = {}, []
    logical = text.replace("\\\n", " ")
    for line in logical.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s;]+)(\s+--hash=\S+)*",
                         line)
        if not m:
            bad.append(line.split()[0])
            continue
        name = m.group(1).lower()
        if name in pins:
            bad.append(name + " (duplicate)")
        pins[name] = m.group(2)
    return pins, bad


def main():
    fails = []

    def check(label, ok, detail=""):
        print("%s  %-56s %s" % ("PASS" if ok else "FAIL", label, detail))
        if not ok:
            fails.append(label)

    classic, bad = parse_requirements(
        read("launcher/python/classic/requirements.txt"))
    check("classic requirements exact pins", bool(classic) and not bad,
          ",".join(bad))
    ci_classic, bad = parse_requirements(
        read("tools/requirements-classic-ci.txt"))
    check("classic CI requirements exact pins", not bad, ",".join(bad))
    for name, version in classic.items():
        check("classic CI lock matches %s" % name,
              ci_classic.get(name) == version,
              "%s vs %s" % (version, ci_classic.get(name)))
    hashed = read("tools/requirements-classic-ci.txt")
    for name in ci_classic:
        check("classic CI lock hashes %s" % name,
              bool(re.search(r"(?mi)^%s==.*--hash=sha256:" % re.escape(name),
                             hashed.replace("\\\n", " "))))
    ci, bad = parse_requirements(read("tools/requirements-ci.txt"))
    check("requirements-ci exact pins", bool(ci) and not bad, ",".join(bad))
    hashed_ci = read("tools/requirements-ci.txt").replace("\\\n", " ")
    for name in ci:
        check("requirements-ci lock hashes %s" % name,
              bool(re.search(r"(?mi)^%s==.*--hash=sha256:"
                             % re.escape(name), hashed_ci)))
    for form in ("thin", "offline"):
        rel = "launcher/python/%s/requirements.txt" % form
        try:
            pins, bad = parse_requirements(read(rel))
        except OSError:
            check("%s requirements exists" % form, False, rel)
            continue
        # 纯标准库时 pins 为空合法；一旦加依赖必须 == 钉版，
        # 且不许 -r/-e/URL 等绕钉版形态（parse 记 bad）。
        check("%s requirements exact pins" % form, not bad,
              ",".join(bad) or ",".join(sorted(pins)) or "stdlib only")

    for form in ("classic", "thin", "offline"):
        rel = "launcher/node/%s" % form
        pkg = json.loads(read(rel + "/package.json"))
        deps = dict(pkg.get("dependencies") or {})
        deps.update(pkg.get("optionalDependencies") or {})
        dev_deps = dict(pkg.get("devDependencies") or {})
        # install 生命周期脚本 = npm install 任意代码执行，
        # 钉版锁不住它；启动器只许 start。
        scripts = pkg.get("scripts") or {}
        lifecycle = [name for name in scripts if name in (
            "preinstall", "install", "postinstall", "prepare",
            "prepublish", "prepublishOnly", "prepack", "postpack",
            "dependencies")]
        check("node %s no install lifecycle scripts" % form,
              not lifecycle, ",".join(lifecycle))
        check("node %s no bundled/peer deps" % form,
              not pkg.get("bundledDependencies")
              and not pkg.get("bundleDependencies")
              and not pkg.get("peerDependencies"))
        exact = all(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+"
                                 r"([-+][0-9A-Za-z.-]+)?", v or "")
                    for v in {**deps, **dev_deps}.values())
        check("node %s deps exact versions" % form, exact,
              ",".join("%s@%s" % kv for kv in deps.items()))
        lock_path = os.path.join(ROOT, rel, "package-lock.json")
        if not os.path.isfile(lock_path):
            check("node %s package-lock.json exists" % form, False)
            continue
        lock = json.loads(read(rel + "/package-lock.json"))
        packages = lock.get("packages") or {}
        check("node %s lockfileVersion>=2" % form,
              int(lock.get("lockfileVersion") or 0) >= 2)
        for name, version in {**deps, **dev_deps}.items():
            entry = packages.get("node_modules/" + name) or {}
            check("node %s lock pins %s" % (form, name),
                  entry.get("version") == version
                  and bool(entry.get("integrity"))
                  and bool(entry.get("resolved")),
                  str(entry.get("version")))
        # 锁根包依赖表与 package.json 逐项一致：只改 json 不
        # 更新锁（或反之）时 npm ci 会拒/漂移，这里先红。
        root_pkg = packages.get("") or {}
        for field, want in (
                ("dependencies", pkg.get("dependencies") or {}),
                ("optionalDependencies",
                 pkg.get("optionalDependencies") or {}),
                ("devDependencies", dev_deps)):
            got = root_pkg.get(field) or {}
            check("node %s lock root %s in sync" % (form, field),
                  got == want, "%r vs %r" % (got, want))
        unpinned = [path for path, entry in packages.items()
                    if path and not entry.get("integrity")]
        check("node %s lock transitive integrity" % form, not unpinned,
              ",".join(unpinned[:3]))

    launcher_yml = read(".github/workflows/launcher.yml")
    check("launcher release bundle exists",
          "launcher-bundle.tar.gz" in launcher_yml)
    for form in ("classic", "thin", "offline"):
        check("node %s lockfile ships in launcher bundle" % form,
              "launcher/node/%s/package-lock.json" % form
              in launcher_yml)
    try:
        publish_js = read("tools/publish_heying.js")
    except OSError:
        publish_js = ""
    if publish_js:
        check("heying pack ships thin lockfile",
              "launcher/node/thin/package-lock.json" in publish_js)

    if fails:
        print("\n%d check(s) failed" % len(fails))
        return 1
    print("\nall dependency pin checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
