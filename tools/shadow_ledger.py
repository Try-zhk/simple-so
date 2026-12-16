#!/usr/bin/env python3
"""影子账本：文件账 + 探针黄金集比对（纯 stdlib，运行期零常驻）。

文件账遍历启动器与资产常量，逐路由归因来源；黄金集
tools/golden/probe_golden.json 固定静态面（路由/状态/字节数/
sha256 前缀），--golden 比对当前源码常量抽取结果，漂移非零
退出。黄金集只能人工改 JSON 更新，脚本不提供自动覆写。
"""
import hashlib, json, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ROUTES = {
    "/": "engine-const-shell", "/about": "engine-const",
    "/leaderboard": "engine-dynamic", "/admin": "engine-dynamic",
    "/robots.txt": "engine-const", "/favicon.ico": "engine-const",
    "/assets/arena.css": "disk+engine-const(hash-equal)",
    "/assets/arena.js": "disk+engine-const(hash-equal)",
    "/assets/arena.json": "disk+engine-const(hash-equal)",
    "/assets/game.css": "disk+engine-const(hash-equal)",
    "/assets/game.js": "disk+engine-const(hash-equal)",
    "/api/status": "engine-dynamic(schema)",
    "/api/rooms": "engine-dynamic(schema)",
    "/api/leaderboard": "engine-dynamic(schema)",
    "/api/assets": "engine-dynamic(schema)",
    "/health": "engine-dynamic(schema)",
}
TIMING_FIELDS = ["t_proc_start", "t_bind", "t_first_game_resp",
                 "t_engine_boot_ret", "t_nodes_ready"]


def const_bytes(name):
    # 常量可为拼接表达式（arenaHead + "<style>" + arenaCSS + ...）：
    # 在源码上逐项求值 raw/引号字面量与已定义常量名，
    # 未知项 fail-closed，不猜。
    text = (ROOT / "site_content.go").read_text(encoding="utf-8")
    memo = {}

    def evaluate(const_name, seen):
        if const_name in memo:
            return memo[const_name]
        match = re.search(r"(?m)^const %s = " % re.escape(const_name),
                          text)
        if not match or const_name in seen:
            raise SystemExit(
                "const %s not found; ledger refuses to guess"
                % const_name)
        i, parts = match.end(), []
        while True:
            while i < len(text) and text[i] in " \t":
                i += 1
            ch = text[i]
            if ch == "`":
                j = text.index("`", i + 1)
                parts.append(text[i + 1:j])
                i = j + 1
            elif ch == '"':
                j = i + 1
                while text[j] != '"':
                    j += 2 if text[j] == "\\" else 1
                parts.append(json.loads(text[i:j + 1]))
                i = j + 1
            else:
                ident = re.match(r"\w+", text[i:])
                if not ident:
                    raise SystemExit(
                        "const %s: unparseable term; ledger "
                        "refuses to guess" % const_name)
                parts.append(evaluate(
                    ident.group(0), seen | {const_name}))
                i += ident.end()
            while i < len(text) and text[i] in " \t\r":
                i += 1
            if i < len(text) and text[i] == "+":
                i += 1
                while i < len(text) and text[i] in " \t\r\n":
                    i += 1
                continue
            if i < len(text) and text[i] == "\n":
                # 续行只认行尾 +（已处理）或下一行以 + 开头。
                j = i + 1
                while j < len(text) and text[j] in " \t":
                    j += 1
                if j < len(text) and text[j] == "+":
                    i = j + 1
                    while i < len(text) and text[i] in " \t\r\n":
                        i += 1
                    continue
            break
        memo[const_name] = "".join(parts)
        return memo[const_name]

    return evaluate(name, set()).encode("utf-8")


def arena_parts():
    page = const_bytes("driftlineArenaPage").decode("utf-8")
    styles, rest = [], page
    while True:
        i = rest.find("<style>")
        if i < 0:
            break
        j = rest.find("</style>", i)
        styles.append(rest[i + 7:j])
        rest = rest[:i] + rest[j + 8:]
    js = ""
    i = rest.find("<script>")
    if i >= 0:
        j = rest.find("</script>", i)
        js = rest[i + 8:j]
        rest = rest[:i] + "@@GAME_JS@@" + rest[j + 9:]
    ver = hashlib.sha256(("\n".join(styles) + js).encode(
        "utf-8")).hexdigest()[:8]
    shell = rest.replace(
        "</head>",
        '<link rel="stylesheet" href="/assets/arena.css?v=%s">'
        '</head>' % ver, 1)
    shell = shell.replace(
        "@@GAME_JS@@",
        '<script src="/assets/arena.js?v=%s"></script>' % ver, 1)
    return shell, "\n".join(styles), js


def static_faces():
    shell, css, js = arena_parts()
    faces = {"/": shell, "/assets/arena.css": css,
             "/assets/arena.js": js}
    return {route: {"bytes": len(body.encode("utf-8")),
                    "sha256": hashlib.sha256(
                        body.encode("utf-8")).hexdigest()[:16]}
            for route, body in faces.items()}


def ledger():
    files = []
    for rel in ("launcher/python/thin/app.py",
                "launcher/node/thin/index.js",
                "launcher/python/offline/app.py",
                "launcher/node/offline/index.js"):
        path = ROOT / rel
        if path.is_file():
            data = path.read_bytes()
            files.append({"path": rel, "bytes": len(data),
                          "sha256": hashlib.sha256(data)
                          .hexdigest()[:16]})
    return {"live": False, "files": files, "routes": ROUTES,
            "static_faces": static_faces(),
            "timing_fields": TIMING_FIELDS}


def main():
    if "--golden" in sys.argv:
        golden_path = ROOT / "tools" / "golden" / "probe_golden.json"
        golden = json.loads(golden_path.read_text(encoding="utf-8"))
        current = static_faces()
        fails = []
        for route, want in golden.items():
            if current.get(route) != want:
                fails.append("%s: golden %s != current %s"
                             % (route, want, current.get(route)))
        if fails:
            print("\n".join(fails))
            return 1
        print("probe golden ok (%d static faces)" % len(golden))
        return 0
    if "--emit-golden" in sys.argv:
        print(json.dumps(static_faces(), indent=2, sort_keys=True))
        return 0
    print(json.dumps(ledger(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
