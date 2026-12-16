#!/usr/bin/env python3
"""探针面清单比对：兜底面路由/schema/语言与引擎面口径一致。

清单（路由 × 期望）是唯一事实源；启动器漂移一处这里就红。
引擎面本体由 Go 测试覆盖，本脚本只查兜底启动器六份。
"""
import pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
ROUTES = ["/assets/game.css", "/assets/game.js", "/assets/arena.json",
          "/favicon.ico", "/robots.txt", "/leaderboard", "/admin", "/about",
          "/api/status", "/api/rooms", "/api/leaderboard"]
fails = []
for form in ("thin", "offline"):
    for lang, rel in (("py", f"launcher/python/{form}/app.py"),
                      ("node", f"launcher/node/{form}/index.js")):
        text = (ROOT / rel).read_text(encoding="utf-8")
        for route in ROUTES:
            if route not in text:
                fails.append(f"{rel}: missing route {route}")
        for needle, label in [
                ("NOT_FOUND", "404 body"), ("GAME_CSS", "css asset"),
                ("ensure_assets" if lang == "py" else "ensureAssets",
                 "assets on disk"),
                ("DRIFTLINE_PROFILE", "profile rename"),
                ('lang="en"' if lang == "py" else 'lang="en"',
                 "english admin")]:
            if needle not in text:
                fails.append(f"{rel}: missing {label}")
        if "maintenance" in text.lower():
            fails.append(f"{rel}: admin face claims maintenance")
        if "image/svg+xml" in text:
            fails.append(f"{rel}: favicon is SVG, engine serves ICO")
        if "shared leaderboard" in text or "never empty" in text:
            fails.append(f"{rel}: inflated cover claim")
        if "服务器后台" in text or "后台暂不可用" in text:
            fails.append(f"{rel}: admin not english-default")
        if form == "thin":
            for needle, label in [
                    ("DRIFTLINE_UPDATE_URL", "update url rename"),
                    ("DRIFTLINE_UPDATE", "update switch"),
                    ("UPDATE_KEYS", "signature keys"),
                    ("verify_index" if lang == "py" else "verifyIndex",
                     "index verify")]:
                if needle not in text:
                    fails.append(f"{rel}: missing {label}")
for form in ("classic",):
    for rel in (f"launcher/python/{form}/app.py",
                f"launcher/node/{form}/index.js"):
        if "DRIFTLINE_PROFILE" not in (ROOT / rel).read_text(encoding="utf-8"):
            fails.append(f"{rel}: missing profile rename")
if fails:
    print("\n".join(fails)); sys.exit(1)
print("probe face checklist ok (thin/offline/classic launchers)")
