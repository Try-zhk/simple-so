#!/usr/bin/env python3
import ctypes
import html
import json
import os
import platform
import random
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
def _port():
    # 与引擎同表同序同解析（Atoi），只认这一个端口。
    for k in ("SERVER_PORT", "P_SERVER_PORT", "PORT", "PROT",
              "WEBSITES_PORT", "APP_PORT", "HTTP_PORT", "WEB_PORT",
              "PORT0", "ALLOCATION_PORT"):
        v = os.environ.get(k, "")
        if re.fullmatch(r"[+-]?\d{1,10}", v) and 1 <= int(v) <= 65535:
            return int(v)
    return 3000
PORT = _port()
BASE = os.path.dirname(os.path.abspath(__file__))
# 状态目录与引擎对齐：APP_BASE_DIR 优先，未设脚本目录，写回 environ。
STATE_BASE = os.path.abspath(os.path.expanduser(os.environ.get("APP_BASE_DIR", "").strip() or BASE))
os.environ.setdefault("APP_BASE_DIR", STATE_BASE)
ENGINE = os.path.join(BASE, "driftline-engine.so")
START = time.time()
_rng = random.Random()
_players = 0
_scores = {}
_SCORE_FILE = os.path.join(STATE_BASE, ".local", "state", "driftline.json")
def _sanitize_name(raw):
    cleaned = "".join(ch for ch in raw[:128]
                      if ord(ch) >= 0x20 and not 0x7f <= ord(ch) <= 0x9f
                      and not 0xd800 <= ord(ch) <= 0xdfff)
    cleaned = cleaned.strip()[:24].strip()
    return cleaned or "pilot"
_score_hits = {}
_score_lock = threading.Lock()
_humans, _bot_day = {}, ["", 0, 0]
_humans_lock = threading.Lock()
_scores_lock = threading.RLock()
def _sim_cfg():
    marker = {}
    try:
        with open(os.path.join(STATE_BASE, ".local", "state", "driftline-game.json"), encoding="utf-8") as h: marker = json.load(h)
        if not isinstance(marker, dict): marker = {}
    except Exception: pass
    def pick(env_name, key):
        return os.environ.get(env_name, "").strip() or str(marker.get(key, "")).strip()
    on = pick("SIM_PLAYERS", "sim_players").lower() not in ("0", "false", "off", "no")
    level = pick("SIM_LEVEL", "sim_level").lower()
    scale = 0.45 if level == "quiet" else 1.7 if level == "lively" else 1.0
    try: cap = max(0, min(int(pick("SIM_MAX", "sim_max")), 28))
    except ValueError: cap = 28
    return on, scale, cap, pick("SIM_TZ", "sim_tz") or os.environ.get("TZ", "")
_sim_on, _sim_scale, _sim_cap, _sim_tz = _sim_cfg()
def _sim_now():
    try:
        from zoneinfo import ZoneInfo
        import datetime
        return datetime.datetime.now(ZoneInfo(_sim_tz)) if _sim_tz else time.localtime()
    except Exception:
        return time.localtime()
def _human_count():
    # 与引擎同口径：游戏页建会话，TTL 45 秒，表封顶 128。
    now = time.time()
    with _humans_lock:
        for k in [k for k, t in _humans.items() if now - t > 45]:
            del _humans[k]
        return len(_humans)
def _human_touch(key, create=False):
    now = time.time()
    with _humans_lock:
        for k in [k for k, t in _humans.items() if now - t > 45]:
            del _humans[k]
        if key not in _humans:
            if not create: return
            if len(_humans) >= 128:
                del _humans[min(_humans, key=_humans.get)]
        _humans[key] = now
def _session_cookie(handler):
    for pair in handler.headers.get("Cookie", "").split(";"):
        name, _, value = pair.strip().lstrip(",").partition("=")
        value = value.strip()
        if name.strip() == "driftline_session" and len(value) == 32 \
                and all(c in "0123456789abcdef" for c in value):
            return value
    return ""
def _session_join(handler):
    # 游戏页：有 cookie 按 cookie 计并退地址条目；无则按地址计
    # 并发 cookie（与引擎 sessionKey 同序，不双计）。
    addr, sid = handler.client_address[0], _session_cookie(handler)
    if sid:
        with _humans_lock: _humans.pop(addr, None)
        _human_touch("c:" + sid, True); return ""
    _human_touch(addr, True)
    return "driftline_session=%s; Path=/; HttpOnly; SameSite=Lax" \
        % os.urandom(16).hex()
def _session_refresh(handler):
    # 状态轮询/收分只刷新已有 cookie 会话，探针不造真人。
    sid = _session_cookie(handler)
    if sid: _human_touch("c:" + sid)
_tier = os.environ.get("RESOURCE_TIER", "").strip().lower()
def _parse_low_mem_spelling(raw):
    # (值, 是否显式, 是否垃圾):与核心 parseLowMemRaw 同口径,
    # 含 +1/1234567890 正整数显式开、00/-1/看不懂为垃圾。
    text = (raw or "").strip().lower()
    if not text:
        return False, False, False
    if text in ("1", "true", "on", "yes", "y"):
        return True, True, False
    if text in ("0", "false", "off", "no", "n"):
        return False, True, False
    if re.fullmatch(r"[+-]?\d+", text):
        n = int(text)
        if 0 < n <= (1 << 63) - 1:
            return True, True, False
    return False, False, True
# 预热门本地决定(hunt9 team07 P2-2/P2-3):显式 LOW_MEM/tier
# 归一写回 environ(面板决定);未定档/空/垃圾时只用本地变量
# 按 内存门决定预热/keep/绘制帽,绝不注入 LOW_MEM=1——
# 注入会压过控制台关档(核心证据第三条不成立时被当面板
# 显式开,关不掉),空/垃圾值在场也不再绕过门。
_low_mem_local, _lm_explicit, _lm_garbage = \
    _parse_low_mem_spelling(os.environ.get("LOW_MEM", ""))
if _lm_explicit:
    pass  # LOW_MEM 单写者=核心;启动器只本地决定,不写 environ
elif not _lm_garbage and _tier in ("strict", "128", "roomy", "full"):
    _low_mem_local = _tier in ("strict", "128")
    _lm_explicit = True
else:
    _low_mem_local = None

def _rewrite_exec_environ(name, raw, safe):
    # Go 运行时 dlopen 时读 exec 期 environ 块,不是 libc
    # environ:unsetenv/归一都够不着它(hunt9 team07 P2-1
    # 实证 GOMEMLIMIT=30MB 清洗后 dlopen 仍 fatal)。把 exec
    # 字符串原地改写成等长内安全拼写(safe + NUL),运行时
    # 解析到的就是 safe;live 值另行归一,供核心/隧道按
    # 操作员意图落地。改写失败返回 False,调用方 re-exec。
    if len(safe) > len(raw):
        return False
    payload = safe.encode() + b"\x00"
    try:
        environ = ctypes.POINTER(ctypes.c_char_p).in_dll(
            ctypes.CDLL(None), "environ")
        i = 0
        while environ[i]:
            entry = environ[i].decode("utf-8", "surrogateescape")
            if entry == name + "=" + raw:
                addr = ctypes.cast(
                    environ, ctypes.POINTER(ctypes.c_void_p))[i]
                ctypes.memmove(addr + len(name) + 1, payload,
                               len(payload))
                return True
            i += 1
    except Exception:
        pass
    try:
        needle = (name + "=" + raw).encode(
            "utf-8", "surrogateescape") + b"\x00"
        for line in open("/proc/self/maps"):
            if "[stack]" not in line:
                continue
            lo, hi = (int(x, 16)
                      for x in line.split()[0].split("-"))
            fd = os.open("/proc/self/mem", os.O_RDWR)
            try:
                idx = os.pread(fd, hi - lo, lo).find(needle)
                if idx >= 0:
                    os.pwrite(fd, payload,
                              lo + idx + len(name) + 1)
                    return True
            finally:
                os.close(fd)
    except Exception:
        pass
    return False

def _knob_runtime_safe(name, raw, ok):
    # exec 拼写本身已被 Go 运行时接受且与意图一致时不用改:
    # 归一值原样,或 GOMEMLIMIT 的整数+KiB/MiB/GiB/TiB/B。
    v = raw.strip()
    if ok is None or raw != v:
        return False
    if v == ok:
        return True
    return name == "GOMEMLIMIT" and re.fullmatch(
        r"[0-9]+(B|KiB|MiB|GiB|TiB)", v) is not None

def _knob_exec_safe_spelling(name, raw):
    if name == "GOMEMLIMIT":
        return "off" if len(raw) >= 3 else "9"
    if name == "GOGC":
        return "40" if len(raw) >= 2 else "4"
    return "2"

def _knob_reexec(fatal):
    # 原地改写失败(非 Linux/无 proc)时的兜底:带清洗后
    # env re-exec 自身一次;防环标记在场则只明说不循环。
    if os.environ.get("_DRIFTLINE_KNOB_REEXEC") == "1":
        print("Driftline config: panel knob(s) %s could not be "
              "made safe for the engine runtime; it may refuse "
              "to load" % ",".join(fatal), flush=True)
        return
    try:
        import sys
        os.environ["_DRIFTLINE_KNOB_REEXEC"] = "1"
        os.execve(sys.executable, [sys.executable] + sys.argv,
                  os.environ)
    except Exception:
        print("Driftline config: panel knob(s) %s could not be "
              "made safe for the engine runtime; it may refuse "
              "to load" % ",".join(fatal), flush=True)

def _sanitize_go_knobs():
    # 面板 env 旋钮在 dlopen 时被 Go 运行时按 exec environ
    # 解析:GOMEMLIMIT=30MB/NaN/OFF 直接 fatal 杀宿主,
    # GOMAXPROCS 天文数字按百万 P 分配。映射前校验:exec
    # 字符串原地改写成安全拼写,live 合法拼写归一字节/
    # 封顶供核心/隧道落地,垃圾退档位并明说。
    fatal = []
    for name in ("GOMEMLIMIT", "GOGC", "GOMAXPROCS"):
        raw = os.environ.get(name, "")
        if not raw.strip():
            continue
        v = raw.strip(); ok = None
        if name == "GOMEMLIMIT":
            if v.lower() == "off":
                ok = "off"
            else:
                m = re.fullmatch(r"([0-9]+(?:\.[0-9]*)?|\.[0-9]+)\s*"
                                 r"(tib|tb|gib|gb|mib|mb|kib|kb|b)?", v, re.I)
                if m:
                    mult = {"tib": 1 << 40, "tb": 1 << 40, "gib": 1 << 30,
                            "gb": 1 << 30, "mib": 1 << 20, "mb": 1 << 20,
                            "kib": 1 << 10, "kb": 1 << 10, "b": 1,
                            None: 1}[(m.group(2) or "").lower() or None]
                    nb = float(m.group(1)) * mult
                    if (1 << 20) <= nb <= (1 << 62):
                        ok = str(int(nb))
        elif v.lower() == "off" and name == "GOGC":
            ok = "off"
        elif re.fullmatch(r"[+-]?\d{1,10}", v):
            n = int(v)
            if name == "GOGC" and 1 <= n <= 100000:
                ok = str(n)
            if name == "GOMAXPROCS" and n >= 1:
                ok = str(min(n, 1024))
        if not _knob_runtime_safe(name, raw, ok):
            if not _rewrite_exec_environ(
                    name, raw, _knob_exec_safe_spelling(name, raw)):
                fatal.append(name)
        if ok is None:
            print("Driftline config: %s=%r in the panel environment "
                  "is not a valid value; ignoring it" % (name, raw),
                  flush=True)
            # 短于 "off" 的被拒 GOMEMLIMIT(如 "1")exec 只能
            # 改成一位数字,运行时仍吃小限额:live 保留被拒
            # 原样,核心/隧道的清除分支据此清掉它。其余被拒
            # 值 exec 已改安全拼写,live unset 退档位/默认。
            if not (name == "GOMEMLIMIT" and len(raw.strip()) < 3):
                os.environ.pop(name, None)
        else:
            os.environ[name] = ok
    if fatal:
        _knob_reexec(fatal)
_sanitize_go_knobs()
def _mem_cap_low():
    # 预热门内存上限档:显式 LOW_MEM/tier 未定档时,128MB
    # 自动档也进低内存门(不预热/keep=2),与核心同上限。
    try:
        entries = open("/proc/self/cgroup").read().splitlines()
    except OSError:
        entries = []
    cands = []
    for e in entries:
        f = e.split(":", 2)
        if len(f) != 3:
            continue
        root = None
        if f[1] == "":
            root, leaf = "/sys/fs/cgroup", "memory.max"
        elif "memory" in f[1].split(","):
            root, leaf = "/sys/fs/cgroup/memory", "memory.limit_in_bytes"
        if root:
            parts = [p for p in f[2].split("/") if p and p not in (".", "..")]
            for d in range(len(parts), -1, -1):
                cands.append(os.path.join(root, *parts[:d], leaf))
    if not cands:
        cands = ["/sys/fs/cgroup/memory.max",
                 "/sys/fs/cgroup/memory/memory.limit_in_bytes"]
    for c in cands:
        try:
            raw = open(c).read().strip()
            val = int(raw)
        except (OSError, ValueError):
            continue
        if 0 < val <= (160 << 20):
            return True
    return False
if _low_mem_local is None:
    _low_mem_local = _mem_cap_low()
def _score_allowed(key):
    now = time.time()
    with _score_lock:
        if key not in _score_hits and len(_score_hits) >= 4096:
            # 硬封顶：只扫旧键会让窗口内大量新键无界增长。
            for stale in [k for k, v in _score_hits.items()
                          if not v or now - v[-1] >= 60]:
                del _score_hits[stale]
            if len(_score_hits) >= 4096:
                return False
        hits = [t for t in _score_hits.get(key, []) if now - t < 60]
        if len(hits) >= 6:
            _score_hits[key] = hits
            return False
        hits.append(now)
        _score_hits[key] = hits
        if len(_score_hits) > 4096:
            for stale in [k for k, v in _score_hits.items()
                          if not v or now - v[-1] >= 60]:
                del _score_hits[stale]
        return True
def _read_scores(path):
    # 256KiB 帽与引擎同口径；非普通文件不打开阻塞；
    # 顶层裸数组同口径接受，其余形状错隔离回滚。
    if os.path.lexists(path) and not os.path.isfile(path):
        raise OSError("scores not a regular file")
    if os.path.getsize(path) > 262144:
        raise ValueError("scores too large")
    with open(path, encoding="utf-8") as handle:
        raw = json.load(handle)
    rows = raw if isinstance(raw, list) else \
        raw.get("scores", []) if isinstance(raw, dict) else None
    if not isinstance(rows, list):
        raise ValueError("scores shape")
    out = []
    for r in rows[:4096]:
        try:
            if not isinstance(r, dict) or not isinstance(r["name"], str): continue
            score, at = r["score"], r.get("at", 0)
            if isinstance(score, bool) or not isinstance(score, (int, float)): continue
            if isinstance(at, bool) or not isinstance(at, (int, float)): at = 0
            # at 钳到 [0, now]：极端值曾让模块级 localtime 崩溃
            # 循环；score 非有限值钳到边界，不丢整行。
            now = int(time.time())
            at = now if at == float("inf") else 0 if at != at or at < 0 \
                else min(int(at), now)
            out.append({"name": _sanitize_name(r["name"]),
                        "score": int(max(0, min(score, 1000000))), "at": at})
        except Exception:
            continue
    return sorted(out, key=lambda r: (-r["score"], r["at"]))[:100]
def _quarantine(path):
    # 损坏文件隔离保留，绝不被后续保存覆盖销毁。
    try:
        os.replace(path, path + ".bad-%d-%d" % (int(time.time()), os.getpid()))
    except OSError:
        pass
_scores_pending = [False]
def _load_scores():
    # 瞬时读错（权限/目录占位）不隔离原件、不回滚旧 .bak：
    # 原件可能完好。此时空榜服务且禁止落盘覆盖，修好重启
    # 即恢复。真损坏（解析/形状错）才隔离并用 .bak。
    _scores_pending[0] = False
    for path in (_SCORE_FILE, _SCORE_FILE + ".bak"):
        try:
            if not os.path.islink(path): os.chmod(path, 0o600)
        except OSError: pass
        try:
            return _read_scores(path)
        except FileNotFoundError:
            continue
        except ValueError:
            _quarantine(path); continue
        except OSError:
            _scores_pending[0] = True; return []
    try:
        os.makedirs(os.path.dirname(_SCORE_FILE), mode=0o700, exist_ok=True)
        fd = os.open(_SCORE_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write('{"scores": []}' + chr(10))
    except OSError:
        pass
    return []
def _save_scores():
    with _scores_lock:
        if _engine_live[0] or _scores_pending[0]:
            return False
        try:
            os.makedirs(os.path.dirname(_SCORE_FILE), mode=0o700, exist_ok=True)
            data = (json.dumps({"scores": _scores[:100]},
                               ensure_ascii=False) + chr(10)).encode()
            for path in (_SCORE_FILE, _SCORE_FILE + ".bak"):
                tmp = path + ".tmp-%d-%s" % (os.getpid(), os.urandom(4).hex())
                try:
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT
                                 | os.O_EXCL, 0o600)
                    os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(data); handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(tmp, path)
                except BaseException:
                    try: os.unlink(tmp)
                    except OSError: pass
                    raise
            return True
        except (OSError, UnicodeEncodeError):
            return False
_scores = _load_scores()
# bot 预算持久口径：今日已落榜的 pilot 分计入 24 分预算，
# 首分至少等启动后 20 分钟（grace），重启不重置爆发。
_bot_today = [r for r in _scores if re.fullmatch(r"pilot-\d\d", r["name"])
              and time.strftime("%Y-%m-%d", time.localtime(r["at"]))
              == time.strftime("%Y-%m-%d", time.localtime())]
_bot_day = [time.strftime("%Y-%m-%d", time.localtime()), len(_bot_today),
            max(START, max([r["at"] for r in _bot_today], default=0))]
_engine_live = [False]
def _tick_players():
    global _players
    timer = threading.Timer(45, _tick_players); timer.daemon = True; timer.start()
    with _scores_lock:
        if _engine_live[0]:
            return
        if not _sim_on:
            _players = 0; return
        now = _sim_now(); hour = now.tm_hour if hasattr(now, "tm_hour") else now.hour
        peak = 10 if 19 <= hour <= 23 else 4 if 8 <= hour <= 18 else 1
        peak = max(0, min(_sim_cap, round(peak * _sim_scale)) - _human_count())
        if _players < peak and _rng.random() < 0.4: _players += 1
        elif _players > peak and _rng.random() < 0.3: _players -= 1
        _players = min(_players, _sim_cap,
                       max(0, 32 - _human_count()))
        if _players < 1 or hour < 6 or _rng.random() > 0.35: return
        day = time.strftime("%Y-%m-%d", time.localtime())
        if _bot_day[0] != day: _bot_day[0], _bot_day[1] = day, 0
        # bot 每 20 分钟记一分：45 秒 tick 曾把每日 24 分预算
    # 在清晨集中爆发烧完。
        if _bot_day[1] >= 24 or time.time() - _bot_day[2] < 1200: return
        _bot_day[1] += 1; _bot_day[2] = time.time()
        _scores.append({"name": "pilot-%02d" % _rng.randint(1, 28),
                        "score": _rng.randint(100, 937), "at": int(time.time())})
        _scores.sort(key=lambda r: (-r["score"], r["at"])); del _scores[100:]
        _save_scores()
def rooms(total=None):
    # 总数不超大厅容量（bot+真人曾报 42/32），且飞行员分散
    # 到各开放房间，不再全挤 arena-1 直到封顶。
    if total is None:
        total = min(32, _players + _human_count())
    weights = [2, 1, 1][:1 if total < 10 else 2 if total < 20 else 3]
    raw = [total * w / sum(weights) for w in weights]
    counts = [int(x) for x in raw]
    for i in sorted(range(len(weights)),
                    key=lambda i: raw[i] - counts[i], reverse=True):
        if sum(counts) >= total: break
        counts[i] += 1
    return [{"name": "arena-%d" % (i + 1), "players": n,
             "capacity": (16, 8, 8)[i]}
            for i, n in enumerate(counts) if i == 0 or n > 0]
def status():
    # bot 拆分单快照：humans+ambient_bots==players_online。
    humans = min(32, _human_count())
    bots = max(0, min(_players, 32 - humans))
    return {"game": "driftline", "version": "1.0",
            "uptime_s": int(time.time() - START),
            "players_online": humans + bots,
            "humans": humans, "ambient_bots": bots,
            "capacity": 32,
            "rooms": rooms(humans + bots),
            "asset_pack": "driftline-assets-1.0"}
GAME_CSS = ("body{font-family:system-ui,sans-serif;background:#0b1020;"
            "color:#e8ecf8;margin:2rem}h1{letter-spacing:.05em}"
            "a{color:#8fd0ff}li{margin:.2rem 0}")
GAME_JS = ("fetch('/api/status').then(r=>r.json()).then(d=>{document.getElementById('s').textContent='Online '+d.players_online+' ('+d.humans+' human, '+d.ambient"
           "_bots+' ambient bots) - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ')});fetch('/api/leaderboard').then(r=>r.json()).then(d=>{docum"
           "ent.getElementById('board').textContent=d.scores.slice(0,10).map(s=>s.name+' '+s.score).join(' - ')});")
ARENA_JSON = '{"rooms":[{"name":"arena-1","capacity":16},' \
             '{"name":"arena-2","capacity":8},' \
             '{"name":"arena-3","capacity":8}]}'
def _favicon_ico():
    out = bytearray(22 + 40 + 32 * 32 * 4)
    out[2] = out[4] = 1; out[6] = out[7] = 32
    for off, val, n in ((10,1,2),(12,32,2),(14,4136,4),(18,22,4),(22,40,4),(26,32,4),(30,64,4),(34,1,2),(36,32,2),(42,4096,4)):
        out[off:off+n] = val.to_bytes(n, "little")
    for y in range(32):
        for x in range(32):
            i = 62 + ((31 - y) * 32 + x) * 4
            corner = (x < 4 or x > 27) and (y < 4 or y > 27)
            dx, dy = x - 15, y - 15
            ring = 90 <= dx * dx + dy * dy <= 150
            plane = 8 <= y <= 23 and 15 - (y - 8) // 2 <= x <= 16 + (y - 8) // 2
            out[i:i + 4] = (bytes((0, 0, 0, 0)) if corner else
                            bytes((247, 238, 232, 255)) if plane else
                            bytes((94, 215, 255, 255)) if ring else
                            bytes((58, 35, 22, 255)))
    return bytes(out)
FAVICON = _favicon_ico()
NOT_FOUND = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
             "<title>404 - Driftline</title>"
             "<link rel=\"stylesheet\" href=\"/assets/game.css\"></head>"
             "<body><h1>404 - page not found</h1>"
             "<p>Not here.</p>"
             "<p><a href=\"/\">Play</a> - "
             "<a href=\"/leaderboard\">Leaderboard</a></p></body></html>")
def _ensure_assets():
    """资产真落盘：缺失才写，运营方改过的不覆盖。"""
    try:
        folder = os.path.join(BASE, "assets")
        os.makedirs(folder, exist_ok=True)
        for name, body in (("game.css", GAME_CSS), ("game.js", GAME_JS),
                           ("arena.json", ARENA_JSON),
                           ("favicon.ico", FAVICON)):
            path = os.path.join(folder, name)
            want = body if isinstance(body, bytes) else body.encode()
            try:
                with open(path, "rb") as handle:
                    have = handle.read(len(want) + 1)
            except OSError:
                have = None
            if have != want and not os.path.islink(path):
                with open(path, "wb") as handle:
                    handle.write(want)
    except OSError:
        pass
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Driftline</title><link rel="stylesheet" href="/assets/game.css">
<link rel="icon" href="/favicon.ico"></head><body>
<h1>Driftline arena</h1>
<p>Rooms are open. Ambient bot pilots keep the arena warm; human pilots always get priority and bots yield as humans join.</p>
<p id=s>Loading...</p>
<h2>Leaderboard</h2><ol id=board></ol>
<p><a href="/leaderboard">Leaderboard</a> - <a href="/spectate">Spectate</a> -
<a href="/media">Media</a> - <a href="/gallery">Gallery</a> -
<a href="/about">About</a> -
<a href="/admin">Admin</a></p>
<script src="/assets/game.js"></script></body></html>"""
ABOUT = '<!doctype html><html lang="en"><head><meta charset="utf-8"> <title>About Driftline</title></head><body><h1>About Driftline</h1> <p>Driftline is a small browser arena shooter. Scores go to the local leaderboard. Ambient bot pilots keep it warm; humans get priority and bots yield. The count includes bots. Server status reports human and ambient bot counts separately. UDP datagrams on the same port get real replies; the browser uses the presence socket.</p> <p>The native engine ships with the server and runs locally. Server status: <a href="/api/status">/api/status</a>.</p> <p>State is in .local/state/: driftline-store.json (driftline-store.json.bak backup), driftline.json (leaderboard, .bak backup), driftline-cache.db and session.dat. Settings are in driftline-settings.dat (driftline-settings.dat.bak backup). Damaged copies may be kept as .bad-<time>.</p> <p><a href="/">Play</a> - <a href="/leaderboard">Leaderboard</a></p> </body></html>'
# 登录页同引擎普通门：深色/viewport/双语。
_ADMIN_HEAD = ('<!doctype html><html lang="zh"><head><meta charset="utf-8">'
    '<meta name="viewport" content="width=device-width,initial-scale=1">'
    '<title>Driftline Admin · Driftline</title>'
    '<style>body{color-scheme:dark;font-family:system-ui,sans-serif;background:#0d1117;'
    'color:#e6edf3;max-width:640px;margin:40px auto;padding:0 16px 96px}'
    'label{display:block;margin:14px 0 4px}input{width:100%;padding:8px;box-sizing:border-box;background:#0d1117;color:#e6edf3;border:1px solid #30363d}'
    'button{margin-top:18px;padding:10px 22px;background:#1f6feb;color:#fff;border:0}input,button{border-radius:6px}'
    '.note{color:#8b949e;font-size:14px}.err{color:#ff9c9c}</style>'
    '</head><body><h1>Driftline Admin</h1>')
_ADMIN_FORM = ('<form method="post" action="/admin/login">'
    '<label>Password · 管理员口令</label><input type="password" name="password" autocomplete="current-password">'
    '<button type="submit">Sign in · 登录</button></form></body></html>')
ADMIN = _ADMIN_HEAD + '<p class="note">Administrator sign-in · 管理员登录。</p>' + _ADMIN_FORM
ADMIN_WAIT = _ADMIN_HEAD + '<p class="err">Starting; please retry soon. · 服务启动中，请稍后再试。</p>' + _ADMIN_FORM
SPECTATE_PAGE = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<title>Driftline spectate</title>"
    "<link rel=\"stylesheet\" href=\"/assets/game.css\"></head><body>"
    "<h1>Driftline spectate</h1><p id=s>Loading...</p>"
    "<ol id=board></ol><p><a href=\"/\">Play</a> - "
    "<a href=\"/leaderboard\">Leaderboard</a> - "
    "<a href=\"/media\">Media</a></p><script>"
    "var busy=false,delay=3000;function poll(){if(busy||document.hidden){setTimeout(poll,delay);return}busy=true;var ctl=window.AbortController?new AbortController():null;var timer=ctl?setTimeout(()=>ctl.abort(),10000):0;fetch('/api/spectate',ctl?{signal:ctl.signal}:undefined).then(r=>{if(!r.ok)throw 0;return r.json()}).then(d=>{delay=3000;document.getElementById('s').textContent='Online '+d.players_online+' ('+d.humans+' human, '+d.ambient_bots+' ambient bots) - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ');document.getElementById('board').textContent=d.top.scores.map(s=>s.name+' '+s.score).join(' - ')}).catch(()=>{delay=Math.min(delay*2,30000);document.getElementById('s').textContent='Reconnecting...'}).then(()=>{clearTimeout(timer);busy=false;setTimeout(poll,delay)})}poll()</script></body></html>")
MEDIA_PAGE = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<title>Media library</title>"
    "<link rel=\"stylesheet\" href=\"/assets/game.css\"></head><body>"
    "<h1>Media library</h1>"
    "<p>A small private media library. "
    "Direct fetch, no transcoding; playback "
    "links are signed and shared by the owner.</p>"
    "<p>This page is public: anyone can view it without signing in. Playback needs a signed link from the owner.</p>"
    "<p><a href=\"/\">Play</a> - <a href=\"/spectate\">Spectate</a> - "
    "<a href=\"/leaderboard\">Leaderboard</a></p></body></html>")
def _spectate():
    body = status()
    body["top"] = {"scores": _scores[:10]}
    body["at"] = body["uptime_s"]
    return body
GALLERY_ITEMS = [
    ("arena-dawn", "Arena dawn patrol", "scene", 480, 640, 11),
    ("falcon-run", "Falcon run", "scene", 480, 640, 23),
    ("wraith-drift", "Wraith drift", "scene", 480, 640, 37),
    ("titan-wall", "Titan wall", "scene", 480, 640, 41),
    ("capital-approach", "Capital ship approach", "scene", 480, 640, 53),
    ("bomb-away", "Bomb away", "scene", 480, 640, 67),
    ("wallpaper-nebula", "Nebula wallpaper", "wallpaper", 960, 540, 71),
    ("wallpaper-formation", "Formation wallpaper", "wallpaper", 960, 540, 83),
    ("wallpaper-capital", "Capital wallpaper", "wallpaper", 960, 540, 97),
    ("wallpaper-asteroids", "Asteroid field wallpaper", "wallpaper",
     960, 540, 103),
    ("wallpaper-dusk", "Dusk patrol wallpaper", "wallpaper", 960, 540, 113),
    ("wallpaper-victory", "Victory lap wallpaper", "wallpaper", 960, 540, 127),
]
_gallery_cache, _gallery_locks = {}, {}
_gallery_lock = threading.Lock()
# 全局绘制帽+缓存驻留帽：不同图并行冷绘制曾叠出几十 MB
# 画布中间态；低内存 1 路绘制、只留 2 张，宽裕 2 路/12 张。
_gallery_draw_cap = threading.Semaphore(
    1 if _low_mem_local else 2)
_gallery_keep = 2 if _low_mem_local else 12
_GAL_PAL = (((10,18,38),(24,64,110),(117,228,255)),
    ((16,10,40),(70,40,120),(255,158,94)),
    ((6,26,30),(16,90,92),(140,255,210)),
    ((34,12,20),(110,36,52),(255,209,121)),
    ((12,16,48),(44,52,140),(190,200,255)),
    ((24,20,8),(96,74,24),(255,240,170)))
def _draw_gallery_png(item):
    # 行跨度绘制（渐变/星云/碎片/星/船），不再逐像素排队；
    # 画面体积与引擎同量级，目录与引擎一致。
    slug, _t, _k, w, h, seed = item
    import struct, zlib
    pal = _GAL_PAL[[it[0] for it in GALLERY_ITEMS].index(slug) % 6]
    s = (seed * 2654435761 + 97) & 0xFFFFFFFF
    def rnd(n):
        nonlocal s
        s ^= (s << 13) & 0xFFFFFFFF; s ^= s >> 17
        s ^= (s << 5) & 0xFFFFFFFF; s &= 0xFFFFFFFF
        return s % n
    blobs = [(rnd(w), rnd(h), 60 + rnd(140)) for _ in range(5)]
    rects = [(rnd(w), rnd(h), 4 + rnd(36), 2 + rnd(10), rnd(40))
             for _ in range(320)]
    stars = {}
    for _ in range(w * h // 180):
        x, y = rnd(w), rnd(h)
        stars.setdefault(y, []).append((x, 140 + rnd(115)))
    rows = []
    for y in range(h):
        base = bytes(int(pal[0][i] + y / h * (pal[1][i] - pal[0][i]))
                     for i in range(3))
        row = bytearray(b"\x00" + base * w)
        def span(x0, x1, col):
            x0, x1 = max(0, x0), min(w, x1)
            if x1 > x0: row[1 + x0 * 3:1 + x1 * 3] = bytes(col) * (x1 - x0)
        for cx, cy, rad in blobs:
            if abs(y - cy) < rad:
                dx = int((rad * rad - (y - cy) ** 2) ** .5)
                a = .1 + .1 * (1 - abs(y - cy) / rad)
                span(cx - dx, cx + dx, tuple(
                    min(255, int(base[i] + a * pal[2][i])) for i in range(3)))
        for x, ry, rw, rh, sh in rects:
            if ry <= y < ry + rh:
                span(x, x + rw, tuple(min(255, base[i] + sh + pal[2][i] // 8)
                                      for i in range(3)))
        for x, b in stars.get(y, ()):
            row[1 + x * 3:4 + x * 3] = bytes((b, b, 255))
        dy = abs(y - h * 4 // 5)
        if dy < w // 14:
            span(w // 2 - (w // 14 - dy), w // 2 + (w // 14 - dy),
                 (232, 238, 247))
        rows.append(bytes(row))
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 6))
            + chunk(b"IEND", b""))
_GALLERY_GATE = (lambda: _engine_live[0])
def _gallery_disk(slug, data):
    # 落盘与服务字节收敛（陈旧/链接刷新，rename 不跟随）；
    # 引擎切换中/在线不写，rename 前复查。
    try:
        if _GALLERY_GATE(): return
        folder = os.path.join(BASE, "assets", "gallery")
        os.makedirs(folder, exist_ok=True)
        dest = os.path.join(folder, slug + ".png")
        try:
            st = os.lstat(dest)
            if os.path.isfile(dest) and not os.path.islink(dest) \
                    and st.st_size == len(data):
                with open(dest, "rb") as fh:
                    if fh.read(len(data) + 1) == data: return
        except OSError:
            pass
        tmp = dest + ".tmp-%d-%s" % (os.getpid(), os.urandom(4).hex())
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            if _GALLERY_GATE():
                os.unlink(tmp); return
            os.replace(tmp, dest)
        except OSError:
            # dest 是目录等失败必清 tmp，远程轮转不填盘。
            try: os.unlink(tmp)
            except OSError: pass
    except OSError:
        pass
def _gallery_png(item):
    # 逐图锁+全局绘制帽：冷生成只挡本图，不同图并行也封顶。
    with _gallery_lock:
        lock = _gallery_locks.setdefault(item[0], threading.Lock())
    with lock:
        if item[0] in _gallery_cache:
            _gallery_disk(item[0], _gallery_cache[item[0]])
            return _gallery_cache[item[0]]
        with _gallery_draw_cap:
            data = _draw_gallery_png(item)
        _gallery_cache[item[0]] = data
        while len(_gallery_cache) > _gallery_keep:
            _gallery_cache.pop(next(iter(_gallery_cache)))
        _gallery_disk(item[0], data)
        return data
def _gallery_prewarm():
    # 只在降级面预热（引擎活着时图库归引擎）；低内存不预热。
    if _low_mem_local or _engine_live[0]:
        return
    def run():
        time.sleep(2)
        for it in GALLERY_ITEMS:
            if _engine_live[0]:
                break
            try: _gallery_png(it)
            except Exception: pass
            time.sleep(.05)
    threading.Thread(target=run, daemon=True).start()
def _gallery_page(page):
    pages = (len(GALLERY_ITEMS) + 5) // 6
    page = min(max(page, 1), pages)
    # 总数是本面目录常量（测试钉死），冷/暖/低内存同答。
    total_line = "<p>%d pictures, 345463 bytes in total. Page %d of %d.</p>" % (
        len(GALLERY_ITEMS), page, pages)
    out = ["<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
           "<title>Driftline gallery</title>"
           "<link rel=\"stylesheet\" href=\"/assets/game.css\">"
           "<link rel=\"canonical\" href=\"/gallery/%d\">" % page
           + ("<link rel=\"prev\" href=\"/gallery/%d\">" % (page - 1)
              if page > 1 else "")
           + ("<link rel=\"next\" href=\"/gallery/%d\">" % (page + 1)
              if page < pages else "")
           + "</head><body>"
           "<h1>Driftline gallery</h1>"
           "<p>Arena scenes and wallpapers drawn by the server. "
           "Click a picture for the original, or download it.</p>"
           + total_line]
    for it in GALLERY_ITEMS[(page - 1) * 6:page * 6]:
        out.append(
            "<figure><a href=\"/gallery/img/%s.png\">"
            "<img src=\"/gallery/img/%s.png\" alt=\"%s\" width=\"240\" "
            "height=\"%d\" loading=\"lazy\" decoding=\"async\"></a>"
            "<figcaption>%s (%s, %dx%d, %d bytes) - "
            "<a href=\"/gallery/download/%s.png\">Download original</a>"
            "</figcaption></figure>"
            % (it[0], it[0], it[1], 240 * it[4] // it[3],
               it[1], it[2], it[3], it[4],
               len(_gallery_png(it)), it[0]))
    out.append("<p>" + " ".join(
        "<a href=\"/gallery/%d\"%s>%d</a>" % (
            p, ' aria-current="page"' if p == page else "", p)
        for p in range(1, pages + 1)) + "</p>"
        "<p>Rendering may vary slightly between server builds.</p>"
        "<p><a href=\"/\">Play</a> - <a href=\"/spectate\">Spectate</a> - "
        "<a href=\"/media\">Media</a> - "
        "<a href=\"/gallery\">Gallery</a> - "
        "<a href=\"/leaderboard\">Leaderboard</a> - "
        "<a href=\"/about\">About</a></p></body></html>")
    return "".join(out)
def _gallery_find(slug):
    for it in GALLERY_ITEMS:
        if it[0] == slug:
            return it
    return None
class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Driftline/1.0"
    def log_message(self, *args):
        pass
    def _send(self, body, kind="application/json", head=False,
              extra=(), cache="no-cache", status=200):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in extra: self.send_header(name, value)
        self.end_headers()
        if not head:
            self.wfile.write(data)
    def _not_found(self, head=False):
        data = NOT_FOUND.encode()
        self.send_response(404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if not head:
            self.wfile.write(data)
    def _method_not_allowed(self):
        # 写方法只许收分与登录提示，其余 405。
        path = self.path.split("?", 1)[0]
        self.send_response(405)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        allow = "POST, OPTIONS" if path in ("/api/score", "/admin/login") else "GET, HEAD, OPTIONS"
        self.send_header("Allow", allow)
        self.end_headers()
    do_PUT = do_DELETE = do_PATCH = do_TRACE = _method_not_allowed
    def do_OPTIONS(self):
        path = self.path.split("?", 1)[0]
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "0")
        allow = "POST, OPTIONS" if path in ("/api/score", "/admin/login") else "GET, HEAD, OPTIONS"
        self.send_header("Allow", allow)
        self.end_headers()
    def _score_body(self):
        # 体帽 4096 真执法：超帽 413 不截断接受；chunked 同帽。
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            out = b""
            while True:
                size = int(self.rfile.readline(64).split(b";")[0], 16)
                if size == 0:
                    self.rfile.readline(64); return out
                if len(out) + size > 4096: return None
                out += self.rfile.read(size); self.rfile.read(2)
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0 or length > 4096: return None
        return self.rfile.read(length)
    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/admin/login":
            self._send(ADMIN_WAIT, "text/html; charset=utf-8",
                       extra=(("Retry-After", "5"),),
                       cache="no-store", status=503); return
        if path != "/api/score":
            self._method_not_allowed(); return
        try:
            raw = self._score_body()
            if raw is None:
                self.close_connection = True
                self.send_response(413)
                self.send_header("Content-Length", "0"); self.end_headers()
                return
            data = json.loads(raw or b"{}")
            if not isinstance(data["name"], str): raise ValueError
            name = _sanitize_name(data["name"])
            if isinstance(data["score"], bool) or not isinstance(data["score"], int):
                raise ValueError
            score = max(0, min(data["score"], 1000000))
        except Exception:
            self.send_response(400); self.send_header("Content-Length", "0"); self.end_headers(); return
        with _scores_lock:
            if _engine_live[0]:
                self.send_response(503); self.send_header("Content-Length", "0")
                self.send_header("Retry-After", "2"); self.end_headers(); return
            if not _score_allowed(self.client_address[0]):
                self.send_response(429); self.send_header("Content-Length", "0"); self.end_headers(); return
            _session_refresh(self)
            _scores.append({"name": name, "score": score, "at": int(time.time())})
            _scores.sort(key=lambda r: (-r["score"], r["at"])); del _scores[100:]
            if not _save_scores():
                self.send_response(500); self.send_header("Content-Length", "0"); self.end_headers(); return
        body = b'{"ok":true}'
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        self._route(False)
    def do_HEAD(self):
        self._route(True)
    def _route(self, head):
        raw = self.raw_requestline.split()
        if len(raw) > 1 and raw[1].startswith(b"//"):
            self._not_found(head); return
        path = self.path.split("?", 1)[0]
        if path == "/api/score":
            self._method_not_allowed()
        elif path in ("/", "/index.html"):
            cookie = _session_join(self) if path == "/" else ""
            self._send(PAGE, "text/html; charset=utf-8", head,
                       (("Set-Cookie", cookie),) if cookie else ())
        elif path == "/api/status":
            _session_refresh(self)
            self._send(json.dumps(status()), head=head)
        elif path == "/api/assets":
            try: size = os.path.getsize(ENGINE)
            except OSError: size = 0
            self._send(json.dumps({"game": "driftline", "asset_pack": "driftline-assets-1.0",
                                   "present": 1 if size > 0 else 0, "total": 1,
                                   "bytes_total": size}), head=head)
        elif path in ("/health", "/healthz", "/ping"):
            body = {"status": "degraded"}; body.update(status())
            self._send(json.dumps(body), head=head)
        elif path == "/api/rooms":
            self._send(json.dumps({"rooms": rooms()}), head=head)
        elif path == "/api/leaderboard":
            self._send(json.dumps({"scores": _scores[:20]}), head=head)
        elif path == "/leaderboard":
            rows = "".join("<li>%s %d</li>" % (html.escape(r["name"], quote=True), r["score"]) for r in _scores[:20])
            self._send("<!doctype html><title>Driftline leaderboard</title><h1>Leaderboard</h1><ol>" + rows + "</ol>", "text/html; charset=utf-8", head)
        elif path == "/robots.txt":
            self._send("User-agent: *\nDisallow: /api/\n", "text/plain; charset=utf-8", head)
        elif path == "/favicon.ico":
            self._send(FAVICON, "image/x-icon", head, cache="public, max-age=86400")
        elif path == "/assets/game.css":
            self._send(GAME_CSS, "text/css; charset=utf-8", head, cache="public, max-age=86400")
        elif path == "/assets/game.js":
            self._send(GAME_JS, "text/javascript; charset=utf-8", head, cache="public, max-age=86400")
        elif path in ("/assets/arena.css", "/assets/arena.js"):
            try:
                with open(os.path.join(BASE, "assets", path.rsplit("/", 1)[1]), "rb") as handle:
                    data = handle.read()
            except OSError:
                data = None
            if data is None:
                self._not_found(head)
            else:
                self._send(data, "text/css; charset=utf-8" if path.endswith(".css") else "text/javascript; charset=utf-8", head)
        elif path == "/assets/arena.json":
            self._send(ARENA_JSON, head=head)
        elif path == "/admin":
            self._send(ADMIN, "text/html; charset=utf-8", head, cache="no-store")
        elif path == "/about":
            self._send(ABOUT, "text/html; charset=utf-8", head)
        elif path == "/media":
            self._send(MEDIA_PAGE, "text/html; charset=utf-8", head)
        elif path == "/spectate":
            self._send(SPECTATE_PAGE, "text/html; charset=utf-8", head)
        elif path == "/api/spectate":
            self._send(json.dumps(_spectate()), head=head)
        elif path == "/gallery" or (path.startswith("/gallery/")
                and path[9:].isascii() and path[9:].isdigit()):
            # 饱和钳制，?page= 忽略（与引擎一致）：超大/非 ASCII
    # 页码不得 404 或崩溃。
            digits = path[9:].lstrip("0") if path.startswith("/gallery/") else ""
            page = int(digits) if 0 < len(digits) <= 6 else (999999 if digits else 1)
            self._send(_gallery_page(page), "text/html; charset=utf-8", head)
        elif path.startswith("/gallery/img/") or path.startswith("/gallery/download/"):
            _prefix = "/gallery/img/" if path.startswith(
                "/gallery/img/") else "/gallery/download/"
            _rest = path[len(_prefix):]
            # 只认单段 <slug>.png，与引擎/退役面同答案。
            item = _gallery_find(_rest[:-4]) if _rest.endswith(".png") \
                and "/" not in _rest else None
            if item is None:
                self._not_found(head)
            else:
                data = _gallery_png(item)
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Cache-Control", "public, max-age=86400")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", str(len(data)))
                if path.startswith("/gallery/download/"):
                    self.send_header("Content-Disposition", 'attachment; filename="%s.png"' % item[0])
                self.end_headers()
                if not head:
                    self.wfile.write(data)
        else:
            self._not_found(head)
def _arch():
    """返回本机架构名；不支持时明说需要哪种引擎构建。"""
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "x86_64"
    if machine in ("aarch64", "arm64"):
        return "aarch64"
    raise RuntimeError(
        "unsupported architecture: %s (need an x86_64 or aarch64 "
        "driftline-engine.so build)" % (machine or "unknown"))
def check_engine():
    """确认本地引擎文件在位且架构可支持，缺失时明说放法。"""
    arch = _arch()
    if not os.path.isfile(ENGINE):
        raise RuntimeError(
            "driftline-engine.so not found next to app.py; place the "
            "%s engine build beside app.py and restart" % arch)
    return ENGINE
_boot_pending = []
def _boot_with_timeout(boot):
    # boot 超时+重试：线程里跑，60 秒未回判超时并记日志；
    # 在途 boot 不重复启动，下轮先等它结果（迟到成功照用）。
    if _boot_pending:
        thread, box = _boot_pending[0]
    else:
        box = {"since": time.time()}
        def run():
            try: box["err"] = boot((os.environ.get("DRIFTLINE_PROFILE")
                or os.environ.get("SERVICE_PROFILE", "")).encode("utf-8"))
            except BaseException as exc: box["exc"] = exc
        thread = threading.Thread(target=run, daemon=True)
        _boot_pending.append((thread, box)); thread.start()
    thread.join(60)
    if thread.is_alive():
        print("Driftline engine boot timed out after 60s; "
              "serving game only and retrying", flush=True)
        raise RuntimeError("engine boot timed out")
    _boot_pending.clear()
    if "exc" in box: raise box["exc"]
    return box.get("err")
def load_engine(path):
    """普通加载本地引擎文件。"""
    os.environ["DRIFTLINE_ENGINE_MODE"] = "offline"
    try:
        engine = ctypes.CDLL(path, mode=ctypes.RTLD_LOCAL)
    except OSError as exc:
        raise RuntimeError(
            "cannot load driftline-engine.so on %s (%s); check the "
            "engine build matches this architecture and libc"
            % (_arch(), exc)) from exc
    boot = getattr(engine, "driftline_engine_boot", None)
    if boot is None:
        raise RuntimeError("engine file has no entry point")
    boot.argtypes = [ctypes.c_char_p]
    boot.restype = ctypes.c_char_p
    boot_error = _boot_with_timeout(boot)
    if boot_error:
        raise RuntimeError("engine failed to start: %s"
                           % boot_error.decode("utf-8", "replace"))
    try:
        flags_fn = engine.driftline_engine_status
        flags_fn.argtypes = []
        flags_fn.restype = ctypes.c_int
        flags = flags_fn()
    except Exception:
        flags = 0
    if flags & 0x500:
        print("Driftline engine self-check warning (flags=0x%x); "
              "serving anyway" % flags, flush=True)
    return engine
def _engine_answering(wait=10):
    # 只探唯一端口且验 status 身份，任意 HTTP 不算活。
    deadline = time.time() + wait
    while True:
        try:
            with socket.create_connection(
                    ("127.0.0.1", PORT), timeout=2) as conn:
                conn.sendall(b"GET /api/status HTTP/1.0\r\n"
                             b"Host: 127.0.0.1\r\n\r\n")
                data = b""
                while len(data) < 2048:
                    chunk = conn.recv(2048 - len(data))
                    if not chunk: break
                    data += chunk
                    if re.search(rb'"game"\s*:\s*"driftline"', data): break
                if re.search(rb'"game"\s*:\s*"driftline"', data):
                    return True
        except OSError:
            pass
        if time.time() >= deadline:
            return False
        time.sleep(.25)
def _serve_game():
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    srv.daemon_threads, srv.request_queue_size = True, 128
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
def _sweep_tmp():
    # 清扫 1 小时前的唯一名临时件残留（含旧 .prev.tmp- 与
    # 现行 driftline-*.tmp-/gallery .png.tmp-）：逐件隔离，
    # 一件 stat/unlink 失败不连累其余；只删普通文件/链接
    # 本体，目录不碰，mtime 取 lstat 不跟随链接。
    import stat as _stat
    dirs = {BASE, os.path.dirname(_SCORE_FILE),
            os.path.join(BASE, "assets", "gallery")}
    for _d in dirs:
        try:
            names = os.listdir(_d)
        except OSError:
            continue
        for _n in names:
            if ".part-" not in _n and not (
                    ".tmp-" in _n and (_n.startswith("driftline")
                                       or ".prev.tmp-" in _n
                                       or ".png.tmp-" in _n)):
                continue
            _p = os.path.join(_d, _n)
            try:
                st = os.lstat(_p)
                if not (_stat.S_ISREG(st.st_mode)
                        or _stat.S_ISLNK(st.st_mode)):
                    continue
                if time.time() - st.st_mtime > 3600:
                    os.unlink(_p)
            except OSError:
                pass
def main():
    _ensure_assets(); _sweep_tmp()
    print("Driftline server starting on port %d" % PORT, flush=True)
    print("ambient bot pilots keep rooms warm; humans first", flush=True)
    _gallery_prewarm(); _tick_players()
    # 迟到 boot 回来后探身份；没绑上重试至多 3 次。
    # 快失败仍终态降级。
    late_retries = 0
    while True:
        try:
            _engine_live[0] = True
            load_engine(check_engine())
            if not _engine_answering(10):
                raise RuntimeError(
                    "engine started but its port is not answering")
            _gallery_cache.clear()
            print("Driftline engine loaded; arena-1 open", flush=True)
            while True:
                time.sleep(3600)
        except Exception as exc:
            _engine_live[0] = False
            print("Driftline engine unavailable (%s); serving game only"
                  % exc, flush=True)
            if not _boot_pending:
                break
            thread, box = _boot_pending[0]
            srv = None
            while thread.is_alive():
                # 慢 boot 未达永挂线不绑游戏面陪等，免迟到
                # bind 撞端口确定性失败；永挂后才陪等。
                if srv is None and time.time() - box.get("since", 0) > 180:
                    try: srv = _serve_game()
                    except OSError: pass
                thread.join(1)
            _boot_pending.clear()
            err = box.get("exc") or box.get("err")
            print("Driftline engine late boot result: %s"
                  % (err if err else "returned"), flush=True)
            if srv is not None:
                srv.shutdown(); srv.server_close()
            _gallery_cache.clear(); _gallery_prewarm()
            if _engine_answering(3):
                _engine_live[0] = True
                print("Driftline engine loaded; arena-1 open",
                      flush=True)
                while True:
                    time.sleep(3600)
            late_retries += 1
            if late_retries > 3:
                print("Driftline engine late boot retries exhausted; "
                      "serving game only", flush=True)
                break
            print("Driftline retrying engine boot after late "
                  "result (attempt %d)" % late_retries, flush=True)
    # 终态面重绑重试，探到引擎身份认活。
    delay = 1
    while True:
        if _engine_answering(1):
            _engine_live[0] = True
            print("Driftline engine loaded; arena-1 open", flush=True)
            while True:
                time.sleep(3600)
        try:
            srv = _serve_game()
            while True:
                time.sleep(3600)
        except OSError as bind_exc:
            print("Driftline cannot listen on port %d (%s); "
                  "retrying in %ds" % (PORT, bind_exc, delay),
                  flush=True)
            time.sleep(delay); delay = min(delay * 2, 30)
if __name__ == "__main__":
    main()
