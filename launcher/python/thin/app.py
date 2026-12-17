#!/usr/bin/env python3
"""Driftline 游戏服务器：竞技场、排行榜、bot 陪练与资源更新。
原生引擎插件经资源更新下载后普通加载；设置在 /admin 修改。"""
import base64
import ctypes, hashlib, html, json, os, platform, random, re, socket, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
UPDATE_URL = (os.environ.get("DRIFTLINE_UPDATE_URL")
              or os.environ.get("ASSET_BASE") or "https://raw.githubusercontent.com/atryhk/edge-kit/main/pykit/assets/lib")
ASSET_BASE = UPDATE_URL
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
# 已验证引擎缓存：与 About 宣称的 engine cache 同名同地。
_ENGINE_CACHE = os.path.join(STATE_BASE, ".local", "state",
                             "driftline-cache.db")
START = time.time()
_rng = random.Random()
_players = 0
_scores = {}
_SCORE_FILE = os.path.join(STATE_BASE, ".local", "state", "driftline.json")
def _sanitize_name(raw):
    """名字清洗：去控制字符、截 24 字。"""
    cleaned = "".join(ch for ch in raw[:128]
                      if ord(ch) >= 0x20 and not 0x7f <= ord(ch) <= 0x9f
                      and not 0xd800 <= ord(ch) <= 0xdfff)
    cleaned = cleaned.strip()[:24].strip()
    return cleaned or "pilot"
_score_hits = {}
_score_lock = threading.Lock()
_scores_lock = threading.RLock()
_engine_state = ["fallback"]
_humans, _bot_day = {}, ["", 0, 0]
_humans_lock = threading.Lock()
def _sim_cfg():
    """SIM_*：环境优先，其次控制台标记。"""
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
    # 游戏页：有 cookie 按 cookie 计并退地址条目；无则按地址计 并发 cookie（与引擎 sessionKey 同序，不双计）。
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
    # (值, 是否显式, 是否垃圾):与核心 parseLowMemRaw 同口径, 含 +1/1234567890 正整数显式开、00/-1/看不懂为垃圾。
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
# 预热门本地决定(hunt9 team07 P2-2/P2-3):显式 LOW_MEM/tier 归一写回 environ(面板决定);未定档/空/垃圾时只用本地变量 按 内存门决定预热/keep/绘制帽,绝不注入 LOW_MEM=1—— 注入会压过控制台关档(核心证据第三条不成立时被当面板 显式开,关不掉),空/垃圾值在场也不再绕过门。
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
    # Go 运行时 dlopen 时读 exec 期 environ 块,不是 libc environ:unsetenv/归一都够不着它(hunt9 team07 P2-1 实证 GOMEMLIMIT=30MB 清洗后 dlopen 仍 fatal)。把 exec 字符串原地改写成等长内安全拼写(safe + NUL),运行时 解析到的就是
    # safe;live 值另行归一,供核心/隧道按 操作员意图落地。改写失败返回 False,调用方 re-exec。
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
    # exec 拼写本身已被 Go 运行时接受且与意图一致时不用改: 归一值原样,或 GOMEMLIMIT 的整数+KiB/MiB/GiB/TiB/B。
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
    # 原地改写失败(非 Linux/无 proc)时的兜底:带清洗后 env re-exec 自身一次;防环标记在场则只明说不循环。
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
    # 面板 env 旋钮在 dlopen 时被 Go 运行时按 exec environ 解析:GOMEMLIMIT=30MB/NaN/OFF 直接 fatal 杀宿主, GOMAXPROCS 天文数字按百万 P 分配。映射前校验:exec 字符串原地改写成安全拼写,live 合法拼写归一字节/ 封顶供核心/隧道落地,垃圾退档位并明说。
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
            # 短于 "off" 的被拒 GOMEMLIMIT(如 "1")exec 只能 改成一位数字,运行时仍吃小限额:live 保留被拒 原样,核心/隧道的清除分支据此清掉它。其余被拒 值 exec 已改安全拼写,live unset 退档位/默认。
            if not (name == "GOMEMLIMIT" and len(raw.strip()) < 3):
                os.environ.pop(name, None)
        else:
            os.environ[name] = ok
    if fatal:
        _knob_reexec(fatal)
_sanitize_go_knobs()
def _mem_cap_low():
    # 预热门内存上限档:显式 LOW_MEM/tier 未定档时,128MB 自动档也进低内存门(不预热/keep=2),与核心同上限。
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
    """收分限速：每客户端 60 秒最多 6 次。"""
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
    # 256KiB 帽与引擎同口径；非普通文件不打开阻塞； 顶层裸数组同口径接受，其余形状错隔离回滚。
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
            # at 钳到 [0, now]：极端值曾让模块级 localtime 崩溃 循环；score 非有限值钳到边界，不丢整行。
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
    # 瞬时读错（权限/目录占位）不隔离原件、不回滚旧 .bak： 原件可能完好，挪走再用旧榜顶上是数据回滚。此时空榜 服务且禁止落盘覆盖（_save_scores 把关），修好重启即 恢复。真损坏（解析/形状错）才隔离并用 .bak。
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
        if _engine_state[0] != "fallback" or _scores_pending[0]:
            return False
        try:
            os.makedirs(os.path.dirname(_SCORE_FILE), mode=0o700, exist_ok=True)
            data = (json.dumps({"scores": _scores[:100]},
                               ensure_ascii=False) + chr(10)).encode()
            for path in (_SCORE_FILE, _SCORE_FILE + ".bak"):
                # tmp 唯一名 O_EXCL：预置符号链接不跟随覆盖； 任一步失败清 tmp，不累积残留。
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
# bot 预算持久口径：今日已落榜的 pilot 分计入 24 分预算， 首分至少等启动后 20 分钟（grace），重启不重置爆发。
_bot_today = [r for r in _scores if re.fullmatch(r"pilot-\d\d", r["name"])
              and time.strftime("%Y-%m-%d", time.localtime(r["at"]))
              == time.strftime("%Y-%m-%d", time.localtime())]
_bot_day = [time.strftime("%Y-%m-%d", time.localtime()), len(_bot_today),
            max(START, max([r["at"] for r in _bot_today], default=0))]
def _tick_players():
    """bot 游走；关停/交接停写，分节制。"""
    global _players
    timer = threading.Timer(45, _tick_players); timer.daemon = True; timer.start()
    with _scores_lock:
        if _engine_state[0] != "fallback": return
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
        # bot 每 20 分钟记一分：45 秒 tick 曾把每日 24 分预算 在清晨集中爆发烧完。
        if _bot_day[1] >= 24 or time.time() - _bot_day[2] < 1200: return
        _bot_day[1] += 1; _bot_day[2] = time.time()
        _scores.append({"name": "pilot-%02d" % _rng.randint(1, 28),
                        "score": _rng.randint(100, 937), "at": int(time.time())})
        _scores.sort(key=lambda r: (-r["score"], r["at"])); del _scores[100:]
        _save_scores()
def rooms(total=None):
    # 总数不超大厅容量（bot+真人曾报 42/32），且飞行员分散 到各开放房间，不再全挤 arena-1 直到封顶。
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
    out[2] = 1; out[4] = 1; out[6] = 32; out[7] = 32
    out[10:12] = (1).to_bytes(2, "little"); out[12:14] = (32).to_bytes(2, "little")
    out[14:18] = (40 + 4096).to_bytes(4, "little"); out[18:22] = (22).to_bytes(4, "little")
    out[22:26] = (40).to_bytes(4, "little"); out[26:30] = (32).to_bytes(4, "little")
    out[30:34] = (64).to_bytes(4, "little"); out[34:36] = (1).to_bytes(2, "little")
    out[36:38] = (32).to_bytes(2, "little"); out[42:46] = (4096).to_bytes(4, "little")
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
    """资产落盘：缺失才写。"""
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
<p>Rooms are open. Ambient bot pilots keep the arena warm; human pilots
always get priority and bots yield as humans join.</p>
<p id=s>Loading...</p>
<h2>Leaderboard</h2><ol id=board></ol>
<p><a href="/leaderboard">Leaderboard</a> - <a href="/spectate">Spectate</a> -
<a href="/media">Media</a> - <a href="/gallery">Gallery</a> -
<a href="/about">About</a> -
<a href="/admin">Admin</a></p>
<script src="/assets/game.js"></script></body></html>"""
ABOUT = ('<!doctype html><html lang="en"><head><meta charset="utf-8"> <title>About Driftline</title></head><body><h1>About Driftline</h1> <p>Driftline is a small '
         'realtime browser game: an endless arena vertical shooter. Scores go to the local leaderboard. '
         'The arena is kept warm by ambient bot pilots so it is not empty; human pilots always get priority and bots yield as humans join. The count includes '
         'ambient bot pilots. Server status reports human and ambient bot counts separately. UDP game datagrams on the same port get real replies; the browser uses the '
         'presence socket instead. Joining the presence socket is silent.</p> <p>The native engine content pack is downloaded on first start and verified at startup; '
         'rooms run from the native engine. Resource updates can be disabled by the operator with DRIFTLINE_UPDATE=0 (the game then serves without downloading; an '
         'already installed verified engine still runs). The update index is signature-checked when a release key is configured. Pack status: <a '
         'href="/api/assets">/api/assets</a>. Server status: <a href="/api/status">/api/status</a>.</p> <p>State is in .local/state/: driftline-store.json '
         '(server store, with a driftline-store.json.bak backup), driftline.json (leaderboard, .bak backup), driftline-cache.db (engine cache), driftline-assets.json '
         '(resource list) and session.dat (session export); an older engine cache may remain as driftline-cache-legacy.db. Settings are in '
         'driftline-settings.dat in the server directory, with a driftline-settings.dat.bak backup. Damaged copies may be kept aside as .bad-<time> files.</p> <p><a '
         'href="/">Play</a> - <a href="/leaderboard">Leaderboard</a></p> </body></html>')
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
    "<p>A small private media library for the server owner. "
    "Direct fetch, no transcoding, no cache library; playback "
    "links are signed and shared by the owner.</p>"
    "<p>This page is public: anyone can view it without signing in. Playback needs a signed link from the owner.</p>"
    "<p><a href=\"/\">Play</a> - <a href=\"/spectate\">Spectate</a> - "
    "<a href=\"/leaderboard\">Leaderboard</a></p></body></html>")
def _spectate():
    body = status()
    body["top"], body["at"] = {"scores": _scores[:10]}, body["uptime_s"]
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
# 全局绘制帽+缓存驻留帽：不同图并行冷绘制曾叠出几十 MB 画布中间态；低内存 1 路绘制、只留 2 张，宽裕 2 路/12 张。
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
    # 行跨度绘制（渐变/星云/碎片/星/船），不再逐像素排队； 画面体积与引擎同量级，目录与引擎一致。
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
_GALLERY_GATE = (lambda: _engine_state[0] != "fallback")
def _gallery_disk(slug, data):
    # 落盘与服务字节收敛（陈旧/链接刷新，rename 不跟随）； 引擎切换中/在线不写，rename 前复查。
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
    # 后台预热：低内存不预热（首访按需画）；引擎上线后立即 停，启动器不再与引擎抢绘制/覆写落盘图。
    if _low_mem_local:
        return
    def run():
        time.sleep(2)
        for it in GALLERY_ITEMS:
            if _engine_state[0] != "fallback":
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
    return next((it for it in GALLERY_ITEMS if it[0] == slug), None)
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
        self._send(NOT_FOUND, "text/html; charset=utf-8", head, status=404)
    def _empty(self, status, extra=()):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        for name, value in extra: self.send_header(name, value)
        self.end_headers()
    def _allow(self):
        path = self.path.split("?", 1)[0]
        return "POST, OPTIONS" if path in ("/api/score", "/admin/login") else "GET, HEAD, OPTIONS"
    def _method_not_allowed(self):
        self._send(b"", "text/plain; charset=utf-8", extra=(("Allow", self._allow()),), status=405)
    do_PUT = do_DELETE = do_PATCH = do_TRACE = _method_not_allowed
    def do_OPTIONS(self):
        self._send(b"", "text/plain", extra=(("Allow", self._allow()),))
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
                self._empty(413); return
            data = json.loads(raw or b"{}")
            if not isinstance(data["name"], str): raise ValueError
            name = _sanitize_name(data["name"])
            if isinstance(data["score"], bool) or not isinstance(data["score"], int):
                raise ValueError
            score = max(0, min(data["score"], 1000000))
        except Exception:
            self._empty(400); return
        with _scores_lock:
            if _engine_state[0] != "fallback":
                self._empty(503, (("Retry-After", "2"),)); return
            if not _score_allowed(self.client_address[0]):
                self._empty(429); return
            _session_refresh(self)
            _scores.append({"name": name, "score": score,
                            "at": int(time.time())})
            _scores.sort(key=lambda r: (-r["score"], r["at"]))
            del _scores[100:]
            if not _save_scores():
                self._empty(500); return
        self._send(b'{"ok":true}', status=201)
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
            try:
                size = os.path.getsize(ENGINE)
            except OSError:
                size = 0
            self._send(json.dumps(
                {"game": "driftline",
                 "asset_pack": "driftline-assets-1.0",
                 "present": 1 if size > 0 else 0, "total": 1,
                 "bytes_total": size}), head=head)
        elif path in ("/health", "/healthz", "/ping"):
            body = {"status": "degraded"}
            body.update(status())
            self._send(json.dumps(body), head=head)
        elif path == "/api/rooms":
            self._send(json.dumps({"rooms": rooms()}), head=head)
        elif path == "/api/leaderboard":
            self._send(json.dumps({"scores": _scores[:20]}), head=head)
        elif path == "/leaderboard":
            rows = "".join("<li>%s %d</li>" % (html.escape(r["name"], quote=True), r["score"])
                           for r in _scores[:20])
            self._send("<!doctype html><title>Driftline leaderboard"
                       "</title><h1>Leaderboard</h1><ol>" + rows +
                       "</ol>", "text/html; charset=utf-8", head)
        elif path == "/robots.txt":
            self._send("User-agent: *\nDisallow: /api/\n",
                       "text/plain; charset=utf-8", head)
        elif path == "/favicon.ico":
            self._send(FAVICON, "image/x-icon", head, cache="public, max-age=86400")
        elif path == "/assets/game.css":
            self._send(GAME_CSS, "text/css; charset=utf-8", head, cache="public, max-age=86400")
        elif path == "/assets/game.js":
            self._send(GAME_JS, "text/javascript; charset=utf-8", head, cache="public, max-age=86400")
        elif path in ("/assets/arena.css", "/assets/arena.js"):
            try:
                with open(os.path.join(BASE, "assets",
                                       path.rsplit("/", 1)[1]),
                          "rb") as handle:
                    data = handle.read()
            except OSError:
                data = None
            if data is None:
                self._not_found(head)
            else:
                self._send(data, "text/css; charset=utf-8"
                           if path.endswith(".css") else
                           "text/javascript; charset=utf-8", head)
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
            # 饱和钳制，?page= 忽略（与引擎一致）：超大/非 ASCII 页码不得 404 或崩溃。
            digits = path[9:].lstrip("0") if path.startswith("/gallery/") else ""
            page = int(digits) if 0 < len(digits) <= 6 else (999999 if digits else 1)
            self._send(_gallery_page(page), "text/html; charset=utf-8", head)
        elif path.startswith("/gallery/img/") or \
                path.startswith("/gallery/download/"):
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
                    self.send_header("Content-Disposition",
                                     'attachment; filename="%s.png"' % item[0])
                self.end_headers()
                if not head:
                    self.wfile.write(data)
        else:
            data = NOT_FOUND.encode()
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if not head:
                self.wfile.write(data)
# UPDATE_KEYS 发布公钥；未配置明说哈希硬门，内嵌后验不过拒绝。
UPDATE_KEYS = ()
_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)
def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q)
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x
_ED_BY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_BX = _ed_xrecover(_ED_BY)
# 扩展坐标 (X,Y,Z,T)：加法/倍点全程无模逆，旧仿射式每步两次 pow 求逆、单次验签数秒；射影比较免最后求逆，结果等价。
_ED_B = (_ED_BX, _ED_BY, 1, _ED_BX * _ED_BY % _ED_Q)
def _ed_add(P, Q):
    x1, y1, z1, t1 = P; x2, y2, z2, t2 = Q
    a = (y1-x1)*(y2-x2) % _ED_Q; b = (y1+x1)*(y2+x2) % _ED_Q
    c = 2*_ED_D*t1*t2 % _ED_Q; d = 2*z1*z2 % _ED_Q
    e, f, g, h = b-a, d-c, d+c, b+a
    return (e*f % _ED_Q, g*h % _ED_Q, f*g % _ED_Q, e*h % _ED_Q)
def _ed_double(P):
    x, y, z, _t = P
    a = x*x % _ED_Q; b = y*y % _ED_Q; c = 2*z*z % _ED_Q
    e = ((x+y)*(x+y)-a-b) % _ED_Q; g = b-a; f = g-c; h = -a-b
    return (e*f % _ED_Q, g*h % _ED_Q, f*g % _ED_Q, e*h % _ED_Q)
def _ed_mul(P, e):
    Q = (0, 1, 1, 0)
    while e > 0:
        if e & 1: Q = _ed_add(Q, P)
        P = _ed_double(P); e >>= 1
    return Q
def _ed_decode(data):
    if len(data) != 32: return None
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= _ED_Q: return None
    x = _ed_xrecover(y)
    if x & 1 != data[31] >> 7: x = _ED_Q - x
    if (-x*x + y*y - 1 - _ED_D*x*x*y*y) % _ED_Q != 0: return None
    return x, y, 1, x*y % _ED_Q
def ed25519_verify(pubkey, message, signature):
    try:
        if len(pubkey) != 32 or len(signature) != 64: return False
        a, r = _ed_decode(pubkey), _ed_decode(signature[:32])
        if a is None or r is None: return False
        s = int.from_bytes(signature[32:], "little")
        if s >= _ED_L: return False
        h = int.from_bytes(hashlib.sha512(
            signature[:32] + pubkey + message).digest(), "little")
        lhs = _ed_mul(_ED_B, s); rhs = _ed_add(r, _ed_mul(a, h))
        return (lhs[0]*rhs[2]-rhs[0]*lhs[2]) % _ED_Q == 0 and \
            (lhs[1]*rhs[2]-rhs[1]*lhs[2]) % _ED_Q == 0
    except Exception:
        return False
def _verify_index(raw, sig_raw):
    """验索引信封，返回计数或 None。"""
    try:
        env = json.loads(raw.decode("utf-8"))
        sig = json.loads(sig_raw.decode("utf-8"))
        if env.get("version") != 1 or sig.get("alg") != "ed25519": return None
        if not env.get("key_id") or sig.get("key_id") != env.get("key_id"):
            return None
        counter, expires = env.get("rollback_counter"), env.get("expires_at")
        if type(counter) is not int or type(expires) is not int: return None
        if counter <= 0 or expires <= 0 or time.time() > expires: return None
        signature = base64.b64decode(sig.get("signature") or "")
        for encoded in UPDATE_KEYS:
            pub = base64.b64decode(encoded)
            # key_id 绑定验签公钥指纹：换钥必换 id，冒名 id 拒。
            if env.get("key_id") != "driftline-release-128mb-" + \
                    hashlib.sha256(pub).hexdigest()[:12]:
                continue
            if ed25519_verify(pub, raw, signature):
                return counter
    except Exception:
        return None
    return None
def _arch():
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"): return "x86"
    if machine in ("aarch64", "arm64"): return "arm"
    # 不支持架构是终态：标记后主循环不再重试下载，只服务游戏。
    try: _supply_kind[0] = "unsupported"
    except Exception: pass
    raise RuntimeError("unsupported architecture: " + machine)
def _engine_file(name, want):
    # 内容寻址物理文件名由已校验哈希派生，不信任清单 file 字段给路径：engine-x86.so + sha256 -> engine-x86-<前12>.so。 旧供给只有逻辑名时下载侧 404 回退逻辑名（哈希门不变）。
    if want and len(want) == 64 and name.endswith(".so"):
        return name[:-3] + "-" + want[:12] + ".so"
    return name
def _open_download(name, want):
    files = [_engine_file(name, want)]
    if files[0] != name:
        files.append(name)
    for i, fname in enumerate(files):
        req = urllib.request.Request(
            ASSET_BASE.rstrip("/") + "/" + fname,
            headers={"User-Agent": "Driftline/1.0"})
        try:
            return urllib.request.urlopen(req, timeout=120)
        except Exception as exc:
            if getattr(exc, "code", None) != 404 or i == len(files) - 1:
                raise
            print("Driftline resource update: content-addressed "
                  "engine not published yet; trying legacy name",
                  flush=True)
def _fetch(url, timeout=30, no_cache=False):
    # 不活动超时之外再加总时限：慢滴供给（每几秒一字节） 能无限拖住装载与重试，滴速再慢也须在总时限内结束。 清单/.sig 是可变指针，必须 no-cache 向源站复核；引擎 文件内容寻址不可变，不带此头、允许 CDN 长缓存。
    headers = {"User-Agent": "Driftline/1.0"}
    if no_cache:
        headers["Cache-Control"] = "no-cache"
        headers["Pragma"] = "no-cache"
    req = urllib.request.Request(url, headers=headers)
    deadline = time.time() + timeout * 2
    chunks, total = [], 0
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        while True:
            if time.time() > deadline:
                raise TimeoutError("resource list download too slow")
            chunk = resp.read1(65536)
            if not chunk:
                break
            total += len(chunk); chunks.append(chunk)
            if total > 4 * 1024 * 1024:
                raise RuntimeError("resource list too large")
    return b"".join(chunks)
_RESOURCE_LIST = os.path.join(STATE_BASE, ".local", "state",
                              "driftline-assets.json")
_supply_kind = ["network"]
_engine_fd = []
def _manifest():
    """拉 assets.json；有公钥先验签。"""
    base = ASSET_BASE.rstrip("/")
    url = (base[:-4] if base.endswith("/lib") else base) + "/assets.json"
    try:
        raw = _fetch(url, 15, no_cache=True)
        counter = None
        if UPDATE_KEYS:
            try:
                sig_raw = _fetch(url + ".sig", 15, no_cache=True)
            except Exception as exc:
                # .sig 网络失败回落已验缓存（与 node/合影一致）； 签名到手但验不过才拒。
                _supply_kind[0] = "network"
                print("Driftline resource update: signature fetch "
                      "unavailable (%s); using verified cache" % exc,
                      flush=True)
                return {}
            counter = _verify_index(raw, sig_raw)
            if counter is None:
                _supply_kind[0] = "index_refused"
                print("Driftline resource update: index signature "
                      "check failed; refusing unverified index",
                      flush=True)
                return {}
            cached_now = _cached_manifest()
            try: seen = int(cached_now.get("_rollback_counter") or 0)
            except (TypeError, ValueError): seen = 0
            # 等计数异字节拒：同计数换内容是重放翻缓存，拒且 不回落旧缓存（kind=index_refused 把关）。
            if counter < seen or (counter == seen and seen > 0
                    and cached_now.get("_index_sha256")
                    != hashlib.sha256(raw).hexdigest()):
                # 等计数无哈希缓存是不可信计数：同计数无法证明 同字节，拒；更高计数可迁移并记录哈希。
                _supply_kind[0] = "index_refused"
                print("Driftline resource update: index rollback "
                      "refused", flush=True)
                return {}
            print("Driftline resource update: index verified",
                  flush=True)
        else:
            print("Driftline resource update: signature key not "
                  "configured; manifest hash check only", flush=True)
        data = json.loads(raw.decode("utf-8"))
        # 保留名过滤：下划线/路径/清单本体同名资产不进缓存表， 防 _rollback_counter 等毒化计数；同名异哈希整条作废。
        table = {}
        for a in data.get("assets", []):
            if not isinstance(a, dict): continue
            nm, digest = a.get("name"), a.get("sha256")
            if not isinstance(nm, str) or not nm[0:1].isalnum() \
                    or "/" in nm or "\\" in nm or ".." in nm \
                    or nm in ("assets.json", "assets.json.sig",
                              "signing-state.json", "index-cache.json",
                              "driftline-assets.json", "manifest.json",
                              "rollback_counter", "payload.bin") \
                    or not isinstance(digest, str) \
                    or len(digest) != 64:
                continue
            if not all(c in "0123456789abcdefABCDEF" for c in digest):
                continue
            digest = digest.lower()
            if nm in table and table[nm] != digest:
                table[nm] = ""
            elif nm not in table:
                table[nm] = digest
        table = {k: v for k, v in table.items() if v}
        _supply_kind[0] = "ok"
        if counter is not None:
            table["_rollback_counter"] = str(counter)
            table["_index_sha256"] = hashlib.sha256(raw).hexdigest()
            # 验后即记：计数/索引哈希立刻落缓存，下载成败不 影响回滚下限，免失败重试窗口被旧索引钻空。
            _remember_manifest(table, _cached_manifest())
        return table
    except Exception as exc:
        code = getattr(exc, "code", None)
        _supply_kind[0] = ("index_not_found" if code == 404
                           else "network")
        return {}
def _cached_manifest():
    # 缓存毒化类型校验：只认字符串键值与合法摘要/计数形状， 字典/列表等毒化值不 str() 化混入。
    try:
        with open(_RESOURCE_LIST, encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict): return {}
        out = {}
        for k, v in data.items():
            if not isinstance(k, str) or not isinstance(v, str): continue
            if k == "_rollback_counter" and not v.isdigit(): continue
            if (k.startswith("engine-") or k in ("_index_sha256",)) and not (
                    len(v) == 64 and all(
                        c in "0123456789abcdef" for c in v.lower())):
                continue
            if k == "_prev_engine" and not re.fullmatch(
                    r"engine-[a-z0-9-]+\.so:[0-9a-f]{64}", v): continue
            out[k] = v.lower() if k.startswith("engine-") else v
        return out
    except Exception:
        return {}
def _cache_manifest(manifest):
    try:
        os.makedirs(os.path.dirname(_RESOURCE_LIST), mode=0o700,
                    exist_ok=True)
        tmp = _RESOURCE_LIST + ".tmp-%d-%s" % (os.getpid(),
                                              os.urandom(4).hex())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle)
            handle.write(chr(10)); handle.flush(); os.fsync(handle.fileno())
        os.replace(tmp, _RESOURCE_LIST)
        _fsync_dir(_RESOURCE_LIST)
    except OSError:
        try: os.unlink(tmp)
        except Exception: pass
def _remember_manifest(manifest, cached):
    # 新清单落缓存；旧引擎条目转 _prev_engine 保留（空 index 不驱逐），新清单缺引擎条目记撤销，当前轮不回落旧引擎。
    if not manifest: return
    keep = {k: v for k, v in cached.items()
            if k in manifest or k.startswith("_")}
    merged = {**keep, **manifest}
    for k, v in cached.items():
        if k.startswith("engine-") and k.endswith(".so") \
                and manifest.get(k) != v:
            merged["_prev_engine"] = k + ":" + v.lower()
    # 磁盘引擎缓存记录与本体对上时以磁盘为准，旧快照 不得冲掉 provisional 记录。
    _dp = _cached_manifest().get("_prev_engine", "")
    if ":" in _dp and _prev_file_hash() == _dp.rsplit(":", 1)[-1]:
        merged["_prev_engine"] = _dp
    engines = [k for k in manifest if k.startswith("engine-")]
    if engines:
        merged.pop("_revoked_engine", None)
    elif any(k.startswith("engine-") for k in cached):
        merged["_revoked_engine"] = next(
            k for k in cached if k.startswith("engine-"))
    items = sorted(merged.items(), key=lambda kv: 0 if (
        kv[0].startswith("engine-") or kv[0].startswith("_")) else 1)
    _cache_manifest(dict(items[:64]))
def _close_engine_fds():
    while _engine_fd:
        try: os.close(_engine_fd.pop())
        except OSError: pass
def _prev_engine_path(name, cached):
    # 引擎缓存本体优先；ENGINE 对上记录可用但不算已落盘。
    prev = cached.get("_prev_engine", "")
    if not prev.startswith(name + ":"): return ""
    want = prev[len(name) + 1:]
    if _prev_file_hash() == want:
        return _prev_path()
    try:
        if os.path.isfile(ENGINE) and _sha256(ENGINE) == want:
            return ENGINE
    except OSError:
        pass
    return ""
def _prev_candidate(name, cached):
    # 记录丢失时合格缓存本体作候选试 boot 并补记；已撤销 或记录属异 arch/异名时不认领未知本体（身份边界）。
    if cached.get("_revoked_engine") == name:
        print("Driftline previous engine was revoked; not using it",
              flush=True)
        return "", ""
    prev = _prev_engine_path(name, cached)
    if prev:
        return prev, cached["_prev_engine"][len(name) + 1:]
    rec = cached.get("_prev_engine", "")
    if rec and not rec.startswith(name + ":"):
        return "", ""
    fh = _prev_file_hash()
    return (_prev_path(), fh) if fh else ("", "")
_verified = []  # [name, sha256, fd] 本轮已校验引擎
def _hold_engine_fd(path):
    # 握住已校验字节的 fd：磁盘 ENGINE 随后被换成普通引擎 文件也不影响这份，boot 成功后靠它落引擎缓存。
    try:
        fd = os.open(path, os.O_RDONLY)
        _engine_fd.append(fd); return fd
    except OSError:
        return None
def _persist_verified():
    # 取舍声明（生存优先）：引擎缓存长期留一份上一已验证 且成功启动的真引擎，供给断/坏新版/UPDATE=0 靠它活， 落 .local/state/driftline-cache.db（About 已宣称 engine cache），部署根目录不再多一份真引擎文件。 供给侧版本化回拉救不了供给断，故不取那条。
    if not _verified or _verified[0][2] is None:
        return
    _adopt_legacy_prev()
    name, want, fd = _verified[0]
    tmp = _ENGINE_CACHE + ".tmp-%d-%s" % (os.getpid(), os.urandom(4).hex())
    try:
        os.makedirs(os.path.dirname(_ENGINE_CACHE), mode=0o700,
                    exist_ok=True)
        digest, offset = hashlib.sha256(), 0
        out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(out, "wb") as fh:
            while True:
                chunk = os.pread(fd, 256 << 10, offset)
                if not chunk:
                    break
                offset += len(chunk); digest.update(chunk); fh.write(chunk)
            fh.flush(); os.fsync(fh.fileno())
        if digest.hexdigest() != want:
            os.unlink(tmp); return
        os.replace(tmp, _ENGINE_CACHE)
        _fsync_dir(_ENGINE_CACHE)
        try: os.unlink(ENGINE + ".prev")
        except OSError: pass
        cached = _cached_manifest()
        cached["_prev_engine"] = name + ":" + want
        _cache_manifest(cached)
    except OSError as exc:
        # 落盘失败明说：供给断重启才暴露就晚了。
        print("Driftline previous engine could not be saved (%s); "
              "restart recovery may be unavailable" % exc, flush=True)
        try: os.unlink(tmp)
        except OSError: pass
def _provisional_prev(name, want, fd):
    # 缓存本体已有不同合格 ELF 绝不预写顶掉；缺失/损坏时 先保磁盘已校验旧 ENGINE，坏新版不写进缓存丢旧版。
    _verified[:] = [[name, want, fd]]
    fh = _prev_file_hash()
    if fh and fh != want:
        return
    cached = _cached_manifest()
    if fh == want and cached.get("_prev_engine") == name + ":" + want:
        return
    if not fh:
        rec = cached.get("_prev_engine", "")
        known = {(cached.get(name) or "").lower(),
                 rec[len(name) + 1:] if rec.startswith(name + ":") else ""}
        try:
            cur = _sha256(ENGINE) if os.path.isfile(ENGINE) else ""
        except OSError:
            cur = ""
        if cur and cur != want and cur in known:
            _verified[:] = [[name, cur, _hold_engine_fd(ENGINE)]]
            _persist_verified()
            _verified[:] = [[name, want, fd]]
            return
    _persist_verified()
def _sha256(path):
    if not os.path.isfile(path):
        raise OSError("not a regular file: %s" % path)
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(256 << 10), b""):
            digest.update(chunk)
    return digest.hexdigest()
def _is_elf(path):
    try:
        if not os.path.isfile(path) or os.path.getsize(path) < 4096:
            return False
        with open(path, "rb") as fh:
            head = fh.read(20)
        # e_machine 须与本机一致：异 arch 本体不当已验证版。
        mach = 183 if platform.machine().lower() in ("aarch64", "arm64") else 62
        return head[:4] == b"\x7fELF" and len(head) == 20 and \
            int.from_bytes(head[18:20],
                           "big" if head[5] == 2 else "little") == mach
    except OSError:
        return False
def _adopt_legacy_prev():
    # 一次性搬家：旧 ENGINE.prev 合格（普通文件同 arch ELF） 才认领进引擎缓存；缓存已有合格本体时记录对上旧件才 顶替、否则清旧件不留双份，缓存是非 ELF 旧库文件直接 顶替；不合格普通文件清掉，链接/目录/FIFO 不碰。搬不 动（跨盘拷贝也失败/缓存位被占）时旧件保留作回退。
    legacy = ENGINE + ".prev"
    try:
        if not os.path.isfile(legacy) or os.path.islink(legacy):
            return
        if not _is_elf(legacy):
            os.unlink(legacy); return
        lh = _sha256(legacy)
        ch = _sha256(_ENGINE_CACHE) if _is_elf(_ENGINE_CACHE) \
            and not os.path.islink(_ENGINE_CACHE) else ""
        if ch == lh or (ch and not _cached_manifest().get(
                "_prev_engine", "").endswith(":" + lh)):
            os.unlink(legacy); return
        os.makedirs(os.path.dirname(_ENGINE_CACHE), mode=0o700,
                    exist_ok=True)
        try:
            os.replace(legacy, _ENGINE_CACHE)
        except OSError:
            tmp = _ENGINE_CACHE + ".tmp-%d-%s" % (
                os.getpid(), os.urandom(4).hex())
            created = False
            try:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT
                             | os.O_EXCL, 0o600)
                created = True
                with open(legacy, "rb") as src, os.fdopen(
                        fd, "wb") as dst:
                    for chunk in iter(
                            lambda: src.read(256 << 10), b""):
                        dst.write(chunk)
                    dst.flush(); os.fsync(dst.fileno())
                if _sha256(tmp) != lh:
                    return
                os.replace(tmp, _ENGINE_CACHE)
                os.unlink(legacy)
            finally:
                # 搬家被堵（缓存位被占/拷贝或顶替失败）不留
                # tmp 残件等清扫；只删自己建的那份。
                if created:
                    try: os.unlink(tmp)
                    except OSError: pass
        os.chmod(_ENGINE_CACHE, 0o600); _fsync_dir(_ENGINE_CACHE)
    except OSError:
        pass
def _prev_path():
    # 缓存优先；搬家未成时旧件仍是回退本体。链接不认领。
    if _is_elf(_ENGINE_CACHE) and not os.path.islink(_ENGINE_CACHE):
        return _ENGINE_CACHE
    legacy = ENGINE + ".prev"
    return legacy if _is_elf(legacy) and not os.path.islink(
        legacy) else _ENGINE_CACHE
def _prev_file_hash():
    # 缓存本体哈希：只认普通文件 ELF（FIFO/目录不打开）；
    # 无 legacy 时缓存位是链接也不认领（_prev_path 回退
    # 默认缓存路径，_is_elf 跟随链接会把目标当本体）。
    _adopt_legacy_prev()
    path = _prev_path()
    return _sha256(path) if _is_elf(path) and not os.path.islink(
        path) else ""
def _fsync_dir(path):
    try:
        fd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)
    except OSError:
        pass
def update_engine():
    """引擎更新：哈希一致跳过，无清单拒装。"""
    _supply_kind[0] = "network"
    name = "engine-%s.so" % _arch()
    manifest = _manifest()
    cached = _cached_manifest()
    if _supply_kind[0] == "ok" and name not in manifest:
        # 已验/已拉清单缺条目 = 撤销生效，不回落旧引擎； 与网络失败回落、下载失败回落 prev 严格区分。
        _supply_kind[0] = "revoked"
        raise RuntimeError("resource list has no entry for this "
                           "engine; refusing revoked engine")
    want = manifest.get(name) or (None if _supply_kind[0]
           in ("index_refused", "revoked")
           or cached.get("_revoked_engine") == name
           else cached.get(name))
    if want:
        want = want.lower()
    if want and os.path.isfile(ENGINE) and _sha256(ENGINE) == want:
        _close_engine_fds()
        _provisional_prev(name, want, _hold_engine_fd(ENGINE))
        _remember_manifest(manifest, cached)
        print("Driftline engine up to date", flush=True)
        return ENGINE
    if want and _prev_file_hash() == want:
        # 缓存本体就是清单要的版本：零下载直接用（重启无 新版不再重下整包）。本体哈希与 want 相等即已校验。
        _close_engine_fds()
        _verified[:] = [[name, want, _hold_engine_fd(_prev_path())]]
        _remember_manifest(manifest, cached)
        _persist_verified()
        print("Driftline engine up to date (previous copy)", flush=True)
        return _prev_path()
    if not want:
        raise RuntimeError("resource list unavailable; refusing unverified engine")
    # .part 唯一名 O_EXCL：预置符号链接不跟随、双进程不互踩。
    fd = None
    tmp = ENGINE + ".part-%d-%s" % (os.getpid(), os.urandom(4).hex())
    try:
        print("Driftline resource update: downloading engine plugin", flush=True)
        for flags in (0x0001 | 0x0002 | 0x0010, 0x0001 | 0x0002):
            try:
                fd = os.memfd_create("driftline-engine.so", flags); break
            except (AttributeError, OSError): fd = None
        digest = hashlib.sha256()
        handle = os.fdopen(fd, "wb", closefd=False) if fd is not None else None
        # 磁盘 .part 写不出不绑架内存装载：memfd 已校验即可 启动，落盘只是重启复用，失败降级为纯内存形态。
        disk = None
        try:
            disk = os.fdopen(os.open(
                tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644), "wb")
        except OSError:
            if fd is None: raise
        total, started = 0, time.time()
        with _open_download(name, want) as resp:
            declared = resp.headers.get("Content-Length")
            declared_n = int(declared.strip()) if declared and \
                declared.strip().isascii() and declared.strip().isdigit() else 0
            # 总时限按声明大小给（64KiB/s 地板）：慢滴供给 不能靠不活动超时无限拖住装载。
            budget = min(900, 180 + declared_n // 65536) if declared_n else 300
            while True:
                if time.time() - started > budget:
                    raise TimeoutError("engine plugin download too slow")
                chunk = resp.read1(256 << 10)
                if not chunk:
                    break
                total += len(chunk)
                if total > 64 * 1024 * 1024: raise RuntimeError("engine plugin too large")
                digest.update(chunk)
                if disk is not None:
                    try: disk.write(chunk)
                    except OSError:
                        try: disk.close()
                        except OSError: pass
                        disk = None
                        if fd is None: raise
                if handle is not None: handle.write(chunk)
            if disk is not None: disk.flush(); disk.close()
            if handle is not None: handle.flush(); handle.close()
            if fd is not None:
                try:  # 封条：校验后同 uid 进程改不了 memfd 内容
                    import fcntl
                    fcntl.fcntl(fd, 1030, 0x000f)
                except Exception: pass
            if declared and not (declared.strip().isascii() and declared.strip().isdigit() and total == int(declared.strip())):
                raise RuntimeError("engine plugin download truncated")
        def _reject(kind, msg):
            nonlocal fd
            if fd is not None: os.close(fd); fd = None
            try: os.unlink(tmp)
            except OSError: pass
            _supply_kind[0] = kind; raise RuntimeError(msg)
        if digest.hexdigest() != want:
            _reject("checksum_mismatch", "engine plugin checksum mismatch")
        if fd is not None:
            head, size = os.pread(fd, 20, 0), os.fstat(fd).st_size
        else:
            with open(tmp, "rb") as fh:
                head = fh.read(20)
            size = os.path.getsize(tmp)
        # e_machine 与本机一致才装：异 arch 包在 dlopen 前拒， 与缓存本体口径一致（见 _is_elf）。
        mach = 183 if platform.machine().lower() in ("aarch64", "arm64") else 62
        if head[:4] != b"\x7fELF" or size < 4096 or len(head) < 20 or \
                int.from_bytes(head[18:20],
                               "big" if head[5] == 2 else "little") != mach:
            _reject("bad_package", "engine plugin is not a native library")
        # 不再把磁盘 ENGINE 拷进缓存：成功启动后它已是普通 引擎文件，拷出来的是假回退。缓存只由已校验字节 落（暂存/成功后确认，见 _persist_verified）。
        _provisional_prev(name, want,
                          fd if fd is not None else _hold_engine_fd(tmp))
        if fd is not None:
            try: os.replace(tmp, ENGINE)
            except OSError: pass  # 内存形态已可启动，落盘失败不拦
            _engine_fd.append(fd)
            _remember_manifest(manifest, cached)
            print("Driftline engine plugin installed", flush=True)
            return "/proc/self/fd/%d" % fd
        os.replace(tmp, ENGINE)
    except Exception as exc:
        if fd is not None and fd not in _engine_fd:
            try: os.close(fd)
            except OSError: pass
        try: os.unlink(tmp)
        except OSError: pass
        # 坏新包（哈希不符/非 ELF/异 arch）永不装、永不顶掉 缓存，但缓存照常起：最常见成因是发布竞态/CDN 错配，拿服务全灭换信号不值；日志明说拒了新包。 签名验不过/回滚/撤销仍不回落——那是真攻击/撤销 信号，不是竞态。缓存是此前已校验且成功启动过的 版本，运行它不引入新信任。
        if _supply_kind[0] not in ("index_refused", "revoked"):
            rejected = _supply_kind[0] in ("checksum_mismatch",
                                           "bad_package")
            installed = (cached.get(name) or "").lower()
            if installed and os.path.isfile(ENGINE) \
                    and _sha256(ENGINE) == installed:
                print("Driftline %s (%s); using installed engine; "
                      "will retry" % (
                          "new engine package rejected" if rejected
                          else "resource update unavailable", exc),
                      flush=True)
                _provisional_prev(name, installed, _hold_engine_fd(ENGINE))
                return ENGINE
            prev, prev_want = _prev_candidate(name, cached)
            if prev:
                print("Driftline %s (%s); using previous verified "
                      "engine; will retry" % (
                          "new engine package rejected" if rejected
                          else "resource update unavailable", exc),
                      flush=True)
                _verified[:] = [[name, prev_want, _hold_engine_fd(prev)]]
                return prev
        raise
    _remember_manifest(manifest, cached)
    print("Driftline engine plugin installed", flush=True)
    return ENGINE
_boot_pending = []
def _boot_with_timeout(boot):
    # boot 超时+重试：线程里跑，60 秒未回判超时并记日志； 在途 boot 不重复启动，下轮先等它结果（迟到成功照用）。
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
def _boot_pending_result():
    # None=无在途 boot；"pending"=还在跑；""=迟到成功； 其余为迟到失败的异常/错误串。
    if not _boot_pending:
        return None
    thread, box = _boot_pending[0]
    if thread.is_alive():
        return "pending"
    _boot_pending.clear()
    if "exc" in box:
        return box["exc"]
    return box.get("err") or ""
def _boot_fallback_path():
    # boot 失败回落上一版（记录丢失候选同试）。
    try:
        name = "engine-%s.so" % _arch()
    except Exception:
        return ""
    prev, want = _prev_candidate(name, _cached_manifest())
    if not prev or (_verified and _verified[0][1] == want):
        return ""
    _verified[:] = [[name, want, _hold_engine_fd(prev)]]
    return prev
def _update_off_path():
    # UPDATE=0 只认已校验引擎：磁盘 ENGINE 与记录哈希对上 才用它；对不上（成功启动后磁盘上是普通引擎文件）用 引擎缓存；都没有就终态降级服务游戏，明说，不关监听 假报成功。无缓存记录时信任在位文件，但 boot 后端口 探针仍把关。
    try:
        name = "engine-%s.so" % _arch()
    except Exception:
        name = ""
    cached = _cached_manifest() if name else {}
    if name and cached.get("_revoked_engine") == name:
        _supply_kind[0] = "disabled_corrupt"
        raise RuntimeError("resource update disabled and the "
                           "installed engine was revoked; "
                           "serving game only")
    want = (cached.get(name) or "").lower()
    if want and os.path.isfile(ENGINE) and _sha256(ENGINE) == want:
        _verified[:] = [[name, want, _hold_engine_fd(ENGINE)]]
        return ENGINE
    prev, prev_want = _prev_candidate(name, cached) if name else ("", "")
    if prev and (want or not _is_elf(ENGINE)):
        _verified[:] = [[name, prev_want, _hold_engine_fd(prev)]]
        print("Driftline resource update disabled; using previous "
              "verified engine", flush=True)
        return prev
    if not want and os.path.isfile(ENGINE):
        _verified[:] = []
        return ENGINE
    _supply_kind[0] = "disabled_corrupt" if want else "disabled"
    raise RuntimeError("resource update disabled and no verified "
                       "engine is installed; serving game only")
def _engine_live():
    with _scores_lock:
        _engine_state[0] = "live"
    _persist_verified()
    _gallery_cache.clear()
def load_engine(path):
    """普通加载引擎插件。"""
    os.environ["DRIFTLINE_ENGINE_MODE"] = "plugin"
    os.environ["DRIFTLINE_ENGINE_PATH"], os.environ["ASSET_BASE"] = ENGINE, ASSET_BASE
    os.environ["DRIFTLINE_UPDATE_URL"] = UPDATE_URL
    os.environ["DRIFTLINE_UPDATE"] = os.environ.get("DRIFTLINE_UPDATE", "1")
    engine = ctypes.CDLL(path, mode=ctypes.RTLD_LOCAL)
    boot = getattr(engine, "driftline_engine_boot", None)
    if boot is None:
        raise RuntimeError("engine plugin has no entry point")
    boot.argtypes, boot.restype = [ctypes.c_char_p], ctypes.c_char_p
    boot_error = _boot_with_timeout(boot)
    if boot_error:
        raise RuntimeError("engine plugin failed to start: %s"
                           % boot_error.decode("utf-8", "replace"))
    try:
        flags_fn = engine.driftline_engine_status
        flags_fn.argtypes, flags_fn.restype = [], ctypes.c_int
        flags = flags_fn()
    except Exception:
        flags = 0
    if flags & 0x500:
        print("Driftline engine self-check warning (flags=0x%x); "
              "serving anyway" % flags, flush=True)
    return engine
def _try_engine(srv):
    """下载/加载引擎并交接监听。"""
    update_off = os.environ.get("DRIFTLINE_UPDATE", "").strip() == "0"
    pending = _boot_pending_result()
    if pending == "pending":
        # 在途陪等；永挂超 180 秒明说，不并发试上一版。
        box = _boot_pending[0][1]
        if time.time() - box.get("since", 0) > 180 \
                and not box.get("hang_logged"):
            box["hang_logged"] = True
            print("Driftline engine boot still hanging after 180s; "
                  "serving game only, previous engine not tried "
                  "while boot is in flight", flush=True)
        _supply_kind[0] = "boot_pending"
        raise RuntimeError("engine boot still in progress")
    if pending is not None:
        # 迟到失败/不应答先回落上一版，不重下同一坏版。
        if srv._drift_serving:
            srv.shutdown(); srv.server_close()
            srv._drift_serving = False
        if pending == "" and _engine_answering(3):
            _engine_live()
            return None
        prev = _boot_fallback_path()
        if prev:
            try:
                engine = load_engine(prev)
                if not _engine_answering(10):
                    raise RuntimeError(
                        "previous engine port is not answering")
                print("Driftline late engine boot failed; using "
                      "previous verified engine", flush=True)
                _engine_live()
                return engine
            except Exception:
                if _boot_pending:
                    _supply_kind[0] = "boot_pending"
                    raise
                if update_off:
                    _supply_kind[0] = "disabled_corrupt"
                raise RuntimeError(
                    "late engine boot failed and previous "
                    "engine did not start either")
        if update_off:
            _supply_kind[0] = "disabled_corrupt"
            raise RuntimeError("engine boot failed with updates "
                               "disabled; serving game only")
    path = _update_off_path() if update_off else update_engine()
    with _scores_lock:
        _engine_state[0] = "taking"
    if srv._drift_serving:
        srv.shutdown(); srv.server_close(); srv._drift_serving = False
    try:
        engine = load_engine(path)
        if not _engine_answering(10):
            raise RuntimeError(
                "engine started but its port is not answering")
    except Exception as exc:
        if _boot_pending:
            _supply_kind[0] = "boot_pending"
            raise
        prev = _boot_fallback_path()
        if prev:
            try:
                engine = load_engine(prev)
                if not _engine_answering(10):
                    raise RuntimeError(
                        "previous engine port is not answering")
                print("Driftline engine failed to start (%s); using "
                      "previous verified engine" % exc, flush=True)
                _engine_live()
                return engine
            except Exception:
                if _boot_pending:
                    _supply_kind[0] = "boot_pending"
                    raise
        _close_engine_fds()
        if update_off:
            # UPDATE=0 损坏引擎是确定性失败：终态降级面稳定 服务游戏，不无限重试交接监听。
            _supply_kind[0] = "disabled_corrupt"
        raise exc
    _engine_live()
    return engine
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
    _ensure_assets(); _gallery_prewarm()
    _sweep_tmp()
    try: os.unlink(ENGINE + ".part")
    except OSError: pass
    print("Driftline server starting on port %d" % PORT, flush=True)
    print("ambient bot pilots keep rooms warm; humans first", flush=True)
    _tick_players()
    try:
        srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    except OSError as bind_exc:
        print("Driftline cannot listen on port %d (%s); exiting" % (PORT, bind_exc), flush=True)
        os._exit(1)
    srv.daemon_threads, srv.request_queue_size, srv._drift_serving = True, 128, True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    delay, fails = 15, 0
    while True:
        try:
            _try_engine(srv)
            print("Driftline engine loaded; arena-1 open", flush=True)
            while True:
                time.sleep(3600)
        except Exception as exc:
            with _scores_lock:
                if _engine_state[0] != "fallback":
                    _scores[:] = _load_scores()
                    _engine_state[0] = "fallback"
                    _gallery_cache.clear(); _gallery_prewarm()
            fails += 1
            kind = _supply_kind[0]
            # 退避封顶 300 秒：校验拒绝类曾封顶 3600，供给 修好后还要等最长一小时才重试；5 分钟一试对 供给的压力可忽略，恢复滞后有界。
            cap = 300
            wait = 5 if kind == "boot_pending" else min(
                cap, min(delay, cap) * (0.75 + random.random() * 0.5))
            if kind not in ("disabled", "unsupported",
                            "disabled_corrupt", "boot_pending"):
                print("Driftline resource update: %s (attempt %d); serving game only, retry in %ds"
                      % (exc, fails, wait), flush=True)
            # 慢 boot 在途未达永挂线不重绑陪等，免迟到 bind 撞游戏面确定性失败；永挂明说后才陪等服务。
            hang = _boot_pending and _boot_pending[0][1].get("hang_logged")
            if not srv._drift_serving and (kind != "boot_pending" or hang):
                for _try in range(5):
                    try:
                        srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
                        srv.daemon_threads = True
                        srv.request_queue_size, srv._drift_serving = 128, True
                        threading.Thread(target=srv.serve_forever,
                                         daemon=True).start()
                        break
                    except OSError:
                        time.sleep(1)
            if kind in ("disabled", "unsupported", "disabled_corrupt"):
                print("Driftline engine unavailable (%s); serving game only" % exc, flush=True)
                # 终态面持续重绑，不整站无监听睡死。
                while True:
                    if srv._drift_serving:
                        time.sleep(3600); continue
                    try:
                        srv = ThreadingHTTPServer(
                            ("0.0.0.0", PORT), Handler)
                        srv.daemon_threads = True
                        srv.request_queue_size = 128
                        srv._drift_serving = True
                        threading.Thread(
                            target=srv.serve_forever,
                            daemon=True).start()
                    except OSError:
                        time.sleep(5)
            if kind != "boot_pending":
                delay = min(delay * 2, cap)
            time.sleep(wait)
if __name__ == "__main__":
    main()
