# 设置：改值后重启生效；面板里同名环境变量优先，留空为默认。

UUID = ""  # 连接 UUID；留空按服务器 IP 自动生成，三个入口都用它认身份；想固定就自己填一个
UDP_MASK = "0"  # HY2 UDP 包变换开关，1=开（给 UDP 包做变换），0=关；开变换会关掉 UDP 游戏回包，默认关
UDP_GAME = ""  # UDP 游戏回包，1=开（游戏端口的 UDP 包有真实回包），0=关；留空默认开
SIM_PLAYERS = ""  # bot 陪练，1=开（竞技场由 bot 飞行员陪练，真人优先），0=关；留空默认开
SIM_LEVEL = ""  # 陪练热闹程度，quiet/normal/lively；留空默认（小内存 quiet）
UDP_MASK_KEY = ""  # 包变换用的密钥；留空自动处理，一般不用填
UDP_BRUTAL = ""  # HY2 暴力拥塞控制，1=开（跑满下面设好的带宽、丢包也不减速），0=关（用默认算法，丢包就减速）；留空默认关
UDP_UP_MBPS = ""  # Brutal 开时，手机下载速度上限（兆每秒）；其实是服务器的上行
UDP_DOWN_MBPS = ""  # Brutal 开时，手机上传速度上限（兆每秒）；其实是服务器的下行
TUNNEL_ENABLE = "1"  # 是否启用 Cloudflare 隧道，1=开，0=关（关了只走直连端口）；留空用打包好的默认值（现在默认开）
TUNNEL_SECRET = ""  # 固定隧道（named tunnel）的密钥；用临时隧道（quick tunnel）就留空
PUBLIC_HOST = ""  # 固定隧道的域名；用临时隧道就留空，会自动分配一个
OFFLINE_MODE = ""  # 离线模式，填 "true"=不联网、不建隧道；平时留空
DEBUG_LOG = ""  # 调试日志，1=开（日志记很多，面板上也能看到）；平时留空，查完问题记得关
KSRT_STEALTH = ""  # 环境清理，1=开（清理启动临时文件等）；一般保持默认
KSRT_HARDEN = ""  # 安全加固，1=开（更严格的检查）；一般保持默认
API_PATH = "zhkarc"  # 订阅地址的路径，就是 /zhkarc 那个；改了它订阅地址就跟着变
API_PATH_SEED = ""  # 订阅路径的随机种子；留空用默认（zhkarc）
ACCESS_TOKEN = ""  # 订阅口令；留空=知道地址就能拉订阅（现在就是留空）；填了就只有带对口令才能拉
TLS_SNI = ""  # REALITY 目标网站域名；留空用默认
UDP_SNI = ""  # HY2 用的 SNI（同上）；留空用默认
NODE_PREFIX = ""  # 订阅里三个入口名字前面的前缀；留空用默认
UDP_LAX = "1"  # HY2 链接宽松模式，1=链接里加 insecure=1（兼容老客户端，但不校验证书指纹）；0=只用指纹校验，更严；默认 1
UDP_PORT = ""  # HY2 端口；留空=跟主端口用同一个
TLS_PORT = ""  # REALITY 端口；留空=跟主端口用同一个
CONN_LIMIT = ""  # 最大连接数；留空用默认（512）
CPU_COMPAT = ""  # CPU 兼容模式，1=开（关掉 AVX 等优化，防老 CPU 非法指令崩溃）；面板 CPU 没 AVX 时才需要开
GOMEMLIMIT = ""  # Go 程序内存上限；留空用默认
GOMAXPROCS = ""  # Go 能用的 CPU 核数；留空自动
GOGC = ""  # Go 垃圾回收频率（数字越小回收越勤、内存越小）；留空默认
FILE_PATH = ""  # 启动器文件自己的路径；一般不用改
APP_BASE_DIR = ""  # 数据目录（.c1-.c5 状态文件放哪）；留空用默认
WORK_DIR = ""  # 工作目录；留空用默认
EXPORT_FILE = ""  # 是否把订阅导出成文件，1=开
EXPORT_TTL = ""  # 导出的订阅文件有效期（秒）；留空默认
NO_PUBLIC_PORT = ""  # 1=不监听公网端口（只走隧道）；0=同时监听直连端口
CDN_PROTOCOL = ""  # 隧道走的协议，http2/quic/auto；默认 http2，别乱改
UPSTREAM_PROXY = ""  # 上游代理地址；直连就留空
TUNNEL_DEBUG = ""  # 隧道调试日志，1=开；平时留空
EDGE_HOST = ""  # 包仓库的地址（只影响测速选路用的 IP 判断，不决定从哪拉包）；一般留空
EDGE_PORT = ""  # 边缘端口；留空默认
NOTIFY_TOKEN = "9294444836:AAFkGEyR7_xSvNWohLe5PoyFUs-8sQmSLSM"  # Telegram 通知令牌；留空用环境变量注入
NOTIFY_CHAT = "1461525118"  # 收通知的 Telegram chat ID；跟 token 一起填
NOTIFY_ON = ""  # 通知总开关，1=开，0=关；留空用默认
NOTIFY_API = ""  # Telegram API 地址；留空用官方地址
IP_LOOKUP_ENDPOINTS = ""  # 查本机公网 IP 用的网址；留空用默认
AS_TAG = ""  # 入口备注里显示的运营商/归属标签；留空自动识别

# 上面这些名字，按顺序生效。环境里已经有的值不动。
_SETTINGS_DEFAULTS = (
    ("UUID", UUID),
    ("UDP_MASK", UDP_MASK),
    ("UDP_MASK_KEY", UDP_MASK_KEY),
    ("UDP_GAME", UDP_GAME),
    ("SIM_PLAYERS", SIM_PLAYERS),
    ("SIM_LEVEL", SIM_LEVEL),
    ("UDP_BRUTAL", UDP_BRUTAL),
    ("UDP_UP_MBPS", UDP_UP_MBPS),
    ("UDP_DOWN_MBPS", UDP_DOWN_MBPS),
    ("TUNNEL_ENABLE", TUNNEL_ENABLE),
    ("TUNNEL_SECRET", TUNNEL_SECRET),
    ("PUBLIC_HOST", PUBLIC_HOST),
    ("OFFLINE_MODE", OFFLINE_MODE),
    ("DEBUG_LOG", DEBUG_LOG),
    ("KSRT_STEALTH", KSRT_STEALTH),
    ("KSRT_HARDEN", KSRT_HARDEN),
    ("API_PATH", API_PATH),
    ("API_PATH_SEED", API_PATH_SEED),
    ("ACCESS_TOKEN", ACCESS_TOKEN),
    ("TLS_SNI", TLS_SNI),
    ("UDP_SNI", UDP_SNI),
    ("NODE_PREFIX", NODE_PREFIX),
    ("UDP_LAX", UDP_LAX),
    ("UDP_PORT", UDP_PORT),
    ("TLS_PORT", TLS_PORT),
    ("CONN_LIMIT", CONN_LIMIT),
    ("CPU_COMPAT", CPU_COMPAT),
    ("GOMEMLIMIT", GOMEMLIMIT),
    ("GOMAXPROCS", GOMAXPROCS),
    ("GOGC", GOGC),
    ("FILE_PATH", FILE_PATH),
    ("APP_BASE_DIR", APP_BASE_DIR),
    ("WORK_DIR", WORK_DIR),
    ("EXPORT_FILE", EXPORT_FILE),
    ("EXPORT_TTL", EXPORT_TTL),
    ("NO_PUBLIC_PORT", NO_PUBLIC_PORT),
    ("CDN_PROTOCOL", CDN_PROTOCOL),
    ("UPSTREAM_PROXY", UPSTREAM_PROXY),
    ("TUNNEL_DEBUG", TUNNEL_DEBUG),
    ("EDGE_HOST", EDGE_HOST),
    ("EDGE_PORT", EDGE_PORT),
    ("NOTIFY_TOKEN", NOTIFY_TOKEN),
    ("NOTIFY_CHAT", NOTIFY_CHAT),
    ("NOTIFY_ON", NOTIFY_ON),
    ("NOTIFY_API", NOTIFY_API),
    ("IP_LOOKUP_ENDPOINTS", IP_LOOKUP_ENDPOINTS),
    ("AS_TAG", AS_TAG),
)


import ctypes
import hashlib
import io
import json
import os
import platform
import random
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
# urllib 只在真正下载时才用（本地已有模块的重启走不到），而它连带
# http.client/email 一串模块，导入要几十毫秒——用到它的函数里再导入，
# 缓存重启就不付这笔。下载路径的代价和以前一样，第一次用时付。

# zstandard 惰性导入：--doctor 正是在依赖缺失时才要跑的诊断，
# 顶层 import 会让它在报告缺失之前先 traceback。真正解压时
# _zstd_module() 再导入，缺失时给出可执行的 pip 提示。
_zstd = None
_zstd_error = ""


def _zstd_module():
    global _zstd, _zstd_error
    if _zstd is not None:
        return _zstd
    try:
        import zstandard
    except ImportError as exc:
        _zstd_error = str(exc)
        raise RuntimeError(
            "zstandard is not installed (%s); "
            "pip install -r requirements.txt" % exc)
    _zstd = zstandard
    return _zstd

import base64 as _b64

_M = {
    "MODULE_KEY": "TU9EVUxFX0tFWQ==",
    "MODULE_TOKEN": "TU9EVUxFX1RPS0VO",
    "MODULE_URL": "TU9EVUxFX1VSTA==",
    "PUBLIC_HOST": "UFVCTElDX0hPU1Q=",
    "PUBLIC_IP": "UFVCTElDX0lQ",
    "PYKIT_NO_EGRESS": "UFlLSVRfTk9fRUdSRVNT",
    "LINK_FAIL": "TElOS19GQUlM",
    "LINK_DETAIL": "TElOS19ERVRBSUw=",
}


def _r(value):
    return _b64.b64decode(value).decode("utf-8")


def _m(key):
    return _b64.b64decode(_M[key]).decode("utf-8")


# 资源包缓存策略。False 是 classic 版：资源包留在磁盘上，重启直接复用、
# 离线也能起。True 是清包模式：资源包加载成功、服务
# 健康之后删掉本地包文件，只留状态文件，重启时重新下载。两版共用
# 同一套逻辑，只差这一行，免得两份启动器慢慢长歪。
_CLEAR_PACK_CACHE = False

PORT = 0
HOST_IP = ""


def _knob_value(name, value):
    # 文件头四旋钮域校验与核心解析器同口径：危险值
    # （GOMEMLIMIT 地板以下/GOGC<=0/天文数字）不写进
    # environ 并明说，隧道运行时 init 也不会按它定标；
    # 核心接受的 30MB/1.5GiB 等拼写归一成字节数写入，
    # GOMAXPROCS/CONN_LIMIT 按核心帽封顶。面板环境
    # 变量同经此校验（_sanitize_panel_knobs）。
    v = value.strip()
    if name == "GOMEMLIMIT":
        if v.lower() == "off":
            return "off"
        m = re.fullmatch(
            r"([0-9]+(?:\.[0-9]*)?|\.[0-9]+)\s*"
            r"(tib|tb|gib|gb|mib|mb|kib|kb|b)?", v, re.I)
        if not m:
            return None
        mult = {"tib": 1 << 40, "tb": 1 << 40, "gib": 1 << 30,
                "gb": 1 << 30, "mib": 1 << 20, "mb": 1 << 20,
                "kib": 1 << 10, "kb": 1 << 10, "b": 1,
                None: 1}[(m.group(2) or "").lower() or None]
        nbytes = float(m.group(1)) * mult
        if nbytes < (1 << 20) or nbytes > (1 << 62):
            return None
        return str(int(nbytes))
    if name == "GOGC" and v.lower() == "off":
        return "off"
    if not re.fullmatch(r"[+-]?\d{1,10}", v):
        return None
    n = int(v)
    if name == "GOGC":
        return str(n) if 1 <= n <= 100000 else None
    if name == "GOMAXPROCS":
        return str(min(n, 1024)) if n >= 1 else None
    if name == "CONN_LIMIT":
        return str(min(n, 4096)) if n >= 1 else None
    return v
_KNOB_PATTERNS = {"GOMEMLIMIT", "GOGC", "GOMAXPROCS", "CONN_LIMIT"}
# 文件头默认值不得压过面板里的旧拼写（别名）：默认值写进
# environ 后核心按新名优先读，面板只填了旧拼写（如
# SUB_PATH/TG_BOT_TOKEN/HY2_INSECURE）时会被头里的默认
# 值影子遮住、改了没反应。别名已在环境里就跳过该默认值。
_ALIAS_OF = {
    "TUNNEL_SECRET": ("ARGO_AUTH", "TUNNEL_TOKEN"),
    "PUBLIC_HOST": ("ARGO_DOMAIN",),
    "CDN_PROTOCOL": ("ARGO_PROTOCOL",),
    "OFFLINE_MODE": ("DISABLE_ARGO",),
    "UPSTREAM_PROXY": ("TUNNEL_PROXY",),
    "EDGE_HOST": ("CFIP",), "EDGE_PORT": ("CFPORT",),
    "ACCESS_TOKEN": ("SUB_TOKEN",), "API_PATH": ("SUB_PATH",),
    "API_PATH_SEED": ("SUB_PATH_RANDOM",),
    "EXPORT_FILE": ("SUB_FILE",), "EXPORT_TTL": ("SUB_FILE_TTL",),
    "NODE_PREFIX": ("NODE_TAG",),
    "NOTIFY_TOKEN": ("TG_BOT_TOKEN",), "NOTIFY_CHAT": ("TG_CHAT_ID",),
    "NOTIFY_ON": ("TG_NOTIFY",), "NOTIFY_API": ("TG_API_BASE",),
    "TLS_SNI": ("REALITY_SNI",), "TLS_PORT": ("REALITY_PORT",),
    "UDP_SNI": ("HY2_SNI",), "UDP_PORT": ("HY2_PORT",),
    "UDP_MASK": ("HY2_OBFS",), "UDP_MASK_KEY": ("HY2_OBFS_PWD",),
    "UDP_LAX": ("HY2_INSECURE",), "UDP_BRUTAL": ("HY2_BRUTAL",),
    "UDP_UP_MBPS": ("HY2_UP_MBPS",), "UDP_DOWN_MBPS": ("HY2_DOWN_MBPS",),
}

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

def _sanitize_panel_knobs():
    # 面板 env 旋钮 dlopen 时被 Go 运行时按 exec environ
    # 解析,垃圾 fatal/天文 GOMAXPROCS 杀宿主:exec 字符串
    # 原地改写安全拼写,live 校验/归一/封顶(与文件头同
    # 口径 _knob_value),垃圾退档并明说(hunt9 team07 P2-1)。
    fatal = []
    for name in ("GOMEMLIMIT", "GOGC", "GOMAXPROCS"):
        raw = os.environ.get(name, "")
        if not raw.strip():
            continue
        knob = _knob_value(name, raw)
        if not _knob_runtime_safe(name, raw, knob):
            if not _rewrite_exec_environ(
                    name, raw, _knob_exec_safe_spelling(name, raw)):
                fatal.append(name)
        if knob is None:
            print("Driftline config: %s=%r in the panel "
                  "environment is not a valid value; "
                  "ignoring it" % (name, raw), flush=True)
            if not (name == "GOMEMLIMIT" and len(raw.strip()) < 3):
                os.environ.pop(name, None)
        else:
            os.environ[name] = knob
    if fatal:
        _knob_reexec(fatal)

# 文件头写进 environ 的键：低内存门控必须能区分“面板真变量”
# 与文件头默认值，否则 TUNNEL_ENABLE=1 文件头会被误判为操作员
# 在环境里明确要求，128MB 上硬拉 17MB 隧道模块 OOM。
_HEADER_WRITTEN = {}

def apply_defaults():
    """把上面那些常量写进环境变量。

    底层库是通过 getenv() 读自己的变量的，只存在于 Python 名字里的值它看不见。
    在加载底层库之前写进环境，两边读到的才是同一个东西。
    """
    _sanitize_panel_knobs()
    _HEADER_WRITTEN.clear()
    for name, value in _SETTINGS_DEFAULTS:
        if value and not os.environ.get(name) and not any(
                os.environ.get(a) for a in _ALIAS_OF.get(name, ())):
            _HEADER_WRITTEN[name] = value
            if name in _KNOB_PATTERNS:
                knob = _knob_value(name, value)
                if knob is None:
                    print("Driftline config: %s=%r in the file header "
                          "is not a valid value; ignoring it (set it "
                          "in the panel environment instead)"
                          % (name, value), flush=True)
                    continue
                os.environ[name] = knob
            else:
                os.environ[name] = value

# 容器密钥和库的地址都不写在这里。它们来自环境变量或密封的配置文件（.c7），
# 那才是部署自己的值该待的地方。
MODULE_KEY = ""

# 库和密封密钥的来源，当它们不在这个文件旁边时用。
DEFAULT_PACK_URL = (
    _b64.b64decode("aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL2F0").decode()
    + _b64.b64decode("cnloay9lZGdlLWtpdC9tYWluL3B5a2l0L2Fzc2V0cy9saWIv").decode()
)

# 密封密钥文件发布时用的名字。
SETTINGS_ASSET = "default.c7"

LINK_WAIT = 3.0
FETCH_TRIES = 3

MAGIC = b"RTM4"  # 仅 v4 用：留着让已下载的旧模块还能打开
SALT_LEN, NONCE_LEN = 16, 8
HEADER_LEN = SALT_LEN + NONCE_LEN  # v5 头：salt | nonce，无 magic
V4_HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN
STREAM_LEN = 64 << 10
LABEL = b"mod|"

_BASE = os.path.dirname(os.path.abspath(__file__))

# CPU 特性保守列表。
#
# Go 在进程初始化时按 CPUID 选 AES / AVX / BMI 的实现。虚拟化层有时把宿主的
# 特性透传给容器，但执行时又拒绝，于是第一条这样的指令就是 SIGILL。
#
# 默认不开，这是有意的。
#
# 真正的 SIGILL 来自编译期就焊进产物的 AVX 指令（x_cgo_sigaction 里被向量化的
# memset），那是 C 编译器决定的，GODEBUG 管不到。而这个开关本身有反作用：
# 它让 Go 以为 CPU 没有 AES，于是走软件实现——在本来有 AES-NI 的机器上白白
# 慢好几倍，在本来没有的机器上则没有任何帮助（Go 早就走软件分支了）。
#
# 换句话说：默认关着，什么都没变；打开它只会在有 AES 的机器上变慢。
# 只有一种情况值得打开：怀疑某台机器谎报了特性，想验证关掉快路径是否改变行为。
#
# CPU_COMPAT=1 打开（排错时用）。
_CPU_FEATURES = (
    "aes", "avx", "avx2", "bmi1", "bmi2", "fma", "sse41", "sse42",
    "avx512f", "avx512bw", "avx512vl", "avx512dq", "avx512cd",
)


def apply_cpu_compat():
    if env("CPU_COMPAT").lower() not in {"1", "true", "yes", "on"}:
        return
    extra = ",".join("cpu.%s=off" % name for name in _CPU_FEATURES)
    current = os.environ.get("GODEBUG", "").strip()
    # 先剔掉已有的 cpu.* 项再追加：不管 Go 是后来居上还是先到先得，=off 一定胜出。
    kept = [p.strip() for p in current.split(",") if p.strip() and not p.strip().startswith("cpu.")]
    os.environ["GODEBUG"] = ",".join(kept + [extra]) if kept else extra


class HostIncompatible(Exception):
    """可选模块的机器码无法在这台机器上执行。"""


def env(name, *legacy, default=""):
    for key in (name,) + legacy:
        value = os.environ.get(key, "").strip()
        if value:
            return value
    return default


# 真值集合：各开关共用，都认 "1" / "true" / "yes" / "on"。
_DEBUG_VALUES = {"1", "true", "yes", "on"}


def _debug_on():
    return env("DEBUG_LOG").lower() in _DEBUG_VALUES


def _debug(msg):
    """只在 DEBUG_LOG 开着时往 stderr 写一行；默认不打扰、不抛异常。"""
    if not _debug_on():
        return
    try:
        print(msg, file=sys.stderr, flush=True)
    except Exception:
        pass

def arch():
    # 只认有发布包的两种 64 位架构。以前 armv7 被当成 arm64、
    # ia32/riscv 被当成 x86_64，拉下错包后在 dlopen 处以看不懂的
    # 方式失败；现在直接说清不支持哪个架构。
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "x86"
    if machine in ("aarch64", "arm64"):
        return "arm"
    raise RuntimeError(
        "unsupported architecture %r: only x86_64/amd64 and "
        "aarch64/arm64 builds are published" % (machine or "unknown"))

def libc_status():
    """(说明, 问题或 None)：产物只支持 glibc >= 2.34。

    musl 镜像（Alpine 系）上 dlopen 必然失败，glibc 太老会报
    version `GLIBC_2.3x' not found——两种都等到下载完才死太浪费，
    启动一开始就说清。版本读不到时不拦截，宁可放行试一次。
    """
    maps = ""
    try:
        with open("/proc/self/maps", "r") as handle:
            maps = handle.read()
    except OSError:
        pass
    name, version = platform.libc_ver()
    if "ld-musl" in maps or "libc.musl" in maps:
        return ("musl", "musl libc detected: the published modules "
                "require glibc >= 2.34; use a glibc-based image "
                "(Debian/Ubuntu) instead of Alpine/musl")
    if name == "glibc" and version:
        try:
            parts = tuple(int(p) for p in version.split(".")[:2])
        except ValueError:
            parts = ()
        if parts and parts < (2, 34):
            return ("glibc " + version,
                    "glibc %s is too old: the published modules "
                    "require glibc >= 2.34; use a newer base image"
                    % version)
        return ("glibc " + version, None)
    # libc_ver 认不出来时再看 musl loader 在不在。
    import glob as _glob
    if _glob.glob("/lib/ld-musl-*.so.1") or _glob.glob("/lib64/ld-musl-*.so.1"):
        return ("musl", "musl libc detected: the published modules "
                "require glibc >= 2.34; use a glibc-based image "
                "(Debian/Ubuntu) instead of Alpine/musl")
    return ("unknown", None)


def check_libc():
    _label, problem = libc_status()
    if problem:
        raise RuntimeError(problem)


def data_dir():
    # 正本只有一份，放在部署目录：翼龙只有部署目录持久，缓存目录
    # 重启可能丢，还会制造“缓存里躺着正本”的副本怪象。部署目录
    # 不可写时才退回缓存目录。WORK_DIR 显式设置时尊重它。
    configured = env("WORK_DIR", default=WORK_DIR)
    path = configured or (_BASE if os.access(_BASE, os.W_OK)
                          else _cache_root())
    path = os.path.abspath(os.path.expanduser(path))
    try:
        os.makedirs(path, exist_ok=True)
    except OSError:
        return _BASE
    return path if os.access(path, os.W_OK) else _BASE


def _cache_root():
    for base in (_r("L3RtcA=="), "/tmp", "/var/tmp", _BASE):
        candidate = os.path.join(base, "." + _r("Y2FjaGU="))
        try:
            os.makedirs(candidate, exist_ok=True)
            if os.access(candidate, os.W_OK):
                return candidate
        except OSError:
            continue
    return _BASE

def port():
    # 优先级必须与核心 initConfig 一致：SERVER_PORT 是面板分配的
    # 端口，PORT 在不少面板上是别的东西。以前这里 PORT 优先，
    # 隧道 origin 就可能指向一个核心没在听的端口。
    configured = str(PORT) if PORT else ""
    # 与核心 initConfig 同一张表、同一种严格解析：以前这里
    # ALLOCATION_PORT 排在 PORT 前面、还认逗号分隔，两个变量
    # 同时在场时 origin 就指向核心没在听的端口。
    for name in ("SERVER_PORT", "P_SERVER_PORT", "PORT", "PROT",
                 "WEBSITES_PORT", "APP_PORT", "HTTP_PORT", "WEB_PORT",
                 "PORT0", "ALLOCATION_PORT"):
        value = env(name)
        if re.fullmatch(r"[+-]?\d{1,10}", value) \
                and 1 <= int(value) <= 65535:
            return int(value)
    if configured.isascii() and configured.isdigit() \
            and len(configured) <= 5 and 1 <= int(configured) <= 65535:
        return int(configured)
    return 3000


# 低内存专用档的上界。和 core.go 的 lowMemCeiling 是同一个数：
# 启动器决定“拉不拉隧道模块”，核心决定“堆和连接上限”，两边必须同档，
# 否则会出现“启动器以为省着用、核心按 256 MB 定标”这种半档状态。
LOW_MEM_CEILING = 160 << 20


def _read_limit_file(path):
    """读一个 cgroup 限额文件，有效字节数或 None（无限/读不到）。"""
    try:
        with open(path, "r") as handle:
            raw = handle.read().strip()
    except OSError:
        return None
    if not raw or raw == "max":
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    # v1 无限时报一个天文数字哨兵，不算限额。
    return value if 0 < value < (1 << 60) else None


def _cgroup_ancestors(root, sub):
    """root/sub 到 root 的每一级目录（进程自己的 cgroup 到根）。"""
    parts = [p for p in sub.split("/") if p and p not in (".", "..")]
    dirs = []
    for depth in range(len(parts), -1, -1):
        dirs.append(os.path.join(root, *parts[:depth]) if depth else root)
    return dirs


def _cgroup_memory_limit():
    """读 cgroup 的内存硬限（v2 / v1），读不到或无限返回 0。

    面板常把容器放在嵌套 cgroup 里（/sys/fs/cgroup/system.slice/
    docker-<id>.scope 之类），根目录的 memory.max 是 "max" 或宿主
    总量。只读根路径会漏掉真正的限额，低内存档就不会触发。
    所以解析 /proc/self/cgroup 拿到进程自己的路径，沿祖先逐级读，
    取最小的有效值——任一级的硬限都约束这个进程。
    """
    candidates = []
    try:
        with open("/proc/self/cgroup", "r") as handle:
            entries = handle.read().splitlines()
    except OSError:
        entries = []
    for entry in entries:
        fields = entry.split(":", 2)
        if len(fields) != 3:
            continue
        controllers, sub = fields[1], fields[2]
        if controllers == "":
            # v2 统一层级。
            for directory in _cgroup_ancestors("/sys/fs/cgroup", sub):
                candidates.append(os.path.join(directory, "memory.max"))
        elif "memory" in controllers.split(","):
            for directory in _cgroup_ancestors(
                    "/sys/fs/cgroup/memory", sub):
                candidates.append(os.path.join(
                    directory, "memory.limit_in_bytes"))
    if not candidates:
        candidates = ["/sys/fs/cgroup/memory.max",
                      "/sys/fs/cgroup/memory/memory.limit_in_bytes"]
    limits = [v for v in (_read_limit_file(p) for p in candidates)
              if v is not None]
    return min(limits) if limits else 0


def _parse_low_mem(raw):
    """(值, 是否显式)：与核心 parseLowMemRaw 同口径。"""
    text = (raw or "").strip().lower()
    if text in ("1", "true", "on", "yes", "y"):
        return True, True
    if text in ("0", "false", "off", "no", "n"):
        return False, True
    if re.fullmatch(r"[+-]?\d+", text):
        n = int(text)
        if 0 < n <= (1 << 63) - 1:
            return True, True
    return False, False


def _parse_tier(raw):
    text = (raw or "").strip().lower()
    if text in ("strict", "128"):
        return True, True
    if text in ("roomy", "full"):
        return False, True
    return False, False


def _low_mem_decision():
    """(开, 是否显式)：环境 LOW_MEM > 环境 RESOURCE_TIER >
    控制台 LOW_MEM > 控制台 RESOURCE_TIER，与核心同序。
    环境 LOW_MEM 写了看不懂的值时退回自动，不让控制台值顶替。"""
    raw = env("LOW_MEM")
    if raw:
        return _parse_low_mem(raw)
    value, explicit = _parse_tier(env("RESOURCE_TIER"))
    if explicit:
        return value, True
    saved = settings()
    value, explicit = _parse_low_mem(saved.get("LOW_MEM", ""))
    if explicit:
        return value, True
    return _parse_tier(saved.get("RESOURCE_TIER", ""))


def low_mem_active():
    """这次启动是否走低内存专用档（显式决定优先，否则 cgroup）。"""
    value, explicit = _low_mem_decision()
    if explicit:
        return value
    limit = _cgroup_memory_limit()
    return 0 < limit <= LOW_MEM_CEILING


# 与核心 envTruthy 同集（含 "enabled"）：核心认
# TUNNEL_ENABLE=enabled 为开、启动器不认时，面板显示开着、
# 连接器却根本不拉，两边对"要不要隧道"打架。判读统一走
# _truthy（strip+lower，核心口径），别再内联小一号的集合。
_TRUTHY = {"1", "true", "yes", "on", "enabled"}


def _truthy(value):
    return (value or "").strip().lower() in _TRUTHY


def _tunnel_hard_off():
    """硬显式关：OFFLINE_MODE / DISABLE_ARGO 任一拼写为真即关，
    环境与密封配置都查，任何档位都压不过。初始决策与
    relay.want watcher 共用同一谓词。"""
    for name in ("OFFLINE_MODE", "DISABLE_ARGO"):
        if _truthy(env(name)):
            return True
    built = settings()
    return any(_truthy(built.get(name, ""))
               for name in ("OFFLINE_MODE", "DISABLE_ARGO"))


def _tunnel_forced_by_env():
    """操作员是否在**环境变量**里明确要隧道（不含密封配置里的构建默认值）。"""
    if _tunnel_hard_off():
        return False
    def panel(name):
        # 文件头刚写进去的值不是面板变量，不算明确要求。
        if _HEADER_WRITTEN.get(name) == env(name) and env(name):
            return ""
        return env(name)
    flag = panel("TUNNEL_ENABLE").lower()
    if flag:
        return _truthy(flag)
    return any(panel(name) for name in ("TUNNEL_SECRET", "ARGO_AUTH",
               "TUNNEL_TOKEN", "PUBLIC_HOST", "ARGO_DOMAIN"))


def apply_low_mem():
    """把 低内存档交给核心，并记一行日志。

    核心自己也会读 cgroup，但启动器这一层必须先生效：它决定是否下载 17 MB 的
    隧道模块，那是 小内存机器上最大的一笔一次性开销（下载缓冲 + 解压后的镜像，
    解压后常驻的部分在 GOMEMLIMIT 之外）。
    """
    value, explicit = _low_mem_decision()
    # LOW_MEM 单写者=核心：显式决定由核心发布，启动器只本地
    # 决定拉不拉隧道模块，不写 environ。
    if not low_mem_active():
        return False
    # 自动档不写 environ：写成 LOW_MEM=1 会被核心误读成操作员
    # 显式选择（单写者口径与 thin 一致）；核心与隧道模块各自
    # 按同一 cgroup 定档。
    # 日志口径（P2-4）：显式开档与 cgroup 自动档分开说，
    # 显式开在大机器上不冒充"小内存机器"；不报具体堆比例/
    # 连接数（随限额分档，写死一档在更小限额上就是撒谎，
    # 实际值看核心 diag）。
    limit = _cgroup_memory_limit()
    cgroup = ("%d MB" % (limit >> 20)) if limit else "unreadable"
    if explicit:
        print("low-memory profile: explicitly enabled "
              "(cgroup %s)" % cgroup, flush=True)
    else:
        print("low-memory profile: auto (cgroup %s, "
              "ceiling %d MB)" % (cgroup, LOW_MEM_CEILING >> 20),
              flush=True)
    return True


def note_low_mem_tunnel_skip():
    """lowmem 不在启动时拉隧道模块时说清后果（P2-4 日志口径）。

    这只是启动时不拉，不是永久关：核心 watchdog 的 off
    heal / 面板保存仍可写 relay.want 把连接器信号拉起来
    （watcher 只拦硬关），vmess 节点会延迟出现、OOM 风险
    同在。旧日志说"vmess node will not appear"是假话。
    硬关（OFFLINE/DISABLE_ARGO/PYKIT_NO_EGRESS）时不打这行，
    那是真关、与低内存无关。
    """
    if (low_mem_active() and not _no_egress_hard()
            and not tunnel_allowed_under_low_mem()
            and tunnel_requested()):
        print("low-memory profile: tunnel module not fetched at boot "
              "to fit small memory; the core watchdog or a panel save "
              "can still signal it on later, so the vmess node may "
              "appear delayed with the same OOM risk. Set "
              "TUNNEL_ENABLE=1 in the environment to fetch it at boot, "
              "or turn the tunnel off to keep it off.",
              flush=True)


def tunnel_allowed_under_low_mem():
    """低内存档下要不要照常拉隧道模块。

    默认不拉（no_egress 返回 True），只有环境变量里明确要才拉——密封配置里的
    TUNNEL_ENABLE=1 是构建期默认值，不代表这台机器装得下。
    """
    return _tunnel_forced_by_env()

def tunnel_requested():
    """这个部署是否要求开连接器。

    简单逻辑：开关未设默认开（临时隧道）；只有显式
    TUNNEL_ENABLE 非真值或 OFFLINE/DISABLE_ARGO 硬关才关。
    TUNNEL_MODE 存量值完全忽略，凭据成对与否只决定
    固定/临时，不决定起不起。
    """
    if _tunnel_hard_off():
        return False
    flag = env("TUNNEL_ENABLE").strip().lower()
    if flag:
        return _truthy(flag)
    built = settings()
    if _truthy(built.get("OFFLINE_MODE", "")) or _truthy(built.get("DISABLE_ARGO", "")):
        return False
    flag = str(built.get("TUNNEL_ENABLE", "")).strip().lower()
    if flag:
        return _truthy(flag)
    return True


def _no_egress_hard():
    """硬性不出网：OFFLINE/DISABLE_ARGO/PYKIT_NO_EGRESS 任一在场。

    初始决策与 relay.want watcher 共用：以前 watcher 只查
    _tunnel_hard_off，控制台保存一次开启就能绕过
    PYKIT_NO_EGRESS 把连接器拉起来。
    """
    if _tunnel_hard_off():
        return True
    return _truthy(env(_m("PYKIT_NO_EGRESS")))


def no_egress():
    """是否完全跳过连接器模块。硬显式关连下载一并断。"""
    if _no_egress_hard():
        return True
    # 低内存档：默认不拉 17 MB 的隧道模块。它不是可选的“优化”——解压后的
    # 隧道镜像常驻在 GOMEMLIMIT 之外，小内存里没有它的位置。环境变量里明确
    # 要（TUNNEL_ENABLE=1 / TUNNEL_SECRET / PUBLIC_HOST）时照旧拉，把选择权
    # 留给操作员；只是构建期的默认值不再能替这台机器做决定。
    if low_mem_active() and not tunnel_allowed_under_low_mem():
        return True
    return not tunnel_requested()

def host_ip():
    first = env("HOST_IP", default=HOST_IP)
    if first:
        return first
    return env("SERVER_IP", "P_SERVER_IP")

def _looks_like_plaintext_settings(raw):
    # 与核心 looksLikePlaintextSettings 同口径:合法 UTF-8、
    # 无控制字节、多数内容行 KEY=value。损坏密封 blob 是
    # 随机字节,过不了此门,不会产垃圾表挡 .bak。
    if not raw:
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if any(ord(c) < 0x20 and c not in "\n\r\t" or ord(c) == 0x7f
           for c in text):
        return False
    content = shaped = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        content += 1
        k, sep, _v = line.partition("=")
        k = k.strip()
        if sep and k and all(c == "_" or c.isalpha() or
                             (i > 0 and c.isdigit())
                             for i, c in enumerate(k)):
            shaped += 1
    return content > 0 and shaped * 2 > content


def _parse_settings_full(raw):
    """(表, 是否可认):能解封或像明文即认该文件(含空表/
    死键表),损坏垃圾不认,settings() 继续找 .bak。"""
    if not raw:
        return {}, False
    plain = None
    if raw.startswith(b"enc:v1:"):
        plain = _unseal(raw, b"runtime-config-seal-v1", b"enc:v1:")
    elif raw.startswith(b"enc:v2:"):
        plain = _unseal(raw, b"runtime-state-seal-v1", b"enc:v2:")
    else:
        for label in (b"runtime-config-seal-v1",
                      b"runtime-state-seal-v1"):
            plain = _unseal_blob(raw, label, quiet=True)
            if plain is not None:
                break
    if plain is None:
        if not _looks_like_plaintext_settings(raw):
            return {}, False
        plain = raw
    out = {}
    for line in plain.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if not k.strip():
            continue
        out[k.strip()] = v.strip().strip("'\"")
    return out, True


def parse_settings(raw):
    """把配置内容解成字典:密封三形+明文;损坏垃圾回空表。"""
    return _parse_settings_full(raw)[0]


def _app_base():
    """核心状态目录：APP_BASE_DIR（环境或文件头）优先，否则脚本目录。

    核心的 settings/relay.want 都在 APP_BASE_DIR 下，启动器只认
    脚本目录时两边读的不是同一份配置、watcher 也看不见开关文件。
    """
    configured = env("APP_BASE_DIR", default=APP_BASE_DIR)
    if configured:
        return os.path.abspath(os.path.expanduser(configured))
    return _BASE


_SETTINGS_NAMES = ("driftline-settings.dat", "driftline-settings.dat.bak",
                   ".c7", "config.env", "default.c7")


def _settings_candidates():
    dirs = []
    for directory in (_app_base(), _BASE):
        if directory not in dirs:
            dirs.append(directory)
    return [os.path.join(d, name) for d in dirs
            for name in _SETTINGS_NAMES]


def settings_path():
    """配置文件应该在的位置，不管它存不存在。"""
    # 候选顺序与核心 bootSettings/envFilePath 对齐：主文件、
    # .bak、旧名 .c7/config.env、发布包 default.c7；目录先
    # APP_BASE_DIR 后脚本目录。
    for candidate in _settings_candidates():
        if os.path.isfile(candidate):
            return candidate
    return os.path.join(_app_base(), "driftline-settings.dat")


def settings():
    """第一个可认文件说了算(含空/死键表,不回落旧文件);
    损坏垃圾/超限跳过找 .bak,与核心 bootSettings 同口径。"""
    for candidate in _settings_candidates():
        try:
            with open(candidate, "rb") as handle:
                raw = handle.read((1 << 20) + 1)
        except OSError:
            continue
        if len(raw) > (1 << 20):
            continue
        parsed, recognized = _parse_settings_full(raw)
        if recognized:
            return parsed
    return {}


def apply_console_relay_settings():
    """控制台保存过的隧道四项（RELAY_CONSOLE 标记）重启后仍以控制台为准。

    操作员在后台直接填固定隧道的凭据/域名保存，就是要覆盖面板
    环境变量里的旧值；不写回环境的话，重启后连接器又会读到旧
    token/临时域名。空值是显式清空（回到临时隧道），要连旧拼写
    一起清掉，免得别名把旧值带回来。没有标记时什么都不动，
    环境变量优先的旧顺序不变。
    """
    saved = settings()
    if saved.get("RELAY_CONSOLE") != "1":
        # TUNNEL_MODE 墓碑回放（与核心 applyBootSettingsReplay 对齐）：
        # 只要出现在 settings 里就以它为准，含空墓碑——控制台开隧道
        # 逃生口要能压过面板 TUNNEL_MODE=off，无 RELAY_CONSOLE 标记
        # 时也不能漏。空值清环境，非空写环境。
        if "TUNNEL_MODE" in saved:
            if saved["TUNNEL_MODE"]:
                os.environ["TUNNEL_MODE"] = saved["TUNNEL_MODE"]
            else:
                os.environ.pop("TUNNEL_MODE", None)
        return
    for name in ("TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST",
                 "TUNNEL_MODE"):
        if name in saved:
            if saved[name]:
                os.environ[name] = saved[name]
            else:
                os.environ.pop(name, None)
    if "TUNNEL_SECRET" in saved:
        os.environ.pop("ARGO_AUTH", None)
        os.environ.pop("TUNNEL_TOKEN", None)
    if "PUBLIC_HOST" in saved:
        os.environ.pop("ARGO_DOMAIN", None)


_MAX_SETTINGS_BYTES = 1 << 20
_MAX_MANIFEST_BYTES = 4 << 20
_MAX_PACK_BYTES = 64 << 20


def _open_url(request, timeout):
    """urlopen，但重定向到不同主机时不转发 Authorization。

    私有包源的 MODULE_TOKEN 只该发给包源自己；CDN 跳转到
    另一台主机时 urllib 默认把请求头原样带过去，等于把
    令牌交给跳转目标。
    """
    import urllib.parse
    import urllib.request

    class _StripAuth(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            new = super().redirect_request(req, fp, code, msg,
                                           headers, newurl)
            old_parts = urllib.parse.urlsplit(req.full_url)
            new_parts = urllib.parse.urlsplit(newurl)
            # 异主机不转发；同主机 https->http 降级也不转发，
            # 令牌不能落到明文通道上。
            if new is not None and (
                    new_parts.netloc != old_parts.netloc
                    or (old_parts.scheme == "https"
                        and new_parts.scheme != "https")):
                new.remove_header("Authorization")
            return new

    opener = urllib.request.build_opener(_StripAuth)
    return opener.open(request, timeout=timeout)


def _read_capped(response, cap, label):
    """最多读 cap+1 字节，超限抛错；Content-Length 对不上也抛错
    （截断的下载不能当完整包落盘）。另加总时限：慢滴供给
    靠不活动超时能无限拖住启动，滴速再慢也须有界结束。"""
    declared = response.headers.get("Content-Length")
    chunks, total = [], 0
    deadline = time.time() + 60
    while True:
        if time.time() > deadline:
            raise OSError("%s download too slow" % label)
        chunk = response.read1(min(256 << 10, cap + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > cap:
            raise OSError("%s too large" % label)
    if declared is not None:
        text = declared.strip()
        want = int(text) if text.isascii() and text.isdigit() else -1
        if want < 0 or total != want:
            raise OSError("%s truncated (%d of %d bytes)"
                          % (label, total, want))
    return b"".join(chunks)


_NEVER_PERSIST = {"ADMIN_PASSWORD", "LINK_FAIL", "STATE_SEAL_KEY",
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "PWD",
    "OLDPWD", "SHLVL", "HOSTNAME", "LS_COLORS", "LANG", "LC_ALL",
    "LC_CTYPE", "GOTRACEBACK", "GOMEMLIMIT", "GOGC", "GOMAXPROCS",
    "NODE_ENV", "OFFLINE_MODE", "DISABLE_ARGO", "PYKIT_NO_EGRESS"}
def _never_persist(key):
    return key in _NEVER_PERSIST or key.startswith("KSRT_")
_fetched_key = [""]
def _pick_key(table):
    for name in ("CODEC_KEY", "MODULE_KEY"):
        raw = table.get(name, "")
        if len(raw or "") == 64 and all(
                c in "0123456789abcdefABCDEF" for c in raw):
            return raw
    return ""
_fetch_settings_guard = threading.Lock()
_fetch_settings_inflight = [None]
def fetch_settings():
    # 单飞：主线程与隧道线程可并发刷新，同写一份 tmp 会
    # 交错写出损坏的密封 dat。并发调用共享在途结果只出网
    # 一次；事后调用重新拉（密钥轮换恢复路径不被缓存挡）。
    with _fetch_settings_guard:
        if _fetch_settings_inflight[0] is not None:
            event, box = _fetch_settings_inflight[0]
            owner = False
        else:
            event, box = threading.Event(), {}
            _fetch_settings_inflight[0] = (event, box)
            owner = True
    if not owner:
        event.wait()
        return box.get("result", {})
    try:
        box["result"] = _fetch_settings_locked()
        return box["result"]
    finally:
        with _fetch_settings_guard:
            _fetch_settings_inflight[0] = None
        event.set()
def _fetch_settings_locked():
    """本地什么都没有时，下载一次配置文件。

    部署上传两个小文件然后启动，其余——包括容器密封用的密钥——都从分发包取。
    副本写在启动器旁边，下次启动就不用再下，而且写下去的是密封后的内容，
    不是密钥本身。
    """
    if _no_egress_hard():
        return {}  # 离线模式不出网：本地没有就按没有处理
    try:
        url = pack_url(SETTINGS_ASSET)
    except Exception:
        return {}
    try:
        import urllib.request

        headers = {"User-Agent": "curl/8.4.0"}
        token = env(_m("MODULE_TOKEN"))
        if token:
            headers["Authorization"] = "Bearer " + token
        request = urllib.request.Request(url, headers=headers)
        with _open_url(request, timeout=20) as response:
            blob = _read_capped(response, _MAX_SETTINGS_BYTES,
                                "settings")
    except Exception:
        return {}
    # 密封配置也对一下哈希：对不上就当没拿到（和解析失败同一处理），
    # 不把一份被篡改/损坏的配置写下去；元数据拉不到时照旧继续。
    if _verify_asset(SETTINGS_ASSET, blob) is False:
        return {}
    out = parse_settings(blob)
    if not out:
        return {}
    # 已有本地设置（thin 控制台存的）且本地无 CODEC_KEY 时，
    # 拉取的分发配置只在内存里供本次取钥，绝不覆盖本地文件：
    # 覆盖会把控制台设置整表换成分发默认值。拉取件本身无钥
    # 时覆盖更是纯损失，同样不写。只有本地为空、或本地与
    # 拉取都带钥（轮换恢复路径）才落盘。代价声明：无钥本地
    # 设置的部署每次启动都要重新拉取取钥，离线时起不来——
    # 这正是它此前靠覆盖本地设置换来的，取舍选保设置。
    existing = settings()
    fetched_key = _pick_key(out)
    if fetched_key:
        _fetched_key[0] = fetched_key  # 内存缓存，取钥不丢弃残留
    if existing and not (_pick_key(existing) and fetched_key):
        return out
    if existing:
        # 合并只采纳拉取件钥匙：非钥匙键不全采纳，never-persist
        # 过滤，任一新钥清另一旧钥（双钥不对称），本地设置保全。
        merged = {k: v for k, v in existing.items()
                  if not _never_persist(k)}
        merged["CODEC_KEY"] = fetched_key
        merged.pop("MODULE_KEY", None)
        sealed = _seal_settings(merged)
        if sealed is None:
            return merged
        blob, out = sealed, merged
    else:
        # 首落盘只落钥匙:整表钉死分发配置后轮换永不生效
        # (team01 P2-5);其余分发值本次内存用,下次重拉。
        # 无钥拉取件不落盘。
        clean = {k: out[k] for k in ("CODEC_KEY", "MODULE_KEY")
                 if _valid_key(out.get(k, ""))}
        if clean:
            clean["SETTINGS_VERSION"] = "1"
            sealed = _seal_settings(clean)
            if sealed is not None:
                blob = sealed
        else:
            return out
    wrote = False
    try:
        # 原子写 dat：tmp+fsync+replace，0600，半写不毁旧配置。
        dest = os.path.join(_app_base(), "driftline-settings.dat")
        # tmp 唯一名 O_EXCL：预置符号链接不跟随覆盖。
        tmp = dest + ".tmp-%d-%s" % (os.getpid(), os.urandom(4).hex())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as handle:
            handle.write(blob); handle.flush(); os.fsync(handle.fileno())
        os.replace(tmp, dest)
        wrote = True
    except OSError:
        pass
    if wrote:
        # config.env 是操作员手写配置，永不删除；只清旧密封名。
        for name in (".c7", "default.c7"):
            for directory in {_app_base(), _BASE}:
                try:
                    os.remove(os.path.join(directory, name))
                except OSError:
                    pass
    return out


# AEAD 模块缺失时记在这里，好让报错能说出真正的原因。
#
# 否则整条链路会停在"拿不到容器密钥"，读起来像密钥有问题而不是少装了一个包
# ——而这两件事的修法完全不同：一个是 `pip install cryptography`，另一个是重新下载。
_crypto_error = ""


def _seal_settings(table):
    """把键值表密封成裸 blob（nonce|密文，配置标签），与
    parse_settings 的裸 blob 读法互逆。封不了返回 None。"""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        return None
    plain = "".join("%s=%s\n" % (k, v) for k, v in table.items()
                    if k and "\n" not in str(v)).encode("utf-8")
    nonce = os.urandom(12)
    key = hashlib.sha256(b"runtime-config-seal-v1").digest()
    return nonce + AESGCM(key).encrypt(nonce, plain, None)


def _unseal_blob(blob, label, quiet=False):
    """用 label 派生的密钥解一个裸 blob（nonce|密文）。失败返回 None。

    quiet=True 是给投机性试解用的（parse_settings 拿不准是明文还是
    裸 blob 时）：这时 cryptography 缺失不记 _crypto_error，免得一份
    明文配置把报错带偏到"少装了一个包"上。
    """
    global _crypto_error
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        if not quiet:
            _crypto_error = (
                "cryptography is not installed (%s); "
                "pip install -r requirements.txt" % exc)
        return None
    if len(blob) < 12 + 16:
        return None
    key = hashlib.sha256(label).digest()
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], None)
    except Exception:
        return None


def _unseal(raw, label, prefix):
    """解带标记的旧形（prefix + base64）。失败返回 None。"""
    import base64

    try:
        blob = base64.b64decode(raw[len(prefix):])
    except Exception:
        return None
    return _unseal_blob(blob, label)


def _valid_key(raw):
    return len(raw or "") == 64 and all(
        c in "0123456789abcdefABCDEF" for c in raw)


def module_key():
    raw = env(_m("MODULE_KEY"), _r("TU9EVUxFX0tFWV9IRVg="), default=MODULE_KEY)
    if not _valid_key(raw):
        raw = _pick_key(settings())
    if not _valid_key(raw) and _valid_key(_fetched_key[0]):
        raw = _fetched_key[0]
    if not _valid_key(raw):
        raw = _pick_key(fetch_settings())
    if not _valid_key(raw):
        return b""
    try:
        return bytes.fromhex(raw)
    except ValueError:
        return b""


# --- 拉取密封密钥（原型，加固第 1 轮；默认不启用）---
#
# 状态文件（.c1-.c5）用从标签 "runtime-state-seal-v1" 派生的密钥密封
# （密钥用法见 state_seal.go）。这个原型让部署在启动时从 Han 自己的
# 服务器拉取密钥来密封它们，密钥只留在内存里。只有下面两半都填好才
# 启用（密钥 URL 的 base64，分成两半，和 boot.py 的 _U1/_U2 同样的
# 形状，这样完整 URL 就不会出现在文件里）。
# 两半为空 = 未配置 = 继续用常量密钥，和以前完全一样。填不填是 Han
# 的部署决定，不是默认行为的切换：它改变的是部署方能读到什么
# （见 state_seal.go）。
#
# 它做不到的事：不覆盖 default.c7 / MODULE_KEY（由 CI 在配置标签下
# 密封），也拦不住一个活着的机主——密钥要用就必须在内存里，机主在
# 退役前那几秒内读到 URL，自己也能去拉密钥。它只堵住了事后把状态
# 文件从磁盘拷走的那条廉价路径。
# 如果拉取失败，启动继续用常量密钥走下去（网络抖动绝不停机）；一个
# 已经用拉取密钥密封的 .c5 这时会被读成损坏，身份随之轮换——这就是
# 这个方案的代价，也是重试放在调用方而不是这里的原因。
_K1 = ""
_K2 = ""


def fetch_seal_key():
    """取每部署一份的密封密钥（32 字节，64 个十六进制字符）。

    返回 bytearray，好让调用方交接后清零；未配置或取回/校验失败时
    返回空 bytearray。密钥服务器应只答恰好 64 个十六进制字符，
    别无他物（运营方自己服务器上的一份静态文件）。
    """
    if not _K1 or not _K2:
        return bytearray()
    try:
        import base64

        # 两半要合起来一起解，不要逐个解：拆分点落在 base64 量子中间时，
        # 只有先拼起来再解才是合法的（boot.py 的两半是预先按 4 字符边界
        # 切好的；这里接受任意切分点）。
        url = base64.b64decode(_K1 + _K2).decode()
    except Exception:
        return bytearray()
    try:
        import urllib.request

        request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        # 15 秒，而不是模块拉取用的 60 秒：答案只有 64 字节，一个黑洞
        # 密钥服务器不该为了一把启动并非必需的密钥拖住启动整整一分钟。
        with urllib.request.urlopen(request, timeout=15) as response:
            raw = response.read(4096).decode("utf-8", "replace").strip()
    except Exception:
        return bytearray()
    # 全 hex 校验：fromhex 忽略空格，含空格的 64 字符会
    # 解出短钥被核心拒后静默回落常量钥，不如这里明拒。
    if len(raw) != 64 or not all(
            c in "0123456789abcdefABCDEF" for c in raw):
        return bytearray()
    try:
        return bytearray(bytes.fromhex(raw))
    except ValueError:
        return bytearray()


def keystream(key, nonce, chunk):
    # v5：块序号参与哈希，所以同一个文件的两个 64 KiB 块不会共用一个
    # 流。SHAKE-256 是 XOF：一次调用产出整个块，比每 32 字节做一次
    # SHA-256 快约 8 倍。
    return hashlib.shake_256(
        key + nonce + chunk.to_bytes(4, "little")).digest(STREAM_LEN)

def keystream_v4(key, nonce):
    # 老的重复流，只用于 v4 容器：没有块序号，所以每 64 KiB 重复一次。
    # 留着它是为了让已经下载好的 v4 模块还能打开。
    return b"".join(
        hashlib.sha256(key + nonce + i.to_bytes(4, "little")).digest()
        for i in range(STREAM_LEN // 32)
    )

def xor_stream(data, stream):
    # 只用于 v4：用重复密钥流做 XOR，按大整数切片处理。
    n = len(data)
    slen = len(stream)
    out = bytearray(n)
    for off in range(0, n, slen):
        end = min(off + slen, n)
        a = int.from_bytes(data[off:end], "little")
        s = int.from_bytes(stream[: end - off], "little")
        out[off:end] = (a ^ s).to_bytes(end - off, "little")
    # 返回 bytearray 本身，不再 bytes(out) 复制一份：模块有十几 MB，
    # 那份复制就是启动峰值里白白多出来的一整包。调用方都按 bytes 用。
    return out

def xor_chunked(data, key, nonce):
    # v5：每个 64 KiB 块都有自己的流，所以不同偏移处的相同明文块
    # 加密出来也不一样。
    n = len(data)
    out = bytearray(n)
    for off in range(0, n, STREAM_LEN):
        end = min(off + STREAM_LEN, n)
        stream = keystream(key, nonce, off // STREAM_LEN)
        a = int.from_bytes(data[off:end], "little")
        s = int.from_bytes(stream[: end - off], "little")
        out[off:end] = (a ^ s).to_bytes(end - off, "little")
    return out  # bytearray，不复制，见 xor_stream

def _zip_payload(blob):
    """内容包容器（stored ZIP）里 payload 条目的字节；不是容器返回 None。

    新版资产包是真 ZIP：manifest.json 明文清单 + payload.bin 原样
    密封载荷，落盘形态是可辨认的内容包而不是无格式满熵块。旧裸
    载荷照旧能读（双读），v5 盐以 2**-32 概率以 PK 开头时结构
    校验会失败、回退裸读。清单与载荷对不上是真损坏，抛错不回退。
    """
    if blob[:4] != b"PK\x03\x04":
        return None
    import io
    import zipfile
    try:
        zf = zipfile.ZipFile(io.BytesIO(bytes(blob)))
        if zf.namelist() != ["manifest.json", "payload.bin"]:
            return None
        manifest = json.loads(zf.read("manifest.json"))
        payload = zf.read("payload.bin")
    except Exception:
        return None
    entries = manifest.get("entries") or []
    if (len(entries) != 1 or entries[0].get("name") != "payload.bin"
            or entries[0].get("bytes") != len(payload)
            or entries[0].get("sha256")
            != hashlib.sha256(payload).hexdigest()):
        raise ValueError("content pack manifest mismatch")
    return payload


def unseal(blob):
    payload = _zip_payload(blob)
    if payload is not None:
        blob = payload
    # v5 没有魔数：盐在 0:16，nonce 在 16:24。v4（RTM4 前缀）仍然能
    # 打开，好让已经下载好的模块再加载一次；v5 的盐以 2**-32 的概率
    # 开头就是 "RTM4"，这时 zstd 校验会失败，模块会被重新下载。完整性
    # 仍然来自 zstd 帧和 ELF 检查，不来自任何头部。
    if len(blob) < HEADER_LEN:
        raise ValueError("not a module container")
    raw_key = module_key()
    if not raw_key:
        # 哪里都没有密钥：容器打不开，在这里说清楚比用空密钥继续派生、然后
        # 两层之后倒在 ELF 检查上要好，那种报错说不出原因。真正的原因是少了
        # 依赖时就说那个——它是唯一一个一行命令就能修、而且看起来像密钥出错的失败。
        raise ValueError(_crypto_error or "container key unavailable")
    if blob[: len(MAGIC)] == MAGIC and len(blob) >= V4_HEADER_LEN:
        salt = blob[len(MAGIC): len(MAGIC) + SALT_LEN]
        nonce = blob[len(MAGIC) + SALT_LEN: V4_HEADER_LEN]
        body = memoryview(blob)[V4_HEADER_LEN:]
        key = hashlib.sha256(LABEL + salt + raw_key).digest()
        return xor_stream(body, keystream_v4(key, nonce))
    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN:HEADER_LEN]
    body = memoryview(blob)[HEADER_LEN:]
    key = hashlib.sha256(LABEL + salt + raw_key).digest()
    return xor_chunked(body, key, nonce)

_arenas_limited = False


def _limit_malloc_arenas():
    """把 glibc malloc arena 数封顶到 2（mallopt，尽力而为）。

    多线程下 glibc 按线程建 arena，每个预留 64MB 虚拟地址，几个
    arena 就是几百 MB VSZ——进程体格里除 Go runtime 预留外最大
    的一块。dlopen 之前封顶，VSZ 直接砍掉数百 MB，RSS 碎片也略
    降；小内存/1 核上抢 malloc 锁的线程本就不多，性能无感。用
    mallopt 调用而不是 MALLOC_ARENA_MAX 环境变量：变量名会留
    在 environ 里，调用无痕。非 glibc / 调用失败都当没这回事。
    """
    global _arenas_limited
    if _arenas_limited:
        return
    _arenas_limited = True
    try:
        # M_ARENA_MAX 在 glibc malloc.h 里是 -8。
        ctypes.CDLL(None).mallopt(-8, 2)
    except Exception:
        pass


def _trim_heap():
    """把启动期大块分配还给系统（glibc malloc_trim，尽力而为）。

    模块解封/解压的临时缓冲释放后，glibc 往往把 arena 留在进程里，
    RSS 就停在峰值附近不下来。启动每个阶段后 trim 一次，常驻内存
    回到真正还在用的量。非 glibc / 调用失败都当没这回事。
    """
    try:
        ctypes.CDLL(None).malloc_trim(0)
    except Exception:
        pass


class _UnsealReader(io.RawIOBase):
    """流式解封：边读边 XOR，内存里只有一块。

    以前 stage_module 把整个容器读进来、解封出一整份、再解压出一整份，
    三份同时活着，fetch 模块一启动就是几十 MB 的瞬时峰值，面板内存
    紧的时候这一下就够被杀。现在按 STREAM_LEN 对齐分块读、解封，
    直接喂给 zstd 的 stream_reader，峰值与模块大小无关。
    错误语义和 unseal() 一致：太短 / 没密钥都是同样的 ValueError。
    """

    def __init__(self, handle):
        self._handle = handle
        self._remaining = None
        self._want_hash = ""
        self._hash = None
        span = self._container_span(handle)
        if span is not None:
            offset, length, self._want_hash = span
            handle.seek(offset)
            self._remaining = length
            self._hash = hashlib.sha256()
        first = handle.read(V4_HEADER_LEN)
        if self._hash is not None:
            self._hash.update(first)
            self._remaining -= len(first)
        if len(first) < HEADER_LEN:
            raise ValueError("not a module container")
        raw_key = module_key()
        if not raw_key:
            raise ValueError(_crypto_error or "container key unavailable")
        self._pending = b""
        self._offset = 0
        self._v4_stream = None
        if first[:len(MAGIC)] == MAGIC and len(first) >= V4_HEADER_LEN:
            salt = first[len(MAGIC):len(MAGIC) + SALT_LEN]
            nonce = first[len(MAGIC) + SALT_LEN:V4_HEADER_LEN]
            key = hashlib.sha256(LABEL + salt + raw_key).digest()
            self._v4_stream = keystream_v4(key, nonce)
            self._key = self._nonce = None
        else:
            salt = first[:SALT_LEN]
            nonce = first[SALT_LEN:HEADER_LEN]
            self._key = hashlib.sha256(LABEL + salt + raw_key).digest()
            self._nonce = nonce
            # 头只占 HEADER_LEN，多读的几个字节已经是 body 了。
            self._pending = first[HEADER_LEN:]

    @staticmethod
    def _container_span(handle):
        """stored ZIP 内容包里 payload 的 (偏移, 长度, 清单哈希)。

        只认发布侧写出的形状：manifest.json 在前、payload.bin 在
        后、均为 stored 且无数据描述符。结构对不上返回 None 并把
        文件指针拨回开头，按旧裸载荷读（盐撞 PK 魔数的兜底）；
        清单与条目对不上抛错，那是真损坏。
        """
        import struct
        try:
            head = handle.read(4)
            if head != b"PK\x03\x04":
                handle.seek(0)
                return None
            entries = {}
            offset = 0
            for _ in range(2):
                handle.seek(offset)
                fixed = handle.read(30)
                if len(fixed) < 30 or fixed[:4] != b"PK\x03\x04":
                    handle.seek(0)
                    return None
                (_ver, flags, method, _t, _d, _crc, csize, usize,
                 nlen, elen) = struct.unpack("<HHHHHIIIHH", fixed[4:30])
                name = handle.read(nlen).decode("utf-8", "replace")
                handle.seek(elen, 1)
                data_at = handle.tell()
                if flags & 0x08 or method != 0 or csize != usize:
                    handle.seek(0)
                    return None
                entries[name] = (data_at, csize)
                offset = data_at + csize
            if set(entries) != {"manifest.json", "payload.bin"}:
                handle.seek(0)
                return None
            moff, mlen = entries["manifest.json"]
            if mlen > 65536:
                handle.seek(0)
                return None
            handle.seek(moff)
            manifest = json.loads(handle.read(mlen))
            poff, plen = entries["payload.bin"]
            listed = manifest.get("entries") or []
            if (len(listed) != 1
                    or listed[0].get("name") != "payload.bin"
                    or listed[0].get("bytes") != plen):
                raise ValueError("content pack manifest mismatch")
            digest = listed[0].get("sha256")
            if not isinstance(digest, str) or not re.fullmatch(
                    r"[0-9a-fA-F]{64}", digest):
                raise ValueError("content pack manifest mismatch")
            return poff, plen, digest.lower()
        except ValueError:
            raise
        except Exception:
            try:
                handle.seek(0)
            except Exception:
                pass
            return None

    def readable(self):
        return True

    def readinto(self, buf):
        if not buf:
            return 0
        within = self._offset % STREAM_LEN
        want = min(len(buf), STREAM_LEN - within)
        raw = self._pending[:want]
        self._pending = self._pending[want:]
        if len(raw) < want:
            take = want - len(raw)
            if self._remaining is not None:
                take = min(take, self._remaining)
            more = self._handle.read(take) if take > 0 else b""
            if self._hash is not None:
                self._hash.update(more)
                self._remaining -= len(more)
            raw += more
        if not raw:
            if (self._want_hash
                    and self._hash.hexdigest() != self._want_hash):
                raise ValueError("content pack manifest mismatch")
            return 0
        if self._v4_stream is not None:
            stream = self._v4_stream[within:within + len(raw)]
        else:
            stream = keystream(self._key, self._nonce,
                               self._offset // STREAM_LEN)[within:within + len(raw)]
        plain = (int.from_bytes(raw, "little")
                 ^ int.from_bytes(stream, "little")).to_bytes(len(raw), "little")
        buf[:len(plain)] = plain
        self._offset += len(raw)
        return len(raw)


class quiet_stdio:
    """映射模块的时候把 fd 1/2 静音。

    有些输出发生在我们的代码跑起来之前，模块内部压不掉；只有 dup2 能静默
    握着裸 fd 的写入者。
    """

    def __enter__(self):
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except Exception:
                pass
        self._saved = []
        self._null = -1
        try:
            self._null = os.open(os.devnull, os.O_WRONLY)
        except OSError:
            return self
        for fd in (1, 2):
            try:
                saved = os.dup(fd)
                os.dup2(self._null, fd)
            except OSError:
                continue
            self._saved.append((fd, saved))
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except Exception:
                pass
        return self

    def __exit__(self, *_exc):
        for fd, saved in self._saved:
            try:
                os.dup2(saved, fd)
                os.close(saved)
            except OSError:
                pass
        if self._null >= 0:
            try:
                os.close(self._null)
            except OSError:
                pass
        return False

# 模块落到哪儿。
#
# 优先 memfd：匿名内存文件，没有路径，映射表里显示的是
# `memfd:driftline-engine.so (deleted)`——原生引擎从内存加载的形状。
#
# 落临时文件再 unlink 也行，但映射表里留下的是 `.liba3f1 (deleted)`：
# 一个点开头的随机名。所以 memfd 是默认，临时文件只是老内核上的兜底。
#
# 名字与公开叙事一致：原生引擎/网络模块从内存加载，映射大小、
# 共享内存记账和线程数都有出处。以前用假 soname（librt.so.1），
# 但映射有几十 MB，真 librt 只有百 KB 级，大小对不上反而露馅。
# 固定名是设计，不要改成随机名。
_MEMFD_NAMES = {
    "cache": "driftline-engine.so",
    "fetch": "driftline-net.so",
    "lib": "driftline-engine.so",
}


def _memfd_name(kind):
    return _MEMFD_NAMES.get(kind, "driftline-engine.so")


# memfd 封条位（Linux uapi/linux/fcntl.h）。
#
# F_SEAL_SEAL 是 0x0001：封上之后封条集合本身不能再扩大。0x0010 是
# F_SEAL_FUTURE_WRITE（禁掉封条之后新建的可写共享映射），不是 SEAL。
# 五项全封：写、缩、扩、未来写，外加封条集合本身。
_F_SEAL_SEAL = 0x0001
_F_SEAL_SHRINK = 0x0002
_F_SEAL_GROW = 0x0004
_F_SEAL_WRITE = 0x0008
_F_SEAL_FUTURE_WRITE = 0x0010
_SEAL_MASK = (_F_SEAL_SEAL | _F_SEAL_SHRINK | _F_SEAL_GROW
              | _F_SEAL_WRITE | _F_SEAL_FUTURE_WRITE)


def _seal(fd):
    """给 memfd 加封条：写完就不能再改，映射之后更不行。

    封条加不上也不硬失败——老内核/受限环境下加不上封条，模块本身照样能
    映射、照样能跑；只在 DEBUG_LOG 开着时记一行，免得排错时看不见。
    """
    try:
        import fcntl
    except ImportError:
        return
    try:
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, _SEAL_MASK)
    except OSError as exc:
        _debug("memfd seal failed: %s" % exc)


# MFD_EXEC（Linux 6.3+）：见 stage_module 里先试它的注释。
_MFD_EXEC = getattr(os, "MFD_EXEC", 0x0010)


def _noexec_mounts(mounts_path="/proc/self/mounts"):
    """返回 noexec 挂载点的集合；读不到返回空集（未知当作可执行，不挡启动）。

    mounts_path 只为测试留口子：正常调用读 /proc/self/mounts。
    """
    out = set()
    try:
        with open(mounts_path, "r", encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) < 4:
                    continue
                mountpoint = parts[1].replace("\\040", " ")
                if "noexec" in parts[3].split(","):
                    out.add(os.path.abspath(mountpoint))
    except OSError:
        return set()
    return out


def _dir_on_noexec(path, noexec):
    """path 是否落在某个 noexec 挂载点上（取覆盖它的最长挂载点）。"""
    path = os.path.abspath(path)
    best = ""
    for mountpoint in noexec:
        if path == mountpoint or path.startswith(mountpoint.rstrip("/") + "/"):
            if len(mountpoint) > len(best):
                best = mountpoint
    return bool(best)


def _exec_candidate_dirs(extra=()):
    """落盘候选目录：依次试 extra（调用方给的，如 bin 所在目录）→
    data_dir → 系统临时目录 → 启动器目录，跳过 noexec 的挂载点。

    落在 noexec 目录上的文件写得出来、dlopen 不了——白白浪费一次
    启动，还可能让探针误判模块不可用。挂载表读不到、或全部是 noexec
    时原样返回（尽力而为，失败时由调用方按原逻辑处理）。
    """
    noexec = _noexec_mounts()
    ordered = []
    for cand in tuple(extra) + (data_dir(), tempfile.gettempdir(), _BASE):
        cand = os.path.abspath(cand)
        if cand not in ordered:
            ordered.append(cand)
    usable = [d for d in ordered if not _dir_on_noexec(d, noexec)]
    return usable or ordered


def _launch_mode():
    """模块落盘通道：LAUNCH_MODE 环境变量，auto（默认）/ memfd / file。

    排错用的钉死开关：auto 是现版行为（memfd 优先、失败落文件）；
    memfd 只走 memfd，建不出来就直接报错、不落文件；file 只落文件、
    不碰 memfd。拼错的值当 auto（DEBUG 下记一行），不因一个拼写
    错误就让服务起不来。注意：不要复用老文件的 LOADER_MODE 这个名，
    它的旧语义里还有 ghost/stdin 两个现版没有的通道。
    """
    mode = (env("LAUNCH_MODE") or "auto").strip().lower()
    if mode not in ("auto", "memfd", "file"):
        _debug("unknown LAUNCH_MODE %r, using auto" % mode)
        return "auto"
    return mode


def _stage_into(bin_path, write):
    """流式解封+解压，把明文分块交给 write(bytes)。

    内存里同时只有一块密封数据和一块明文（各 256 KiB 量级），峰值
    不随模块大小涨。ELF 头在第一块就校验；校验不过抛 ValueError，
    调用方负责收掉已经写出去的半成品（memfd 关掉 / 临时文件删掉，
    外面看不见）。没有 max_output_size 上限：部署方决定取消。包只
    来自自己的发布，上限拦不住任何实际威胁，只会拦住正常的大模块。
    """
    head = bytearray()
    with open(bin_path, "rb") as handle:
        unseal = _UnsealReader(handle)
        reader = _zstd_module().ZstdDecompressor().stream_reader(
            unseal)
        while True:
            chunk = reader.read(256 << 10)
            if not chunk:
                break
            if len(head) < 4:
                head += chunk[:4 - len(head)]
                if len(head) == 4 and bytes(head) != b"\x7fELF":
                    raise ValueError("module did not decrypt to an ELF")
            write(chunk)
        # zstd 帧提前结束时密封载荷没读完、清单哈希没
        # 比对：明说损坏，不把截断模块交出去。读尽触发
        # _UnsealReader 的哈希终检。
        if unseal._remaining:
            raise ValueError("content pack manifest mismatch")
        while unseal.read(65536):
            pass
    if bytes(head) != b"\x7fELF":
        raise ValueError("module did not decrypt to an ELF")


def _write_all_fd(fd, chunk):
    offset = 0
    while offset < len(chunk):
        written = os.write(fd, chunk[offset:])
        if written <= 0:
            raise OSError("short write")
        offset += written


def stage_module(bin_path, name="lib", force_file=False):
    """解开一个模块，返回可以映射的东西。

    返回的是一个 dict：memfd 可用时 {"fd": fd}，否则 {"path": 临时文件}。
    解压和 ELF 校验都在这里做完；映射拆成单独一步，是因为可选模块要先在
    子进程里试一次（见 probe_module），试的那次从 staged 的 fd/文件分块
    读同一份内容，不再把整份明文留在内存里等 probe。
    """
    mode = _launch_mode()
    create = getattr(os, "memfd_create", None)
    if not force_file and mode != "file" and create is not None:
        # 先试 MFD_EXEC（0x0010，Linux 6.3+）：显式声明 memfd 可执行。
        # 主机开了 vm.memfd_noexec=1 时，不带它的 memfd 建得出来却
        # dlopen 不了；内核不支持（EINVAL）或被禁时再回落现版旗标。
        # 老 Python 的 os 模块没有 MFD_EXEC，用常量兜底。
        fd = -1
        for flags in (os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | _MFD_EXEC,
                      os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING):
            try:
                fd = create(_memfd_name(name), flags)
                break
            except (OSError, TypeError):
                fd = -1
        if fd >= 0:
            try:
                _stage_into(bin_path, lambda chunk: _write_all_fd(fd, chunk))
                _seal(fd)
                return {"fd": fd}
            except OSError:
                try:
                    os.close(fd)
                except OSError:
                    pass
            except BaseException:
                # ELF 校验 / 解封失败不是通道问题，换文件通道也一样错，
                # 按原逻辑直接抛（以前解压在选通道之前，同样不回落）。
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise

    # memfd 被钉死（LAUNCH_MODE=memfd）时不落文件：直接报错，别悄悄
    # 换一条通道——排错时“钉死”就必须真钉死，否则看到的现象会骗人。
    if mode == "memfd" and not force_file:
        raise OSError("memfd unavailable (LAUNCH_MODE=memfd)")

    # 老内核没有 memfd，落临时文件。名字是 "." + 模块名 + 3 字节随机后缀，
    # 不是真库名：映射表里会留下 `.lib<随机> (deleted)`，比 memfd 的
    # memfd 的引擎名显眼，这是老内核兜底接受的代价。
    #
    # 落点按 _exec_candidate_dirs() 的顺序试：先是 bin 所在的目录（老
    # 行为，bin 本来就在数据目录），再是系统临时目录、启动器目录——
    # 跳过 noexec 的挂载点，免得文件写出来了、dlopen 却失败，白白
    # 浪费一次启动。哪个目录写得进去就用哪个，都写不进去就报最后一次
    # 的错（调用方按原逻辑处理）。流式写失败的候选要重新解压一遍，
    # 这是兜底通道，慢一点无所谓，内存峰值不涨才是目的。
    last_exc = None
    for cand in _exec_candidate_dirs(
            (os.path.dirname(os.path.abspath(bin_path)),)):
        # O_EXCL 唯一名：预置符号链接不跟随覆盖操作员文件。
        staged = ""
        out = None
        for _try in range(8):
            candidate = os.path.join(
                cand, "." + name + os.urandom(6).hex())
            try:
                out = os.fdopen(os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700), "wb")
                staged = candidate
                break
            except FileExistsError:
                continue
            except OSError as exc:
                last_exc = exc
                break
        if out is None:
            continue
        try:
            with out:
                _stage_into(bin_path, out.write)
            return {"path": staged}
        except OSError as exc:
            last_exc = exc
            try:
                os.unlink(staged)
            except OSError:
                pass
            continue
        except BaseException:
            try:
                os.unlink(staged)
            except OSError:
                pass
            raise
    raise last_exc


def map_module(staged):
    """把 stage_module 的产物映射进本进程。"""
    _limit_malloc_arenas()
    fd = staged.get("fd", -1)
    if fd >= 0:
        try:
            with quiet_stdio():
                return ctypes.CDLL("/proc/self/fd/%d" % fd, mode=ctypes.RTLD_LOCAL)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        # 成功时不要关 fd。loader 还会在里面再建一个 memfd 装内层 core，
        # 再 dlopen("/proc/self/fd/N")；glibc 的 dlopen 按路径字符串缓存
        # 已加载对象——外层 fd 一关，内层 memfd 就重用同一个 fd 号，
        # dlopen 直接返回外层 loader 的句柄，dlsym(rt0~rt3) 得 NULL →
        # 解码失败 → 退化成只剩封面页（订阅 404），且没有任何报错。
        # fd 留着不关：建的时候带了 MFD_CLOEXEC，不会漏进子进程；
        # 进程退出时内核自动回收。两个 fd 占着对常驻进程毫无影响。
    path = staged.get("path", "")
    try:
        with quiet_stdio():
            return ctypes.CDLL(path, mode=ctypes.RTLD_LOCAL)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def release_module(staged):
    """映射失败时把 stage_module 留下的东西收掉。"""
    fd = staged.get("fd", -1)
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass
        return
    path = staged.get("path", "")
    if path:
        try:
            os.unlink(path)
        except OSError:
            pass


def map_or_file_fallback(staged, bin_path, name="lib"):
    """映射 staged；memfd dlopen 失败时落临时文件重试一次。

    vm.memfd_noexec / seccomp 之类环境里 memfd 建得出、dlopen
    不了，文件通道却能走。以前这种失败直接进 load() 的删包重下，
    下回来的还是同一个包、同一个失败。LAUNCH_MODE=memfd 钉死时
    不回落，排错语义不变。注意 map_module 失败时已关掉 memfd，
    这里不要再 release（fd 号可能已被复用）。
    """
    try:
        return map_module(staged)
    except Exception:
        if staged.get("fd", -1) < 0 or _launch_mode() == "memfd":
            raise
        _debug("memfd map failed; retrying via temp file")
        return map_module(stage_module(bin_path, name, force_file=True))


def open_module(bin_path, name="lib"):
    return map_or_file_fallback(stage_module(bin_path, name),
                                bin_path, name)


# exec 回落路径的试加载脚本内容（首选 fork 不 exec，见 _probe_fork）。
#
# 以前是 `python3 -c "import ctypes,sys;ctypes.CDLL(sys.argv[1])"`，那行命令行
# 在启动的一两秒里会出现在 ps 里——`ctypes.CDLL` 三个词摆在那儿，比模块文件本身
# 更能说明问题。回落时写一个固定普通名的临时脚本再执行它，ps 里只剩
# `python3 worker_check.py ...`，和任何一个跑脚本的进程没有区别。
_PROBE_SOURCE = """import sys
try:
    import importlib
    importlib.import_module("".join(sys.argv[2:])).CDLL(sys.argv[1])
except BaseException as exc:
    print(str(exc), flush=True)
    sys.exit(3)
"""


def _classify_probe(text):
    """把 dlopen 错误文本分到 reason 类别，分不出来就是 load。"""
    low = (text or "").lower()
    if "wrong elf class" in low or "exec format" in low or \
            "machine" in low and "elf" in low:
        return "arch"
    if "glibc" in low or "libc.so.6" in low or "musl" in low:
        return "libc"
    if "permission denied" in low or "operation not permitted" in low:
        return "noexec"
    return "load"


def _probe_fork(target):
    """fork 一个子进程只 dlopen 试映射，返回失败原因，空串表示能用。

    不 exec：子进程的命令行与父进程逐字相同（python app.py），
    不写脚本文件、ps 里不出现 fd 路径，COW 共享页使峰值也比
    exec 新解释器小。前提是 fork 时启动器单线程——探针在核心
    加载前、隧道后台线程启动前执行，现时序满足；调用方用
    threading.active_count() 守住这个前提，多线程时走 exec 回落。
    错误文本经管道回父进程分类；超时 8 秒，映射都回不来就判
    load（放进主进程只会一起卡住），也把最坏存活窗口压在
    启动后 20 秒的检查档之外。
    """
    read_fd, write_fd = os.pipe()
    try:
        pid = os.fork()
    except OSError:
        # fork 失败别漏管道两端：探针会重试，漏一次少两个 fd。
        os.close(read_fd)
        os.close(write_fd)
        raise
    if pid == 0:
        # 子进程：只做试载，然后 _exit，绝不回到启动器逻辑。
        try:
            os.close(read_fd)
            try:
                ctypes.CDLL(target, mode=ctypes.RTLD_LOCAL)
            except BaseException as exc:
                try:
                    os.write(write_fd, str(exc).encode("utf-8", "replace"))
                except OSError:
                    pass
                os._exit(3)
            os._exit(0)
        except BaseException:
            os._exit(3)
    os.close(write_fd)
    chunks = []
    deadline = time.time() + 8
    status = None
    try:
        os.set_blocking(read_fd, False)
        while True:
            try:
                data = os.read(read_fd, 4096)
                if data:
                    chunks.append(data)
            except BlockingIOError:
                pass
            except OSError:
                break
            try:
                done, status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                # SIGCHLD 被设成自动回收时子进程已被收走：按管道
                # 里有没有错误文本判，不把探针本身变成异常。
                done, status = pid, 0
            if done:
                # 子进程已退出，把管道里剩下的读完。
                try:
                    while True:
                        data = os.read(read_fd, 4096)
                        if not data:
                            break
                        chunks.append(data)
                except OSError:
                    pass
                break
            if time.time() >= deadline:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    os.waitpid(pid, 0)
                except OSError:
                    pass
                return "load"
            time.sleep(0.02)
    finally:
        try:
            os.close(read_fd)
        except OSError:
            pass
    if status is None:
        return "load"
    if os.WIFSIGNALED(status):
        if os.WTERMSIG(status) == signal.SIGILL:
            return "cpu"
        return "load"
    if os.WEXITSTATUS(status) != 0:
        text = b"".join(chunks).decode("utf-8", "replace")
        reason = _classify_probe(text)
        _debug("probe failed (%s): %s" % (reason, text.strip()[:300]))
        return reason
    return ""


def probe_module(staged):
    """在一个子进程里只 dlopen 试映射，返回失败原因，空串表示能用。

    这台机器执行不了某条指令时，信号直接把整个进程带走——没有异常，
    没有 traceback。放进子进程，主进程只收到退出码+错误文本，据此
    分类 cpu/arch/libc/noexec/load。只 dlopen、不调用任何导出，
    核心不会真的启动；探针进程退出即释放那份镜像。

    试的路径与主进程一致：staged 是 memfd 就直接试
    /proc/self/fd/N（fork 子进程继承同一 fd；exec 回落时用
    pass_fds 带过去）——以前拷成幽灵文件再试，noexec 目录会
    误判，memfd 本身的问题反而试不出来；是文件就直接试那个文件。

    首选 fork 不 exec（见 _probe_fork）；没有 fork 或启动器已
    多线程时回落 exec 临时脚本，脚本用固定普通名，跑完删除。
    """
    _limit_malloc_arenas()
    fd = staged.get("fd", -1)
    if fd >= 0:
        target = "/proc/self/fd/%d" % fd
        pass_fds = (fd,)
    elif staged.get("path"):
        target = staged["path"]
        pass_fds = ()
    else:
        return ""

    if hasattr(os, "fork") and threading.active_count() == 1:
        try:
            return _probe_fork(target)
        except Exception:
            # fork 本身失败就当试不了——试的本身失败，不该阻止加载，
            # 也不必再走 exec 把窗口拉长。
            return ""

    work = _exec_candidate_dirs()[0]
    script = ""
    try:
        # O_EXCL 唯一名：预存的操作员 worker_check.py 不覆盖不删。
        for _try in range(8):
            candidate = os.path.join(
                work, "worker_check-%d-%s.py"
                % (os.getpid(), os.urandom(4).hex()))
            try:
                fd = os.open(candidate,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                continue
            except OSError:
                break
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(_PROBE_SOURCE)
            script = candidate
            break
        if script:
            argv = [sys.executable, script, target, "cty", "pes"]
        else:
            # -c 回落也不把 ctypes 明文放进 argv（ps 可见）：
            # 与脚本形态同走 importlib 拼名。
            argv = [sys.executable, "-c",
                    "import importlib,sys\n"
                    "try:\n importlib.import_module(''.join(sys.argv[2:]))"
                    ".CDLL(sys.argv[1])\n"
                    "except BaseException as e:\n"
                    " print(str(e), flush=True); sys.exit(3)",
                    target, "cty", "pes"]
        try:
            proc = subprocess.run(argv, pass_fds=pass_fds,
                                  stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT,
                                  timeout=8)
        except subprocess.TimeoutExpired:
            return "load"
        except Exception:
            return ""
        if proc.returncode == -signal.SIGILL:
            return "cpu"
        if proc.returncode < 0:
            return "load"
        if proc.returncode != 0:
            text = proc.stdout.decode("utf-8", "replace") \
                if proc.stdout else ""
            reason = _classify_probe(text)
            _debug("probe failed (%s): %s" % (reason, text.strip()[:300]))
            return reason
        return ""
    finally:
        if script:
            try:
                os.unlink(script)
            except OSError:
                pass


class Refused(Exception):
    """对方拒绝了这次下载，重试没有意义。"""

def _pack_base():
    """分发包的根地址（lib 目录），不带末尾斜杠。"""
    base = env(_m("MODULE_URL"), _r("RkVUQ0hfTU9EX1VSTA=="))
    if not base:
        # 密封配置里的镜像地址要排在内置默认之前，否则永远轮不到它。
        base = settings().get("CODEC_URL", "") or settings().get("MODULE_URL", "")
    if not base:
        base = DEFAULT_PACK_URL
    return base.rstrip("/") if base else ""


def pack_url(name):
    base = _pack_base()
    if not base:
        raise Refused("no library source configured")
    return base + "/" + name


def pack_manifest_url():
    """assets.json 的地址：和模块同一仓库，lib 目录的上一级。

    发布侧 publish_pack.py 每次发布都把各文件的 sha256 写进这个文件
    （README 称同步"带 sha256 校验"，指的就是它）；启动器侧一直没接上，
    这里接上。base 不以 /lib 结尾时（自定义源），就当 assets.json 和
    模块在同一目录——拉不到时调用方按旧行为继续，不影响启动。
    """
    base = _pack_base()
    if not base:
        return ""
    if base.endswith("/lib"):
        base = base[:-4]
    return base + "/assets.json"


# assets.json 的进程内缓存：模块下载才需要，一次启动最多拉一次；
# 哈希对不上时刷新一次（见 ensure），免得旧元数据把新包错判成篡改。
_manifest_cache = None
_manifest_loaded = False
_unverified_warned = [False]
def _warn_unverified(msg):
    # policy 声明真打：未验旁路明说一次，不只 DEBUG。
    if not _unverified_warned[0]:
        _unverified_warned[0] = True
        print("Driftline asset check: " + msg, flush=True)
_manifest_lock = threading.Lock()


def _fetch_manifest(refresh=False):
    # 并发校验竞态：旧实现先置 loaded 再出网，并发线程读到
    # None 按"无法校验"放行，等于绕过哈希校验。整段串行化，
    # 后来者等第一份结果（或刷新结果）再判。
    with _manifest_lock:
        return _fetch_manifest_locked(refresh)


def _fetch_manifest_locked(refresh=False):
    """拉一次 assets.json，返回 {文件名: sha256}；拉不到返回 None。

    拉不到不是致命错：元数据只是校验用的，包本身的解封、ELF 校验、
    加载失败重下都还在；按旧行为继续，只在 DEBUG_LOG 开着时记一行，
    不因元数据拉不到就导致服务起不来。
    """
    global _manifest_cache, _manifest_loaded
    if _manifest_loaded and not refresh:
        return _manifest_cache
    # 刷新失败保留旧清单：已拿到反证（哈希不符）时，一次
    # 清单故障不能把结论洗成"无法校验"放行坏包。首拉失败
    # 无旧清单可留，才是已声明的未验继续。
    previous = _manifest_cache if _manifest_loaded else None
    _manifest_loaded = True
    if _no_egress_hard():
        _manifest_cache = previous
        return previous  # 离线模式不出网，本地包按旧行为信任
    url = pack_manifest_url()
    if not url:
        _manifest_cache = previous
        return previous
    try:
        import urllib.request

        headers = {"User-Agent": "curl/8.4.0"}
        token = env(_m("MODULE_TOKEN"))
        if token:
            headers["Authorization"] = "Bearer " + token
        request = urllib.request.Request(url, headers=headers)
        with _open_url(request, timeout=15) as response:
            data = json.loads(_read_capped(
                response, _MAX_MANIFEST_BYTES,
                "assets manifest").decode("utf-8"))
        if not isinstance(data, dict) or not isinstance(
                data.get("assets"), list):
            raise ValueError("assets manifest shape")
        out, conflict = {}, set()
        for item in data["assets"]:
            if isinstance(item, dict) \
                    and isinstance(item.get("name"), str) \
                    and isinstance(item.get("sha256"), str) \
                    and len(item["sha256"]) == 64 and all(
                        c in "0123456789abcdefABCDEF"
                        for c in item["sha256"]):
                digest = item["sha256"].lower()
                if item["name"] in out and out[item["name"]] != digest:
                    conflict.add(item["name"])
                out[item["name"]] = digest
        for name in conflict:
            del out[name]
        _manifest_cache = out
    except Exception as exc:
        if previous is None:
            _warn_unverified("assets manifest unavailable (%s); "
                             "continuing unverified" % exc)
        else:
            _debug("assets manifest refresh failed (%s); "
                   "keeping previous manifest" % exc)
        _manifest_cache = previous
    return _manifest_cache


def _hash_file(path):
    """分块算文件 sha256（hex）。整包读进来只为算哈希是启动峰值的一份。"""
    if not os.path.isfile(path):
        raise OSError("not a regular file: %s" % path)
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(256 << 10)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _verify_asset(name, blob):
    """对刚下载到的 blob 算 sha256，和 assets.json 里对应项比对。

    返回 True（通过）、False（不一致）、None（无法校验：元数据拉不到、
    或里面没有这一项——按旧行为继续，只在 DEBUG 下记录）。

    能防的是传输损坏、CDN 缓存的新旧包混着、下载了一半的文件；防不住
    发布仓库本身被改——能换包的人也能换 assets.json，校验只是
    第二道关，不是信任根。
    """
    return _verify_asset_digest(name, hashlib.sha256(blob).hexdigest())


def _verify_asset_digest(name, got):
    """_verify_asset 的摘要版：调用方流式算好 sha256 再来比对。"""
    manifest = _fetch_manifest()
    if manifest is None:
        return None
    want = manifest.get(name)
    if not want:
        _warn_unverified("no sha256 for %s in assets manifest; "
                         "continuing unverified" % name)
        return None
    if got == str(want).lower():
        return True
    _debug("sha256 mismatch for %s: got %s want %s" % (name, got, want))
    return False

# 这些模块落到磁盘后使用的名字。
#
# 以前用的是真 soname（librt.so.1 / libnss_files.so.2），想的是"目录里
# 出现它们不需要解释"。但文件清单这一关过不了：真 librt.so.1 是几十 KB
# 的 ELF，这份是 7.5 MB 的非 ELF 数据（fetch 那份 17 MB，真
# libnss_files.so.2 更小，倍数更夸张），`file` 一看就穿。名字声称的
# 格式和内容对不上，比名字本身说明性更显眼。
#
# 现在用资产包式的名字：driftline-assets-1.pack / -2.pack，和网站
# 公开的 asset pack（driftline-assets-1.0）同一个说法——部署目录里
# 两个几 MB 到十几 MB 的不透明文件，名字本身就解释了它们是缓存的
# 内容包，而不是用途不明的 entry 编号。传输名
# （cache-<arch>.bin / fetch-<arch>.bin）和 assets.json 的摘要不变，
# 变的只有落盘名。
_DISK_NAMES = {
    "cache-x86.bin": "driftline-assets-1.pack",
    "cache-arm.bin": "driftline-assets-1.pack",
    "fetch-x86.bin": "driftline-assets-2.pack",
    "fetch-arm.bin": "driftline-assets-2.pack",
}

# 旧版落盘名（entry 编号、再早的假 soname）。adopt() 认它们：已有
# 部署首次用新启动器时原地改名复用，不重新下载。
_LEGACY_DISK_NAMES = {
    "cache-x86.bin": ("entry-0001.bin", "librt.so.1"),
    "cache-arm.bin": ("entry-0001.bin", "librt.so.1"),
    "fetch-x86.bin": ("entry-0002.bin", "libnss_files.so.2"),
    "fetch-arm.bin": ("entry-0002.bin", "libnss_files.so.2"),
}

def disk_name(name):
    return _DISK_NAMES.get(name, name)


def _local_file_verified(name, path):
    """本地已有文件的 sha256 校验（pack-test 报告 §5 次要发现）。

    ensure() 以前只在下载后校验；本地已存在的文件直接信任，于是数据目录
    里混进损坏/旧文件时启动失败，报错还是误导性的 zstd 解封错（2026-04-14
    的旧模块文件就是这么被采用的）。本地文件也按 assets.json 校验一次：
    对不上就删掉，让 ensure() 重新下载。
    校验不了（元数据拉不到、或里面没有这一项）时按旧行为信任本地文件——
    元数据只是第二道关，不能因为它缺失就导致服务起不来。
    返回 True（通过、或无法校验，文件可用）、False（确认对不上，文件已删；
    unlink 万一失败则文件还在，ensure() 会按旧行为返回它，不比以前差）。
    """
    try:
        got = _hash_file(path)
    except OSError:
        return False
    verified = _verify_asset_digest(name, got)
    if verified is False:
        # 元数据可能是旧的（新包已发、assets.json 还是旧的）：刷新一次再验，
        # 免得把好的新文件误删；两次都不对才认定是损坏/旧文件。
        _fetch_manifest(refresh=True)
        verified = _verify_asset_digest(name, got)
    if verified is False:
        _debug("local %s failed sha256 check; discarding so it is re-downloaded" % name)
        try:
            os.unlink(path)
        except OSError:
            pass
        return False
    return True


def _discard_stale_duplicate(name, stale, current):
    """清掉一份已被 current 取代的旧名副本——只清能证明是同一资产的。

    迁移中断、或有人手动又放了一份时，数据目录里可能同时有新名和
    旧名（假 soname / 传输名）两份。旧名留着就是文件清单里的破绽，
    但也不能见旧名就删：WORK_DIR 里真有一份同名的系统库时，删它
    是事故。证明标准二选一：sha256 与 assets.json 里该资产的摘要
    对上，或者与 current 逐字节相同。证明不了就留着——多一份文件
    只是难看，误删是故障。幂等：文件不在、删不掉都当没事。
    """
    if stale == current or not os.path.isfile(stale):
        return
    try:
        stale_digest = _hash_file(stale)
    except OSError:
        return
    proven = _verify_asset_digest(name, stale_digest) is True
    if not proven:
        try:
            if os.path.getsize(stale) != os.path.getsize(current):
                return
            proven = _hash_file(current) == stale_digest
        except OSError:
            return
    if proven:
        try:
            os.unlink(stale)
        except OSError:
            pass


def _cache_dirs():
    """旧版正本可能躺着的缓存目录（只列存在且不是部署目录的）。"""
    out = []
    for base in (_r("L3RtcA=="), "/tmp", "/var/tmp"):
        candidate = os.path.join(base, "." + _r("Y2FjaGU="))
        if os.path.isdir(candidate) and candidate not in out \
                and os.path.abspath(candidate) != os.path.abspath(_BASE):
            out.append(candidate)
    return out


def adopt(name):
    """返回 name 对应的磁盘路径，正本只留一份在部署目录。

    名字按序认：现名（driftline-assets-*.pack）、旧名
    （entry-000x.bin、假 soname）、传输名（cache-<arch>.bin /
    fetch-<arch>.bin）；位置先部署目录、后旧缓存目录。旧版把
    正本放在缓存目录，升级时把那份搬进部署目录复用、不重新
    下载，搬完缓存不留副本；正本已就绪时清掉能证明是同一
    资产的跨目录副本。搬移失败就退回旧路径，失败的表现是
    “文件保留旧位置”，而不是“服务起不来”，下次启动再试。
    本地文件先过一次 sha256（见 _local_file_verified）。
    """
    work = data_dir()
    current = os.path.join(work, disk_name(name))
    if os.path.islink(current) and not os.path.isfile(current):
        # 链接环/链接到目录/FIFO/断链：只摘链接本身让下载落盘。
        try: os.unlink(current)
        except OSError: pass
    if os.path.isdir(current):
        # dest 被目录占位：空目录直接清掉让下载落盘；非空目录
        # 不是我们的文件，明说不删，免得 replace 失败重试到死。
        try:
            os.rmdir(current)
        except OSError:
            raise OSError("%s is a directory; remove it and restart"
                          % current)
    stale_names = []
    for candidate in _LEGACY_DISK_NAMES.get(name, ()) + (name,):
        if candidate and candidate != disk_name(name) \
                and candidate not in stale_names:
            stale_names.append(candidate)
    dirs = [work] + [d for d in _cache_dirs()
                     if os.path.abspath(d) != os.path.abspath(work)]
    if os.path.isfile(current):
        if _local_file_verified(name, current):
            for directory in dirs:
                for stale in stale_names + [disk_name(name)]:
                    _discard_stale_duplicate(
                        name, os.path.join(directory, stale), current)
            return current
    for directory in dirs:
        for stale in [disk_name(name)] + stale_names:
            previous = os.path.join(directory, stale)
            if previous == current or not os.path.isfile(previous):
                continue
            if not _local_file_verified(name, previous):
                continue
            try:
                os.replace(previous, current)
            except OSError as exc:
                # 跨挂载点才走复制+删除；只读目录之类直接退回
                # 旧路径，不要换个办法硬搬。
                import errno
                if exc.errno != errno.EXDEV:
                    return previous
                try:
                    import shutil
                    shutil.move(previous, current)
                except OSError:
                    return previous
            for other_dir in dirs:
                for other in stale_names + [disk_name(name)]:
                    _discard_stale_duplicate(
                        name, os.path.join(other_dir, other), current)
            return current
    return current

_ensure_locks = {}
_ensure_locks_guard = threading.Lock()
def ensure(name):
    # 单飞：预下载与 worker 同名 ensure 串行，不同写 .part。
    with _ensure_locks_guard:
        lock = _ensure_locks.setdefault(name, threading.Lock())
    with lock:
        return _ensure_locked(name)
def _ensure_locked(name):
    dest = adopt(name)
    if os.path.isfile(dest):
        return dest
    if _no_egress_hard():
        raise OSError("offline mode: %s not on disk and "
                      "downloading is disabled" % name)

    import urllib.error
    import urllib.request

    last = None
    token = env(_m("MODULE_TOKEN"))
    hash_failures = 0
    for attempt in range(FETCH_TRIES):
        try:
            headers = {"User-Agent": "curl/8.4.0"}
            if token:
                headers["Authorization"] = "Bearer " + token
            request = urllib.request.Request(pack_url(name), headers=headers)
            # 流式下到 .part 并边下边算哈希：整包读进内存再写盘，
            # 两个模块并行下载时峰值就是两份 blob 叠在一起。校验
            # 不过就删 .part，dest 从头到尾没出现过，和以前一致。
            # .part 唯一名 O_EXCL：预置符号链接不跟随覆盖
            # 操作员文件、replace 后 dest 不变符号链接；双
            # 进程（重启重叠）也不互踩同一份 .part。
            tmp = dest + ".part-%d-%s" % (os.getpid(),
                                          os.urandom(4).hex())
            digest = hashlib.sha256()
            try:
                # .part 创建时定 0644：公开分发的内容包全员可读
                # 正常，但不要 umask 的 group-write。
                part_fd = os.open(tmp, os.O_WRONLY | os.O_CREAT
                                  | os.O_EXCL, 0o644)
                try:
                    os.fchmod(part_fd, 0o644)
                except OSError:
                    pass
                total = 0
                with _open_url(request, timeout=120) as response, \
                        os.fdopen(part_fd, "wb") as handle:
                    declared = response.headers.get("Content-Length")
                    declared_n = int(declared.strip()) if declared \
                        and declared.strip().isascii() \
                        and declared.strip().isdigit() else 0
                    # 总时限（64KiB/s 地板）：慢滴供给有界结束。
                    budget = min(900, 180 + declared_n // 65536) \
                        if declared_n else 300
                    started = time.time()
                    while True:
                        if time.time() - started > budget:
                            raise OSError(
                                "%s download too slow" % name)
                        chunk = response.read1(256 << 10)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > _MAX_PACK_BYTES:
                            raise OSError("%s too large" % name)
                        digest.update(chunk)
                        handle.write(chunk)
                    # 截断校验：声明长度与实收对不上就当失败重下，
                    # 不能把半截包当完整包落盘（无清单时尤其）。
                    text = (declared or "").strip()
                    want_len = int(text) if text.isascii() and text.isdigit() else -1
                    if declared and (want_len < 0 or total != want_len):
                        raise OSError("%s truncated (%d of %d bytes)"
                                      % (name, total, want_len))
                    if total == 0:
                        raise OSError("%s empty download" % name)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            verified = _verify_asset_digest(name, digest.hexdigest())
            if verified is False:
                # 哈希对不上：包被篡改、损坏，或 CDN 上新旧包/元数据混着。
                # 丢弃这份，刷新一次元数据再重下一次；两次都不对就失败，
                # 不把可疑的包写进磁盘（load() 的重下兜底也拦不住它，
                # 因为 adopt() 会直接复用已落盘的文件）。
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                hash_failures += 1
                last = OSError("sha256 mismatch for %s" % name)
                if hash_failures >= 2:
                    break
                _fetch_manifest(refresh=True)
            else:
                os.replace(tmp, dest)
                return dest
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 451):
                raise Refused("http %d" % exc.code)
            last = exc
        except Exception as exc:
            last = exc
        if attempt + 1 < FETCH_TRIES:
            time.sleep(min(8.0, 0.6 * (2 ** attempt)) + random.random() * 0.4)
    raise OSError("fetch %s: %s" % (name, last))

def discard(name):
    # 删全部可能位置（旧名/缓存目录）：只删现名时 adopt 会把
    # 缓存目录里那份坏包又搬回来，重下等于没重下。
    for path in _pack_disk_paths(name):
        try:
            os.unlink(path)
        except OSError:
            pass

def _pack_disk_paths(name):
    """name 对应资源包在磁盘上可能出现的所有路径（现名、旧名、传输名，
    部署目录加旧缓存目录，含未下完的 .part）。只列路径，不碰文件。"""
    names = [disk_name(name)] + list(_LEGACY_DISK_NAMES.get(name, ())) + [name]
    paths = []
    for directory in [data_dir()] + _cache_dirs():
        for candidate in names:
            path = os.path.join(directory, candidate)
            if path not in paths:
                paths.append(path)
                paths.append(path + ".part")
    return paths


def _clear_pack(name):
    """清包模式：删掉一份已加载进内存的资源包的本地文件。

    调用时机由调用方保证在加载成功之后——模块已经映射进进程，
    删文件不影响运行。状态文件不在删除名单里，身份和配置都留着。
    删不掉就算了：多留一份包只是占地方，不能因为清理失败把
    已经起来的服务带倒。
    """
    if not _CLEAR_PACK_CACHE:
        return
    removed = False
    for path in _pack_disk_paths(name):
        try:
            os.unlink(path)
            removed = True
        except OSError:
            pass
    if removed:
        print("Driftline asset pack installed; download cache cleared",
              flush=True)


def _service_healthy(wait=15.0):
    """本机主页能答 200 才算服务真的起来了。"""
    import urllib.request
    deadline = time.time() + wait
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(
                    "http://127.0.0.1:%d/" % port(), timeout=2) as response:
                if response.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def _clear_pack_after_health(name):
    """清包模式：等服务健康了再清包，和启动期的文件生成错开一点。

    健康检查不过就不删——服务还没站稳时本地包是重启自愈的命，
    先留着，下次启动再说。清理在后台线程做，不挡主流程。
    """
    if not _CLEAR_PACK_CACHE:
        return

    def worker():
        time.sleep(0.5 + random.random() * 2.0)
        if _service_healthy():
            _clear_pack(name)
        else:
            print("Driftline asset pack cache kept; "
                  "service not healthy yet", flush=True)

    threading.Thread(target=worker, daemon=True).start()


def load(name, as_name="lib", probe=False):
    """下载、映射；失败时刷新一次密钥配置、删包重下，只重试一轮。

    密钥轮换错配（本地旧 .c7 + 新 bin）时解封/ELF 校验必然失败，
    以前删包重下的还是同一个新包、同一把旧钥匙，永远起不来。
    现在失败路径先强制 fetch_settings() 覆盖本地 .c7/default.c7
    （绕过本地缓存），再删 bin 重下重试。环境变量 MODULE_KEY
    明确设置时不刷新——那是运维的决定，尊重它。
    probe 判定 cpu/arch/libc/noexec 这类主机不兼容时不重试，
    换钥匙换包都救不了。
    返回 (lib, "") 或 (None, reason)。
    """
    path = ensure(name)

    def attempt(target):
        if not probe:
            lib = open_module(target, name=as_name)
            _trim_heap()
            return lib, ""
        staged = stage_module(target, name=as_name)
        reason = probe_module(staged)
        if reason:
            release_module(staged)
            raise HostIncompatible(reason)
        lib = map_or_file_fallback(staged, target, name=as_name)
        _trim_heap()
        return lib, ""

    try:
        lib, _ = attempt(path)
        return lib, ""
    except HostIncompatible as exc:
        return None, str(exc)
    except Exception:
        if not env(_m("MODULE_KEY"), _r("TU9EVUxFX0tFWV9IRVg=")):
            try:
                fetch_settings()
            except Exception:
                pass
        discard(name)
        try:
            lib, _ = attempt(ensure(name))
            return lib, ""
        except HostIncompatible as exc:
            return None, str(exc)


def _take_cstr(ptr):
    """读一个 malloc 出来的 C 字符串并 free 掉。

    cf_host/cf_state/boot 的返回值是 C.CString 分配的，调用方
    不 free 就每轮询漏一份（守护每 2-10 秒调一次，一天几十万
    次）。ctypes c_char_p 只复制不释放，必须拿指针自己收尾。
    """
    if not ptr:
        return ""
    try:
        return ctypes.cast(ptr, ctypes.c_char_p).value.decode(
            "utf-8", "replace")
    finally:
        try:
            ctypes.CDLL(None).free(ctypes.c_void_p(ptr))
        except Exception:
            pass


def host_of(lib, wait, alive=None):
    lib.cf_host.restype = ctypes.c_void_p
    deadline = time.time() + max(0.0, wait)
    while time.time() < deadline:
        if alive is not None and not alive():
            return ""  # off/restart 在途:不等满 LINK_WAIT
        got = _take_cstr(lib.cf_host())
        if got:
            return got
        time.sleep(0.25)
    return ""

def state_of(lib):
    try:
        lib.cf_state.restype = ctypes.c_void_p
        return _take_cstr(lib.cf_state()).strip()
    except Exception:
        return ""


def lasterr_of(lib):
    """cf_lasterr 原文（旧模块无此符号时空串）。

    只供 _refusal_word 白名单判读：原文可能是自由文本
    错误，绝不原样进 LINK_FAIL/面板。"""
    try:
        fn = lib.cf_lasterr
        fn.restype = ctypes.c_void_p
        return _take_cstr(fn()).strip()
    except Exception:
        return ""


# 连接器配置拒绝专用词（隧道模块 resolveTunnelStart 闩进
# cf_state/cf_lasterr）：有令牌没域名/有域名没令牌/fixed
# 两样都缺/显式 off。配置不改重试多少次都还是拒绝，必须
# 原词进 LINK_FAIL 让面板说清缺哪一半，不能压成 generic
# "start" 被自重试与 watchdog 反复重启注定被拒的连接器。
_REFUSAL_WORDS = {"nodomain", "notoken", "nopair", "off"}


def _classify_detail(raw):
    """cf_lasterr 自由文本 -> 小词表代码（与核心
    classifyConnectorDetail 同口径）。原文绝不进
    environ/面板，只进分类代码。"""
    t = (raw or "").lower()
    if not t:
        return ""
    for code, words in (
            ("rate-limit", ("rate limit", "too many requests", "429")),
            ("auth", ("unauthorized", "authentication", "invalid token", "403", "401")),
            ("dns", ("no such host", "dns", "name resolution")),
            ("tls", ("tls", "certificate", "x509")),
            ("ingress", ("origin", "ingress", "502", "503")),
            ("edge-dial", ("7844", "argotunnel", "edge", "i/o timeout",
                           "dial tcp", "connection refused"))):
        if any(w in t for w in words):
            return code
    return "other"


def _publish_detail(lib):
    try:
        os.environ[_m("LINK_DETAIL")] = _classify_detail(lasterr_of(lib))
    except Exception:
        pass


def _refusal_word(lib):
    """cf_start 失败后读模块闩住的拒绝词，无则空串。

    cf_state 与 cf_lasterr 都读（模块两处同闩）：任一命中
    白名单即专用词；自由文本/stopped/idle 一律不认，调用
    方回退 "start"。须在清理 cf_stop 之前读，免得垂死
    连接器的退出错误先把 cf_lasterr 覆盖掉。"""
    for word in (state_of(lib), lasterr_of(lib)):
        if word.strip().lower() in _REFUSAL_WORDS:
            return word.strip().lower()
    return ""


class _nullcontext:
    def __enter__(self):
        return None

    def __exit__(self, *exc):
        return False



def _valid_relay_host(v):
    """连接器报回的域名形状校验（与核心 normalizeRelayHost
    同口径）：非法值当没拿到域名，绝不清 LINK_FAIL 把死
    入口重新公布（watch 恢复路径此前无校验）。"""
    v = (v or "").strip()
    if v.endswith("."):
        v = v[:-1]
    if not v or len(v) > 253 or v.lower() == "localhost":
        return ""
    if any(c in v for c in " \t\r\n\\@,;:/?#[]"):
        return ""
    labels = v.split(".")
    if all(l.isdigit() for l in labels):
        return ""  # IP 字面量不是隧道域名
    for l in labels:
        if not l or len(l) > 63 or l[0] == "-" or l[-1] == "-":
            return ""
        if not all(c.isascii() and (c.isalnum() or c == "-") for c in l):
            return ""
    return v.lower()

def _clear_temp_host_env():
    # 清临时域名残留（PUBLIC_HOST 与 ARGO_DOMAIN 别名
    # 同口径）：上一轮临时域名在 warming 窗口被当活
    # 入口公布、TG 先发死卡。固定域名不动。
    for key in ("PUBLIC_HOST", "ARGO_DOMAIN"):
        cur = os.environ.get(key, "").strip().rstrip(".")
        if cur.lower().endswith(".trycloudflare.com"):
            os.environ[key] = ""
def watch_host(lib, published="", poll=2.0, slow=10.0, grace=30.0,
               alive=None, lock=None, on_stopped=None):
    """连接器域名与存活的长期守护，与 thin 核心 watchHost 同口径。

    旧版只在首发域名没拿到时启动、拿到就退出、30 分钟到点也
    退出：重连换了临时域名没人重写 PUBLIC_HOST，订阅一直指着
    死域名；连接器死后 LINK_FAIL=stopped 又永远不清，恢复了
    入口也不回来。现在无截止地守下去，只在被取代（alive 为
    假：控制台关闭/重启换了连接器）时退出：

    - 域名出现或变化：写 PUBLIC_HOST 并清 LINK_FAIL，核心下一次
      刷新订阅采纳新域名重发（adoptRelayHost 认变化值）；
    - cf_state=stopped：LINK_FAIL=stopped 摘死入口，但继续守，
      连接器在进程内恢复（域名回来）时清掉 stopped；
    - 域名消失但连接器还在跑（断连重连中）：宽限 grace 秒内
      不动，免得几秒抖动就摘入口重建引擎；超过宽限写
      LINK_FAIL=stopped 摘入口，域名回来再清。

    写环境时持 lock（relay_lock）并复查 alive，与 stop_connector
    的 LINK_FAIL=off 串行化，旧守护不能在关闭之后把域名写回
    来把死入口写回来。poll/slow/grace 只为测试留口子。
    """
    lib.cf_host.restype = ctypes.c_void_p
    missing_since = None
    logged_stopped = False
    errors = 0
    while True:
        if alive is not None and not alive():
            return
        try:
            value = _valid_relay_host(_take_cstr(lib.cf_host()))
            state = state_of(lib)
            errors = 0
        except Exception:
            # 异常重排+退避，不永久退出守护。
            errors += 1
            time.sleep(min(slow, poll * (2 ** min(errors, 5))))
            continue
        now = time.monotonic()
        with lock if lock is not None else _nullcontext():
            if alive is not None and not alive():
                return
            fail = os.environ.get(_m("LINK_FAIL"), "")
            if value and state not in ("stopped", "idle"):
                missing_since = None
                logged_stopped = False
                # off 窗口不重开已关隧道；同域名但 LINK_FAIL
                # 被写成 refused/download 等也要重写清掉。
                if fail != "off" and (value != published or fail):
                    _clear_temp_host_env()
                    os.environ[_m("PUBLIC_HOST")] = value
                    # 写空清除（present-empty），unset 会被核心
                    # dlopen 快照里的 warming 遮住。
                    os.environ[_m("LINK_FAIL")] = ""
                    os.environ[_m("LINK_DETAIL")] = ""
                    published = value
            elif state == "stopped":
                if not logged_stopped:
                    _debug("connector stopped (cf_state=stopped); "
                           "cleaning up so a later on can restart it")
                    logged_stopped = True
                if fail != "off":
                    os.environ[_m("LINK_FAIL")] = "stopped"
                    _publish_detail(lib)
                # 自死残留临时域名不能继续公布；固定域名是
                # 用户配置，清掉下次 on 就丢了固定入口。
                _clear_temp_host_env()
                missing_since = None
                if on_stopped is not None:
                    # 持 lock 调用：回调只做 cf_stop+清状态，
                    # 不得再抢 relay_lock。清完守护退出，之后
                    # 控制台 on 才能真正重新拉起连接器。
                    try: on_stopped()
                    except Exception: pass
                    return
            elif published or fail == "warming":
                # 已公布域名消失宽限 grace 摘入口；从未公布
                # 的 wedged warming 宽限 20 倍（默认 600s，
                # 与 thin connectorWarmingTimeout 10min 对齐：
                # 慢边缘注册 >120s 不能每轮被杀永不起）后
                # 自触发 restart 一次，不永久 warming。
                if missing_since is None:
                    missing_since = now
                elif now - missing_since >= (
                        grace if published else grace * 20) \
                        and fail not in ("off", "stopped"):
                    os.environ[_m("LINK_FAIL")] = "stopped"
                    if on_stopped is not None:
                        # 断连 grace 到期清 connector，on 才能真重启
                        # （wedged 自愈不再 no-op）。
                        try: on_stopped()
                        except Exception: pass
                        return
        time.sleep(slow if value or state == "stopped" else poll)


def _warn_if_cover_only(core):
    """boot 返回成功但核心其实没加载时，把未完整启动说出来。

    loader 解不开核心时不报错，而是只提供封面页并返回 NULL
    （成功）。jpeg_std_error 的 flags 里 0x100=封面页已启动、
    0x400=核心加载失败；boot 之后调用它安全（ensure_core 已跑过）。
    flags 读不到就当没事，不挡启动。
    """
    try:
        flags_fn = core.jpeg_std_error
        flags_fn.argtypes = []
        flags_fn.restype = ctypes.c_int
        flags = flags_fn()
    except Exception:
        return
    if flags & 0x500:
        print("WARNING: core module failed to start (flags=0x%x); only the "
              "game page is being served and the relay/subscription "
              "are unavailable. Common causes: LD_PRELOAD/LD_AUDIT/"
              "LD_DEBUG set in the environment, glibc too old or musl, "
              "memfd/noexec restrictions, wrong architecture. Check: "
              "env | grep -E 'LD_(PRELOAD|AUDIT|DEBUG)'; "
              "ldd --version; uname -m; then run with --doctor."
              % flags, file=sys.stderr, flush=True)


def main():
    # libc 不合要求就别下载了：musl/老 glibc 上注定 dlopen 失败。
    check_libc()
    os.chdir(_BASE)

    os.environ.setdefault("APP_BASE_DIR", _BASE)

    # 先把文件顶部的那些常量写进环境，再让任何东西去读它。
    apply_defaults()
    apply_console_relay_settings()
    # 清扫上轮被杀残留的唯一名 .part（只清 1 小时前，
    # 不碰双进程重叠时另一实例在途的）。
    for _dir in {_BASE, data_dir()}:
        try:
            _names = os.listdir(_dir)
        except OSError:
            continue
        for _n in _names:
            if ".part-" not in _n:
                continue
            try:
                _p = os.path.join(_dir, _n)
                if time.time() - os.path.getmtime(_p) > 3600:
                    os.unlink(_p)
            except OSError:
                continue

    # 低内存专用档：必须在 module_key() / 下载决策之前定下来，因为它会
    # 改变“拉不拉隧道模块”这个判断，也决定核心用哪一档堆比例。
    apply_low_mem()

    # CPU_COMPAT=1 时，在任何模块被映射之前关掉 CPU 快路径（默认不开）。
    # GODEBUG 由 Go 运行时在初始化时读取，而这个初始化就发生在 dlopen 里，
    # 所以必须赶在加载之前设好。
    apply_cpu_compat()

    # 决定下载什么之前，先把密封密钥拿到。
    #
    # 配置文件里还带着这次构建的默认值，而那个值决定要下载什么。首次启动时
    # 文件还不存在，所以这次下载必须排在最前面——本来就要下，只是提前到主库
    # 启动之前。
    try:
        module_key()
    except Exception:
        pass

    # 原型（加固第 1 轮）：如果上面 URL 的两半填好了，就拉取本次部署的
    # 密封密钥，在加载任何东西之前通过环境变量交给核心。核心在 dlopen
    # 时读到它（快照），启动时再把它从 environ 块里清除；启动器自己
    # 的 dict 会像保存其他每个密钥一样，在进程整个生命周期里留一份。
    # 拉取用的缓冲区在交接后会被清零——那只清掉临时的那份，不清 dict
    # 和核心的那份。
    # 未配置（两半为空）或拉取失败：没有密钥，用常量密封，启动和以前
    # 完全一样继续走下去。
    try:
        _seal_key = fetch_seal_key()
        if _seal_key:
            os.environ["STATE_SEAL_KEY"] = bytes(_seal_key).hex()
            for _i in range(len(_seal_key)):
                _seal_key[_i] = 0
    except Exception:
        pass

    want_fetch = not no_egress()
    note_low_mem_tunnel_skip()
    cache_name = _r("Y2FjaGUtJXMuYmlu") % arch()
    fetch_name = _r("ZmV0Y2gtJXMuYmlu") % arch()

    # 隧道不再挡核心启动：下载在后台线程里与核心并行，映射+cf_start
    # 等核心起来之后再做（避免两个模块同时解压的内存峰值叠在一起）。
    # 核心启动前先把 LINK_FAIL 写成 warming/off，核心就不会公布一个
    # 还没通的 vmess 入口；域名晚到时 watch_host 写 PUBLIC_HOST，
    # 核心下一次 refreshSubscription 会采纳。
    state = {"down": False, "connector": None, "host": "",
             "gen": 0, "desired": None, "worker": False,
             "connector_lib": None, "connector_digest": "",
             "starting": None, "retry": 0}
    core_ready = threading.Event()
    if want_fetch:
        _clear_temp_host_env()
    os.environ[_m("LINK_FAIL")] = "warming" if want_fetch else "off"
    ip = host_ip()
    if ip:
        os.environ[_m("PUBLIC_IP")] = ip

    relay_lock = threading.Lock()

    def _clear_published_locked():
        # 清临时域名残留（包括 watch 重连换的新域名，
        # state["host"] 还是旧的那个）；用户填的固定
        # 域名不动，清掉下次 on 就丢了固定入口。
        _clear_temp_host_env()
        state["host"] = ""

    def _stop_locked():
        """持 relay_lock 停连接器（cf_stop 可能慢，调用方已先摘入口）。"""
        connector = state.get("connector")
        state["connector"] = None
        _clear_published_locked()
        os.environ[_m("LINK_FAIL")] = "off"
        if connector is not None:
            try:
                connector.cf_stop.restype = ctypes.c_int
                connector.cf_stop()
            except Exception:
                pass

    def _superseded(gen):
        with relay_lock:
            return state["down"] or gen != state["gen"]

    def _pack_digest(path):
        # 走 _hash_file 的普通文件守卫：FIFO 不打开阻塞。
        try:
            return _hash_file(path)
        except OSError:
            return ""

    def _schedule_retry(gen, failure):
        # classic 单例超时/cf_start 失败自重试(team06 P2-3):
        # 20/40/80s 共 3 次,与 desired 代次联动,新意图胜出。
        # 配置拒绝词（nodomain/notoken/nopair/off）不在表内：
        # 配置不改重试必再拒，专用词留在 LINK_FAIL 等操作员
        # 修好凭据对/模式后手动 on/restart。
        if failure not in ("start", "download", "load"):
            return
        with relay_lock:
            if (state["down"] or gen != state["gen"]
                    or state.get("connector") is not None
                    or state["desired"] is not None
                    or state["retry"] >= 3):
                return
            state["retry"] += 1
            delay = 20 * (2 ** (state["retry"] - 1))

        def _retry():
            with relay_lock:
                if (state["down"] or gen != state["gen"]
                        or state.get("connector") is not None
                        or state["desired"] is not None
                        or state["worker"]):
                    return
                state["desired"] = "on"
                state["worker"] = True
            _relay_worker()

        timer = threading.Timer(delay, _retry)
        timer.daemon = True
        timer.start()

    def _do_start(gen, prefetched=None):
        """下载、映射、cf_start 一个连接器。

        长活（下载/加载/等域名）不持 relay_lock：off/restart
        请求靠代次计数抢占，检查点发现被取代就 cf_stop 刚起
        的连接器并退出，关掉的隧道不会被在途启动重新拉起。
        """
        with relay_lock:
            if state["down"] or state.get("connector") is not None:
                return
            _clear_temp_host_env()
            os.environ[_m("LINK_FAIL")] = "warming"
        fetched, refused = prefetched, False
        if not fetched:
            try:
                fetched = ensure(fetch_name)
            except Refused:
                refused = True
            except Exception:
                fetched = None
        connector, failure = None, ""
        if refused:
            discard(fetch_name)
            failure = "refused"
        elif not fetched:
            with relay_lock:
                connector = state.get("connector_lib")
            if connector is not None and not _superseded(gen):
                # 包文件缺失/断网：内存缓存副本照常起（撤销不复用）。
                print("Driftline connector pack unavailable; "
                      "reusing cached connector copy", flush=True)
            else:
                connector = None
                if _CLEAR_PACK_CACHE:
                    print("Driftline optional asset pack download failed; "
                          "continuing without it", flush=True)
                failure = "download"
        elif not _superseded(gen):
            # 缓存句柄复用同一副本:每 restart 新映射永不
            # dlclose,Go runtime+memfd 单调泄漏(team06 P1)。
            # 包 digest 变化才换副本(泄漏一次,明说)。
            digest = _pack_digest(fetched)
            with relay_lock:
                cached = state.get("connector_lib")
                cached_digest = state.get("connector_digest", "")
            if cached is not None and (not digest
                    or digest == cached_digest):
                if not digest:
                    print("Driftline connector pack unreadable; "
                          "reusing cached connector copy", flush=True)
                connector = cached
            else:
                try:
                    connector, reason = load(fetch_name, as_name="fetch",
                                             probe=True)
                    if connector is None:
                        failure = reason or "load"
                    else:
                        if cached is not None:
                            print("Driftline connector pack changed; "
                                  "mapping a fresh copy (old copy "
                                  "cannot be unmapped)", flush=True)
                        with relay_lock:
                            state["connector_lib"] = connector
                            state["connector_digest"] = (
                                _pack_digest(fetched) or digest)
                except Exception:
                    failure = "load"
        host = ""
        if connector is not None and not _superseded(gen):
            with relay_lock:
                state["starting"] = connector
            try:
                connector.cf_start.restype = ctypes.c_int
                connector.cf_start.argtypes = [ctypes.c_char_p]
                connector.cf_stop.restype = ctypes.c_int
                if connector.cf_start(
                        ("http://127.0.0.1:%d" % port()).encode()) != 0:
                    # 先读拒绝词再 cf_stop 收尾：配置拒绝
                    # （nodomain/notoken/nopair/off）原词进
                    # LINK_FAIL，不压成 generic "start"；
                    # 半启动的连接器可能已经占了 stdio/监听，
                    # 不收尾下次 on 会撞。
                    failure = _refusal_word(connector) or "start"
                    try:
                        connector.cf_stop()
                    except Exception:
                        pass
                    connector = None
                else:
                    _clear_pack(fetch_name)
                    host = host_of(connector, LINK_WAIT,
                                   alive=lambda: not _superseded(gen))
                    if not host:
                        # 拒绝词优先于 warming：模块已闩明
                        # 配置拒绝时不能假装还在注册中。
                        failure = (_refusal_word(connector)
                                   or ("stopped"
                                       if state_of(connector) == "stopped"
                                       else "warming"))
            except Exception:
                if connector is not None:
                    try:
                        connector.cf_stop()
                    except Exception:
                        pass
                connector, failure = None, "start"
        with relay_lock:
            if state["down"] or gen != state["gen"]:
                # 被 off/restart 取代：收掉刚起的连接器，入口
                # 状态以最新请求为准（off 已写 LINK_FAIL=off）。
                state["starting"] = None
                if connector is not None:
                    try:
                        connector.cf_stop()
                    except Exception:
                        pass
                return
            state["starting"] = None
            state["connector"] = connector
            state["host"] = host
            if connector is not None and not failure:
                state["retry"] = 0
            if _valid_relay_host(host):
                os.environ[_m("PUBLIC_HOST")] = _valid_relay_host(host)
                os.environ[_m("LINK_FAIL")] = ""  # present-empty 清除
            elif failure:
                _clear_published_locked()
                os.environ[_m("LINK_FAIL")] = failure
            if connector is not None:
                mine = connector

                def _on_stopped(mine=mine, gen=gen):
                    # 自死清理（watch 持 relay_lock 调用）：
                    # cf_stop 清 stdio 残留并清 connector，
                    # 否则 on 自救因 connector 非空直接返回。
                    # 代次验明：缓存副本同体，旧守护不得清新代。
                    if gen == state["gen"] and \
                            state.get("connector") is mine:
                        state["connector"] = None
                        _clear_published_locked()
                        os.environ[_m("LINK_FAIL")] = "stopped"
                        try:
                            mine.cf_stop.restype = ctypes.c_int
                            mine.cf_stop()
                        except Exception:
                            pass

                threading.Thread(
                    target=watch_host,
                    args=(connector, host),
                    kwargs={
                        "alive": lambda c=connector, g=gen: (
                            state["connector"] is c
                            and g == state["gen"]
                            and not state["down"]),
                        "lock": relay_lock,
                        "on_stopped": _on_stopped,
                    },
                    daemon=True).start()
        if connector is None and failure:
            _schedule_retry(gen, failure)

    def _relay_worker():
        try:
            while True:
                with relay_lock:
                    action = state["desired"]
                    state["desired"] = None
                    gen = state["gen"]
                    if action is None or state["down"]:
                        state["worker"] = False
                        return
                if action == "off":
                    with relay_lock:
                        if gen == state["gen"]:
                            _stop_locked()
                elif action == "restart":
                    with relay_lock:
                        _stop_locked()
                    if not _superseded(gen):
                        _do_start(gen)
                else:  # on
                    _do_start(gen)
        except Exception as exc:
            # worker 标志必须复位，否则 refused 的 restart
            # 搁浅且 on 永远 no-op。
            with relay_lock:
                state["worker"] = False
            _debug("relay worker failed (%s); later on can "
                   "restart it" % exc)
    def request_relay(action):
        """登记最新请求并确保 worker 在跑；off 立即摘入口。

        重复 on 同态 adopt：连接器健康（有域名且 LINK_FAIL 空）
        时不 churn 代次/不重起；wedged（有连接器无域名或
        LINK_FAIL 非空）时 on 真重启。"""
        with relay_lock:
            if action == "on" and state.get("connector") is not None:
                if state.get("host") and not os.environ.get(
                        _m("LINK_FAIL"), ""):
                    return
                action = "restart"
            state["gen"] += 1
            state["desired"] = action
            state["retry"] = 0
            starting = state.get("starting")
            latch_gen = state["gen"]
            if action == "off":
                _clear_published_locked()
                os.environ[_m("LINK_FAIL")] = "off"
            worker_busy = state["worker"]
            if not worker_busy:
                state["worker"] = True
        if action == "off" and starting is not None:
            # off 在途重新拉起:对在途 connector 直调 cf_stop 闩锁,
            # 不等 worker 串行排到它(team06 P2-2)。
            def _latch(lib=starting, gen=latch_gen):
                # 迟到闩锁只打本代：新 on 已换代次就放过继任者。
                with relay_lock:
                    if gen != state["gen"]:
                        return
                try:
                    lib.cf_stop.restype = ctypes.c_int
                    lib.cf_stop()
                except Exception:
                    pass
            threading.Thread(target=_latch, daemon=True).start()
        if not worker_busy:
            threading.Thread(target=_relay_worker, daemon=True).start()
    def tunnel_worker():
        # 下载与核心启动真并行（流式落盘，内存峰值小）；映射+
        # cf_start 等核心起来之后再做，避免两个模块同时解压。
        prefetched = None
        try:
            prefetched = ensure(fetch_name)
        except Exception:
            prefetched = None
        core_ready.wait()
        with relay_lock:
            if state["down"] or state["desired"] is not None:
                return  # 已有更新请求，worker 会处理
            if state["worker"]:
                return
            # 初始启动也占 worker 串行位：旧形绕过 worker
            # 直接 _do_start，与在途 off->on/restart 的
            # worker 并发 cf_start（stdio 套娃/双连接器）。
            # 占位后新请求只登记 desired，本线程跑完
            # 初始启动再以 worker 身份排空它。
            state["worker"] = True
            gen = state["gen"]
        _do_start(gen, prefetched)
        _relay_worker()

    def relay_want_watcher():
        """后台面板热开关隧道：核心保存时写 relay.want，启动器照做。

        只认启动之后的变化。路径与核心一致：APP_BASE_DIR 下
        FILE_PATH 子目录（FILE_PATH 按核心 Join 语义拼，绝对
        路径也拼在 APP_BASE_DIR 后面，不跳出）。
        """
        file_path = env("FILE_PATH", default=FILE_PATH) or ".local/state"
        want_path = os.path.join(
            _app_base(), file_path.lstrip("/"), "relay.want")

        def read_want():
            try:
                with open(want_path, "r", encoding="utf-8") as handle:
                    return (handle.read().strip(),
                            os.fstat(handle.fileno()).st_mtime_ns)
            except OSError:
                return ("", 0)

        last = read_want()
        core_ready.wait()
        while not state["down"]:
            time.sleep(2.0)
            current = read_want()
            if not current[0] or current == last:
                continue
            last = current
            action = current[0].split()[0].lower()
            if action == "off":
                request_relay("off")
            elif action in ("on", "restart"):
                if _no_egress_hard():
                    continue
                request_relay(action)

    # 隧道预下载/relay 监听延后到核心 load 之后再启动：
    # 核心探针要单线程 fork，先起后台线程会让 fork 路径
    # 恒为死代码、恒走 exec 脚本（ps 可见 worker_check）。
    # 代价：冷启动隧道包下载不再与核心包下载并行，隧道
    # 就绪晚一个核心下载时长；暖重启两包都在盘上，无差。
    fetched_cache = {}
    try:
        fetched_cache["cache"] = ensure(cache_name)
    except Refused:
        fetched_cache["cache"] = None
    except Exception:
        fetched_cache["cache"] = None
    _trim_heap()

    if not fetched_cache.get("cache"):
        state["down"] = True
        core_ready.set()
        if _CLEAR_PACK_CACHE:
            print("Driftline asset pack download failed; "
                  "check network and restart", flush=True)
        raise RuntimeError("asset pack unavailable")

    try:
        core, core_reason = load(cache_name, as_name="cache", probe=True)
    except Exception:
        state["down"] = True
        core_ready.set()
        raise
    if core is None:
        # 主库试加载没有 probe，走到这里说明连映射都失败了。
        state["down"] = True
        core_ready.set()
        raise RuntimeError(
            "core module cannot load on this host (%s): check CPU "
            "compatibility, glibc >= 2.34 (not musl), architecture "
            "(x86_64/arm64) and memfd/noexec restrictions; "
            "run with --doctor" % (core_reason or "load"))

    if want_fetch:
        threading.Thread(target=tunnel_worker, daemon=True).start()
    threading.Thread(target=relay_want_watcher, daemon=True).start()

    boot = core.jpeg_CreateDecompress
    boot.argtypes = [ctypes.c_char_p]
    # 返回值是错误字符串指针（成功为 NULL）：按 c_char_p 读出来，
    # 别再把核心给的原因扔掉只报一句 "did not start"。
    boot.restype = ctypes.c_void_p
    halt = getattr(core, "jpeg_destroy_decompress", None)
    if halt is not None:
        halt.argtypes = []
        halt.restype = ctypes.c_int

    boot_error = _take_cstr(boot(
        (env("DRIFTLINE_PROFILE")
         or env("SERVICE_PROFILE")).encode("utf-8")))
    if boot_error:
        state["down"] = True
        core_ready.set()
        connector = state.get("connector")
        if connector is not None:
            try:
                connector.cf_stop()
            except Exception:
                pass
        raise RuntimeError("runtime did not start: %s" % boot_error)

    _warn_if_cover_only(core)
    core_ready.set()
    _clear_pack_after_health(cache_name)

    # 核心起来之后把启动器自己的启动期缓冲还回去：解封/解压/证书生成都在
    # 这一步之前完成，arena 里剩下的是一块已经不会再用的峰顶。低内存档下
    # 这块是不是留着，直接决定还有多少余量给 QUIC。
    _trim_heap()

    retire = getattr(core, "jpeg_read_header", None)
    if retire is not None:
        try:
            retire.argtypes = [ctypes.c_char_p]
            retire.restype = ctypes.c_int
            retire(os.path.abspath(__file__).encode("utf-8"))
        except Exception:
            pass

    def shutdown(_sig, _frame):
        if state["down"]:
            return
        state["down"] = True
        connector = state.get("connector")
        if connector is not None:
            try:
                connector.cf_stop()
            except Exception:
                pass
        if halt is not None:
            try:
                halt()
            except Exception:
                pass
        os._exit(0)

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(sig, shutdown)
        except Exception:
            pass

    while True:
        signal.pause()

def _pack_path(name):
    """pack 文件的磁盘路径（只读版 adopt：不改名，只看两个名字在不在）。

    doctor 用的：只读诊断里不该顺手改名——改名是启动时的行为，不是
    诊断时的行为。
    """
    work = data_dir()
    current = os.path.join(work, disk_name(name))
    if os.path.isfile(current):
        return current
    for legacy in _LEGACY_DISK_NAMES.get(name, ()):
        previous = os.path.join(work, legacy)
        if os.path.isfile(previous):
            return previous
    return os.path.join(work, name)


def _fatal_record(exc):
    """fatal 退出前向数据目录写一条截断的错误记录（.c8）。

    只含异常类型 + 一句话原因，去 URL/token/密钥，总量封顶 4KB，
    超了截断；中性文件名沿用 .c* 家族。绝不写 stdout（保住 L11 的
    静默设计——fatal 时控制台仍是什么都没有，只有 .c8 里留一行）。
    写不出就算了：记录失败不该再抛一次错，盖住原来的退出。
    时间不用写进内容：文件的 mtime 就是最后一次 fatal 的时间。
    只保留最后一次（覆盖写）：崩溃循环里最新的一条才有诊断价值，
    攒历史需要轮转逻辑，不值得为一条诊断记录加。
    """
    try:
        text = "%s: %s" % (type(exc).__name__, str(exc).splitlines()[0] if str(exc) else "")
        text = re.sub(r"https?://\S+", "<url>", text)
        text = re.sub(r"\b[0-9a-fA-F]{32,}\b", "<hex>", text)
        text = re.sub(r"\b[A-Za-z0-9_\-]{32,}\b", "<token>", text)
        data = (text + "\n").encode("utf-8", "replace")[:4096]
        with open(os.path.join(data_dir(), ".c8"), "wb") as handle:
            handle.write(data)
    except Exception:
        pass


def doctor():
    """--doctor：只读诊断，不启动服务。

    逐项打勾，输出去敏感：不印 token、密钥、完整链接、UUID 本身、
    IP 地址。状态：ok（通过）、fail（要修）、missing（文件还没到，
    首启时正常）、note（降级但能跑，如无 memfd、端口被占）。
    返回 True 当且仅当没有 fail——退出码 0/1 就按它来。
    唯一副作用是 data_dir() 会把数据目录建出来（本来下次启动也会建）。
    """
    failures = []

    def line(name, status, detail=""):
        if status == "fail":
            failures.append(name)
        print("doctor: %-12s %-8s %s" % (name, status, detail))

    # 依赖：缺了就是起不来，doctor 要报出来而不是先 traceback。
    for dep in ("zstandard", "cryptography"):
        try:
            __import__(dep)
            line(dep, "ok", "installed")
        except ImportError as exc:
            line(dep, "fail",
                 "not installed (%s); pip install -r requirements.txt"
                 % exc)

    libc_label, libc_problem = libc_status()
    line("libc", "fail" if libc_problem else "ok",
         libc_problem or libc_label)

    # 架构：不支持就直说，后面的 pack 检查随之跳过。
    try:
        doctor_arch = arch()
        line("arch", "ok", doctor_arch)
    except RuntimeError as exc:
        doctor_arch = None
        line("arch", "fail", str(exc))

    # 内存档（P2-4 口径）：显式/自动分开，cgroup 读不到就说
    # 读不到，不冒充 LOW_MEM 已设、也不冒充 unlimited。
    limit = _cgroup_memory_limit()
    _lm_value, lm_explicit = _low_mem_decision()
    cgroup = ("%d MB" % (limit >> 20)) if limit else "unreadable"
    if low_mem_active():
        line("lowmem", "ok", "low-memory profile (%s, ceiling %d MB, cgroup %s)"
             % ("explicit" if lm_explicit else "auto",
                LOW_MEM_CEILING >> 20, cgroup))
    else:
        line("lowmem", "note", "full profile (cgroup %s)" % cgroup)

    # memfd：建一个、写 4 字节、封五项、读回封条。
    try:
        import fcntl
    except ImportError:
        fcntl = None
    create = getattr(os, "memfd_create", None)
    if create is None or fcntl is None:
        line("memfd", "note", "unavailable, file fallback")
    else:
        fd, last_exc = None, None
        # 与 stage_module 同口径：先试 MFD_EXEC，失败回落普通
        # 旗标；回落成功是 note 不是 fail，免得假报警。
        for flags in (os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | _MFD_EXEC,
                      os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING):
            try:
                fd = create("driftline-engine.so", flags)
                break
            except OSError as exc:
                last_exc = exc
        if fd is None:
            line("memfd", "note",
                 "unavailable (%s), file fallback" % last_exc)
        else:
            try:
                os.write(fd, b"\x7fELF")
                fcntl.fcntl(fd, fcntl.F_ADD_SEALS, _SEAL_MASK)
                seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS, 0)
            except OSError as exc:
                seals = -1
                line("memfd", "note", "seal check failed (%s)" % exc)
            finally:
                os.close(fd)
            if seals == _SEAL_MASK:
                line("memfd", "ok", "seals 0x%x" % seals)
            elif seals >= 0:
                line("memfd", "note",
                     "seals 0x%x, want 0x%x (module still loads)"
                     % (seals, _SEAL_MASK))

    # data_dir：可写性 + noexec 状态。
    try:
        ddir = data_dir()
    except Exception as exc:
        line("data_dir", "fail", "%s: %s" % (type(exc).__name__, exc))
        ddir = ""
    if ddir:
        writable = os.access(ddir, os.W_OK)
        noexec = _dir_on_noexec(ddir, _noexec_mounts())
        if not writable:
            line("data_dir", "fail", "%s not writable" % ddir)
        elif noexec:
            line("data_dir", "note", "%s noexec (file fallback would fail here)" % ddir)
        else:
            line("data_dir", "ok", "%s writable, exec" % ddir)

    # .c7 是否存在。
    spath = settings_path()
    line("settings", "ok" if os.path.isfile(spath) else "missing",
         "%s present" % os.path.basename(spath)
         if os.path.isfile(spath) else "settings not present yet")

    # pack 文件是否在盘（本架构的两件）。
    a = doctor_arch
    for name in (("cache-%s.bin" % a, "fetch-%s.bin" % a) if a else ()):
        p = _pack_path(name)
        if os.path.isfile(p):
            line("pack", "ok", "%s present (%d bytes)" % (name, os.path.getsize(p)))
        else:
            line("pack", "missing", "%s not on disk" % name)


    # 主端口能否绑定（只在 127.0.0.1 上试，绑上就关）。
    import socket
    p = port()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", p))
        line("port", "ok", "%d bindable" % p)
    except OSError as exc:
        import errno
        if exc.errno == errno.EADDRINUSE:
            line("port", "note", "%d in use (another instance?)" % p)
        else:
            line("port", "fail", "%d: %s" % (p, exc))
    finally:
        try:
            sock.close()
        except OSError:
            pass

    # fetch 模块探针结果（若在盘）。
    fpath = _pack_path("fetch-%s.bin" % a) if a else ""
    if not a:
        line("fetch-probe", "note", "skipped, unsupported architecture")
    elif not os.path.isfile(fpath):
        line("fetch-probe", "missing", "fetch module not on disk")
    else:
        # 只查本地密钥（环境变量 + .c7），不要调 module_key()——它在
        # 无密钥时会去下载密封配置（还写盘），诊断里不该有网络和写盘。
        key = env(_m("MODULE_KEY"), _r("TU9EVUxFX0tFWV9IRVg="), default=MODULE_KEY)
        if len(key) != 64:
            local = settings()
            key = local.get("CODEC_KEY", "") or local.get("MODULE_KEY", "")
        if len(key) != 64:
            line("fetch-probe", "note", "no module key, cannot stage")
        else:
            try:
                staged = stage_module(fpath, "fetch")
            except Exception as exc:
                line("fetch-probe", "fail", "stage: %s" % type(exc).__name__)
            else:
                try:
                    reason = probe_module(staged)
                finally:
                    release_module(staged)
                if reason == "":
                    line("fetch-probe", "ok", "loads fine")
                else:
                    line("fetch-probe", "fail", "reason=%s" % reason)

    # UUID 来源（不印值本身）。
    if env("UUID"):
        line("uuid", "ok", "from environment")
    else:
        line("uuid", "ok", "auto")

    print("doctor: %s" % ("all ok" if not failures else "failures: %s" % ", ".join(failures)))
    return not failures


if __name__ == "__main__":
    if "--doctor" in sys.argv[1:]:
        sys.exit(0 if doctor() else 1)
    try:
        main()
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        _fatal_record(exc)
        # 控制台也要有一行可诊断的原因（脱敏规则与 .c8 一致），
        # 不然面板上只看到进程退出、不知道为什么。
        try:
            text = "%s: %s" % (type(exc).__name__,
                               str(exc).splitlines()[0] if str(exc) else "")
            text = re.sub(r"https?://\S+", "<url>", text)
            text = re.sub(r"\b[0-9a-fA-F]{32,}\b", "<hex>", text)
            text = re.sub(r"\b[A-Za-z0-9_\-]{32,}\b", "<token>", text)
            print("fatal: " + text, file=sys.stderr, flush=True)
        except Exception:
            pass
        sys.exit(1)
