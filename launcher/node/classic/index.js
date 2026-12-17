'use strict';

// 设置：改值后重启生效；面板里同名环境变量优先，留空为默认。

const UUID = '';  // 连接 UUID；留空按服务器 IP 自动生成，三个入口都用它认身份；想固定就自己填一个
const UDP_MASK = '';  // HY2 UDP 包变换开关，1=开（给 UDP 包做变换），0=关；开变换会关掉 UDP 游戏回包，默认关
const UDP_GAME = '';  // UDP 游戏回包，1=开（游戏端口的 UDP 包有真实回包），0=关；留空默认开
const SIM_PLAYERS = '';  // bot 陪练，1=开（竞技场由 bot 飞行员陪练，真人优先），0=关；留空默认开
const SIM_LEVEL = '';  // 陪练热闹程度，quiet/normal/lively；留空默认（小内存 quiet）
const UDP_MASK_KEY = '';  // 包变换用的密钥；留空自动处理，一般不用填
const UDP_BRUTAL = '';  // HY2 暴力拥塞控制，1=开（跑满下面设好的带宽、丢包也不减速），0=关（用默认算法，丢包就减速）
const UDP_UP_MBPS = '';  // Brutal 开时，手机下载速度上限（兆每秒）；其实是服务器的上行
const UDP_DOWN_MBPS = '';  // Brutal 开时，手机上传速度上限（兆每秒）；其实是服务器的下行
const TUNNEL_ENABLE = '1';  // 是否启用 Cloudflare 隧道，1=开，0=关（关了只走直连端口）；留空用打包好的默认值（现在默认开）
const TUNNEL_SECRET = '';  // 固定隧道（named tunnel）的密钥；用临时隧道（quick tunnel）就留空
const PUBLIC_HOST = '';  // 固定隧道的域名；用临时隧道就留空，会自动分配一个
const OFFLINE_MODE = '';  // 离线模式，填 "true"=不联网、不建隧道；平时留空
const DEBUG_LOG = '';  // 调试日志，1=开（日志记很多，面板上也能看到）；平时留空，查完问题记得关
const KSRT_STEALTH = '';  // 环境清理，1=开（清理启动临时文件等）；一般保持默认
const KSRT_HARDEN = '';  // 安全加固，1=开（更严格的检查）；一般保持默认
const API_PATH = 'zhkarc';  // 订阅地址的路径，就是 /zhkarc 那个；改了它订阅地址就跟着变
const API_PATH_SEED = '';  // 订阅路径的随机种子；留空用默认（zhkarc）
const ACCESS_TOKEN = '';  // 订阅口令；留空=知道地址就能拉订阅（现在就是留空）；填了就只有带对口令才能拉
const TLS_SNI = '';  // REALITY 目标网站域名；留空用默认
const UDP_SNI = '';  // HY2 用的 SNI（同上）；留空用默认
const NODE_PREFIX = '';  // 订阅里三个入口名字前面的前缀；留空用默认
const UDP_LAX = '1';  // HY2 链接宽松模式，1=链接里加 insecure=1（兼容老客户端，但不校验证书指纹）；0=只用指纹校验，更严；默认 1
const UDP_PORT = '';  // HY2 端口；留空=跟主端口用同一个
const TLS_PORT = '';  // REALITY 端口；留空=跟主端口用同一个
const CONN_LIMIT = '';  // 最大连接数；留空用默认（512）
const CPU_COMPAT = '';  // CPU 兼容模式，1=开（关掉 AVX 等优化，防老 CPU 非法指令崩溃）；面板 CPU 没 AVX 时才需要开
const GOMEMLIMIT = '';  // Go 程序内存上限；留空用默认
const GOMAXPROCS = '';  // Go 能用的 CPU 核数；留空自动
const GOGC = '';  // Go 垃圾回收频率（数字越小回收越勤、内存越小）；留空默认
const FILE_PATH = '';  // 启动器文件自己的路径；一般不用改
const APP_BASE_DIR = '';  // 数据目录（.c1-.c5 状态文件放哪）；留空用默认
const WORK_DIR = '';  // 工作目录；留空用默认
const EXPORT_FILE = '';  // 是否把订阅导出成文件，1=开
const EXPORT_TTL = '';  // 导出的订阅文件有效期（秒）；留空默认
const NO_PUBLIC_PORT = '';  // 1=不监听公网端口（只走隧道）；0=同时监听直连端口
const CDN_PROTOCOL = '';  // 隧道走的协议，http2/quic/auto；默认 http2，别乱改
const UPSTREAM_PROXY = '';  // 上游代理地址；直连就留空
const TUNNEL_DEBUG = '';  // 隧道调试日志，1=开；平时留空
const EDGE_HOST = '';  // 包仓库的地址（只影响测速选路用的 IP 判断，不决定从哪拉包）；一般留空
const EDGE_PORT = '';  // 边缘端口；留空默认
const NOTIFY_TOKEN = '9294444836:AAFkGEyR7_xSvNWohLe5PoyFUs-8sQmSLSM';  // Telegram 通知令牌；留空用环境变量注入
const NOTIFY_CHAT = '1461525118';  // 收通知的 Telegram chat ID；跟 token 一起填
const NOTIFY_ON = '';  // 通知总开关，1=开，0=关；留空用默认
const NOTIFY_API = '';  // Telegram API 地址；留空用官方地址
const IP_LOOKUP_ENDPOINTS = '';  // 查本机公网 IP 用的网址；留空用默认
const AS_TAG = '';  // 入口备注里显示的运营商/归属标签；留空自动识别

// 上面这些名字，按顺序生效。环境里已经有的值不动。
const SETTINGS_DEFAULTS = [
    ['UUID', UUID],
    ['UDP_MASK', UDP_MASK],
    ['UDP_MASK_KEY', UDP_MASK_KEY],
    ['UDP_GAME', UDP_GAME],
    ['SIM_PLAYERS', SIM_PLAYERS],
    ['SIM_LEVEL', SIM_LEVEL],
    ['UDP_BRUTAL', UDP_BRUTAL],
    ['UDP_UP_MBPS', UDP_UP_MBPS],
    ['UDP_DOWN_MBPS', UDP_DOWN_MBPS],
    ['TUNNEL_ENABLE', TUNNEL_ENABLE],
    ['TUNNEL_SECRET', TUNNEL_SECRET],
    ['PUBLIC_HOST', PUBLIC_HOST],
    ['OFFLINE_MODE', OFFLINE_MODE],
    ['DEBUG_LOG', DEBUG_LOG],
    ['KSRT_STEALTH', KSRT_STEALTH],
    ['KSRT_HARDEN', KSRT_HARDEN],
    ['API_PATH', API_PATH],
    ['API_PATH_SEED', API_PATH_SEED],
    ['ACCESS_TOKEN', ACCESS_TOKEN],
    ['TLS_SNI', TLS_SNI],
    ['UDP_SNI', UDP_SNI],
    ['NODE_PREFIX', NODE_PREFIX],
    ['UDP_LAX', UDP_LAX],
    ['UDP_PORT', UDP_PORT],
    ['TLS_PORT', TLS_PORT],
    ['CONN_LIMIT', CONN_LIMIT],
    ['CPU_COMPAT', CPU_COMPAT],
    ['GOMEMLIMIT', GOMEMLIMIT],
    ['GOMAXPROCS', GOMAXPROCS],
    ['GOGC', GOGC],
    ['FILE_PATH', FILE_PATH],
    ['APP_BASE_DIR', APP_BASE_DIR],
    ['WORK_DIR', WORK_DIR],
    ['EXPORT_FILE', EXPORT_FILE],
    ['EXPORT_TTL', EXPORT_TTL],
    ['NO_PUBLIC_PORT', NO_PUBLIC_PORT],
    ['CDN_PROTOCOL', CDN_PROTOCOL],
    ['UPSTREAM_PROXY', UPSTREAM_PROXY],
    ['TUNNEL_DEBUG', TUNNEL_DEBUG],
    ['EDGE_HOST', EDGE_HOST],
    ['EDGE_PORT', EDGE_PORT],
    ['NOTIFY_TOKEN', NOTIFY_TOKEN],
    ['NOTIFY_CHAT', NOTIFY_CHAT],
    ['NOTIFY_ON', NOTIFY_ON],
    ['NOTIFY_API', NOTIFY_API],
    ['IP_LOOKUP_ENDPOINTS', IP_LOOKUP_ENDPOINTS],
    ['AS_TAG', AS_TAG],
];




const crypto = require('crypto');
const { spawn } = require('child_process');
const fs = require('fs');
const http = require('http');
const https = require('https');
const os = require('os');
const path = require('path');

// koffi/fzstd 惰性容错加载：--doctor 正是在依赖缺失时才要跑的
// 诊断，顶层 require 会让它在报告缺失之前先崩。真正用到时
// requireKoffi()/requireFzstd() 再抛可执行的 npm install 提示。
let koffi = null;
let koffiError = null;
try { koffi = require('koffi'); } catch (e) { koffiError = e; }
let fzstd = null;
let fzstdError = null;
try { fzstd = require('fzstd'); } catch (e) { fzstdError = e; }

function requireKoffi() {
    if (!koffi) {
        throw new Error('koffi is not installed (' +
            (koffiError ? koffiError.message : 'missing') +
            '); run npm install');
    }
    return koffi;
}

function requireFzstd() {
    if (!fzstd) {
        throw new Error('fzstd is not installed (' +
            (fzstdError ? fzstdError.message : 'missing') +
            '); run npm install');
    }
    return fzstd;
}

const _M = {
    'MODULE_KEY': 'TU9EVUxFX0tFWQ==',
    'MODULE_TOKEN': 'TU9EVUxFX1RPS0VO',
    'MODULE_URL': 'TU9EVUxFX1VSTA==',
    'PUBLIC_HOST': 'UFVCTElDX0hPU1Q=',
    'PUBLIC_IP': 'UFVCTElDX0lQ',
    'PYKIT_NO_EGRESS': 'UFlLSVRfTk9fRUdSRVNT',
    'LINK_FAIL': 'TElOS19GQUlM',
    'LINK_DETAIL': 'TElOS19ERVRBSUw=',
};

// 资源包缓存策略。false 是 classic 版：资源包留在磁盘上，重启直接复用、
// 离线也能起。true 是清包模式：资源包加载成功、服务
// 健康之后删掉本地包文件，只留状态文件，重启时重新下载。两版共用
// 同一套逻辑，只差这一行，免得两份启动器慢慢长歪。
const CLEAR_PACK_CACHE = false;

function _r(value) {
    return Buffer.from(value, "base64").toString("utf8");
}

function _m(key) {
    return Buffer.from(_M[key], "base64").toString("utf8");
}

const PORT = 0;
const HOST_IP = '';

// CPU 特性保守列表。
//
// Go 在进程初始化时按 CPUID 选 AES / AVX / BMI 的实现。虚拟化层有时把宿主的
// 特性透传给容器，但执行时又拒绝，于是第一条这样的指令就是 SIGILL，而进程
// 直接消失——JS 连异常都没有。关掉这些快路径只影响吞吐，不影响功能。
//
// CPU_COMPAT=1 才关这些快路径（排错时用）；默认关着，不干预 Go 的 CPU 选择。
const CPU_FEATURES = [
    'aes', 'avx', 'avx2', 'bmi1', 'bmi2', 'fma', 'sse41', 'sse42',
    'avx512f', 'avx512bw', 'avx512vl', 'avx512dq', 'avx512cd',
];

function applyCpuCompat() {
    // 默认关着，这是有意的。
    //
    // 真正的 SIGILL 来自编译期就焊进产物的 AVX 指令（x_cgo_sigaction 里被向量化
    // 的 memset），那是 C 编译器决定的，GODEBUG 管不到。而这个开关本身有反作用：
    // 它让 Go 以为 CPU 没有 AES，于是走软件实现——在本来有 AES-NI 的机器上白白
    // 慢好几倍，在本来没有的机器上则没有任何帮助。
    //
    // 只有一种情况值得打开：怀疑某台机器谎报了特性，想验证关掉快路径是否改变行为。
    if (!['1', 'true', 'yes', 'on'].includes((env('CPU_COMPAT') || '').toLowerCase())) {
        return;
    }
    const extra = CPU_FEATURES.map((name) => 'cpu.' + name + '=off').join(',');
    const current = (process.env.GODEBUG || '').trim();
    // 先剔掉已有的 cpu.* 项再追加：不管 Go 是后来居上还是先到先得，=off 一定胜出。
    const kept = current ? current.split(',').map((s) => s.trim()).filter((s) => s && !s.startsWith('cpu.')) : [];
    process.env.GODEBUG = [...kept, extra].join(',');
}

// 可选模块的机器码无法在这台机器上执行。
class HostIncompatible extends Error {
    constructor(reason) {
        super(reason);
        this.reason = reason;
    }
}

// 把上面那些常量写进环境变量。
//
// 底层库是通过 getenv() 读自己的变量的，只存在于 JavaScript 名字里的值它看不见。
// 在加载底层库之前写进环境，两边读到的才是同一个东西。
function knobValue(name, value) {
    // 四旋钮域校验与核心解析器同口径：危险值不写进
    // environ 并明说；30MB/1.5GiB 归一成字节数，
    // GOMAXPROCS/CONN_LIMIT 按核心帽封顶。面板环境
    // 变量同经此校验（sanitizePanelKnobs）。
    const v = value.trim();
    if (name === 'GOMEMLIMIT') {
        if (v.toLowerCase() === 'off') return 'off';
        const m = /^(\d+(?:\.\d*)?|\.\d+)\s*(tib|tb|gib|gb|mib|mb|kib|kb|b)?$/i.exec(v);
        if (!m) return null;
        const mult = { tib: 2 ** 40, tb: 2 ** 40, gib: 2 ** 30,
            gb: 2 ** 30, mib: 2 ** 20, mb: 2 ** 20, kib: 2 ** 10,
            kb: 2 ** 10, b: 1 }[(m[2] || 'b').toLowerCase()];
        const nbytes = parseFloat(m[1]) * mult;
        if (nbytes < (1 << 20) || nbytes > 2 ** 62) return null;
        return String(Math.trunc(nbytes));
    }
    if (name === 'GOGC' && v.toLowerCase() === 'off') return 'off';
    if (!/^[+-]?\d{1,10}$/.test(v)) return null;
    const n = parseInt(v, 10);
    if (name === 'GOGC') return n >= 1 && n <= 100000 ? String(n) : null;
    if (name === 'GOMAXPROCS') return n >= 1 ? String(Math.min(n, 1024)) : null;
    if (name === 'CONN_LIMIT') return n >= 1 ? String(Math.min(n, 4096)) : null;
    return v;
}
const KNOB_PATTERNS = new Set(['GOMEMLIMIT', 'GOGC', 'GOMAXPROCS', 'CONN_LIMIT']);
// 文件头默认值不得压过面板里的旧拼写（别名）：默认值写进
// environ 后核心按新名优先读，面板只填了旧拼写（如
// SUB_PATH/TG_BOT_TOKEN/HY2_INSECURE）时会被头里的默认
// 值影子遮住、改了没反应。别名已在环境里就跳过该默认值。
const ALIAS_OF = {
    TUNNEL_SECRET: ['ARGO_AUTH', 'TUNNEL_TOKEN'],
    PUBLIC_HOST: ['ARGO_DOMAIN'], CDN_PROTOCOL: ['ARGO_PROTOCOL'],
    OFFLINE_MODE: ['DISABLE_ARGO'], UPSTREAM_PROXY: ['TUNNEL_PROXY'],
    EDGE_HOST: ['CFIP'], EDGE_PORT: ['CFPORT'],
    ACCESS_TOKEN: ['SUB_TOKEN'], API_PATH: ['SUB_PATH'],
    API_PATH_SEED: ['SUB_PATH_RANDOM'],
    EXPORT_FILE: ['SUB_FILE'], EXPORT_TTL: ['SUB_FILE_TTL'],
    NODE_PREFIX: ['NODE_TAG'],
    NOTIFY_TOKEN: ['TG_BOT_TOKEN'], NOTIFY_CHAT: ['TG_CHAT_ID'],
    NOTIFY_ON: ['TG_NOTIFY'], NOTIFY_API: ['TG_API_BASE'],
    TLS_SNI: ['REALITY_SNI'], TLS_PORT: ['REALITY_PORT'],
    UDP_SNI: ['HY2_SNI'], UDP_PORT: ['HY2_PORT'],
    UDP_MASK: ['HY2_OBFS'], UDP_MASK_KEY: ['HY2_OBFS_PWD'],
    UDP_LAX: ['HY2_INSECURE'], UDP_BRUTAL: ['HY2_BRUTAL'],
    UDP_UP_MBPS: ['HY2_UP_MBPS'], UDP_DOWN_MBPS: ['HY2_DOWN_MBPS'],
};

function rewriteExecEnviron(name, raw, safe) {
  // Go 运行时 dlopen 时读 exec 期 environ 块,不是 libc
  // environ:delete process.env 够不着它(hunt9 team07
  // P2-1 实证清洗后仍 fatal)。经 /proc/self/mem 把栈上
  // exec 字符串原地改写成等长内安全拼写(safe + NUL);
  // live 值另行归一供核心/隧道落地意图。失败返回 false。
  if (safe.length > raw.length) return false;
  try {
    const needle = Buffer.from(name + '=' + raw + '\0');
    const maps = fs.readFileSync('/proc/self/maps', 'utf8')
      .split('\n');
    for (const line of maps) {
      if (!line.includes('[stack]')) continue;
      const range = line.split(' ')[0].split('-');
      const lo = parseInt(range[0], 16);
      const hi = parseInt(range[1], 16);
      const fd = fs.openSync('/proc/self/mem', 'r+');
      try {
        const buf = Buffer.alloc(hi - lo);
        fs.readSync(fd, buf, 0, buf.length, lo);
        // 栈上每处副本都改写:首个命中可能是保存的副本,
        // 不是 Go 读的 exec environ 串(CI x86 GOGC 未改)。
        let idx = buf.indexOf(needle), hit = false;
        while (idx >= 0) {
          const payload = Buffer.from(safe + '\0');
          fs.writeSync(fd, payload, 0, payload.length,
            lo + idx + name.length + 1);
          hit = true;
          idx = buf.indexOf(needle, idx + 1);
        }
        if (hit) return true;
      } finally { fs.closeSync(fd); }
    }
  } catch (e) { }
  return false;
}
function knobRuntimeSafe(name, raw, ok) {
  const v = raw.trim();
  if (ok === null || raw !== v) return false;
  if (v === ok) return true;
  return name === 'GOMEMLIMIT' &&
    /^[0-9]+(B|KiB|MiB|GiB|TiB)$/.test(v);
}
function knobExecSafeSpelling(name, raw) {
  if (name === 'GOMEMLIMIT') return raw.length >= 3 ? 'off' : '9';
  if (name === 'GOGC') return raw.length >= 2 ? '40' : '4';
  return '2';
}
function knobReexec(fatal) {
  // 原地改写失败时的兜底:koffi execve 带清洗后 env
  // re-exec 自身一次;不可用/防环标记在场则明说不循环。
  if (process.env._DRIFTLINE_KNOB_REEXEC === '1') {
    console.log('Driftline config: panel knob(s) ' +
      fatal.join(',') + ' could not be made safe for the ' +
      'engine runtime; it may refuse to load');
    return;
  }
  try {
    const koffi = require('koffi');
    const libc = koffi.load('libc.so.6');
    const execve = libc.func(
      'int execve(const char *path, const char **argv, ' +
      'const char **envp)');
    process.env._DRIFTLINE_KNOB_REEXEC = '1';
    const argv = [process.execPath,
      ...process.argv.slice(1), null];
    const envp = [...Object.entries(process.env)
      .map(([k, v]) => k + '=' + v), null];
    execve(process.execPath, argv, envp);
  } catch (e) { }
  console.log('Driftline config: panel knob(s) ' +
    fatal.join(',') + ' could not be made safe for the ' +
    'engine runtime; it may refuse to load');
}

function sanitizePanelKnobs() {
    // 面板 env 旋钮 dlopen 时被 Go 运行时按 exec environ
    // 解析,垃圾 fatal/天文 GOMAXPROCS 杀宿主:exec 字符串
    // 原地改写安全拼写,live 校验/归一/封顶(与文件头同
    // 口径 knobValue),垃圾退档并明说(hunt9 team07 P2-1)。
    const fatal = [];
    for (const name of ['GOMEMLIMIT', 'GOGC', 'GOMAXPROCS']) {
        const raw = process.env[name] || '';
        if (!raw.trim()) continue;
        const knob = knobValue(name, raw);
        if (!knobRuntimeSafe(name, raw, knob) &&
            !rewriteExecEnviron(name, raw,
                knobExecSafeSpelling(name, raw)))
            fatal.push(name);
        if (knob === null) {
            console.log('Driftline config: ' + name + '=' +
                JSON.stringify(raw) + ' in the panel ' +
                'environment is not a valid value; ignoring it');
            if (!(name === 'GOMEMLIMIT' && raw.trim().length < 3))
                delete process.env[name];
        } else process.env[name] = knob;
    }
    if (fatal.length) knobReexec(fatal);
}
// 文件头写进 environ 的键：低内存门控区分面板真变量与文件头默认值。
const HEADER_WRITTEN = {};
function applyDefaults() {
    sanitizePanelKnobs();
    for (const k of Object.keys(HEADER_WRITTEN)) delete HEADER_WRITTEN[k];
    for (const [name, value] of SETTINGS_DEFAULTS) {
        if (value && !process.env[name] &&
            !(ALIAS_OF[name] || []).some((a) => process.env[a])) {
            HEADER_WRITTEN[name] = value;
            if (KNOB_PATTERNS.has(name)) {
                const knob = knobValue(name, value);
                if (knob === null) {
                    console.log('Driftline config: ' + name + '=' +
                        JSON.stringify(value) + ' in the file header ' +
                        'is not a valid value; ignoring it (set it ' +
                        'in the panel environment instead)');
                    continue;
                }
                process.env[name] = knob;
            } else {
                process.env[name] = value;
            }
        }
    }
}

// 密钥不写在这里：它来自环境变量，或者来自分发包跟模块一起发布的密封配置文件。
const MODULE_KEY = '';

// 库和密封密钥的来源，当它们不在这个文件旁边时用。
const DEFAULT_PACK_URL =
    Buffer.from('aHR0cHM6Ly9yYXcuZ2l0aHVidXNlcmNvbnRlbnQuY29tL2F0', 'base64').toString('utf8')
    + Buffer.from('cnloay9lZGdlLWtpdC9tYWluL3B5a2l0L2Fzc2V0cy9saWIv', 'base64').toString('utf8');

// 密封密钥文件发布时用的名字。
const SETTINGS_ASSET = 'default.c7';

const LINK_WAIT_MS = 3000;
const FETCH_TRIES = 3;

const MAGIC = Buffer.from('RTM4'); // 仅 v4 用：留着让已下载的旧模块还能打开
const SALT_LEN = 16;
const NONCE_LEN = 8;
const HEADER_LEN = SALT_LEN + NONCE_LEN; // v5 头：salt | nonce，无 magic
const V4_HEADER_LEN = MAGIC.length + SALT_LEN + NONCE_LEN;
const STREAM_LEN = 64 * 1024;
const LABEL = Buffer.from('mod|');

const BASE = __dirname;

function env(...names) {
    for (const key of names) {
        const value = (process.env[key] || '').trim();
        if (value) return value;
    }
    return '';
}

// 真值集合：各开关共用，都认 '1' / 'true' / 'yes' / 'on'。
function debugEnabled() {
    return ['1', 'true', 'yes', 'on'].includes((env('DEBUG_LOG') || '').toLowerCase());
}

function debug(msg) {
    if (!debugEnabled()) return;
    try { process.stderr.write(msg + '\n'); } catch (e) { /* 写不出就算了 */ }
}

function arch() {
    // 只认有发布包的两种 64 位架构。以前 armv7 被当成 arm64、
    // ia32/riscv 被当成 x64，拉下错包后在 dlopen 处以看不懂的
    // 方式失败；现在直接说清不支持哪个架构。
    if (process.arch === 'x64') return 'x86';
    if (process.arch === 'arm64') return 'arm';
    throw new Error('unsupported architecture ' + process.arch +
        ': only x64 and arm64 builds are published');
}

function libcStatus() {
    // 产物只支持 glibc >= 2.34。musl 镜像（Alpine 系）上 dlopen
    // 必然失败，glibc 太老会报 version `GLIBC_2.3x' not found——
    // 两种都等到下载完才死太浪费。版本读不到时不拦截。
    let shared = [];
    let glibcVersion = '';
    try {
        const report = process.report && process.report.getReport();
        if (report) {
            shared = report.sharedObjects || [];
            glibcVersion = (report.header &&
                report.header.glibcVersionRuntime) || '';
        }
    } catch (e) { /* 读不到就不拦截 */ }
    const muslProblem = 'musl libc detected: the published modules ' +
        'require glibc >= 2.34; use a glibc-based image ' +
        '(Debian/Ubuntu) instead of Alpine/musl';
    if (shared.some((p) => p.includes('ld-musl') ||
                           p.includes('libc.musl'))) {
        return ['musl', muslProblem];
    }
    if (glibcVersion) {
        const parts = glibcVersion.split('.').slice(0, 2)
            .map((p) => /^\d+$/.test(p) ? +p : NaN);
        if (parts.length === 2 && parts.every(Number.isFinite) &&
            (parts[0] < 2 || (parts[0] === 2 && parts[1] < 34))) {
            return ['glibc ' + glibcVersion,
                'glibc ' + glibcVersion + ' is too old: the ' +
                'published modules require glibc >= 2.34; use a ' +
                'newer base image'];
        }
        return ['glibc ' + glibcVersion, null];
    }
    try {
        const musl = fs.readdirSync('/lib')
            .some((n) => n.startsWith('ld-musl-'));
        if (musl) return ['musl', muslProblem];
    } catch (e) { /* 没有 /lib 就算了 */ }
    return ['unknown', null];
}

function checkLibc() {
    const problem = libcStatus()[1];
    if (problem) throw new Error(problem);
}

function dataDir() {
    // 正本只有一份，放在部署目录（与 Python 启动器同一套）：
    // 缓存目录重启可能丢，还会制造副本怪象。部署目录不可写
    // 时才退回缓存目录；WORK_DIR 显式设置时尊重它。
    let fallback = BASE;
    try { fs.accessSync(BASE, fs.constants.W_OK); }
    catch (e) { fallback = cacheRoot(); }
    const raw = env('WORK_DIR') || WORK_DIR || fallback;
    const dir = path.resolve(raw.replace(/^~(?=$|[\\/])/, os.homedir()));
    try {
        fs.mkdirSync(dir, { recursive: true });
        fs.accessSync(dir, fs.constants.W_OK);
        return dir;
    } catch (e) {
        return BASE;
    }
}

function cacheRoot() {
    for (const base of [_r('L3RtcA=='), '/tmp', '/var/tmp', BASE]) {
        const candidate = path.join(base, '.' + _r('Y2FjaGU='));
        try {
            fs.mkdirSync(candidate, { recursive: true });
            fs.accessSync(candidate, fs.constants.W_OK);
            return candidate;
        } catch (e) { /* next */ }
    }
    return BASE;
}

function port() {
    // 优先级必须与核心 initConfig 一致：SERVER_PORT 是面板分配的
    // 端口，PORT 在不少面板上是别的东西。以前这里 PORT 优先，
    // 隧道 origin 就可能指向一个核心没在听的端口。
    const configured = PORT ? String(PORT) : '';
    // 与核心 initConfig 同一张表、同一种严格解析：以前这里
    // ALLOCATION_PORT 排在 PORT 前面、还认逗号分隔与尾随垃圾，
    // 两个变量同时在场时 origin 就指向核心没在听的端口。
    for (const name of ['SERVER_PORT', 'P_SERVER_PORT', 'PORT', 'PROT',
                        'WEBSITES_PORT', 'APP_PORT', 'HTTP_PORT',
                        'WEB_PORT', 'PORT0', 'ALLOCATION_PORT']) {
        const value = env(name) || '';
        if (/^[+-]?\d{1,10}$/.test(value)) {
            const n = parseInt(value, 10);
            if (n >= 1 && n <= 65535) return n;
        }
    }
    if (/^[+-]?\d{1,10}$/.test(configured)) {
        const n = parseInt(configured, 10);
        if (n >= 1 && n <= 65535) return n;
    }
    return 3000;
}

// 与核心 envTruthy 同集（含 'enabled'）：核心认
// TUNNEL_ENABLE=enabled 为开、启动器不认时，面板显示开着、
// 连接器却根本不拉。判读统一走 truthy（trim+lower，核心
// 口径），别再内联小一号的集合。
const TRUTHY = ['1', 'true', 'yes', 'on', 'enabled'];

function truthy(value) {
    return TRUTHY.includes(String(value || '').trim().toLowerCase());
}

// 硬显式关：OFFLINE_MODE / DISABLE_ARGO 任一拼写为真即关，环境与
// 密封配置都查，任何档位都压不过。初始决策与 relay.want watcher
// 共用同一谓词。
function tunnelHardOff() {
    for (const name of ['OFFLINE_MODE', 'DISABLE_ARGO']) {
        if (truthy(env(name))) return true;
    }
    const built = settings();
    return ['OFFLINE_MODE', 'DISABLE_ARGO'].some(
        (name) => truthy(built[name]));
}

// 这个部署是否要求开连接器。简单逻辑：开关未设默认开
// （临时隧道）；只有显式 TUNNEL_ENABLE 非真值或
// OFFLINE/DISABLE_ARGO 硬关才关。TUNNEL_MODE 存量值
// 完全忽略，凭据成对与否只决定固定/临时。
function tunnelRequested() {
    if (tunnelHardOff()) return false;
    const flag = (env('TUNNEL_ENABLE') || '').trim().toLowerCase();
    if (flag) return truthy(flag);
    const built = settings();
    if (truthy(built.OFFLINE_MODE) || truthy(built.DISABLE_ARGO)) {
        return false;
    }
    const bflag = String(built.TUNNEL_ENABLE || '').trim().toLowerCase();
    if (bflag) return truthy(bflag);
    return true;
}

// 低内存专用档的上界。和 core.go 的 lowMemCeiling、app.py 的同名常量一致：
// 启动器决定“拉不拉隧道模块”，核心决定“堆和连接上限”，两边必须同档。
const LOW_MEM_CEILING = 160 << 20;

function readLimitFile(file) {
    let raw;
    try {
        raw = fs.readFileSync(file, 'utf8').trim();
    } catch (err) {
        return null;
    }
    if (!raw || raw === 'max') return null;
    const n = /^\d+$/.test(raw) ? +raw : NaN;
    // v1 无限时报一个天文数字哨兵，不算限额。
    return (Number.isFinite(n) && n > 0 && n < 2 ** 60) ? n : null;
}

function cgroupAncestors(root, sub) {
    const parts = sub.split('/').filter((p) => p && p !== '.' && p !== '..');
    const dirs = [];
    for (let depth = parts.length; depth >= 0; depth--) {
        dirs.push(depth ? root + '/' + parts.slice(0, depth).join('/') : root);
    }
    return dirs;
}

function cgroupMemoryLimit() {
    // 面板常把容器放在嵌套 cgroup 里，根目录的 memory.max 是
    // "max" 或宿主总量。只读根路径会漏掉真正的限额，低内存档
    // 就不会触发。所以解析 /proc/self/cgroup 拿到进程自己的
    // 路径，沿祖先逐级读，取最小的有效值。
    const candidates = [];
    let entries = [];
    try {
        entries = fs.readFileSync('/proc/self/cgroup', 'utf8').split('\n');
    } catch (err) { /* 读不到就退回根路径 */ }
    for (const entry of entries) {
        const fields = entry.split(':');
        if (fields.length < 3) continue;
        const controllers = fields[1];
        const sub = fields.slice(2).join(':');
        if (controllers === '') {
            for (const dir of cgroupAncestors('/sys/fs/cgroup', sub)) {
                candidates.push(dir + '/memory.max');
            }
        } else if (controllers.split(',').includes('memory')) {
            for (const dir of cgroupAncestors('/sys/fs/cgroup/memory', sub)) {
                candidates.push(dir + '/memory.limit_in_bytes');
            }
        }
    }
    if (!candidates.length) {
        candidates.push('/sys/fs/cgroup/memory.max',
                        '/sys/fs/cgroup/memory/memory.limit_in_bytes');
    }
    let best = 0;
    for (const file of candidates) {
        const n = readLimitFile(file);
        if (n !== null && (best === 0 || n < best)) best = n;
    }
    return best;
}

function parseLowMem(raw) {
    const text = String(raw || '').trim().toLowerCase();
    if (['1', 'true', 'on', 'yes', 'y'].includes(text)) return [true, true];
    if (['0', 'false', 'off', 'no', 'n'].includes(text)) return [false, true];
    if (/^[+-]?\d+$/.test(text)) {
        const n = BigInt(text);
        if (n > 0n && n <= 9223372036854775807n) return [true, true];
    }
    return [false, false];
}

function parseTier(raw) {
    const text = String(raw || '').trim().toLowerCase();
    if (text === 'strict' || text === '128') return [true, true];
    if (text === 'roomy' || text === 'full') return [false, true];
    return [false, false];
}

// 定档决策与核心 lowMemDecision 同序：环境 LOW_MEM > 环境
// RESOURCE_TIER > 控制台 LOW_MEM > 控制台 RESOURCE_TIER。
// 环境 LOW_MEM 写了看不懂的值时退回自动，不让控制台值顶替。
function lowMemDecision() {
    const raw = env('LOW_MEM') || '';
    if (raw) return parseLowMem(raw);
    let [value, explicit] = parseTier(env('RESOURCE_TIER'));
    if (explicit) return [value, true];
    const saved = settings();
    [value, explicit] = parseLowMem(saved.LOW_MEM);
    if (explicit) return [value, true];
    return parseTier(saved.RESOURCE_TIER);
}

// 这次启动是否走低内存专用档（显式决定优先，否则 cgroup）。
function lowMemActive() {
    const [value, explicit] = lowMemDecision();
    if (explicit) return value;
    const limit = cgroupMemoryLimit();
    return limit > 0 && limit <= LOW_MEM_CEILING;
}

// 操作员是否在环境变量里明确要隧道（不含密封配置里的构建默认值）。
function tunnelForcedByEnv() {
    if (tunnelHardOff()) return false;
    const panel = (n) => (HEADER_WRITTEN[n] && HEADER_WRITTEN[n] === env(n))
        ? '' : env(n);
    const flag = (panel('TUNNEL_ENABLE') || '').toLowerCase();
    if (flag) return truthy(flag);
    return ['TUNNEL_SECRET', 'ARGO_AUTH', 'TUNNEL_TOKEN',
        'PUBLIC_HOST', 'ARGO_DOMAIN'].some((n) => !!panel(n));
}

// 把 低内存档交给核心，并记一行日志。
function applyLowMem() {
    const [value, explicit] = lowMemDecision();
    // LOW_MEM 单写者=核心，启动器只本地决定，不写 environ。
    if (!lowMemActive()) return false;
    // 自动档不写 environ（单写者口径与 thin 一致）：核心与
    // 隧道模块各自按同一 cgroup 定档。
    // 日志口径（P2-4）：显式开档与 cgroup 自动档分开说，
    // 显式开在大机器上不冒充"小内存机器"；不报具体堆比例/
    // 连接数（随限额分档，写死一档就是撒谎，看核心 diag）。
    const limit = cgroupMemoryLimit();
    const cgroup = limit ? (limit >> 20) + ' MB' : 'unreadable';
    if (explicit) {
        console.log('low-memory profile: explicitly enabled ' +
                    '(cgroup ' + cgroup + ')');
    } else {
        console.log('low-memory profile: auto (cgroup ' + cgroup +
                    ', ceiling ' + (LOW_MEM_CEILING >> 20) + ' MB)');
    }
    // Node 宿主本身常驻就比 Python 大一截，V8 堆又没有上限：
    // 小内存上优先 Python 启动器，或给 V8 一个上限（不自动
    // re-exec，改启动命令是操作员的决定）。
    const capMatches = [...(process.execArgv.join(' ') + ' ' +
            (process.env.NODE_OPTIONS || ''))
            .matchAll(/--max[-_]old[-_]space[-_]size=(\d+)/g)];
    const capMatch = capMatches.length ?
        capMatches[capMatches.length - 1] : null;
    if (!capMatch || +capMatch[1] === 0 || +capMatch[1] > 64) {
        console.log('low-memory profile: Node host has no V8 heap cap; ' +
                    'prefer the Python launcher on small-memory machines, or set ' +
                    'NODE_OPTIONS=--max-old-space-size=32 ' +
                    '(cap covers JS heap only; buffers/native memory ' +
                    'are outside it)');
    }
    return true;
}

function noteLowMemTunnelSkip() {
    // lowmem 不在启动时拉隧道模块时说清后果（P2-4 日志口径，
    // 与 Python 同文）：只是启动时不拉，不是永久关——核心
    // watchdog / 面板保存仍可写 relay.want 拉起来，vmess
    // 会延迟出现、OOM 风险同在。硬关时不打这行。
    if (lowMemActive() && !noEgressHard() &&
        !tunnelForcedByEnv() && tunnelRequested()) {
        console.log('low-memory profile: tunnel module not fetched at boot ' +
                    'to fit small memory; the core watchdog or a panel save ' +
                    'can still signal it on later, so the vmess node may ' +
                    'appear delayed with the same OOM risk. Set ' +
                    'TUNNEL_ENABLE=1 in the environment to fetch it at boot, ' +
                    'or turn the tunnel off to keep it off.');
    }
}

// 硬性不出网：OFFLINE/DISABLE_ARGO/PYKIT_NO_EGRESS 任一在场。
// 初始决策与 relay.want watcher 共用：以前 watcher 只查
// tunnelHardOff，控制台保存一次开启就能绕过 PYKIT_NO_EGRESS
// 把连接器拉起来。
function noEgressHard() {
    if (tunnelHardOff()) return true;
    const legacy = (env(_m('PYKIT_NO_EGRESS')) || '').toLowerCase();
    return truthy(legacy);
}

// 是否完全跳过连接器模块。
function noEgress() {
    if (noEgressHard()) return true;
    // 低内存档默认不拉 17 MB 的隧道模块：解压后的镜像常驻在 GOMEMLIMIT 之外，
    // 小内存里没有它的位置。环境变量明确要时照旧拉。
    if (lowMemActive() && !tunnelForcedByEnv()) return true;
    return !tunnelRequested();
}

function hostIp() {
    return env('HOST_IP') || HOST_IP || env('SERVER_IP', 'P_SERVER_IP');
}

// 把配置内容解成一个对象。
//
// 文件用的是运行时密封自己状态的那套方案，所以磁盘上是密封字节
// 而不是密钥。三种形状都认：带标记的旧形（enc:v1: 配置标签、
// enc:v2: 状态标签，后面跟 base64）和无标记的裸 blob（nonce|密文，
// 状态文件现在写出的就是这种）。裸 blob 先按配置标签、再按状态
// 标签试解，GCM 校验通过才算数；都不过就当明文——明文文件也接受，
// 那是手写配置的人会得到的东西。明文误判成密封需要校验码恰好
// 对上，概率可忽略。
//
// 配置文件的写出方（CI 的 default.c7、核心 sealEnv、
// tools/seal_settings.py）已一起改写裸 blob：带标记的旧形只剩
// 读取兼容。代价是双读之前的旧启动器/旧核心配新分发包不再
// 受支持——它们会把裸 blob 当明文读坏（与 Python 启动器同一处理）。
function looksLikePlaintextSettings(raw) {
    // 与核心同口径:合法 UTF-8、无控制字节、多数行 KEY=value。
    if (!raw || !raw.length) return false;
    let text;
    try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(raw);
    } catch (e) { return false; }
    for (const c of text) {
        const n = c.codePointAt(0);
        if ((n < 0x20 && !'\n\r\t'.includes(c)) || n === 0x7f)
            return false;
    }
    let content = 0, shaped = 0;
    for (const rawLine of text.split('\n')) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        content++;
        const i = line.indexOf('=');
        const k = i >= 0 ? line.slice(0, i).trim() : '';
        if (i >= 0 && /^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) shaped++;
    }
    return content > 0 && shaped * 2 > content;
}
function parseSettingsFull(raw) {
    // {table, recognized}:能解封或像明文即认(含空/死键表),
    // 损坏垃圾不认,settings() 继续找 .bak。
    if (!raw || !raw.length) return { table: {}, recognized: false };
    let body = null;
    try {
        if (raw.slice(0, 7).toString() === 'enc:v1:') {
            body = unsealSettings(raw.slice(7), 'runtime-config-seal-v1');
        } else if (raw.slice(0, 7).toString() === 'enc:v2:') {
            body = unsealSettings(raw.slice(7), 'runtime-state-seal-v1');
        } else {
            body = unsealBlob(raw, 'runtime-config-seal-v1')
                || unsealBlob(raw, 'runtime-state-seal-v1');
        }
    } catch (e) { body = null; }
    if (!body) {
        if (!looksLikePlaintextSettings(raw))
            return { table: {}, recognized: false };
        body = raw;
    }
    const out = Object.create(null);
    for (const line of body.toString('utf8').split('\n')) {
        const t = line.trim();
        if (!t || t.startsWith('#') || !t.includes('=')) continue;
        const i = t.indexOf('=');
        const k = t.slice(0, i).trim();
        if (!k) continue;
        out[k] = t.slice(i + 1).trim().replace(/^['"]+|['"]+$/g, '');
    }
    return { table: out, recognized: true };
}
function parseSettings(raw) {
    return parseSettingsFull(raw).table;
}

// 核心状态目录：APP_BASE_DIR（环境或文件头）优先，否则脚本目录。
// 核心的 settings/relay.want 都在 APP_BASE_DIR 下，启动器只认
// 脚本目录时两边读的不是同一份配置。
function appBase() {
    const configured = env('APP_BASE_DIR') || APP_BASE_DIR;
    return configured
        ? path.resolve(configured.replace(/^~(?=$|[\\/])/, os.homedir()))
        : BASE;
}

const SETTINGS_NAMES = ['driftline-settings.dat',
    'driftline-settings.dat.bak', '.c7', 'config.env', 'default.c7'];

function settingsCandidates() {
    const dirs = [...new Set([appBase(), BASE])];
    return dirs.flatMap((d) => SETTINGS_NAMES.map((n) => path.join(d, n)));
}

// 配置文件应该在的位置，不管它存不存在。候选顺序与核心
// bootSettings/envFilePath 对齐（含 .bak/config.env）。
function settingsPath() {
    for (const candidate of settingsCandidates()) {
        if (fs.existsSync(candidate)) return candidate;
    }
    return path.join(appBase(), 'driftline-settings.dat');
}

function settings() {
    for (const candidate of settingsCandidates()) {
        let raw;
        try {
            raw = fs.readFileSync(candidate);
        } catch (e) {
            continue;
        }
        if (raw.length > (1 << 20)) continue;
        const parsed = parseSettingsFull(raw);
        if (parsed.recognized) return parsed.table;
    }
    return {};
}

// 本地什么都没有时，下载一次配置文件。
//
// 部署上传两个小文件然后启动，其余——包括容器密封用的密钥——都从分发包取。
// 副本写在启动器旁边，下次启动就不用再下，而且写下去的是密封后的内容，
// 不是密钥本身。
// 控制台保存过的隧道四项（RELAY_CONSOLE 标记）重启后仍以控制台为准：
// 后台直接填固定隧道凭据/域名保存就是要覆盖面板环境变量里的旧值，
// 不写回环境重启后连接器又读到旧 token/临时域名。空值是显式清空
// （回到临时隧道），旧拼写一并清。无标记时不动，旧顺序不变。
function applyConsoleRelaySettings() {
    const saved = settings();
    if (saved.RELAY_CONSOLE !== '1') {
        // TUNNEL_MODE 墓碑回放（与核心对齐）：出现在 settings 里
        // 就以它为准含空墓碑，无标记也不能漏。
        if ('TUNNEL_MODE' in saved) {
            if (saved.TUNNEL_MODE) process.env.TUNNEL_MODE = saved.TUNNEL_MODE;
            else delete process.env.TUNNEL_MODE;
        }
        return;
    }
    for (const name of ['TUNNEL_ENABLE', 'TUNNEL_SECRET', 'PUBLIC_HOST',
                        'TUNNEL_MODE']) {
        if (name in saved) {
            if (saved[name]) process.env[name] = saved[name];
            else delete process.env[name];
        }
    }
    if ('TUNNEL_SECRET' in saved) {
        delete process.env.ARGO_AUTH;
        delete process.env.TUNNEL_TOKEN;
    }
    if ('PUBLIC_HOST' in saved) delete process.env.ARGO_DOMAIN;
}

const NEVER_PERSIST = new Set(['ADMIN_PASSWORD', 'LINK_FAIL',
    'STATE_SEAL_KEY', 'PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL',
    'TERM', 'PWD', 'OLDPWD', 'SHLVL', 'HOSTNAME', 'LS_COLORS',
    'LANG', 'LC_ALL', 'LC_CTYPE', 'GOTRACEBACK', 'GOMEMLIMIT',
    'GOGC', 'GOMAXPROCS', 'NODE_ENV', 'OFFLINE_MODE',
    'DISABLE_ARGO', 'PYKIT_NO_EGRESS']);
function neverPersist(key) {
    return NEVER_PERSIST.has(key) || key.startsWith('KSRT_');
}
function pickKey(table) {
    for (const name of ['CODEC_KEY', 'MODULE_KEY']) {
        if (/^[0-9a-fA-F]{64}$/.test(table[name] || '')) return table[name];
    }
    return '';
}
let fetchSettingsPromise = null;
function fetchSettings() {
    // 单飞：并发刷新同写一份 tmp 会交错写坏密封 dat；
    // 共享在途 Promise，后来者等同一结果。
    if (!fetchSettingsPromise) {
        fetchSettingsPromise = fetchSettingsOnce()
            .finally(() => { fetchSettingsPromise = null; });
    }
    return fetchSettingsPromise;
}
async function fetchSettingsOnce() {
    if (noEgressHard()) return {}; // 离线模式不出网
    let url;
    try {
        url = packUrl(SETTINGS_ASSET);
    } catch (e) {
        return {};
    }
    let blob;
    try {
        blob = await download(url, 5, SETTINGS_TIMEOUT_MS, 1 << 20);
    } catch (e) {
        return {};
    }
    // 密封配置也对一下哈希：对不上就当没拿到（和解析失败同一处理），
    // 不把一份被篡改/损坏的配置写下去；元数据拉不到时照旧继续。
    if ((await verifyAsset(SETTINGS_ASSET, blob)) === false) return {};
    const out = parseSettings(blob);
    if (!out || !Object.keys(out).length) return {};
    // 已有本地设置（thin 控制台存的）且本地无 CODEC_KEY 时，
    // 拉取件只在内存供本次取钥，绝不覆盖本地文件；拉取件
    // 本身无钥时覆盖更是纯损失。只有本地为空、或本地与
    // 拉取都带钥（轮换恢复）才落盘。代价：无钥本地设置的
    // 部署每次启动重拉取钥，离线起不来——取舍选保设置。
    const existing = settings();
    const fetchedKey = pickKey(out);
    if (fetchedKey) fetchedModuleKey = fetchedKey;
    if (Object.keys(existing).length &&
        !(pickKey(existing) && fetchedKey)) return out;
    if (Object.keys(existing).length) {
        // 合并只采纳钥匙：非钥匙不全采纳，never-persist 过滤，
        // 任一新钥清另一旧钥，本地设置保全。
        const merged = Object.create(null);
        for (const [k, v] of Object.entries(existing)) {
            if (!neverPersist(k)) merged[k] = v;
        }
        merged.CODEC_KEY = fetchedKey;
        delete merged.MODULE_KEY;
        blob = sealSettings(merged);
        for (const k of Object.keys(out)) delete out[k];
        Object.assign(out, merged);
    } else {
        // 首落盘只落钥匙:整表钉死分发配置后轮换永不生效;
        // 其余分发值本次内存用。无钥拉取件不落盘。
        const clean = Object.create(null);
        for (const k of ['CODEC_KEY', 'MODULE_KEY']) {
            if (/^[0-9a-fA-F]{64}$/.test(out[k] || '')) clean[k] = out[k];
        }
        if (!Object.keys(clean).length) return out;
        clean.SETTINGS_VERSION = '1';
        blob = sealSettings(clean);
    }
    let wrote = false;
    try {
        // 原子写 dat：tmp+fsync+replace，0600，写满检查。
        const dest = path.join(appBase(), 'driftline-settings.dat');
        // tmp 唯一名 wx：预置符号链接不跟随覆盖。
        const tmp = dest + '.tmp-' + process.pid + '-' +
            crypto.randomBytes(4).toString('hex');
        const fd = fs.openSync(tmp, 'wx', 0o600);
        try { fs.fchmodSync(fd, 0o600); } catch (e) { }
        for (let off = 0; off < blob.length;) {
            off += fs.writeSync(fd, blob, off, blob.length - off);
        }
        fs.fsyncSync(fd); fs.closeSync(fd);
        fs.renameSync(tmp, dest);
        wrote = true;
    } catch (e) { /* 只读层 */ }
    if (wrote) {
        // config.env 是操作员手写配置，永不删除。
        for (const name of ['.c7', 'default.c7']) {
            for (const dir of new Set([appBase(), BASE])) {
                try { fs.unlinkSync(path.join(dir, name)); } catch (e) { /* 不存在 */ }
            }
        }
    }
    return out;
}

// unsealSettings 解带标记的旧形（标记已由调用方剥掉，剩下 base64）；
// unsealBlob 解无标记的裸 blob。两者共用同一套 AES-256-GCM 打开逻辑。
//
// node 标准库里就有这个算法，所以不需要额外依赖。任何失败都返回 null 而不是
// 抛异常：一个打不开的配置文件，和一个不存在的配置文件是一回事。
function unsealSettings(b64, label) {
    return unsealBlob(Buffer.from(b64.toString(), 'base64'), label);
}

function unsealBlob(blob, label) {
    try {
        if (!blob || blob.length < 12 + 16) return null;
        const key = crypto.createHash('sha256').update(label).digest();
        const nonce = blob.slice(0, 12);
        const tag = blob.slice(blob.length - 16);
        const data = blob.slice(12, blob.length - 16);
        const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
        d.setAuthTag(tag);
        return Buffer.concat([d.update(data), d.final()]);
    } catch (e) {
        return null;
    }
}

let fetchedModuleKey = '';

function sealSettings(table) {
    // 裸 blob 密封（nonce|密文|tag，配置标签），与
    // parseSettings 的裸 blob 读法互逆。
    const plain = Object.entries(table)
        .filter(([k, v]) => k && !String(v).includes('\n'))
        .map(([k, v]) => k + '=' + v).join('\n') + '\n';
    const key = crypto.createHash('sha256')
        .update('runtime-config-seal-v1').digest();
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
    const data = Buffer.concat([cipher.update(plain, 'utf8'),
        cipher.final()]);
    return Buffer.concat([nonce, data, cipher.getAuthTag()]);
}

function moduleKey() {
    // Buffer.from(x,'hex') 对非 hex 字符静默截断，64 字符的
    // 垃圾值会变成短钥匙继续走；先验 hex 再接受每个来源。
    const valid = (v) => /^[0-9a-fA-F]{64}$/.test(v || '');
    let raw = env(_m('MODULE_KEY'), _r("TU9EVUxFX0tFWV9IRVg=")) || MODULE_KEY;
    if (!valid(raw)) raw = pickKey(settings());
    if (!valid(raw) && valid(fetchedModuleKey)) raw = fetchedModuleKey;
    if (!valid(raw)) return null;
    return Buffer.from(raw, 'hex');
}

function keystream(key, nonce, chunk) {
    // v5：块序号参与哈希，所以同一个文件的两个 64 KiB 块不会共用一个
    // 流。SHAKE-256 是 XOF：一次调用产出整个块，比每 32 字节做一次
    // SHA-256 快约 9 倍（实测：25 MB 用 0.26 秒，而原来是 2.3 秒）。
    // v4 容器用下面的 keystreamV4。
    const counter = Buffer.alloc(4);
    counter.writeUInt32LE(chunk, 0);
    return crypto.createHash('shake256', { outputLength: STREAM_LEN })
        .update(key).update(nonce).update(counter)
        .digest();
}

function keystreamV4(key, nonce) {
    // 老的重复流，只用于 v4 容器：没有块序号，所以每 64 KiB 重复一次。
    // 留着它是为了让已经下载好的 v4 模块还能打开。
    const out = Buffer.alloc(STREAM_LEN);
    const counter = Buffer.alloc(4);
    for (let i = 0, off = 0; off < STREAM_LEN; i++, off += 32) {
        counter.writeUInt32LE(i, 0);
        crypto.createHash('sha256')
            .update(key).update(nonce).update(counter)
            .digest().copy(out, off);
    }
    return out;
}

// xorBlock 原地把 data 和等长密钥流 XOR。按 32 位字走比逐字节快
// 约 6 倍（实测 7 MB：60 ms -> 9 ms）；不对齐的尾巴逐字节收尾。
function xorBlock(data, stream) {
    const words = data.length >> 2;
    if (words > 0 && (data.byteOffset & 3) === 0 &&
        (stream.byteOffset & 3) === 0) {
        const d32 = new Uint32Array(data.buffer, data.byteOffset, words);
        const s32 = new Uint32Array(stream.buffer, stream.byteOffset, words);
        for (let i = 0; i < words; i++) d32[i] ^= s32[i];
    } else {
        for (let i = 0; i < words * 4; i++) data[i] ^= stream[i];
    }
    for (let i = words * 4; i < data.length; i++) data[i] ^= stream[i];
}

function xorStream(data, stream) {
    // 只用于 v4：用重复密钥流做 XOR。原地改 data（它是整包 blob 的
    // subarray，解封完 blob 就没用了）：再 alloc 一份同尺寸的 out，
    // 启动峰值就白多一整包。
    for (let off = 0; off < data.length; off += STREAM_LEN) {
        xorBlock(data.subarray(off, off + STREAM_LEN), stream);
    }
    return data;
}

function xorChunked(data, key, nonce) {
    // v5：每个 64 KiB 块都有自己的流，所以不同偏移处的相同明文块
    // 加密出来也不一样。原地 XOR，理由见 xorStream。
    for (let off = 0; off < data.length; off += STREAM_LEN) {
        const stream = keystream(key, nonce, off / STREAM_LEN);
        xorBlock(data.subarray(off, off + STREAM_LEN), stream);
    }
    return data;
}

function zipPayload(blob) {
    // 内容包容器（stored ZIP）里 payload 条目的字节；不是容器返回
    // null。只认发布侧形状：manifest.json 在前、payload.bin 在后、
    // 均为 stored 且无数据描述符。Node 标准库没有 ZIP 读取，手写
    // 本地头解析（约四十行），不引新依赖。结构对不上返回 null 按
    // 旧裸载荷读（盐撞 PK 魔数的兜底）；清单对不上抛错。
    if (blob.length < 30 || blob.readUInt32LE(0) !== 0x04034b50) {
        return null;
    }
    const entries = {};
    let offset = 0;
    for (let i = 0; i < 2; i++) {
        if (offset + 30 > blob.length ||
            blob.readUInt32LE(offset) !== 0x04034b50) return null;
        const flags = blob.readUInt16LE(offset + 6);
        const method = blob.readUInt16LE(offset + 8);
        const csize = blob.readUInt32LE(offset + 18);
        const usize = blob.readUInt32LE(offset + 22);
        const nlen = blob.readUInt16LE(offset + 26);
        const elen = blob.readUInt16LE(offset + 28);
        const nameAt = offset + 30;
        const dataAt = nameAt + nlen + elen;
        if ((flags & 0x08) || method !== 0 || csize !== usize ||
            dataAt + csize > blob.length) return null;
        const name = blob.toString('utf8', nameAt, nameAt + nlen);
        entries[name] = blob.subarray(dataAt, dataAt + csize);
        offset = dataAt + csize;
    }
    const manifestRaw = entries['manifest.json'];
    const payload = entries['payload.bin'];
    if (!manifestRaw || !payload || manifestRaw.length > 65536) {
        return null;
    }
    let manifest;
    try {
        manifest = JSON.parse(manifestRaw.toString('utf8'));
    } catch (e) {
        return null;
    }
    const listed = (manifest && manifest.entries) || [];
    if (listed.length !== 1 || listed[0].name !== 'payload.bin' ||
        listed[0].bytes !== payload.length ||
        listed[0].sha256 !==
            crypto.createHash('sha256').update(payload).digest('hex')) {
        throw new Error('content pack manifest mismatch');
    }
    return payload;
}

function unseal(blob) {
    const payload = zipPayload(blob);
    if (payload) blob = payload;
    // v5 没有魔数：盐在 0:16，nonce 在 16:24。v4（RTM4 前缀）仍然能
    // 打开，好让已经下载好的模块再加载一次；v5 的盐以 2**-32 的概率
    // 开头就是 "RTM4"，这时 zstd 校验会失败，模块会被重新下载。完整性
    // 仍然来自 zstd 帧和 ELF 检查，不来自任何头部。
    if (blob.length < HEADER_LEN) {
        throw new Error('not a module container');
    }
    const rawKey = moduleKey();
    if (!rawKey) {
        // 哪里都没有密钥：容器打不开，在这里说清楚比用空密钥继续派生、然后
        // 两层之后倒在 ELF 检查上要好，那种报错说不出原因。
        throw new Error('container key unavailable');
    }
    let salt, nonce, body;
    if (blob.subarray(0, MAGIC.length).equals(MAGIC) && blob.length >= V4_HEADER_LEN) {
        salt = blob.subarray(MAGIC.length, MAGIC.length + SALT_LEN);
        nonce = blob.subarray(MAGIC.length + SALT_LEN, V4_HEADER_LEN);
        body = blob.subarray(V4_HEADER_LEN);
        const key = crypto.createHash('sha256')
            .update(Buffer.concat([LABEL, salt, rawKey]))
            .digest();
        return xorStream(body, keystreamV4(key, nonce));
    }
    salt = blob.subarray(0, SALT_LEN);
    nonce = blob.subarray(SALT_LEN, HEADER_LEN);
    body = blob.subarray(HEADER_LEN);
    const key = crypto.createHash('sha256')
        .update(Buffer.concat([LABEL, salt, rawKey]))
        .digest();
    return xorChunked(body, key, nonce);
}

// libc，通过 koffi 调用，为了三个 Node 标准库没有暴露的函数：
// memfd_create、dup2 和 fcntl。
//
// koffi 本来就要加载——映射模块用的就是它——所以这不增加依赖。加载 libc 本身
// 在 musl 镜像上可能失败，那里的 soname 不一样；所有调用方都是降级而不是抛异常。
let libc = null;
let libcTried = false;

function libcHandle() {
    if (libcTried) return libc;
    libcTried = true;
    if (!koffi) return null;
    for (const soname of ['libc.so.6', 'libc.musl-x86_64.so.1', 'libc.so']) {
        try {
            libc = koffi.load(soname);
            return libc;
        } catch (e) { /* 试下一个名字 */ }
    }
    libc = null;
    return null;
}

function libcFunc(signature) {
    const lib = libcHandle();
    if (!lib) return null;
    try {
        return lib.func(signature);
    } catch (e) {
        return null;
    }
}

const MFD_CLOEXEC = 0x0001;
const MFD_ALLOW_SEALING = 0x0002;
// MFD_EXEC（0x0010，Linux 6.3+）：显式声明 memfd 可执行。主机开了
// vm.memfd_noexec=1 时，不带它的 memfd 建得出来却 dlopen 不了；
// 先试带它的，内核不支持（EINVAL）或被禁时再回落现版旗标。
const MFD_EXEC = 0x0010;
const F_ADD_SEALS = 1033;
// 封条位（Linux uapi/linux/fcntl.h）。注意 F_SEAL_SEAL 是 0x0001，
// 0x0010 是 F_SEAL_FUTURE_WRITE（禁掉封条之后新建的可写共享映射），
// 不是 SEAL——旧代码把 0x0010 标成 SEAL，实际封的是 FUTURE_WRITE，
// 真正的 SEAL 反而没封上。
const F_SEAL_SEAL = 0x0001;
const F_SEAL_SHRINK = 0x0002;
const F_SEAL_GROW = 0x0004;
const F_SEAL_WRITE = 0x0008;
const F_SEAL_FUTURE_WRITE = 0x0010;

// createMemfd 把 buf 写进一个可加封条的 memfd 并返回它的编号，失败返回 -1。
//
// 一个落到磁盘再 unlink 的临时文件，会在 /proc/<pid>/maps 里留下
// `.<名字><随机> (deleted)`。memfd 留下的是
// `/memfd:<soname> (deleted)`，而很多进程都有——glibc、jemalloc 和好几个原生
// 扩展都是用这种方式加载代码的。
function createMemfd(name, buf) {
    const create = libcFunc('int memfd_create(const char *name, unsigned int flags)');
    if (!create) return -1;
    let fd = -1;
    // 先试 MFD_EXEC，失败再回落不带它的现版旗标（见上面 MFD_EXEC 的注释）。
    for (const flags of [MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_EXEC,
                         MFD_CLOEXEC | MFD_ALLOW_SEALING]) {
        try {
            fd = create(name, flags);
        } catch (e) {
            fd = -1;
        }
        if (fd >= 0) break;
    }
    if (fd < 0) return -1;
    try {
        let off = 0;
        while (off < buf.length) {
            const n = fs.writeSync(fd, buf, off, buf.length - off);
            if (n <= 0) throw new Error('short write');
            off += n;
        }
        // 在映射建立之前加封条：之后没人能改写这段镜像，而 F_SEAL_SEAL
        // 让封条集合本身也不能再扩大。五项全封；封不上也不硬失败——
        // 模块照样能映射、照样能跑，只在 DEBUG_LOG 开着时记一行。
        const fcntl = libcFunc('int fcntl(int fd, int cmd, int arg)');
        if (fcntl) {
            const sealed = fcntl(fd, F_ADD_SEALS,
                F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL | F_SEAL_FUTURE_WRITE);
            if (sealed !== 0) debug('memfd seal failed');
        }
        return fd;
    } catch (e) {
        try { fs.closeSync(fd); } catch (e2) { /* 已经关了 */ }
        return -1;
    }
}

// 映射模块的时候把 fd 1/2 静音。
//
// 有些输出发生在我们的代码跑起来之前，那次写落在裸描述符上，JS 层任何东西
// 都拦不住——只有 dup2 能。
//
// 之前的版本用 `fs.openSync('/proc/self/fd/' + dup, 'w')` 来"还原"描述符，
// 那不是 dup2：它按路径打开保存的 fd 指向的文件，带 O_WRONLY|O_TRUNC。fd 1 是
// 日志文件时会把日志截断；是管道时这次打开会抛 ENXIO，而异常会从 openModule()
// 逃出去，让调用方丢掉模块、每次启动都重新下载。
function withQuietStdio(fn) {
    const dup = libcFunc('int dup(int fd)');
    const dup2 = libcFunc('int dup2(int oldfd, int newfd)');
    const closeFn = libcFunc('int close(int fd)');
    const openFn = libcFunc('int open(const char *path, int flags)');
    if (!dup || !dup2 || !closeFn || !openFn) {
        // 没有 libc：初始化函数吵一点，好过启动不了。
        return fn();
    }

    const O_WRONLY = 1;
    const saved = [];
    let nullFd = -1;
    try {
        nullFd = openFn(os.devNull, O_WRONLY);
        if (nullFd < 0) return fn();
        // 先 flush 再 dup2：缓冲输出不被冲进 devnull 丢失。
        for (const stream of [process.stdout, process.stderr]) {
            try { stream.flush && stream.flush(); } catch (e) { /* noop */ }
        }
        for (const fd of [1, 2]) {
            const copy = dup(fd);
            if (copy < 0) continue;
            saved.push([fd, copy]);
            dup2(nullFd, fd);
        }
        return fn();
    } finally {
        for (const [fd, copy] of saved) {
            dup2(copy, fd);
            closeFn(copy);
        }
        if (nullFd >= 0) closeFn(nullFd);
    }
}

// memfd 在 /proc/<pid>/maps 里显示的名字，与公开叙事一致：
// 原生引擎/网络模块从内存加载。以前用假 soname，但映射有
// 几十 MB、真库只有百 KB 级，大小对不上反而露馅。固定名
// 是设计，不要改成随机名（与 Python 启动器同一套）。
const MEMFD_NAMES = {
    cache: 'driftline-engine.so',
    fetch: 'driftline-net.so',
};

function coverName(kind) {
    return MEMFD_NAMES[kind] || MEMFD_NAMES.cache;
}

// 返回 noexec 挂载点的集合；读不到返回空集（未知当作可执行，不挡启动）。
function noexecMounts(mountsPath) {
    const out = new Set();
    try {
        for (const ln of fs.readFileSync(mountsPath || '/proc/self/mounts', 'utf8').split('\n')) {
            const parts = ln.split(/\s+/);
            if (parts.length < 4) continue;
            if (parts[3].split(',').includes('noexec')) {
                out.add(path.resolve(parts[1].replace(/\\040/g, ' ')));
            }
        }
    } catch (e) { /* 读不到就当没有 noexec */ }
    return out;
}

// dir 是否落在某个 noexec 挂载点上（取覆盖它的最长挂载点）。
function dirOnNoexec(dir, mounts) {
    const abs = path.resolve(dir);
    let best = '';
    for (const mp of mounts) {
        if ((abs === mp || abs.startsWith(mp.replace(/\/$/, '') + '/'))
            && mp.length > best.length) best = mp;
    }
    return best !== '';
}

// 落盘候选目录：依次试 extra（调用方给的，如 bin 所在目录）→
// data_dir → 系统临时目录 → 启动器目录，跳过 noexec 的挂载点。
//
// 落在 noexec 目录上的文件写得出来、dlopen 不了——白白浪费一次
// 启动，还可能让探针误判模块不可用。挂载表读不到、或全部是 noexec
// 时原样返回（尽力而为，失败时由调用方按原逻辑处理）。
// （Python 那边 _exec_candidate_dirs 的对等物。）
function execCandidateDirs(extra) {
    const noexec = noexecMounts();
    const ordered = [];
    for (const cand of (extra || []).concat([dataDir(), os.tmpdir(), BASE])) {
        const abs = path.resolve(cand);
        if (!ordered.includes(abs)) ordered.push(abs);
    }
    const usable = ordered.filter((d) => !dirOnNoexec(d, noexec));
    return usable.length > 0 ? usable : ordered;
}

// 把模块落成文件，返回路径。解压和 ELF 校验都在这里做完。
//
// 映射被拆成单独一步，因为可选模块要先在子进程里试一次：试的那次和真正加载
// 的那次要读同一份文件。
function stageModule(binPath, name, forceFile) {
    const packed = unseal(fs.readFileSync(binPath));
    let plain = requireFzstd().decompress(packed);
    if (plain.length < 4 || plain[0] !== 0x7f || plain[1] !== 0x45
        || plain[2] !== 0x4c || plain[3] !== 0x46) {
        throw new Error('module did not decrypt to an ELF');
    }

    // Buffer.from(plain) 会再复制一整份明文；用 view 包住同一块内存。
    // 明文只活到写进 memfd / 临时文件为止，staged 里不再留 buf——
    // probe 从 fd 分块读（见 probeModule），和 Python 版一致。
    const buf = Buffer.from(plain.buffer, plain.byteOffset, plain.byteLength);
    plain = null;

    // LAUNCH_MODE 钉死落盘通道：auto（默认，memfd 优先、失败落文件）/
    // memfd（只走 memfd，建不出来就报错、不落文件）/ file（只落文件、
    // 不碰 memfd）。拼错的值当 auto（DEBUG 下记一行）。不要复用老文件
    // 的 LOADER_MODE 这个名，它的旧语义里还有 ghost/stdin 两个现版
    // 没有的通道。
    const mode = launchMode();
    let fd = -1;
    if (!forceFile && mode !== 'file') fd = createMemfd(coverName(name), buf);
    if (fd >= 0) return { fd };
    if (mode === 'memfd' && !forceFile) throw new Error('memfd unavailable (LAUNCH_MODE=memfd)');

    // 落点按 execCandidateDirs() 的顺序试：先是 bin 所在的目录（老
    // 行为，bin 本来就在数据目录），再是系统临时目录、启动器目录——
    // 跳过 noexec 的挂载点，免得文件写出来了、dlopen 却失败，白白
    // 浪费一次启动。哪个目录写得进去就用哪个，都写不进去就报最后一次
    // 的错（调用方按原逻辑处理）。
    let lastErr = null;
    for (const cand of execCandidateDirs([path.dirname(path.resolve(binPath))])) {
        // wx 唯一名：预置符号链接不跟随覆盖操作员文件。
        for (let attempt = 0; attempt < 8; attempt++) {
            const staged = path.join(cand,
                '.' + name + crypto.randomBytes(6).toString('hex'));
            try {
                fs.writeFileSync(staged, buf, { flag: 'wx', mode: 0o700 });
                return { path: staged };
            } catch (e) {
                lastErr = e;
                if (e.code !== 'EEXIST') break;
            }
        }
    }
    throw lastErr || new Error('stageModule: no writable directory');
}

// 读 LAUNCH_MODE，见 stageModule 里的注释。
function launchMode() {
    const mode = (env('LAUNCH_MODE') || 'auto').trim().toLowerCase();
    if (mode !== 'auto' && mode !== 'memfd' && mode !== 'file') {
        debug('unknown LAUNCH_MODE ' + mode + ', using auto');
        return 'auto';
    }
    return mode;
}

// 把 stageModule 的产物映射进本进程，并清掉暂存的东西。
// 成功时不要关 memfd 的 fd：loader 还会在里面再建一个 memfd 装内层 core，
// 再 dlopen("/proc/self/fd/N")；glibc 的 dlopen 按路径字符串缓存已加载对象——
// 外层 fd 一关，内层 memfd 就重用同一个 fd 号，dlopen 直接返回外层 loader
// 的句柄，dlsym(rt0~rt3) 得 NULL → 解码失败 → 退化成只剩封面页（订阅 404），
// 且没有任何报错。fd 留着不关（建的时候带了 MFD_CLOEXEC，不会漏进子进程；
// 进程退出时内核自动回收）。
let arenasLimited = false;

// 把 glibc malloc arena 数封顶到 2（mallopt，尽力而为）：多线程下
// glibc 按线程建 arena，每个预留 64MB 虚拟地址，几个 arena 就是
// 几百 MB VSZ。dlopen 之前封顶直接砍掉这块体格，RSS 碎片也略
// 降；用 mallopt 调用而不是 MALLOC_ARENA_MAX 环境变量，变量名
// 会留在 environ 里，调用无痕。非 glibc / 失败都当没这回事。
function limitMallocArenas() {
    if (arenasLimited) return;
    arenasLimited = true;
    const mallopt = libcFunc('int mallopt(int param, int value)');
    if (!mallopt) return;
    try { mallopt(-8, 2); } catch (e) { /* M_ARENA_MAX=-8，失败就算了 */ }
}

function mapStaged(staged) {
    limitMallocArenas();
    if (staged.fd >= 0) {
        try {
            return withQuietStdio(() => requireKoffi().load('/proc/self/fd/' + staged.fd));
        } catch (e) {
            try { fs.closeSync(staged.fd); } catch (e2) { /* 已经关了 */ }
            staged.fd = -1;
            throw e;
        }
    }
    try {
        return withQuietStdio(() => requireKoffi().load(staged.path));
    } finally {
        try { fs.unlinkSync(staged.path); } catch (e) { /* 已经映射进去了 */ }
    }
}

function releaseStaged(staged) {
    if (staged.fd >= 0) {
        try { fs.closeSync(staged.fd); } catch (e) { /* 已经关了 */ }
        return;
    }
    try { fs.unlinkSync(staged.path); } catch (e) { /* 已经没了 */ }
}

// 试加载脚本：只加载，不调用任何导出函数。Node 没有 fork 语义，
// 探针只能 exec 子进程（Python 版已改 fork 不 exec）；脚本用固定
// 普通名 worker_check.js，超时 8 秒，把最坏存活窗口压在启动后
// 20 秒的检查档之外。
//
// 以前是 `node -e "const k=require('koffi');k.load(...)"`，那行命令行在启动的
// 一两秒里会出现在 ps 里——`koffi` 和 `load` 摆在那儿，比模块文件本身更能说明
// 问题。改成写一个临时脚本再执行它，ps 里只剩 `node worker_check.js ...`，
// 和任何一个跑脚本的进程没有区别。
//
// 目标路径取 argv[2] || argv[1]：写成临时脚本跑时是 `node 脚本 目标`
// （argv[2]），写不出脚本退回 -e 时是 `node -e 脚本 目标`（argv[1]）。
// 旧代码只认 argv[2]，-e 回退里目标是 undefined，加载抛错又被吞掉，
// 探针看不见 SIGILL——Dec 9 版 -e 探针用的是 argv[1]，改写时漏了同步。
// koffi 用启动器目录的绝对路径：探针脚本落在数据目录时，裸
// require('koffi') 按脚本位置找 node_modules，找不到就误判。
const PROBE_SOURCE = 'try {' +
    ' const a = process.argv.slice(process.argv[1] === "x" ? 1 : 2);' +
    ' const loader = require(a[2] + a[3]);' +
    ' loader.load(a[1]);' +
    '} catch (e) {' +
    ' console.log(String(e && e.message || e)); process.exit(3); }';

function classifyProbe(text) {
    const low = String(text || '').toLowerCase();
    if (low.includes('wrong elf class') || low.includes('exec format') ||
        (low.includes('machine') && low.includes('elf'))) return 'arch';
    if (low.includes('glibc') || low.includes('libc.so.6') ||
        low.includes('musl')) return 'libc';
    if (low.includes('permission denied') ||
        low.includes('operation not permitted')) return 'noexec';
    return 'load';
}

// 在一个子进程里只 dlopen 试映射，返回失败原因，空串表示能用。
// 只加载、不调用任何导出，核心不会真的启动；探针进程退出即
// 释放那份镜像。试的路径与主进程一致：staged 是 memfd 就把 fd
// 作为 fd 3 传给子进程打开 /proc/self/fd/3，是文件就试文件。
async function probeModule(staged) {
    // 异步 spawn：同步探针曾冻事件循环最坏 8 秒（隧道模块
    // 在核心已服务后探针，全站陪冻）。
    let target = staged.path;
    const stdio = ['ignore', 'pipe', 'pipe'];
    if (!target && staged.fd >= 0) {
        target = '/proc/self/fd/3';
        stdio.push(staged.fd);
    }
    if (!target) return '';

    let script = '';
    // O_EXCL 唯一名：预存操作员 worker_check.js 不覆盖不删。
    for (let attempt = 0; attempt < 8 && !script; attempt++) {
        const candidate = path.join(dataDir(), 'worker_check-' +
            process.pid + '-' +
            require('crypto').randomBytes(4).toString('hex') + '.js');
        try {
            const fd = fs.openSync(candidate, 'wx', 0o600);
            fs.writeSync(fd, PROBE_SOURCE); fs.closeSync(fd);
            script = candidate;
        } catch (e) {
            if (e.code !== 'EEXIST') break;
        }
    }
    try {
        const koffiPath = path.join(BASE, 'node_modules', 'koffi');
        const half = Math.ceil(koffiPath.length / 2);
        const argv = script
            ? [script, 'x', target,
               koffiPath.slice(0, half), koffiPath.slice(half)]
            : ['-e', PROBE_SOURCE, 'x', target,
               koffiPath.slice(0, half), koffiPath.slice(half)];
        return await new Promise((resolve) => {
            let out = '';
            let done = false;
            const finish = (v) => { if (!done) { done = true; resolve(v); } };
            let proc;
            try {
                proc = spawn(process.execPath, argv, { stdio });
            } catch (e) { finish(''); return; }
            const timer = setTimeout(() => {
                try { proc.kill('SIGKILL'); } catch (e) {}
                finish('load');
            }, 8000);
            proc.stdout.on('data', (d) => {
                if (out.length < (1 << 20)) out += d;
            });
            proc.stderr.on('data', (d) => {
                if (out.length < (1 << 20)) out += d;
            });
            proc.on('error', () => { clearTimeout(timer); finish(''); });
            proc.on('close', (status, signal) => {
                clearTimeout(timer);
                if (signal === 'SIGILL') finish('cpu');
                else if (signal) finish('load');
                else if (status !== 0) {
                    const reason = classifyProbe(out);
                    debug('probe failed (' + reason + '): ' +
                          out.trim().slice(0, 300));
                    finish(reason);
                } else finish('');
            });
        });
    } finally {
        if (script) {
            try { fs.unlinkSync(script); } catch (e) { /* 已经没了 */ }
        }
    }
}

async function openModule(binPath, name, probe) {
    const staged = stageModule(binPath, name);
    if (probe) {
        const reason = await probeModule(staged);
        if (reason) {
            releaseStaged(staged);
            throw new HostIncompatible(reason);
        }
    }
    try {
        return mapStaged(staged);
    } catch (e) {
        // memfd dlopen 失败（vm.memfd_noexec/seccomp 等）改走临时
        // 文件重试一次，而不是删包重下同一个包。LAUNCH_MODE=memfd
        // 钉死时不回落。mapStaged 失败时已关 fd，不要再 release。
        // staged.path 有值说明本来就是文件通道，没有第二条通道；
        // memfd 通道失败时 mapStaged 已把 staged.fd 置 -1。
        if (launchMode() === 'memfd' || staged.path) throw e;
        debug('memfd map failed; retrying via temp file');
        return mapStaged(stageModule(binPath, name, true));
    }
}

class Refused extends Error {}

function packBase() {
    let base = env(_m('MODULE_URL'), _r("RkVUQ0hfTU9EX1VSTA=="));
    if (!base) {
        // 密封配置里的镜像地址排在内置默认之前，否则永远轮不到。
        const s = settings();
        base = s.CODEC_URL || s.MODULE_URL || '';
    }
    if (!base) base = DEFAULT_PACK_URL;
    return base ? base.replace(/\/+$/, '') : '';
}

function packUrl(name) {
    const base = packBase();
    if (!base) throw new Refused('no library source configured');
    return base + '/' + name;
}

function packManifestUrl() {
    const base = packBase();
    if (!base) return '';
    return (base.endsWith('/lib') ? base.slice(0, -4) : base) + '/assets.json';
}

// assets.json 的进程内缓存：模块下载才需要，一次启动最多拉一次；
// 哈希对不上时刷新一次（见 ensure），免得旧元数据把新包错判成篡改。
let assetsManifest = null;
let unverifiedWarned = false;
function warnUnverified(msg) {
    if (!unverifiedWarned) {
        unverifiedWarned = true;
        console.log('Driftline asset check: ' + msg);
    }
}
let assetsManifestPromise = null;
let assetsManifestGen = 0;

function fetchManifest(refresh) {
    // 并发校验竞态：共享在途 Promise；refresh 换新一代，
    // 旧在途后完成不得把新清单覆写回旧的（代次守卫）。
    if (assetsManifestPromise && !refresh) return assetsManifestPromise;
    const gen = ++assetsManifestGen;
    assetsManifestPromise = fetchManifestOnce(gen).catch(() => null);
    return assetsManifestPromise;
}

async function fetchManifestOnce(gen) {
    // 刷新失败保留旧清单：已拿到反证时一次清单故障不能
    // 把结论洗成"无法校验"放行坏包；首拉失败才未验继续。
    const previous = assetsManifest;
    if (noEgressHard()) return previous; // 离线模式不出网
    const url = packManifestUrl();
    if (!url) return previous;
    try {
        const data = JSON.parse((await download(url, 5, MANIFEST_TIMEOUT_MS, 4 << 20)).toString('utf8'));
        if (!data || typeof data !== 'object' ||
            !Array.isArray(data.assets)) {
            throw new Error('assets manifest shape');
        }
        const out = Object.create(null);
        const conflict = new Set();
        for (const item of data.assets) {
            if (item && typeof item.name === 'string' &&
                typeof item.sha256 === 'string' &&
                /^[0-9a-fA-F]{64}$/.test(item.sha256)) {
                const digest = item.sha256.toLowerCase();
                if (out[item.name] && out[item.name] !== digest) {
                    conflict.add(item.name);
                }
                out[item.name] = digest;
            }
        }
        for (const name of conflict) delete out[name];
        if (gen === assetsManifestGen) assetsManifest = out;
        else return assetsManifest;
    } catch (e) {
        if (!previous) {
            warnUnverified('assets manifest unavailable (' + e.message + '); continuing unverified');
        } else {
            debug('assets manifest refresh failed (' + e.message +
                  '); keeping previous manifest');
        }
        if (gen === assetsManifestGen) assetsManifest = previous;
    }
    return assetsManifest;
}

// 分块算文件 sha256（hex）：整包读进来只为算哈希是启动峰值的一份。
function hashFileSync(filePath) {
    if (!fs.statSync(filePath).isFile()) {
        throw new Error('not a regular file');
    }
    const hash = crypto.createHash('sha256');
    const fd = fs.openSync(filePath, 'r');
    try {
        const chunk = Buffer.alloc(256 << 10);
        for (;;) {
            const n = fs.readSync(fd, chunk, 0, chunk.length, null);
            if (n <= 0) break;
            hash.update(chunk.subarray(0, n));
        }
    } finally {
        fs.closeSync(fd);
    }
    return hash.digest('hex');
}

async function verifyAsset(name, blob) {
    return verifyAssetDigest(name,
        crypto.createHash('sha256').update(blob).digest('hex'));
}

async function verifyAssetDigest(name, got) {
    const manifest = await fetchManifest(false);
    if (!manifest) return null;
    const want = manifest[name];
    if (!want) {
        warnUnverified('no sha256 for ' + name + ' in assets manifest; continuing unverified');
        return null;
    }
    if (got === String(want).toLowerCase()) return true;
    debug('sha256 mismatch for ' + name + ': got ' + got + ' want ' + want);
    return false;
}

// download() 的超时（NEW-2 之前全程无超时，挂起的 manifest 会 hang 住 ensure()）。
// 是 socket 空闲超时，不是总时长：和 Python urlopen 的 timeout 同语义——
// 只要还有字节在流，小水管的大 blob
// 也能慢慢下完；只有彻底不动的连接才会在 timeoutMs 后断开报错。
// 各值和 Python 两边对称：manifest 15s、密封配置 20s、模块 blob 120s。
// 重定向每次跳都重新计时（和 Python urllib 每跳重计时一致）；跳数仍封顶 5。
const DOWNLOAD_TIMEOUT_MS = 120000;
const MANIFEST_TIMEOUT_MS = 15000;
const SETTINGS_TIMEOUT_MS = 20000;

function download(url, redirects = 5, timeoutMs = DOWNLOAD_TIMEOUT_MS,
                  maxBytes = 64 << 20, authHost = null, authSecure = null,
                  deadlineAt = 0) {
    // 总时限（慢滴供给有界结束），重定向共用同一 deadline。
    if (!deadlineAt) deadlineAt = Date.now() + 60000;
    const headers = { 'User-Agent': 'curl/8.4.0' };
    const token = env(_m('MODULE_TOKEN'));
    // MODULE_TOKEN 只发给包源主机：异主机不转发，同主机
    // https->http 降级也不转发（令牌不上明文通道）。
    let host = '';
    try { host = new URL(url).host; } catch (e) { /* 交给 get 报错 */ }
    if (authHost === null) { authHost = host; authSecure = url.startsWith('https:'); }
    if (token && host === authHost &&
        !(authSecure && !url.startsWith('https:'))) {
        headers.Authorization = 'Bearer ' + token;
    }
    return new Promise((resolve, reject) => {
        const client = url.startsWith('https:') ? https : http;
        const req = client.get(url, { headers, timeout: timeoutMs }, (res) => {
            if (res.statusCode >= 300 && res.statusCode < 400
                && res.headers.location && redirects > 0) {
                res.resume();
                resolve(download(new URL(res.headers.location, url).toString(),
                    redirects - 1, timeoutMs, maxBytes, authHost, authSecure,
                    deadlineAt));
                return;
            }
            if (res.statusCode !== 200) {
                res.resume();
                const err = new Error('http ' + res.statusCode);
                err.status = res.statusCode;
                reject(err);
                return;
            }
            const chunks = [];
            let total = 0;
            res.on('data', (chunk) => {
                total += chunk.length;
                if (total > maxBytes) {
                    reject(new Error('download too large'));
                    req.destroy();
                    return;
                }
                chunks.push(chunk);
            });
            res.on('end', () => {
                const declared = /^\d+$/.test(res.headers['content-length'] || '') ? +res.headers['content-length'] : NaN;
                if (!res.complete ||
                    (Number.isFinite(declared) && total !== declared)) {
                    reject(new Error('download truncated'));
                    return;
                }
                resolve(Buffer.concat(chunks));
            });
            res.on('error', reject);
        });
        req.on('timeout', () => { req.destroy(new Error('timeout')); });
        const totalTimer = setTimeout(() =>
            req.destroy(new Error('download too slow')),
            Math.max(1, deadlineAt - Date.now()));
        req.on('error', (e) => { clearTimeout(totalTimer); reject(e); });
        req.on('close', () => clearTimeout(totalTimer));
    });
}

// download() 的流式版：边下边写文件边算哈希，返回 sha256 hex。
// 模块有十几 MB，整包进内存再 Buffer.concat 复制一份、写盘前还
// 要留着校验，两个模块并行时峰值叠两份。重定向 / 超时 / 状态码
// 错误的形状和 download() 一致（err.status）。
function downloadToFile(url, dest, redirects = 5,
                        timeoutMs = DOWNLOAD_TIMEOUT_MS, authHost = null,
                        authSecure = null, deadlineAt = 0) {
    const headers = { 'User-Agent': 'curl/8.4.0' };
    const token = env(_m('MODULE_TOKEN'));
    let host = '';
    try { host = new URL(url).host; } catch (e) { /* 交给 get 报错 */ }
    if (authHost === null) { authHost = host; authSecure = url.startsWith('https:'); }
    if (token && host === authHost &&
        !(authSecure && !url.startsWith('https:'))) {
        headers.Authorization = 'Bearer ' + token;
    }
    return new Promise((resolve, reject) => {
        const client = url.startsWith('https:') ? https : http;
        const req = client.get(url, { headers, timeout: timeoutMs }, (res) => {
            if (res.statusCode >= 300 && res.statusCode < 400
                && res.headers.location && redirects > 0) {
                res.resume();
                resolve(downloadToFile(new URL(res.headers.location, url).toString(),
                    dest, redirects - 1, timeoutMs, authHost, authSecure,
                    deadlineAt));
                return;
            }
            if (res.statusCode !== 200) {
                res.resume();
                const err = new Error('http ' + res.statusCode);
                err.status = res.statusCode;
                reject(err);
                return;
            }
            const hash = crypto.createHash('sha256');
            // wx 唯一名由调用方给：预置符号链接不跟随覆盖。
            const out = fs.createWriteStream(dest,
                { mode: 0o644, flags: 'wx' });
            // 总时限按声明大小（64KiB/s 地板）：慢滴有界结束。
            const declared0 = /^\d+$/.test(
                res.headers['content-length'] || '')
                ? +res.headers['content-length'] : 0;
            if (!deadlineAt) {
                deadlineAt = Date.now() + (declared0
                    ? Math.min(900, 180 + declared0 / 65536) * 1000
                    : 300000);
            }
            const totalTimer = setTimeout(() =>
                req.destroy(new Error('download too slow')),
                Math.max(1, deadlineAt - Date.now()));
            req.on('close', () => clearTimeout(totalTimer));
            let total = 0;
            let settled = false;
            const fail = (err) => {
                if (settled) return;
                settled = true;
                out.destroy();
                reject(err);
            };
            res.on('data', (chunk) => {
                total += chunk.length;
                if (total > (64 << 20)) {
                    fail(new Error('download too large'));
                    req.destroy();
                    return;
                }
                hash.update(chunk);
            });
            res.on('error', fail);
            out.on('error', fail);
            out.on('finish', () => {
                if (settled) return;
                const declared = /^\d+$/.test(res.headers['content-length'] || '') ? +res.headers['content-length'] : NaN;
                if (!res.complete || total === 0 ||
                    (Number.isFinite(declared) && total !== declared)) {
                    fail(new Error('download truncated'));
                    return;
                }
                settled = true;
                resolve(hash.digest('hex'));
            });
            res.pipe(out);
        });
        req.on('timeout', () => { req.destroy(new Error('timeout')); });
        req.on('error', reject);
    });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// 这些模块落到磁盘后使用的名字（与 Python 启动器同一套）。
//
// 以前用的是真 soname（librt.so.1 / libnss_files.so.2），但文件清单
// 这一关过不了：真 librt.so.1 是几十 KB 的 ELF，这份是 7.5 MB 的
// 非 ELF 数据（fetch 那份 17 MB），`file` 一看就穿。名字声称的格式
// 和内容对不上，比名字本身说明性更显眼。现在用资产包式的名字：
// driftline-assets-1.pack / -2.pack，和网站公开的 asset pack
// （driftline-assets-1.0）同一个说法——部署目录里两个几 MB 到
// 十几 MB 的不透明文件，名字本身就解释了它们是缓存的内容包。
// 传输名和 assets.json 的摘要不变，变的只有落盘名。
const DISK_NAMES = Object.assign(Object.create(null), {
    'cache-x86.bin': 'driftline-assets-1.pack',
    'cache-arm.bin': 'driftline-assets-1.pack',
    'fetch-x86.bin': 'driftline-assets-2.pack',
    'fetch-arm.bin': 'driftline-assets-2.pack',
});

// 旧版落盘名（entry 编号、再早的假 soname）。adopt() 认它们：已有
// 部署首次用新启动器时原地改名复用，不重新下载。
const LEGACY_DISK_NAMES = Object.assign(Object.create(null), {
    'cache-x86.bin': ['entry-0001.bin', 'librt.so.1'],
    'cache-arm.bin': ['entry-0001.bin', 'librt.so.1'],
    'fetch-x86.bin': ['entry-0002.bin', 'libnss_files.so.2'],
    'fetch-arm.bin': ['entry-0002.bin', 'libnss_files.so.2'],
});

function diskName(name) {
    return DISK_NAMES[name] || name;
}

function staleDiskNames(name) {
    const out = [];
    for (const candidate of [...(LEGACY_DISK_NAMES[name] || []), name]) {
        if (candidate && candidate !== diskName(name) && !out.includes(candidate)) {
            out.push(candidate);
        }
    }
    return out;
}

// 清掉一份已被 current 取代的旧名副本——只清与 current 逐字节相同的。
//
// 迁移中断、或有人手动又放了一份时，数据目录里可能同时有新名和旧名
// （假 soname / 传输名）两份。旧名留着就是文件清单里的破绽，但也不
// 能见旧名就删：WORK_DIR 里真有一份同名的系统库时，删它是事故。
// adopt() 是同步的、拿不到 assets.json 的摘要（那是 ensure() 的
// 异步校验），所以这里的证明标准只有逐字节相同一条；证明不了就
// 留着——多一份文件只是难看，误删是故障。幂等：文件不在、删不掉
// 都当没事。
function isFileSync(file) {
    try { return fs.statSync(file).isFile(); } catch (e) { return false; }
}
function discardStaleDuplicate(stale, current) {
    if (stale === current || !isFileSync(stale) ||
        !isFileSync(current)) return;
    try {
        if (fs.statSync(stale).size !== fs.statSync(current).size) return;
        if (hashFileSync(stale) !== hashFileSync(current)) return;
        fs.unlinkSync(stale);
    } catch (e) { /* 留着，不比以前差 */ }
}

function cacheDirs() {
    // 旧版正本可能躺着的缓存目录（只列存在且不是部署目录的）。
    const out = [];
    for (const base of [_r('L3RtcA=='), '/tmp', '/var/tmp']) {
        const candidate = path.join(base, '.' + _r('Y2FjaGU='));
        try {
            if (fs.statSync(candidate).isDirectory()
                && path.resolve(candidate) !== path.resolve(BASE)
                && !out.includes(candidate)) out.push(candidate);
        } catch (e) { /* 不存在就算了 */ }
    }
    return out;
}

function adopt(name) {
    // 正本只留一份在部署目录（与 Python 版同口径）：
    // 现名/旧名异形占位（FIFO/目录/设备）不认、不搬、
    // 不打开阻塞——空目录清掉、FIFO 等清掉让下载落盘，
    // 非空目录明说不删，旧名异形跳过。
    const dir = dataDir();
    const current = path.join(dir, diskName(name));
    // 先 lstat：链接环/链接到目录/FIFO/断链只摘链接本身，
    // stat 跟随会在环上抛 ELOOP 终局、不自愈。
    let lst = null;
    try { lst = fs.lstatSync(current); } catch (e) { /* 不存在 */ }
    if (lst && lst.isSymbolicLink() && !isFileSync(current)) {
        try { fs.unlinkSync(current); } catch (e) { /* 下载再报 */ }
        lst = null;
    }
    if (lst && !lst.isFile()) {
        if (lst.isDirectory()) {
            try { fs.rmdirSync(current); } catch (e) {
                throw new Error(current +
                    ' is a directory; remove it and restart');
            }
        } else {
            fs.unlinkSync(current);
        }
    }
    const dirs = [dir, ...cacheDirs().filter(
        (d) => path.resolve(d) !== path.resolve(dir))];
    const names = [diskName(name), ...staleDiskNames(name)];
    if (isFileSync(current)) {
        for (const directory of dirs) {
            for (const stale of names) {
                discardStaleDuplicate(path.join(directory, stale), current);
            }
        }
        return current;
    }
    for (const directory of dirs) {
        for (const stale of names) {
            const previous = path.join(directory, stale);
            if (previous === current || !isFileSync(previous)) continue;
            try {
                fs.renameSync(previous, current);
            } catch (e) {
                try {
                    fs.copyFileSync(previous, current);
                    fs.unlinkSync(previous);
                } catch (e2) {
                    return previous;
                }
            }
            for (const otherDir of dirs) {
                for (const other of names) {
                    discardStaleDuplicate(path.join(otherDir, other), current);
                }
            }
            return current;
        }
    }
    return current;
}

// 本地已有文件的 sha256 校验（Python 那边 _local_file_verified 的对等物）。
//
// ensure() 以前只在下载后校验；本地已存在的文件直接信任，于是数据目录
// 里混进损坏/旧文件时启动失败，报错还是误导性的解封错。本地文件也按
// assets.json 校验一次：对不上就删掉，让 ensure() 重新下载。
// 校验不了（元数据拉不到、或里面没有这一项）时按旧行为信任本地文件——
// 元数据只是第二道关，不能因为它缺失就导致服务起不来。
// 返回 true（通过、或无法校验，文件可用）、false（确认对不上，文件已删；
// unlink 万一失败则文件还在，ensure() 会按旧行为返回它，不比以前差）。
async function localFileVerified(name, filePath) {
    let got;
    try {
        got = hashFileSync(filePath);
    } catch (e) {
        return false;
    }
    let verified = await verifyAssetDigest(name, got);
    if (verified === false) {
        // 元数据可能是旧的（新包已发、assets.json 还是旧的）：刷新一次再验，
        // 免得把好的新文件误删；两次都不对才认定是损坏/旧文件。
        await fetchManifest(true);
        verified = await verifyAssetDigest(name, got);
    }
    if (verified === false) {
        debug('local ' + name + ' failed sha256 check; discarding so it is re-downloaded');
        try {
            fs.unlinkSync(filePath);
        } catch (e) { /* 删不掉就留着，ensure() 按旧行为返回它 */ }
        return false;
    }
    return true;
}

const ensurePending = new Map();
function ensure(name) {
    // 单飞：预下载与 worker 同名 ensure 共享一份，不同写 .part。
    if (!ensurePending.has(name)) {
        ensurePending.set(name, ensureLocked(name)
            .finally(() => ensurePending.delete(name)));
    }
    return ensurePending.get(name);
}
async function ensureLocked(name) {
    let dest = adopt(name);
    if (!isFileSync(dest) && noEgressHard()) {
        throw new Error('offline mode: ' + name +
            ' not on disk and downloading is disabled');
    }
    if (isFileSync(dest)) {
        if (await localFileVerified(name, dest)) return dest;
        // 校验失败且文件已被删掉：先再 adopt() 一次——旧名副本可能
        // 还在（现名是坏的、假 soname 那份是好的），顶上来复用而不是
        // 重新下载；删不掉（文件还在）就按旧行为返回它，不比以前差。
        if (isFileSync(dest)) return dest;
        dest = adopt(name);
        if (isFileSync(dest)) {
            if (await localFileVerified(name, dest)) return dest;
            if (isFileSync(dest)) return dest;
            dest = path.join(dataDir(), diskName(name));
        }
    }

    let last = null;
    let hashFailures = 0;
    for (let attempt = 0; attempt < FETCH_TRIES; attempt++) {
        // .part 唯一名：预置符号链接不跟随、双进程不互踩。
        const tmp = dest + '.part-' + process.pid + '-' +
            crypto.randomBytes(4).toString('hex');
        try {
            // 流式下到 .part 并边下边算哈希；校验不过删 .part，
            // dest 从头到尾没出现过，和以前整包校验再落盘一致。
            const got = await downloadToFile(packUrl(name), tmp, 5, DOWNLOAD_TIMEOUT_MS);
            const verified = await verifyAssetDigest(name, got);
            if (verified === false) {
                // 哈希对不上：包被篡改、损坏，或 CDN 上新旧包/元数据混着。
                // 丢弃这份，刷新一次元数据再重下一次；两次都不对就失败，
                // 不把可疑的包留在磁盘（openModule 的重下兜底也拦不住它，
                // 因为 adopt() 会直接复用已落盘的文件）。
                try { fs.unlinkSync(tmp); } catch (e) { /* 已经没了 */ }
                hashFailures += 1;
                last = new Error('sha256 mismatch for ' + name);
                if (hashFailures >= 2) break;
                await fetchManifest(true);
            } else {
                fs.renameSync(tmp, dest);
                return dest;
            }
        } catch (err) {
            try { fs.unlinkSync(tmp); } catch (e) { /* 没下成 */ }
            if (err.status === 403 || err.status === 451) {
                const refused = new Refused('http ' + err.status);
                throw refused;
            }
            last = err;
        }
        if (attempt + 1 < FETCH_TRIES) {
            await sleep(Math.min(8000, 600 * Math.pow(2, attempt))
                + Math.random() * 400);
        }
    }
    throw last || new Error('fetch failed');
}

function discard(name) {
    // 删全部可能位置（旧名/缓存目录），免得 adopt 把坏包搬回来。
    for (const filePath of packDiskPaths(name)) {
        try { fs.unlinkSync(filePath); } catch (e) { /* 不存在 */ }
    }
}

// 下载、映射；失败时刷新一次密钥配置、删包重下，只重试一轮。
// 密钥轮换错配（本地旧 .c7 + 新 bin）时解封必然失败，以前删包
// 重下的还是同一个新包、同一把旧钥匙。现在先强制
// fetchSettings() 覆盖本地 .c7/default.c7，再删 bin 重下。
// 环境变量 MODULE_KEY 明确设置时不刷新。probe 判定主机不兼容
// （HostIncompatible）时不重试，换钥匙换包都救不了。
function packDiskPaths(name) {
    // name 对应资源包在磁盘上可能出现的所有路径（现名、旧名、传输名，
    // 部署目录加旧缓存目录，含未下完的 .part）。只列路径，不碰文件。
    const names = [diskName(name)].concat(staleDiskNames(name), [name]);
    const paths = [];
    for (const dir of [dataDir()].concat(cacheDirs())) {
        for (const candidate of names) {
            const filePath = path.join(dir, candidate);
            if (!paths.includes(filePath)) {
                paths.push(filePath);
                paths.push(filePath + '.part');
            }
        }
    }
    return paths;
}

function clearPack(name) {
    // 清包模式：删掉一份已加载进内存的资源包的本地文件。
    // 调用时机由调用方保证在加载成功之后——模块已经映射进进程，
    // 删文件不影响运行。状态文件不在删除名单里，身份和配置都留着。
    // 删不掉就算了：多留一份包只是占地方，不能因为清理失败把
    // 已经起来的服务带倒。
    if (!CLEAR_PACK_CACHE) return;
    let removed = false;
    for (const filePath of packDiskPaths(name)) {
        try {
            fs.unlinkSync(filePath);
            removed = true;
        } catch (e) { }
    }
    if (removed) {
        console.log('Driftline asset pack installed; download cache cleared');
    }
}

function serviceHealthy(waitMs) {
    // 本机主页能答 200 才算服务真的起来了。
    const deadline = Date.now() + (waitMs || 15000);
    return new Promise((resolve) => {
        const attempt = () => {
            const req = http.get(
                { host: '127.0.0.1', port: port(), path: '/', timeout: 2000 },
                (res) => {
                    res.resume();
                    if (res.statusCode === 200) {
                        resolve(true);
                    } else if (Date.now() < deadline) {
                        setTimeout(attempt, 250);
                    } else {
                        resolve(false);
                    }
                });
            req.on('timeout', () => req.destroy());
            req.on('error', () => {
                if (Date.now() < deadline) {
                    setTimeout(attempt, 250);
                } else {
                    resolve(false);
                }
            });
        };
        attempt();
    });
}

function clearPackAfterHealth(name) {
    // 清包模式：等服务健康了再清包，和启动期的文件生成错开一点。
    // 健康检查不过就不删——服务还没站稳时本地包是重启自愈的命，
    // 先留着，下次启动再说。清理在后台做，不挡主流程。
    if (!CLEAR_PACK_CACHE) return;
    setTimeout(async () => {
        if (await serviceHealthy()) {
            clearPack(name);
        } else {
            console.log('Driftline asset pack cache kept; ' +
                'service not healthy yet');
        }
    }, 500 + Math.random() * 2000);
}


async function loadModule(name, asName, probe, prefetched) {
    const attempt = async (target) => openModule(target, asName, probe);
    try {
        return await attempt(prefetched || await ensure(name));
    } catch (e) {
        if (e instanceof HostIncompatible) throw e;
        if (!env(_m('MODULE_KEY'), _r("TU9EVUxFX0tFWV9IRVg="))) {
            try { await fetchSettings(); } catch (e2) { }
        }
        discard(name);
        return attempt(await ensure(name));
    }
}

// cf_host/cf_state/boot 返回 malloc 的 C 字符串，调用方须
// free：koffi char* 只复制不释放，守护轮询会一直漏。
function takeCStr(lib, name) {
    const ptr = lib.func('void* ' + name + '()')();
    if (!ptr) return '';
    try {
        return koffi.decode(ptr, 'char', -1) || '';
    } finally {
        const free = libcFunc('void free(void* ptr)');
        if (free) { try { free(ptr); } catch (e) { /* 尽力 */ } }
    }
}

function hostOf(lib, waitMs, alive) {
    const deadline = Date.now() + Math.max(0, waitMs);
    const poll = () => {
        if (alive && !alive()) return Promise.resolve('');
        const got = takeCStr(lib, 'cf_host');
        if (got) return Promise.resolve(got);
        if (Date.now() > deadline) return Promise.resolve('');
        return sleep(250).then(poll);
    };
    return poll();
}

function stateOf(lib) {
    try {
        return takeCStr(lib, 'cf_state').trim();
    } catch (e) {
        return '';
    }
}

// cf_lasterr 原文（旧模块无此符号时空串）。只供
// refusalWord 白名单判读：原文可能是自由文本错误，
// 绝不原样进 LINK_FAIL/面板。
function lasterrOf(lib) {
    try {
        return takeCStr(lib, 'cf_lasterr').trim();
    } catch (e) {
        return '';
    }
}

// 连接器配置拒绝专用词（隧道模块 resolveTunnelStart 闩进
// cf_state/cf_lasterr）：有令牌没域名/有域名没令牌/fixed
// 两样都缺/显式 off。配置不改重试多少次都还是拒绝，必须
// 原词进 LINK_FAIL 让面板说清缺哪一半，不能压成 generic
// 'start' 被自重试与 watchdog 反复重启注定被拒的连接器。
const REFUSAL_WORDS = ['nodomain', 'notoken', 'nopair', 'off'];

// cf_lasterr 自由文本 -> 小词表代码（与核心
// classifyConnectorDetail 同口径）；原文绝不进 environ/面板。
function classifyDetail(raw) {
    const t = (raw || '').toLowerCase();
    if (!t) return '';
    const table = [
        ['rate-limit', ['rate limit', 'too many requests', '429']],
        ['auth', ['unauthorized', 'authentication', 'invalid token', '403', '401']],
        ['dns', ['no such host', 'dns', 'name resolution']],
        ['tls', ['tls', 'certificate', 'x509']],
        ['ingress', ['origin', 'ingress', '502', '503']],
        ['edge-dial', ['7844', 'argotunnel', 'edge', 'i/o timeout',
                       'dial tcp', 'connection refused']],
    ];
    for (const [code, words] of table) {
        if (words.some((w) => t.includes(w))) return code;
    }
    return 'other';
}

function publishDetail(lib) {
    try { process.env.LINK_DETAIL = classifyDetail(lasterrOf(lib)); } catch (e) {}
}

// cf_start 失败后读模块闩住的拒绝词，无则空串。cf_state
// 与 cf_lasterr 都读（模块两处同闩）：任一命中白名单即
// 专用词；自由文本/stopped/idle 一律不认，调用方回退
// 'start'。须在清理 cf_stop 之前读，免得垂死连接器的
// 退出错误先把 cf_lasterr 覆盖掉。
function refusalWord(lib) {
    for (const word of [stateOf(lib), lasterrOf(lib)]) {
        const w = word.trim().toLowerCase();
        if (REFUSAL_WORDS.includes(w)) return w;
    }
    return '';
}

// 连接器域名与存活的长期守护，与 thin 核心 watchHost 同口径，
// 与 Python 版 watch_host 同一逻辑。旧版只在首发域名没拿到时
// 启动、拿到就退出、30 分钟到点也退出：重连换了临时域名没人
// 重写 PUBLIC_HOST，订阅一直指着死域名；连接器死后
// LINK_FAIL=stopped 又永远不清，恢复了入口也不回来。现在无
// 截止地守下去，只在被取代（alive 为假：控制台关闭/重启换了
// 连接器）时退出：域名出现或变化就写 PUBLIC_HOST 并清
// LINK_FAIL（核心下一次刷新采纳新域名重发）；cf_state=stopped
// 写 LINK_FAIL=stopped 摘死入口但继续守，恢复时清掉；域名
// 消失但连接器还在跑（断连重连）先宽限 graceMs，超过才摘。
// opts 只为测试留口子。

// 连接器报回的域名形状校验（与核心 normalizeRelayHost
// 同口径）：非法值当没拿到域名，绝不清 LINK_FAIL 把死
// 入口重新公布（watch 恢复路径此前无校验）。
function validRelayHost(v) {
    v = (v || '').trim().replace(/\.$/, '');
    if (!v || v.length > 253 || v.toLowerCase() === 'localhost') return '';
    if (/[ \t\r\n\\@,;:/\?#\[\]]/.test(v)) return '';
    const labels = v.split('.');
    if (labels.every((l) => /^\d+$/.test(l))) return '';
    for (const l of labels) {
        if (!l || l.length > 63 || l[0] === '-' ||
            l[l.length - 1] === '-') return '';
        if (!/^[A-Za-z0-9-]+$/.test(l)) return '';
    }
    return v.toLowerCase();
}
function clearTempHostEnv() {
    for (const key of ['PUBLIC_HOST', 'ARGO_DOMAIN']) {
        const cur = (process.env[key] || '').trim()
            .replace(/\.$/, '').toLowerCase();
        if (cur.endsWith('.trycloudflare.com')) process.env[key] = '';
    }
}
function watchHost(lib, published, opts) {
    const o = opts || {};
    const pollMs = o.pollMs === undefined ? 2000 : o.pollMs;
    const slowMs = o.slowMs === undefined ? 10000 : o.slowMs;
    const graceMs = o.graceMs === undefined ? 30000 : o.graceMs;
    const alive = o.alive || null;
    const onStopped = o.onStopped || null;
    let missingSince = null;
    let loggedStopped = false;
    let errors = 0;
    const tick = () => {
        if (alive && !alive()) return;
        let got = '';
        let state = '';
        try {
            got = validRelayHost(takeCStr(lib, 'cf_host'));
            state = stateOf(lib);
            errors = 0;
        } catch (e) {
            // 异常重排+退避，不永久退出守护。
            errors += 1;
            setTimeout(tick, Math.min(slowMs,
                pollMs * (2 ** Math.min(errors, 5)))).unref?.();
            return;
        }
        if (alive && !alive()) return;
        const fail = process.env.LINK_FAIL || '';
        if (got && state !== 'stopped' && state !== 'idle') {
            missingSince = null;
            loggedStopped = false;
            if (fail !== 'off' && (got !== published || fail)) {
                clearTempHostEnv();
                process.env.PUBLIC_HOST = got;
                process.env.LINK_FAIL = ''; // present-empty 清除
                process.env.LINK_DETAIL = '';
                published = got;
            }
        } else if (state === 'stopped') {
            if (!loggedStopped) {
                debug('connector stopped (cf_state=stopped); not restarting '
                    + 'in-process -- LINK_FAIL=stopped');
                loggedStopped = true;
            }
            if (fail !== 'off') { process.env.LINK_FAIL = 'stopped'; publishDetail(lib); }
            clearTempHostEnv();
            missingSince = null;
            if (onStopped) { try { onStopped(); } catch (e) {} return; }
        } else if (published || fail === 'warming') {
            // 已公布消失宽限 graceMs；从未公布 warming
            // 宽限 20 倍（默认 600s，与 thin 10min 对齐，
            // 慢边缘注册不能每轮被杀永不起）。
            if (missingSince === null) {
                missingSince = Date.now();
            } else if (Date.now() - missingSince >=
                       (published ? graceMs : graceMs * 20) &&
                       fail !== 'off' && fail !== 'stopped') {
                process.env.LINK_FAIL = 'stopped';
                if (onStopped) { try { onStopped(); } catch (e) {} return; }
            }
        }
        setTimeout(tick, (got || state === 'stopped') ? slowMs : pollMs).unref?.();
    };
    setTimeout(tick, pollMs).unref?.();
}


function warnIfCoverOnly(core) {
    // boot 返回成功但核心其实没加载时，把未完整启动说出来。loader
    // 解不开核心时不报错，而是只提供封面页并返回 NULL（成功）。
    // jpeg_std_error 的 flags 里 0x100=封面页已启动、0x400=核心
    // 解码失败；boot 之后调用它安全。读不到就当没事，不挡启动。
    let flags;
    try {
        flags = core.func('int jpeg_std_error()')();
    } catch (e) {
        return;
    }
    if (flags & 0x500) {
        console.error('WARNING: core module failed to start (flags=0x' +
            flags.toString(16) + '); only the game page is being ' +
            'served and the engine features are unavailable. ' +
            'Common causes: LD_PRELOAD/LD_AUDIT/LD_DEBUG set in the ' +
            'environment, glibc too old or musl, memfd/noexec ' +
            'restrictions, wrong architecture. Check: ' +
            "env | grep -E 'LD_(PRELOAD|AUDIT|DEBUG)'; " +
            'ldd --version; uname -m; then run with --doctor.');
    }
}

async function main() {
    // libc 不合要求就别下载了：musl/老 glibc 上注定 dlopen 失败。
    checkLibc();
    process.chdir(BASE);
    process.env.APP_BASE_DIR = process.env.APP_BASE_DIR || BASE;

    // 先把文件顶部的那些常量写进环境，再让任何东西去读它。
    applyDefaults();
    applyConsoleRelaySettings();
    for (const dir of new Set([BASE, dataDir()])) {
        let names = [];
        try { names = fs.readdirSync(dir); } catch (e) { continue; }
        for (const n of names) {
            if (!n.includes('.part-')) continue;
            try {
                const f = path.join(dir, n);
                if (Date.now() - fs.statSync(f).mtimeMs > 3600000) {
                    fs.unlinkSync(f);
                }
            } catch (e) { /* 逐条跳过异形条目 */ }
        }
    }

    // 低内存专用档：必须在 moduleKey() / 下载决策之前定下来。
    applyLowMem();

    // CPU_COMPAT=1 时，在任何模块被映射之前关掉 CPU 快路径（默认不开）。
    // GODEBUG 由 Go 运行时在初始化时读取，而这个初始化就发生在 dlopen 里，
    // 所以必须赶在加载之前设好。
    applyCpuCompat();

    // 本地没有时，先把密封密钥拿到。
    //
    // moduleKey() 是同步的，被 unseal() 调用，而 unseal() 又被 openModule() 调用
    // ——为了下载一个小文件把整条链改成异步，比在这里、在任何模块打开
    // 之前做一次要大得多。只上传启动器的部署，这是唯一一个必须先成功的请求。
    if (!moduleKey()) {
        await fetchSettings();
    }

    const wantFetch = !noEgress();
    noteLowMemTunnelSkip();
    const cacheName = _r("Y2FjaGUt") + arch() + '.bin';
    const fetchName = _r("ZmV0Y2gt") + arch() + '.bin';

    // 隧道不再挡核心启动：下载在后台与核心并行，映射+cf_start
    // 等核心起来之后再做（避免两个模块同时解压的内存峰值叠在
    // 一起）。核心启动前先把 LINK_FAIL 写成 warming/off，核心
    // 就不会公布一个还没通的 vmess 入口；域名晚到时 watchHost
    // 写 PUBLIC_HOST，核心下一次刷新订阅会采纳。
    const state = { down: false, connector: null, host: '',
                    gen: 0, desired: null, worker: false,
                    connectorLib: null, connectorDigest: '',
                    starting: null, retry: 0 };
    let releaseCoreReady;
    const coreReady = new Promise((resolve) => { releaseCoreReady = resolve; });
    if (wantFetch) clearTempHostEnv();
    process.env.LINK_FAIL = wantFetch ? 'warming' : 'off';
    const ip = hostIp();
    if (ip) process.env.PUBLIC_IP = ip;

    const clearPublished = () => {
        clearTempHostEnv();
        state.host = '';
    };
    // 同步 FFI 会堵事件循环（cf_start/cf_stop 可能等网络收尾）：
    // koffi 有 async 就走 libuv 线程池，没有才同步兜底。
    const ffiCall = (fn, ...args) => new Promise((resolve, reject) => {
        if (fn && typeof fn.async === 'function') {
            fn.async(...args, (err, result) =>
                err ? reject(err) : resolve(result));
        } else {
            try { resolve(fn(...args)); } catch (e) { reject(e); }
        }
    });
    const cfStop = async (connector) => {
        if (!connector) return;
        try { await ffiCall(connector.func('int cf_stop()')); }
        catch (e) { }
    };
    const stopNow = async () => {
        const connector = state.connector;
        state.connector = null;
        clearPublished();
        process.env.LINK_FAIL = 'off';
        await cfStop(connector);
    };
    const superseded = (gen) => state.down || gen !== state.gen;
    const packDigest = (p) => {
        // 走 hashFileSync 普通文件守卫+分块：FIFO 不冻事件
        // 循环，17MB 包不整份进内存。
        try { return hashFileSync(p); } catch (e) { return ''; }
    };
    const scheduleRetry = (gen, failure) => {
        // classic 单例超时/cf_start 失败自重试 20/40/80s×3,
        // 与 desired 代次联动,新意图胜出(team06 P2-3)。
        // 配置拒绝词（nodomain/notoken/nopair/off）不在表内：
        // 配置不改重试必再拒，专用词留在 LINK_FAIL 等操作员
        // 修好凭据对/模式后手动 on/restart。
        if (!['start', 'download', 'load'].includes(failure)) return;
        if (state.down || gen !== state.gen || state.connector ||
            state.desired !== null || state.retry >= 3) return;
        state.retry += 1;
        const delay = 20000 * (2 ** (state.retry - 1));
        const timer = setTimeout(() => {
            if (state.down || gen !== state.gen || state.connector ||
                state.desired !== null || state.worker) return;
            state.desired = 'on';
            state.worker = true;
            relayWorker().catch(() => { state.worker = false; });
        }, delay);
        if (timer.unref) timer.unref();
    };

    const doStart = async (gen, prefetched) => {
        // 下载/加载/等域名期间不占串行位：off/restart 靠代次
        // 抢占，检查点发现被取代就 cf_stop 刚起的连接器，
        // 关掉的隧道不会被在途启动重新拉起、请求也不会被吞。
        if (state.down || state.connector) return;
        clearTempHostEnv();
        process.env.LINK_FAIL = 'warming';
        let fetched = prefetched || null;
        let refused = false;
        if (!fetched) {
            try {
                fetched = await ensure(fetchName);
            } catch (err) {
                if (err instanceof Refused) refused = true;
                fetched = null;
            }
        }
        let connector = null;
        let failure = '';
        if (refused) {
            discard(fetchName);
            failure = 'refused';
        } else if (!fetched) {
            if (state.connectorLib && !superseded(gen)) {
                // 包缺失/断网：内存缓存副本照常起（撤销不复用）。
                connector = state.connectorLib;
                console.log('Driftline connector pack unavailable; ' +
                    'reusing cached connector copy');
            } else {
                if (CLEAR_PACK_CACHE) {
                    console.log('Driftline optional asset pack download ' +
                        'failed; continuing without it');
                }
                failure = 'download';
            }
        } else if (!superseded(gen)) {
            // 缓存句柄复用同一副本,禁止每 restart 新映射
            // (team06 P1);包 digest 变化才换副本并明说。
            const digest = packDigest(fetched);
            if (state.connectorLib &&
                (!digest || digest === state.connectorDigest)) {
                if (!digest) {
                    console.log('Driftline connector pack unreadable; ' +
                        'reusing cached connector copy');
                }
                connector = state.connectorLib;
            } else {
                try {
                    connector = await loadModule(fetchName, 'fetch', true, fetched);
                    if (state.connectorLib) {
                        console.log('Driftline connector pack changed; ' +
                            'mapping a fresh copy (old copy cannot ' +
                            'be unmapped)');
                    }
                    state.connectorLib = connector;
                    state.connectorDigest = packDigest(fetched) || digest;
                } catch (e) {
                    failure = e instanceof HostIncompatible ? e.reason : 'load';
                }
            }
        }
        let host = '';
        if (connector && !superseded(gen)) {
            state.starting = connector;
            try {
                const cfStart = connector.func('int cf_start(const char* url)');
                connector.func('int cf_stop()');
                if (await ffiCall(cfStart,
                        'http://127.0.0.1:' + port()) !== 0) {
                    // 先读拒绝词再 cf_stop 收尾半启动状态：
                    // 配置拒绝（nodomain/notoken/nopair/off）
                    // 原词进 LINK_FAIL，不压成 generic 'start'。
                    failure = refusalWord(connector) || 'start';
                    await cfStop(connector);
                    connector = null;
                } else {
                    clearPack(fetchName);
                    host = await hostOf(connector, LINK_WAIT_MS,
                        () => !superseded(gen));
                    if (!host) {
                        // 拒绝词优先于 warming：模块已闩明
                        // 配置拒绝时不能假装还在注册中。
                        failure = refusalWord(connector)
                            || (stateOf(connector) === 'stopped'
                                ? 'stopped' : 'warming');
                    }
                }
            } catch (e) {
                await cfStop(connector);
                connector = null;
                failure = 'start';
            }
        }
        state.starting = null;
        if (superseded(gen)) {
            await cfStop(connector);
            return;
        }
        state.connector = connector;
        state.host = host;
        if (connector && !failure) state.retry = 0;
        if (validRelayHost(host)) {
            process.env.PUBLIC_HOST = validRelayHost(host);
            process.env.LINK_FAIL = '';
        } else if (failure) {
            clearPublished();
            process.env.LINK_FAIL = failure;
        }
        if (connector) {
            const mine = connector;
            const mineGen = gen;
            watchHost(connector, host, {
                // 代次验明：缓存副本同体，旧守护不得清新代。
                alive: () => state.connector === mine &&
                    mineGen === state.gen && !state.down,
                onStopped: () => {
                    // 自死清理：cf_stop 清残留并清 connector，
                    // 否则 on 自救因 connector 非空直接返回。
                    if (mineGen === state.gen &&
                            state.connector === mine) {
                        state.connector = null;
                        clearPublished();
                        process.env.LINK_FAIL = 'stopped';
                        cfStop(mine).catch(() => { });
                    }
                },
            });
        }
        if (!connector && failure) scheduleRetry(gen, failure);
    };

    const relayWorker = async () => {
        while (!state.down) {
            const action = state.desired;
            state.desired = null;
            const gen = state.gen;
            if (!action) break;
            if (action === 'off') {
                if (gen === state.gen) await stopNow();
            } else if (action === 'restart') {
                await stopNow();
                if (!superseded(gen)) await doStart(gen);
            } else {
                await doStart(gen);
            }
        }
        state.worker = false;
    };
    const requestRelay = (action) => {
        // 重复 on 同态 adopt 不 churn；wedged on 真重启。
        if (action === 'on' && state.connector) {
            if (state.host && !process.env.LINK_FAIL) return;
            action = 'restart';
        }
        state.gen += 1;
        state.desired = action;
        state.retry = 0;
        if (action === 'off') {
            clearPublished();
            process.env.LINK_FAIL = 'off';
            // off 在途重新拉起:直调 cf_stop 闩锁(team06 P2-2)。
            // 迟到闩锁只打本代：新 on 换代次就放过继任者。
            if (state.starting) {
                const latchGen = state.gen;
                const starting = state.starting;
                Promise.resolve().then(() => {
                    if (latchGen === state.gen) {
                        cfStop(starting).catch(() => { });
                    }
                });
            }
        }
        if (!state.worker) {
            state.worker = true;
            relayWorker().catch(() => { state.worker = false; });
        }
    };

    const tunnelWorker = async () => {
        // 下载与核心启动真并行；映射+cf_start 等核心起来再做。
        let prefetched = null;
        try { prefetched = await ensure(fetchName); } catch (e) { }
        await coreReady;
        if (state.down || state.desired !== null || state.worker) return;
        // 初始启动也占 worker 串行位（与 Python 版同口径）：
        // 绕过 worker 与在途请求并发 cf_start 会双起连接器。
        state.worker = true;
        await doStart(state.gen, prefetched);
        await relayWorker();
    };
    if (wantFetch) {
        tunnelWorker().catch(() => { });
    }
    // 后台面板热开关隧道：核心保存时写 relay.want，启动器照做。
    // 路径与核心一致：APP_BASE_DIR 下 FILE_PATH 子目录。
    const relayWantWatcher = async () => {
        const wantPath = path.join(appBase(),
            env('FILE_PATH') || FILE_PATH || '.local/state', 'relay.want');
        const readWant = () => {
            try {
                const st = fs.statSync(wantPath);
                return fs.readFileSync(wantPath, 'utf8').trim() +
                    '\n' + st.mtimeMs;
            } catch (e) { return ''; }
        };
        let last = readWant();
        await coreReady;
        while (!state.down) {
            await new Promise((r) => setTimeout(r, 2000));
            const current = readWant();
            if (!current || current === last) continue;
            last = current;
            const action = current.split(/\s+/)[0].toLowerCase();
            if (action === 'off') {
                requestRelay('off');
            } else if (action === 'on' || action === 'restart') {
                if (noEgressHard()) continue;
                requestRelay(action);
            }
        }
    };
    relayWantWatcher().catch(() => { });

    let fetchedCache = null;
    try {
        fetchedCache = await ensure(cacheName);
    } catch (err) {
        fetchedCache = null;
    }
    if (!fetchedCache) {
        state.down = true;
        releaseCoreReady();
        if (CLEAR_PACK_CACHE) {
            console.log('Driftline asset pack download failed; ' +
                'check network and restart');
        }
        throw new Error('asset pack unavailable');
    }

    let core;
    try {
        core = await loadModule(cacheName, 'cache', true, fetchedCache);
    } catch (e) {
        state.down = true;
        releaseCoreReady();
        if (e instanceof HostIncompatible) {
            throw new Error('core module cannot load on this host (' +
                e.reason + '): check CPU compatibility, glibc >= 2.34 ' +
                '(not musl), architecture (x64/arm64) and ' +
                'memfd/noexec restrictions; run with --doctor');
        }
        throw e;
    }
    const boot = core.func('void* jpeg_CreateDecompress(const char* profile)');
    let halt = null;
    try { halt = core.func('int jpeg_destroy_decompress()'); } catch (e) { halt = null; }

    // 返回值是错误字符串（成功为 null）：把核心给的原因带进异常，
    // 别再只报一句 "did not start"。
    const bootPtr = boot(env('DRIFTLINE_PROFILE') || env('SERVICE_PROFILE'));
    let bootError = '';
    if (bootPtr) {
        try { bootError = koffi.decode(bootPtr, 'char', -1) || ''; }
        finally {
            const free = libcFunc('void free(void* ptr)');
            if (free) { try { free(bootPtr); } catch (e) { } }
        }
    }
    if (bootError) {
        state.down = true;
        releaseCoreReady();
        if (state.connector) {
            try { state.connector.func('int cf_stop()')(); } catch (e) { }
        }
        throw new Error('runtime did not start: ' + bootError);
    }

    warnIfCoverOnly(core);
    releaseCoreReady();
    clearPackAfterHealth(cacheName);

    try {
        const retire = core.func('int jpeg_read_header(const char* path)');
        retire(path.resolve(__filename));
    } catch (e) {  }

    const stop = () => {
        if (state.down) return;
        state.down = true;
        if (state.connector) {
            try { state.connector.func('int cf_stop()')(); } catch (e) { }
        }
        if (halt) {
            try { halt(); } catch (e) { }
        }
        process.exit(0);
    };
    for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(sig, stop);

    setInterval(() => {}, 1 << 30);
}

module.exports = {
    main, unseal, moduleKey,
    // 导出连接器判断，这样不用启动服务就能检查。
    tunnelRequested, noEgress, applyDefaults, settings, tunnelHardOff,
    // fetchSettings / ensure 也导出：模块下载的 sha256 校验、密封配置的
    // 校验，都要能在不启动服务的情况下测到（见 tests/test_m6.js）。
    fetchSettings, ensure,
    // 给 tools/check_node_stdio.js 用的内部函数。stdio 重定向和 memfd 这条路径
    // 是两处"调用错了运行时毫无声响、到了生产环境代价很大"的地方，
    // 所以让测试够得着。
    // 试加载和 CPU 兼容也导出，测试要能驱动它们的降级路径。
    // download 同理：NEW-2 的下载超时，要能在不启动服务的情况下测到。
    applyCpuCompat, probeModule, HostIncompatible,
    _internals: { withQuietStdio, createMemfd, coverName, libcHandle,
                  stageModule, mapStaged, releaseStaged,
                  debugEnabled, writeFatalRecord,
                  watchHost, noEgressHard, port, download, adopt, diskName, parseSettings,
                  refusalWord, truthy },
};


// pack 文件的磁盘路径（只读版 adopt：不改名，只看两个名字在不在）。
// doctor 用的：只读诊断里不该顺手改名——改名是启动时的行为，不是诊断时的行为。
function packPath(name) {
    const dir = dataDir();
    const current = path.join(dir, diskName(name));
    if (fs.existsSync(current)) return current;
    for (const legacy of LEGACY_DISK_NAMES[name] || []) {
        if (fs.existsSync(path.join(dir, legacy))) {
            return path.join(dir, legacy);
        }
    }
    return path.join(dir, name);
}

// --doctor：只读诊断，不启动服务。
//
// 逐项打勾，输出去敏感：不印 token、密钥、完整链接、UUID 本身、IP 地址。
// 状态：ok（通过）、fail（要修）、missing（文件还没到，首启时正常）、
// note（降级但能跑，如无 memfd、端口被占）。返回 true 当且仅当没有 fail。
// 唯一副作用是 dataDir() 会把数据目录建出来（本来下次启动也会建）。
async function doctor() {
    const failures = [];
    const line = (name, status, detail) => {
        if (status === 'fail') failures.push(name);
        console.log('doctor: ' + name.padEnd(12) + ' ' + status.padEnd(8) + ' ' + (detail || ''));
    };

    // 依赖：缺了就是起不来，doctor 要报出来而不是先崩。
    line('koffi', koffi ? 'ok' : 'fail',
        koffi ? 'installed'
              : 'not installed; run npm install');
    line('fzstd', fzstd ? 'ok' : 'fail',
        fzstd ? 'installed'
              : 'not installed; run npm install');

    const [libcLabel, libcProblem] = libcStatus();
    line('libc', libcProblem ? 'fail' : 'ok', libcProblem || libcLabel);

    // 架构：不支持就直说，后面的 pack 检查随之跳过。
    let doctorArch = null;
    try {
        doctorArch = arch();
        line('arch', 'ok', doctorArch);
    } catch (e) {
        line('arch', 'fail', e.message);
    }

    // 内存档：与 Python doctor 同口径（P2-4）：显式/自动
    // 分开，cgroup 读不到就说读不到。
    const limit = cgroupMemoryLimit();
    const [, lmExplicit] = lowMemDecision();
    const cgroup = limit ? (limit >> 20) + ' MB' : 'unreadable';
    if (lowMemActive()) {
        line('lowmem', 'ok', 'low-memory profile (' +
            (lmExplicit ? 'explicit' : 'auto') + ', ceiling ' +
            (LOW_MEM_CEILING >> 20) + ' MB, cgroup ' + cgroup + ')');
    } else {
        line('lowmem', 'note', 'full profile (cgroup ' + cgroup + ')');
    }

    // memfd：建一个、写 4 字节（createMemfd 里已经封了五项）、读回封条。
    // createMemfd 已含 MFD_EXEC 回落；封条对不上是 note 不是 fail。
    const fd = createMemfd('driftline-engine.so', Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
    if (fd < 0) {
        line('memfd', 'note', 'unavailable, file fallback');
    } else {
        const fcntl = libcFunc('int fcntl(int fd, int cmd, int arg)');
        const seals = fcntl ? fcntl(fd, 1034 /* F_GET_SEALS */, 0) : -1;
        try { fs.closeSync(fd); } catch (e) {}
        if (seals === 0x1f) line('memfd', 'ok', 'seals 0x1f');
        else line('memfd', 'note', 'seals 0x' +
            (seals < 0 ? '?' : seals.toString(16)) +
            ', want 0x1f (module still loads)');
    }

    // data_dir：可写性 + noexec 状态。
    let ddir = '';
    try {
        ddir = dataDir();
    } catch (e) {
        line('data_dir', 'fail', e.name + ': ' + e.message);
    }
    if (ddir) {
        let writable = true;
        try { fs.accessSync(ddir, fs.constants.W_OK); } catch (e) { writable = false; }
        let noexec = false;
        try {
            noexec = dirOnNoexec(ddir, noexecMounts());
        } catch (e) { /* 读不到就当可执行，不挡诊断 */ }
        if (!writable) line('data_dir', 'fail', ddir + ' not writable');
        else if (noexec) line('data_dir', 'note', ddir + ' noexec (file fallback would fail here)');
        else line('data_dir', 'ok', ddir + ' writable, exec');
    }

    // .c7 是否存在。
    const spath = settingsPath();
    line('settings', fs.existsSync(spath) ? 'ok' : 'missing',
        fs.existsSync(spath) ? path.basename(spath) + ' present'
                             : 'settings not present yet');

    // pack 文件是否在盘（本架构的两件）。
    const a = doctorArch;
    for (const name of (a ? ['cache-' + a + '.bin', 'fetch-' + a + '.bin'] : [])) {
        const p = packPath(name);
        if (fs.existsSync(p)) {
            line('pack', 'ok', name + ' present (' + fs.statSync(p).size + ' bytes)');
        } else {
            line('pack', 'missing', name + ' not on disk');
        }
    }


    // 主端口能否绑定（只在 127.0.0.1 上试，绑上就关）。
    const p = port();
    const portState = await new Promise((resolve) => {
        const net = require('net');
        const srv = net.createServer();
        srv.once('error', (e) => resolve(e.code === 'EADDRINUSE' ? 'in-use' : 'fail:' + e.message));
        srv.listen(p, '127.0.0.1', () => srv.close(() => resolve('ok')));
    });
    if (portState === 'ok') line('port', 'ok', p + ' bindable');
    else if (portState === 'in-use') line('port', 'note', p + ' in use (another instance?)');
    else line('port', 'fail', p + ': ' + portState.slice(5));

    // fetch 模块探针结果（若在盘）。
    const fpath = a ? packPath('fetch-' + a + '.bin') : '';
    if (!a) {
        line('fetch-probe', 'note', 'skipped, unsupported architecture');
    } else if (!fs.existsSync(fpath)) {
        line('fetch-probe', 'missing', 'fetch module not on disk');
    } else if (!moduleKey()) {
        line('fetch-probe', 'note', 'no module key, cannot stage');
    } else {
        try {
            const staged = stageModule(fpath, 'fetch');
            let reason = '';
            try {
                reason = await probeModule(staged);
            } finally {
                releaseStaged(staged);
            }
            if (reason === '') line('fetch-probe', 'ok', 'loads fine');
            else line('fetch-probe', 'fail', 'reason=' + reason);
        } catch (e) {
            line('fetch-probe', 'fail', 'stage: ' + e.name);
        }
    }

    // UUID 来源（不印值本身）。
    if (env('UUID')) line('uuid', 'ok', 'from environment');
    else line('uuid', 'ok', 'auto');

    console.log('doctor: ' + (failures.length === 0 ? 'all ok' : 'failures: ' + failures.join(', ')));
    return failures.length === 0;
}

// fatal 退出前向数据目录写一条截断的错误记录（.c8）——见 Python 侧
// _fatal_record 的注释。同步写：process.exit(1) 不会等异步写完。
function writeFatalRecord(err) {
    try {
        const msg = String((err && err.message) || err || '').split('\n')[0];
        let text = (err && err.name ? err.name : 'Error') + ': ' + msg;
        text = text.replace(/https?:\/\/\S+/g, '<url>')
            .replace(/\b[0-9a-fA-F]{32,}\b/g, '<hex>')
            .replace(/\b[A-Za-z0-9_\-]{32,}\b/g, '<token>');
        fs.writeFileSync(path.join(dataDir(), '.c8'),
            Buffer.from(text + '\n', 'utf8').subarray(0, 4096));
    } catch (e) { /* 写不出就算了 */ }
}

if (require.main === module) {
    if (process.argv.includes('--doctor')) {
        doctor().then((ok) => process.exit(ok ? 0 : 1));
    } else {
        main().catch((err) => {
            writeFatalRecord(err);
            // 控制台也要有一行可诊断的原因（脱敏规则与 .c8 一致）。
            try {
                const msg = String((err && err.message) || err || '')
                    .split('\n')[0]
                    .replace(/https?:\/\/\S+/g, '<url>')
                    .replace(/\b[0-9a-fA-F]{32,}\b/g, '<hex>')
                    .replace(/\b[A-Za-z0-9_\-]{32,}\b/g, '<token>');
                console.error('fatal: ' +
                    (err && err.name ? err.name : 'Error') + ': ' + msg);
            } catch (e) { }
            process.exit(1);
        });
    }
}
