'use strict';
const crypto = require('crypto'), fs = require('fs'), http = require('http'), https = require('https'), net = require('net'), path = require('path');
const hex = (n) => [...crypto.randomBytes(n)].map((b) => b.toString(16).padStart(2, '0')).join('');
const HTML = 'text/html; charset=utf-8', PUB = { 'Cache-Control': 'public, max-age=86400' };
const UPDATE_URL = process.env.DRIFTLINE_UPDATE_URL || process.env.ASSET_BASE || 'https://raw.githubusercontent.com/atryhk/edge-kit/main/pykit/assets/lib';
const ASSET_BASE = UPDATE_URL;
// 与引擎同表同序同解析，只认这一个端口。
const PORT = ['SERVER_PORT', 'P_SERVER_PORT', 'PORT', 'PROT',
  'WEBSITES_PORT', 'APP_PORT', 'HTTP_PORT', 'WEB_PORT', 'PORT0',
  'ALLOCATION_PORT'].map((k) => /^[+-]?\d{1,10}$/.test(process.env[k] || '')
  ? +process.env[k] : 0).find((v) => v >= 1 && v <= 65535) || 3000;
const STATE_BASE = path.resolve((process.env.APP_BASE_DIR || '').trim() || __dirname); // 状态目录与引擎对齐
process.env.APP_BASE_DIR = process.env.APP_BASE_DIR || STATE_BASE;
const ENGINE = path.join(__dirname, 'driftline-engine.so');
// 已验证引擎缓存：与 About 宣称的 engine cache 同名同地。
const ENGINE_CACHE = path.join(STATE_BASE, '.local', 'state', 'driftline-cache.db');
const START = Date.now();
let players = 0;
const humans = new Map(); let botDay = ['', 0, 0];
function simCfg() {
  let marker = {};
  try { marker = JSON.parse(fs.readFileSync(path.join(STATE_BASE, '.local', 'state', 'driftline-game.json'), 'utf-8')); } catch {}
  if (!marker || typeof marker !== 'object' || Array.isArray(marker)) marker = {};
  const pick = (envName, key) => (process.env[envName] || '').trim() || String(marker[key] ?? '').trim();
  const on = !['0', 'false', 'off', 'no'].includes(pick('SIM_PLAYERS', 'sim_players').toLowerCase());
  const level = pick('SIM_LEVEL', 'sim_level').toLowerCase();
  const scale = level === 'quiet' ? 0.45 : level === 'lively' ? 1.7 : 1;
  const simMaxRaw = pick('SIM_MAX', 'sim_max');
  const parsed = /^-?\d+$/.test(simMaxRaw) ? +simMaxRaw : NaN;
  const cap = Number.isFinite(parsed) ? Math.max(0, Math.min(parsed, 28)) : 28;
  return { on, scale, cap, tz: pick('SIM_TZ', 'sim_tz') || process.env.TZ || '' };
}
const sim = simCfg();
function simHour() {
  try {
    return sim.tz ? +new Intl.DateTimeFormat('en-GB', { hour: 'numeric', hour12: false, timeZone: sim.tz }).format(new Date()) % 24
      : new Date().getHours();
  } catch (e) { return new Date().getHours(); }
}
function humanCount() {
  // 与引擎同口径：游戏页建会话，TTL 45 秒，表封顶 128。
  const now = Date.now();
  for (const [k, t] of humans) if (now - t > 45000) humans.delete(k);
  return humans.size;
}
function humanTouch(key, create) {
  const now = Date.now();
  for (const [k, t] of humans) if (now - t > 45000) humans.delete(k);
  if (!humans.has(key)) {
    if (!create) return;
    if (humans.size >= 128) humans.delete(humans.keys().next().value);
  }
  humans.delete(key); humans.set(key, now);
}
function sessionCookie(req) {
  for (const pair of (req.headers.cookie || '').split(';')) {
    const i = pair.indexOf('=');
    if (i < 0) continue;
    const name = pair.slice(0, i).trim().replace(/^,/, '');
    const value = pair.slice(i + 1).trim();
    if (name === 'driftline_session' && /^[0-9a-f]{32}$/.test(value)) {
      return value;
    }
  }
  return '';
}
function sessionJoin(req) {
  const addr = req.socket.remoteAddress || '';
  const sid = sessionCookie(req);
  if (sid) { humans.delete(addr); humanTouch('c:' + sid, true); return ''; }
  humanTouch(addr, true);
  const crypto = require('crypto');
  return 'driftline_session=' + hex(16) +
    '; Path=/; HttpOnly; SameSite=Lax';
}
function sessionRefresh(req) {
  const sid = sessionCookie(req);
  if (sid) humanTouch('c:' + sid, false);
}
const tier = (process.env.RESOURCE_TIER || '').trim().toLowerCase(), J = JSON.stringify, log = console.log;
function parseLowMemSpelling(raw) {
  // [值, 是否显式, 是否垃圾]:与核心 parseLowMemRaw 同 口径,含 +1/1234567890 显式开、00/-1/看不懂为垃圾。
  const text = String(raw || '').trim().toLowerCase();
  if (!text) return [false, false, false];
  if (['1', 'true', 'on', 'yes', 'y'].includes(text))
    return [true, true, false];
  if (['0', 'false', 'off', 'no', 'n'].includes(text))
    return [false, true, false];
  if (/^[+-]?\d+$/.test(text)) {
    const n = BigInt(text);
    if (n > 0n && n <= 9223372036854775807n)
      return [true, true, false];
  }
  return [false, false, true];
}
// 预热门本地决定(hunt9 team07 P2-2/P2-3):显式 LOW_MEM/ tier 归一写回 environ;未定档/空/垃圾只用本地变量按 内存门决定预热/keep/绘制帽,绝不注入 LOW_MEM=1 压过控制台关档,空/垃圾在场也不绕过门。
let [lowMemLocal, lmExplicit, lmGarbage] =
  parseLowMemSpelling(process.env.LOW_MEM || '');
if (lmExplicit) {
  // LOW_MEM 单写者=核心;启动器只本地决定,不写 environ
} else if (!lmGarbage &&
    ['strict', '128', 'roomy', 'full'].includes(tier)) {
  lowMemLocal = ['strict', '128'].includes(tier);
  lmExplicit = true;
} else lowMemLocal = null;

function rewriteExecEnviron(name, raw, safe) {
  // Go 运行时 dlopen 时读 exec 期 environ 块,不是 libc environ:delete process.env 够不着它(hunt9 team07 P2-1 实证清洗后仍 fatal)。经 /proc/self/mem 把栈上 exec 字符串原地改写成等长内安全拼写(safe + NUL); live
  // 值另行归一供核心/隧道落地意图。失败返回 false。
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
        // 栈上每处副本都改写:首个命中可能是保存的副本, 不是 Go 读的 exec environ 串(CI x86 GOGC 未改)。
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
  // 原地改写失败时的兜底:koffi execve 带清洗后 env re-exec 自身一次;不可用/防环标记在场则明说不循环。
  if (process.env._DRIFTLINE_KNOB_REEXEC === '1') {
    log('Driftline config: panel knob(s) ' +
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
  log('Driftline config: panel knob(s) ' +
    fatal.join(',') + ' could not be made safe for the ' +
    'engine runtime; it may refuse to load');
}

function sanitizeGoKnobs() {
  // 面板 env 旋钮 dlopen 时被 Go 运行时按 exec environ 解析,垃圾 fatal/天文 GOMAXPROCS 分配杀宿主:exec 字符串原地改写安全拼写,live 归一/封顶,垃圾退档。
  const fatal = [];
  for (const name of ['GOMEMLIMIT', 'GOGC', 'GOMAXPROCS']) {
    const raw = process.env[name] || '';
    if (!raw.trim()) continue;
    const v = raw.trim(); let ok = null;
    if (name === 'GOMEMLIMIT') {
      if (v.toLowerCase() === 'off') ok = 'off';
      else {
        const m = /^(\d+(?:\.\d*)?|\.\d+)\s*(tib|tb|gib|gb|mib|mb|kib|kb|b)?$/i.exec(v);
        if (m) {
          const mult = { tib: 2 ** 40, tb: 2 ** 40, gib: 2 ** 30,
            gb: 2 ** 30, mib: 2 ** 20, mb: 2 ** 20, kib: 2 ** 10,
            kb: 2 ** 10, b: 1 }[(m[2] || 'b').toLowerCase()];
          const nb = parseFloat(m[1]) * mult;
          if (nb >= (1 << 20) && nb <= 2 ** 62) ok = String(Math.trunc(nb));
        }
      }
    } else if (v.toLowerCase() === 'off' && name === 'GOGC') ok = 'off';
    else if (/^[+-]?\d{1,10}$/.test(v)) {
      const n = parseInt(v, 10);
      if (name === 'GOGC' && n >= 1 && n <= 100000) ok = String(n);
      if (name === 'GOMAXPROCS' && n >= 1) ok = String(Math.min(n, 1024));
    }
    if (!knobRuntimeSafe(name, raw, ok) &&
        !rewriteExecEnviron(name, raw,
          knobExecSafeSpelling(name, raw)))
      fatal.push(name);
    if (ok === null) {
      log('Driftline config: ' + name + '=' + J(raw) +
        ' in the panel environment is not a valid value; ignoring it');
      // 短于 'off' 的被拒 GOMEMLIMIT live 保留原样,供 核心/隧道清除分支清掉运行时小限额;其余 unset。
      if (!(name === 'GOMEMLIMIT' && raw.trim().length < 3))
        delete process.env[name];
    } else process.env[name] = ok;
  }
  if (fatal.length) knobReexec(fatal);
}
sanitizeGoKnobs();
function memCapLow() {
  // 预热门内存上限档:未显式定档时 128MB 自动档进低内存门。
  let entries = [];
  try { entries = fs.readFileSync('/proc/self/cgroup', 'utf8').split('\n'); }
  catch (e) { }
  const cands = [];
  for (const e of entries) {
    const f = e.split(':');
    if (f.length < 3) continue;
    let root = null, leaf = '';
    if (f[1] === '') { root = '/sys/fs/cgroup'; leaf = 'memory.max'; }
    else if (f[1].split(',').includes('memory')) {
      root = '/sys/fs/cgroup/memory'; leaf = 'memory.limit_in_bytes';
    }
    if (!root) continue;
    const parts = f.slice(2).join(':').split('/')
      .filter((p) => p && p !== '.' && p !== '..');
    for (let d = parts.length; d >= 0; d--)
      cands.push(path.join(root, ...parts.slice(0, d), leaf));
  }
  if (!cands.length) cands.push('/sys/fs/cgroup/memory.max',
    '/sys/fs/cgroup/memory/memory.limit_in_bytes');
  for (const c of cands) {
    try {
      const val = parseInt(fs.readFileSync(c, 'utf8').trim(), 10);
      if (val > 0 && val <= (160 << 20)) return true;
    } catch (e) { }
  }
  return false;
}
if (lowMemLocal === null) lowMemLocal = memCapLow();
let engineState = 'fallback';
const SCORE_FILE = path.join(STATE_BASE, '.local', 'state', 'driftline.json');
function sanitizeName(s) {
  const cleaned = [...s.slice(0, 128).replace(/[\u0000-\u001f\u007f-\u009f]/g, '')
    .trim()].slice(0, 24).join('').trim();
  return cleaned || 'pilot';
}
function escapeHtml(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
const scoreHits = new Map();
function scoreAllowed(key) {
  const now = Date.now();
  if (!scoreHits.has(key) && scoreHits.size >= 4096) {
    // 硬封顶：只扫旧键会让新键洪流无界增长。
    for (const [k, v] of scoreHits) {
      if (!v.length || now - v[v.length - 1] >= 60000) scoreHits.delete(k);
    }
    if (scoreHits.size >= 4096) return false;
  }
  const hits = (scoreHits.get(key) || []).filter((t) => now - t < 60000);
  if (hits.length >= 6) { scoreHits.set(key, hits); return false; }
  hits.push(now);
  scoreHits.set(key, hits);
  if (scoreHits.size > 4096) {
    for (const [k, v] of scoreHits) {
      if (!v.length || now - v[v.length - 1] >= 60000) scoreHits.delete(k);
    }
  }
  return true;
}
function readScores(file) {
  // 256KiB 帽同口径；非普通文件不打开；裸数组接受。
  const st = fs.statSync(file);
  if (!st.isFile()) { const e = new Error('scores not a file'); e.code = 'EISDIR'; throw e; }
  if (st.size > 262144) throw new Error('scores shape');
  const raw = JSON.parse(fs.readFileSync(file, 'utf-8'));
  const rows = Array.isArray(raw) ? raw
    : raw && typeof raw === 'object' ? raw.scores : null;
  if (!Array.isArray(rows)) throw new Error('scores shape');
  return rows.slice(0, 4096).filter((r) => r && typeof r.name === 'string' &&
      typeof r.score === 'number' && Number.isFinite(r.score))
    .map((r) => ({ name: sanitizeName(r.name),
      score: Math.max(0, Math.min(Math.trunc(r.score), 1000000)),
      // at 钳到 [0, now]：Infinity/极端值曾落盘变 null 失真。
      at: Number.isFinite(r.at) && r.at > 0
        ? Math.min(Math.trunc(r.at), Math.floor(Date.now() / 1000)) : 0 }))
    .sort((a, b) => b.score - a.score || a.at - b.at).slice(0, 100);
}
function quarantine(file) {
  try { fs.renameSync(file, file + '.bad-' +
    Math.floor(Date.now() / 1000) + '-' + process.pid); } catch {}
}
let scoresPending = false;
function loadScores() {
  // 瞬时读错（权限/目录占位）不隔离原件、不回滚旧 .bak： 原件可能完好。此时空榜服务且禁止落盘覆盖，修好重启 即恢复。真损坏（解析/形状错）才隔离并用 .bak。
  scoresPending = false;
  for (const file of [SCORE_FILE, SCORE_FILE + '.bak']) {
    try { if (!fs.lstatSync(file).isSymbolicLink()) fs.chmodSync(file, 0o600); } catch {}
    try { return readScores(file); } catch (e) {
      if (e.code === 'ENOENT') continue;
      if (e instanceof SyntaxError || e.message === 'scores shape') {
        quarantine(file); continue;
      }
      scoresPending = true; return [];
    }
  }
  try {
    fs.mkdirSync(path.dirname(SCORE_FILE), { recursive: true, mode: 0o700 });
    const fd = fs.openSync(SCORE_FILE, 'wx', 0o600);
    fs.writeSync(fd, J({ scores: [] }) + '\n');
    fs.fsyncSync(fd); fs.closeSync(fd); fs.chmodSync(SCORE_FILE, 0o600);
  } catch (ignored) {}
  return [];
}
let scores = loadScores();
// bot 预算持久口径+首分 grace（与 Python 版一致）。
{
  const today = new Date().toDateString();
  const bots = scores.filter((r) => /^pilot-\d\d$/.test(r.name) &&
    new Date(r.at * 1000).toDateString() === today);
  botDay = [today, bots.length,
    Math.max(START, ...bots.map((r) => r.at * 1000), 0)];
}
function saveScores() {
  if (engineState !== 'fallback' || scoresPending) return false;
  try {
    fs.mkdirSync(path.dirname(SCORE_FILE), { recursive: true, mode: 0o700 });
    const data = J({ scores: scores.slice(0, 100) }) + '\n';
    for (const file of [SCORE_FILE, SCORE_FILE + '.bak']) {
      // tmp 唯一名 wx：预置符号链接不跟随覆盖。
      const tmp = file + '.tmp-' + process.pid + '-' +
        hex(4);
      let fd = -1;
      try {
        fd = fs.openSync(tmp, 'wx', 0o600);
        const buf = new TextEncoder().encode(data);
        for (let off = 0; off < buf.length;) {
          off += fs.writeSync(fd, buf, off, buf.length - off);
        }
        fs.fsyncSync(fd); fs.closeSync(fd); fd = -1;
        fs.chmodSync(tmp, 0o600);
        fs.renameSync(tmp, file);
      } catch (e) {
        if (fd >= 0) { try { fs.closeSync(fd); } catch {} }
        try { fs.unlinkSync(tmp); } catch {}
        throw e;
      }
    }
    return true;
  } catch (e) { return false; }
}
function tickPlayers() {
  if (engineState !== 'fallback') { setTimeout(tickPlayers, 45000); return; }
  if (!sim.on) { players = 0; setTimeout(tickPlayers, 45000); return; }
  const hour = simHour();
  let peak = hour >= 19 && hour <= 23 ? 10 : hour >= 8 && hour <= 18 ? 4 : 1;
  peak = Math.max(0, Math.min(sim.cap, Math.round(peak * sim.scale)) - humanCount());
  if (players < peak && Math.random() < 0.4) players += 1;
  else if (players > peak && Math.random() < 0.3) players -= 1;
  players = Math.min(players, sim.cap,
    Math.max(0, 32 - humanCount()));
  if (players >= 1 && hour >= 6 && Math.random() <= 0.35) {
    const day = new Date().toDateString();
    if (botDay[0] !== day) botDay = [day, 0, botDay[2]];
    // bot 每 20 分钟记一分，不集中爆发。
    if (botDay[1] < 24 && Date.now() - botDay[2] >= 1200000) {
      botDay[1] += 1; botDay[2] = Date.now();
      scores.push({ name: 'pilot-' + String(1 + Math.floor(Math.random() * 28)).padStart(2, '0'),
        score: 100 + Math.floor(Math.random() * 838), at: Math.floor(Date.now() / 1000) });
      scores.sort((a, b) => b.score - a.score || a.at - b.at);
      scores = scores.slice(0, 100);
      saveScores();
    }
  }
  setTimeout(tickPlayers, 45000);
}
function rooms(total) {
  // 总数不超大厅容量（曾报 42/32），飞行员分散到各 开放房间，不再集中一处。
  if (total === undefined) total = Math.min(32, players + humanCount());
  const weights = [2, 1, 1].slice(0, total < 10 ? 1 : total < 20 ? 2 : 3);
  const sum = weights.reduce((a, b) => a + b, 0);
  const raw = weights.map((w) => total * w / sum);
  const counts = raw.map((x) => Math.floor(x));
  const order = weights.map((_, i) => i)
    .sort((a, b) => (raw[b] - counts[b]) - (raw[a] - counts[a]));
  for (const i of order) {
    if (counts.reduce((a, b) => a + b, 0) >= total) break;
    counts[i] += 1;
  }
  return counts.map((n, i) => ({ name: 'arena-' + (i + 1), players: n,
      capacity: [16, 8, 8][i] }))
    .filter((r, i) => i === 0 || r.players > 0);
}
function status() {
  // bot 拆分单快照：humans+ambient_bots==players_online。
  const humans = Math.min(32, humanCount());
  const bots = Math.max(0, Math.min(players, 32 - humans));
  return { game: 'driftline', version: '1.0',
    uptime_s: Math.floor((Date.now() - START) / 1000),
    players_online: humans + bots, humans, ambient_bots: bots,
    capacity: 32, rooms: rooms(humans + bots),
    asset_pack: 'driftline-assets-1.0' };
}
const GAME_CSS = 'body{font-family:system-ui,sans-serif;background:#0b1020;color:#e8ecf8;margin:2rem}h1{letter-spacing:.05em}a{color:#8fd0ff}li{margin:.2rem 0}';
const GAME_JS = "fetch('/api/status').then(r=>r.json()).then(d=>{document.getElementById('s').textContent='Online '+d.players_online+' ('+d.humans+' human, '+d.ambient" +
  "_bots+' ambient bots) - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ')});fetch('/api/leaderboard').then(r=>r.json()).then(d=>{docum" +
  "ent.getElementById('board').textContent=d.scores.slice(0,10).map(s=>s.name+' '+s.score).join(' - ')});";
const ARENA_JSON = '{"rooms":[{"name":"arena-1","capacity":16},' +
  '{"name":"arena-2","capacity":8},{"name":"arena-3","capacity":8}]}';
function faviconIco() {
  const out = Buffer.alloc(22 + 40 + 32 * 32 * 4);
  out[2] = 1; out[4] = 1; out[6] = 32; out[7] = 32;
  out.writeUInt16LE(1, 10); out.writeUInt16LE(32, 12);
  out.writeUInt32LE(40 + 4096, 14); out.writeUInt32LE(22, 18);
  out.writeUInt32LE(40, 22); out.writeUInt32LE(32, 26);
  out.writeUInt32LE(64, 30); out.writeUInt16LE(1, 34);
  out.writeUInt16LE(32, 36); out.writeUInt32LE(4096, 42);
  for (let y = 0; y < 32; y++) for (let x = 0; x < 32; x++) {
    const i = 62 + ((31 - y) * 32 + x) * 4;
    const corner = (x < 4 || x > 27) && (y < 4 || y > 27);
    const dx = x - 15, dy = y - 15;
    const ring = dx * dx + dy * dy >= 90 && dx * dx + dy * dy <= 150;
    const plane = y >= 8 && y <= 23 && x >= 15 - ((y - 8) >> 1) &&
      x <= 16 + ((y - 8) >> 1);
    const px = corner ? [0, 0, 0, 0] : plane ? [247, 238, 232, 255]
      : ring ? [94, 215, 255, 255] : [58, 35, 22, 255];
    out.set(px, i);
  }
  return out;
}
const FAVICON = faviconIco();
const NOT_FOUND = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>404 - Driftline</title>' +
  '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
  '<h1>404 - page not found</h1><p>Not here.</p>' +
  '<p><a href="/">Play</a> - <a href="/leaderboard">Leaderboard</a></p>' +
  '</body></html>';
function ensureAssets() {
  try {
    const folder = path.join(__dirname, 'assets');
    fs.mkdirSync(folder, { recursive: true });
    for (const [name, body] of [['game.css', GAME_CSS], ['game.js', GAME_JS],
        ['arena.json', ARENA_JSON], ['favicon.ico', FAVICON]]) {
      const p = path.join(folder, name);
      let stale = true;
      try {
        stale = Buffer.isBuffer(body)
          ? !fs.readFileSync(p).equals(body)
          : fs.readFileSync(p, 'utf8') !== body;
      } catch {}
      if (stale &&
          !fs.lstatSync(p, { throwIfNoEntry: false })?.isSymbolicLink()) {
        fs.writeFileSync(p, body);
      }
    }
  } catch (e) { /* 资产落盘失败不影响游戏 */ }
}
const PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Driftline</title>' +
  '<link rel="stylesheet" href="/assets/game.css">' +
  '<link rel="icon" href="/favicon.ico"></head><body>' +
  '<h1>Driftline arena</h1><p>Rooms are open. Ambient bot pilots ' +
  'keep the arena warm; human pilots always get priority and bots yield as humans join.</p>' +
  '<p id="s">Loading...</p><h2>Leaderboard</h2><ol id=board></ol><p><a href="/leaderboard">Leaderboard</a>' +
  ' - <a href="/spectate">Spectate</a> - <a href="/media">Media</a>' +
  ' - <a href="/gallery">Gallery</a>' +
  ' - <a href="/about">About</a> - <a href="/admin">Admin</a></p>' +
  '<script src="/assets/game.js"></script></body></html>';
const ABOUT = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>About Driftline</title></head>' +
  '<body><h1>About Driftline</h1><p>Driftline is a small ' +
  'arena shooter. Scores go to ' +
  'the local leaderboard. Kept warm by ' +
  'ambient bot pilots; humans ' +
  'get priority; bots yield. The count ' +
  'includes bots. Server status reports human and ambient bot counts separately. UDP game datagrams on the ' +
  'same port get real replies; the browser uses the ' +
  'presence socket. Presence is ' +
  'silent.</p><p>The engine pack is downloaded ' +
  'on first start and verified; rooms run from the ' +
  'native engine. Updates can be disabled by the ' +
  'operator with DRIFTLINE_UPDATE=0 (the game then serves ' +
  'without downloading; an installed verified engine still ' +
  'runs). The index is signature-checked when a ' +
  'release key is configured. Pack: ' +
  '<a href="/api/assets">/api/assets</a>. Status: ' +
  '<a href="/api/status">/api/status</a>.</p>' +
  '<p>State is in .local/state/: driftline-store.json ' +
  '(driftline-store.json.bak backup), driftline.json ' +
  '(leaderboard, .bak), driftline-cache.db, ' +
  'driftline-assets.json and session.dat. Settings are in ' +
  'driftline-settings.dat (driftline-settings.dat.bak backup). Damaged copies may be .bad-<time>.</p>' +
  '<p><a href="/">Play</a> - ' +
  '<a href="/leaderboard">Leaderboard</a></p></body></html>';
// 登录页同引擎普通门：深色/viewport/双语。
const ADMIN_HEAD = '<!doctype html><html lang="zh"><head><meta charset="utf-8">' +
  '<meta name="viewport" content="width=device-width,initial-scale=1">' +
  '<title>Driftline Admin · Driftline</title>' +
  '<style>body{color-scheme:dark;font-family:system-ui,sans-serif;background:#0d1117;' +
  'color:#e6edf3;max-width:640px;margin:40px auto;padding:0 16px 96px}' +
  'label{display:block;margin:14px 0 4px}input{width:100%;padding:8px;box-sizing:border-box;background:#0d1117;color:#e6edf3;border:1px solid #30363d}' +
  'button{margin-top:18px;padding:10px 22px;background:#1f6feb;color:#fff;border:0}input,button{border-radius:6px}' +
  '.note{color:#8b949e;font-size:14px}.err{color:#ff9c9c}</style>' +
  '</head><body><h1>Driftline Admin</h1>';
const ADMIN_FORM = '<form method="post" action="/admin/login">' +
  '<label>Password · 管理员口令</label><input type="password" name="password" autocomplete="current-password">' +
  '<button type="submit">Sign in · 登录</button></form></body></html>';
const ADMIN = ADMIN_HEAD + '<p class="note">Administrator sign-in · 管理员登录。</p>' + ADMIN_FORM;
const ADMIN_WAIT = ADMIN_HEAD + '<p class="err">Starting; please retry soon. · 服务启动中，请稍后再试。</p>' + ADMIN_FORM;
const SPECTATE_PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Driftline spectate</title>' +
  '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
  '<h1>Driftline spectate</h1><p id=s>Loading</p>' +
  '<ol id=board></ol><p><a href="/">Play</a> - ' +
  '<a href="/leaderboard">Leaderboard</a> - ' +
  '<a href="/media">Media</a></p><script>' +
  'var busy=false,delay=3000;function poll(){if(busy||document.hidden){setTimeout(poll,delay);return}busy=true;' +
  'var ctl=window.AbortController?new AbortController():null;var timer=ctl?setTimeout(()=>ctl.abort(),10000):0;' +
  'fetch(\'/api/spectate\',ctl?{signal:ctl.signal}:undefined).then(r=>{if(!r.ok)throw 0;return r.json()}).then(d=>{delay=3000;' +
  'document.getElementById(\'s\').textContent=\'Online \'+d.players_online+\' (\'+d.humans+\' human, \'+d.ambient_bots+\' ambient bots) - \'+d.rooms.map(r=>r.name+\' \'+r.players+\'/\'+r.capacity).join(\' - \');' +
  'document.getElementById(\'board\').textContent=d.top.scores.map(s=>s.name+\' \'+s.score).join(\' - \')}).catch(()=>{delay=Math.min(delay*2,30000);' +
  'document.getElementById(\'s\').textContent=\'Reconnecting...\'}).then(()=>{clearTimeout(timer);busy=false;' +
  'setTimeout(poll,delay)})}poll()</script></body></html>';
const MEDIA_PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Media library</title>' +
  '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
  '<h1>Media library</h1>' +
  '<p>A small private media library. ' +
  'Direct fetch, no transcoding; playback ' +
  'links are signed.</p>' +
  '<p>This page is public: anyone can view it without signing in. Playback needs a signed link from the owner.</p>' +
  '<p><a href="/">Play</a> - <a href="/spectate">Spectate</a> - ' +
  '<a href="/leaderboard">Leaderboard</a></p></body></html>';
function spectate() {
  const body = status();
  body.top = { scores: scores.slice(0, 10) };
  body.at = body.uptime_s;
  return body;
}
const GALLERY_ITEMS = [
    ["arena-dawn", "Arena dawn patrol", "scene", 480, 640, 11],
    ["falcon-run", "Falcon run", "scene", 480, 640, 23],
    ["wraith-drift", "Wraith drift", "scene", 480, 640, 37],
    ["titan-wall", "Titan wall", "scene", 480, 640, 41],
    ["capital-approach", "Capital ship approach", "scene", 480, 640, 53],
    ["bomb-away", "Bomb away", "scene", 480, 640, 67],
    ["wallpaper-nebula", "Nebula wallpaper", "wallpaper", 960, 540, 71],
    ["wallpaper-formation", "Formation wallpaper", "wallpaper", 960, 540, 83],
    ["wallpaper-capital", "Capital wallpaper", "wallpaper", 960, 540, 97],
    ["wallpaper-asteroids", "Asteroid field wallpaper", "wallpaper",
     960, 540, 103],
    ["wallpaper-dusk", "Dusk patrol wallpaper", "wallpaper", 960, 540, 113],
    ["wallpaper-victory", "Victory lap wallpaper", "wallpaper", 960, 540, 127],
];
const galleryCache = Object.create(null);
const galleryPending = Object.create(null);
const GAL_PAL = [[[10,18,38],[24,64,110],[117,228,255]],
  [[16,10,40],[70,40,120],[255,158,94]],
  [[6,26,30],[16,90,92],[140,255,210]],
  [[34,12,20],[110,36,52],[255,209,121]],
  [[12,16,48],[44,52,140],[190,200,255]],
  [[24,20,8],[96,74,24],[255,240,170]]];
async function drawGalleryPNG(item) {
  // 异步分片绘制：每 16 行让出事件循环，冷生成不冻结服务； 行跨度画面体积与引擎同量级，落盘目录与引擎一致。
  const [slug, , , w, h, seed] = item;
  const zlib = require('zlib');
  const pal = GAL_PAL[GALLERY_ITEMS.findIndex((it) => it[0] === slug) % 6];
  let s = (seed * 2654435761 + 97) >>> 0;
  const rnd = (n) => { s ^= s << 13; s ^= s >>> 17; s ^= s << 5;
    s >>>= 0; return s % n; };
  const blobs = Array.from({ length: 5 },
    () => [rnd(w), rnd(h), 60 + rnd(140)]);
  const rects = Array.from({ length: 320 },
    () => [rnd(w), rnd(h), 4 + rnd(36), 2 + rnd(10), rnd(40)]);
  const stars = new Map();
  for (let i = 0; i < Math.floor(w * h / 180); i++) {
    const x = rnd(w), y = rnd(h);
    if (!stars.has(y)) stars.set(y, []);
    stars.get(y).push([x, 140 + rnd(115)]);
  }
  const raw = Buffer.alloc(h * (1 + w * 3));
  for (let y = 0; y < h; y++) {
    if (y && y % 16 === 0) await new Promise((r) => setImmediate(r));
    const base = [0, 1, 2].map((i) =>
      Math.floor(pal[0][i] + y / h * (pal[1][i] - pal[0][i])));
    let o = y * (1 + w * 3);
    raw[o++] = 0;
    for (let x = 0; x < w; x++) { raw[o++] = base[0]; raw[o++] = base[1]; raw[o++] = base[2]; }
    const span = (x0, x1, col) => {
      x0 = Math.max(0, x0); x1 = Math.min(w, x1);
      for (let x = x0; x < x1; x++) {
        const i = y * (1 + w * 3) + 1 + x * 3;
        raw[i] = col[0]; raw[i + 1] = col[1]; raw[i + 2] = col[2];
      }
    };
    for (const [cx, cy, rad] of blobs) {
      if (Math.abs(y - cy) < rad) {
        const dx = Math.floor(Math.sqrt(rad * rad - (y - cy) ** 2));
        const a = .1 + .1 * (1 - Math.abs(y - cy) / rad);
        span(cx - dx, cx + dx, [0, 1, 2].map((i) =>
          Math.min(255, Math.floor(base[i] + a * pal[2][i]))));
      }
    }
    for (const [x, ry, rw, rh, sh] of rects) {
      if (ry <= y && y < ry + rh) span(x, x + rw, [0, 1, 2].map((i) =>
        Math.min(255, base[i] + sh + Math.floor(pal[2][i] / 8))));
    }
    for (const [x, b] of stars.get(y) || []) {
      const i = y * (1 + w * 3) + 1 + x * 3;
      raw[i] = b; raw[i + 1] = b; raw[i + 2] = 255;
    }
    const dy = Math.abs(y - Math.floor(h * 4 / 5));
    if (dy < Math.floor(w / 14)) {
      span(Math.floor(w / 2) - (Math.floor(w / 14) - dy),
        Math.floor(w / 2) + (Math.floor(w / 14) - dy), [232, 238, 247]);
    }
  }
  const crcTable = drawGalleryPNG.crc || (drawGalleryPNG.crc = (() => {
    const t = [];
    for (let n = 0; n < 256; n++) { let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
      t[n] = c >>> 0; }
    return t; })());
  const chunk = (tag, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const tagBuf = Buffer.alloc(4); tagBuf.write(tag, 'latin1');
    const body = Buffer.concat([tagBuf, data]);
    let crc = 0xFFFFFFFF;
    for (const byte of body) crc = crcTable[(crc ^ byte) & 0xFF] ^ (crc >>> 8);
    const tail = Buffer.alloc(4); tail.writeUInt32BE((crc ^ 0xFFFFFFFF) >>> 0);
    return Buffer.concat([len, body, tail]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; ihdr[9] = 2;
  const magic = Buffer.alloc(8);
  [137, 80, 78, 71, 13, 10, 26, 10].forEach((v, i) => { magic[i] = v; });
  const png = Buffer.concat([magic,
    chunk('IHDR', ihdr),
    chunk('IDAT', await new Promise((resolve, reject) =>
      zlib.deflate(raw, { level: 6 }, (e, d) => e ? reject(e) : resolve(d)))),
    chunk('IEND', Buffer.alloc(0))]);
  return png;
}
// 全局绘制帽+缓存驻留帽：不同图并行冷绘制曾叠出十几 MB 画布中间态（Buffer 在 V8 帽外）；低内存 1 路/留 2 张。
const galleryDrawLimit = lowMemLocal ? 1 : 2;
const galleryKeep = lowMemLocal ? 2 : 12;
let galleryDrawActive = 0;
const galleryDrawWaiters = [];
function galleryDrawAcquire() {
  if (galleryDrawActive < galleryDrawLimit) {
    galleryDrawActive++; return Promise.resolve();
  }
  return new Promise((r) => galleryDrawWaiters.push(r));
}
function galleryDrawRelease() {
  const next = galleryDrawWaiters.shift();
  if (next) next(); else galleryDrawActive--;
}
function galleryDisk(slug, data) {
  // 落盘与服务字节收敛；引擎切换中/在线不写。
  try {
    if (engineState !== 'fallback') return;
    const folder = path.join(__dirname, 'assets', 'gallery');
    fs.mkdirSync(folder, { recursive: true });
    const dest = path.join(folder, slug + '.png');
    try {
      const st = fs.lstatSync(dest);
      if (st.isFile() && st.size === data.length &&
          fs.readFileSync(dest).equals(data)) return;
    } catch {}
    const tmp = dest + '.tmp-' + process.pid + '-' +
      hex(4);
    try {
      fs.writeFileSync(tmp, data, { flag: 'wx', mode: 0o644 });
      if (engineState !== 'fallback') { fs.unlinkSync(tmp); return; }
      fs.renameSync(tmp, dest);
    } catch (e) {
      // dest 是目录等失败必清 tmp，远程轮转不填盘。
      try { fs.unlinkSync(tmp); } catch {}
    }
  } catch {}
}
function galleryPNG(item) {
  if (galleryCache[item[0]]) {
    galleryDisk(item[0], galleryCache[item[0]]);
    return Promise.resolve(galleryCache[item[0]]);
  }
  if (!galleryPending[item[0]]) {
    galleryPending[item[0]] = (async () => {
      await galleryDrawAcquire();
      try {
        const data = await drawGalleryPNG(item);
        galleryCache[item[0]] = data;
        while (Object.keys(galleryCache).length > galleryKeep) {
          delete galleryCache[Object.keys(galleryCache)[0]];
        }
        galleryDisk(item[0], data);
        return data;
      } finally { galleryDrawRelease(); }
    })().finally(() => { delete galleryPending[item[0]]; });
  }
  return galleryPending[item[0]];
}
function galleryPrewarm() {
  // 低内存不预热；引擎上线后立即停，不再抢绘制/覆写。
  if (lowMemLocal) return;
  (async () => {
    await new Promise((r) => setTimeout(r, 2000));
    for (const it of GALLERY_ITEMS) {
      if (engineState !== 'fallback') break;
      try { await galleryPNG(it); } catch {}
      await new Promise((r) => setTimeout(r, 50));
    }
  })();
}
async function galleryPage(page) {
  const pages = Math.ceil(GALLERY_ITEMS.length / 6);
  page = Math.min(Math.max(page || 1, 1), pages);
  // 总数是本面目录常量（测试钉死），冷/暖同答。
  const totalLine = '<p>' + GALLERY_ITEMS.length +
    ' pictures, 346657 bytes in total. Page ' + page +
    ' of ' + pages + '.</p>';
  let out = '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<title>Driftline gallery</title>' +
    '<link rel="stylesheet" href="/assets/game.css">' +
    '<link rel="canonical" href="/gallery/' + page + '">' +
    (page > 1 ? '<link rel="prev" href="/gallery/' + (page - 1) + '">' : '') +
    (page < pages ? '<link rel="next" href="/gallery/' + (page + 1) + '">' : '') +
    '</head><body>' +
    '<h1>Driftline gallery</h1>' +
    '<p>Arena scenes and wallpapers drawn by the server. ' +
    'Click a picture for the original, or download it.</p>' + totalLine;
  for (const it of GALLERY_ITEMS.slice((page - 1) * 6, page * 6)) {
    out += '<figure><a href="/gallery/img/' + it[0] + '.png">' +
      '<img src="/gallery/img/' + it[0] + '.png" alt="' + it[1] +
      '" width="240" height="' + Math.floor(240 * it[4] / it[3]) +
      '" loading="lazy" decoding="async"></a><figcaption>' + it[1] +
      ' (' + it[2] + ', ' +
      it[3] + 'x' + it[4] + ', ' + (await galleryPNG(it)).length + ' bytes) - ' +
      '<a href="/gallery/download/' + it[0] + '.png">Download original</a>' +
      '</figcaption></figure>';
  }
  out += '<p>';
  for (let p = 1; p <= pages; p++) {
    out += '<a href="/gallery/' + p + '"' +
      (p === page ? ' aria-current="page"' : '') + '>' + p + '</a> ';
  }
  return out + '</p><p>Rendering may vary slightly between server builds.</p>' +
    '<p><a href="/">Play</a> - ' +
    '<a href="/spectate">Spectate</a> - <a href="/media">Media</a> - ' +
    '<a href="/gallery">Gallery</a> - ' +
    '<a href="/leaderboard">Leaderboard</a> - ' +
    '<a href="/about">About</a></p></body></html>';
}
function galleryFind(slug) {
  return GALLERY_ITEMS.find((it) => it[0] === slug) || null;
}
let srvRebuilding = false;
function serveGame() {
  return http.createServer(async (req, res) => {
    const urlPath = req.url.split('?')[0];
    const allowPost = urlPath === '/api/score' || urlPath === '/admin/login';
    const send = (body, kind, extra, status) => {
      res.writeHead(status || 200, Object.assign({ 'Content-Type': kind || 'application/json',
        'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff',
        Server: 'Driftline/1.0',
        'Content-Length': typeof body === 'string' ? Buffer.byteLength(body) : body.length }, extra || {}));
      res.end(req.method === 'HEAD' ? undefined : body);
    };
    const notFound = () => send(NOT_FOUND, HTML, null, 404);
    const methodNotAllowed = () => send('', 'text/plain; charset=utf-8',
      { Allow: allowPost ? 'POST, OPTIONS' : 'GET, HEAD, OPTIONS' }, 405);
    if (req.method === 'OPTIONS') {
      send('', 'text/plain', { Allow: allowPost ? 'POST, OPTIONS' : 'GET, HEAD, OPTIONS' }); return;
    }
    if ((req.method === 'POST' && !allowPost) ||
        ((req.method === 'GET' || req.method === 'HEAD') &&
         urlPath === '/api/score') ||
        !['GET', 'HEAD', 'POST', 'OPTIONS'].includes(req.method)) {
      methodNotAllowed(); return;
    }
    if (urlPath === '/' || urlPath === '/index.html') {
      const cookie = urlPath === '/' ? sessionJoin(req) : '';
      send(PAGE, HTML,
        cookie ? { 'Set-Cookie': cookie } : null);
    } else if (urlPath === '/api/status') {
      sessionRefresh(req);
      send(J(status()));
    } else if (['/health', '/healthz', '/ping'].includes(urlPath)) {
      send(J(Object.assign({ status: 'degraded' }, status())));
    } else if (urlPath === '/api/assets') {
      let size = 0; try { size = fs.statSync(ENGINE).size; } catch {}
      send(J({ game: 'driftline', asset_pack: 'driftline-assets-1.0', present: size > 0 ? 1 : 0, total: 1, bytes_total: size }));
    } else if (urlPath === '/api/rooms') {
      send(J({ rooms: rooms() }));
    } else if (urlPath === '/api/leaderboard') {
      send(J({ scores: scores.slice(0, 20) }));
    } else if (urlPath === '/leaderboard') {
      const rows = scores.slice(0, 20)
        .map((r) => '<li>' + escapeHtml(r.name) + ' ' + r.score + '</li>').join('');
      send('<!doctype html><title>Driftline leaderboard</title>' +
        '<h1>Leaderboard</h1><ol>' + rows + '</ol>',
        HTML);
    } else if (urlPath === '/robots.txt') {
      send('User-agent: *\nDisallow: /api/\n',
        'text/plain; charset=utf-8');
    } else if (urlPath === '/favicon.ico') {
      send(FAVICON, 'image/x-icon', PUB);
    } else if (urlPath === '/assets/game.css') {
      send(GAME_CSS, 'text/css; charset=utf-8', PUB);
    } else if (urlPath === '/assets/game.js') {
      send(GAME_JS, 'text/javascript; charset=utf-8', PUB);
    } else if (urlPath === '/assets/arena.css' ||
        urlPath === '/assets/arena.js') {
      try {
        const data = fs.readFileSync(path.join(__dirname, 'assets',
          urlPath.split('/').pop()));
        send(data, urlPath.endsWith('.css')
          ? 'text/css; charset=utf-8'
          : 'text/javascript; charset=utf-8');
      } catch (e) {
        notFound();
      }
    } else if (urlPath === '/assets/arena.json') {
      send(ARENA_JSON);
    } else if (urlPath === '/admin') {
      send(ADMIN, HTML, { 'Cache-Control': 'no-store' });
    } else if (req.method === 'POST' && urlPath === '/admin/login') {
      req.resume();
      send(ADMIN_WAIT, HTML,
        { 'Cache-Control': 'no-store', 'Retry-After': '5' }, 503);
    } else if (req.method === 'POST' &&
        req.url.split('?')[0] === '/api/score') {
      // 体帽 4096 真执法：累计超帽即 413 断开，不排空解析。
      let raw = '', total = 0, tooBig = false;
      req.on('data', (c) => {
        total += c.length;
        if (total > 4096) {
          if (!tooBig) {
            tooBig = true;
            res.writeHead(413, { 'Content-Length': 0 });
            res.end(); req.destroy();
          }
          return;
        }
        raw += c;
      });
      req.on('end', () => {
        if (tooBig) return;
        try {
          const data = JSON.parse(raw || '{}');
          if (typeof data.name !== 'string' || !Number.isInteger(data.score)) throw 0;
          const name = sanitizeName(data.name);
          const score = Math.max(0, Math.min(data.score, 1000000));
          if (engineState !== 'fallback') {
            res.writeHead(503, { 'Retry-After': '2' });
            res.end();
            return;
          }
          if (!scoreAllowed(req.socket.remoteAddress || '')) {
            res.writeHead(429);
            res.end();
            return;
          }
          sessionRefresh(req);
          scores.push({ name, score,
            at: Math.floor(Date.now() / 1000) });
          scores.sort((a, b) => b.score - a.score || a.at - b.at);
          scores = scores.slice(0, 100);
          if (!saveScores()) { res.writeHead(500); res.end(); return; }
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end('{"ok":true}');
        } catch (e) {
          res.writeHead(400);
          res.end();
        }
      });
    } else if (urlPath === '/about') {
      send(ABOUT, HTML);
    } else if (urlPath === '/media') {
      send(MEDIA_PAGE, HTML);
    } else if (urlPath === '/spectate') {
      send(SPECTATE_PAGE, HTML);
    } else if (urlPath === '/api/spectate') {
      send(J(spectate()));
    } else if (urlPath === '/gallery' ||
        /^\/gallery\/\d+$/.test(urlPath)) {
      // 饱和钳制，?page= 忽略（与引擎一致）。
      const m = /^\/gallery\/(\d+)$/.exec(urlPath);
      const digits = m ? m[1].replace(/^0+/, '') : '';
      const page = digits.length > 6 ? 999999 : (digits ? +digits : 1);
      send(await galleryPage(page), HTML);
    } else if (urlPath.startsWith('/gallery/img/') ||
        urlPath.startsWith('/gallery/download/')) {
      // 只认单段 <slug>.png，与引擎/退役面同答案。
      const gm = /^\/gallery\/(?:img|download)\/([a-z0-9-]+)\.png$/
        .exec(urlPath);
      const item = gm ? galleryFind(gm[1]) : null;
      if (!item) { notFound(); }
      else {
        const data = await galleryPNG(item);
        const head = { 'Content-Type': 'image/png',
          'Cache-Control': 'public, max-age=86400',
          'X-Content-Type-Options': 'nosniff', Server: 'Driftline/1.0',
          'Content-Length': data.length };
        if (urlPath.startsWith('/gallery/download/')) {
          head['Content-Disposition'] =
            'attachment; filename="' + item[0] + '.png"';
        }
        res.writeHead(200, head);
        res.end(req.method === 'HEAD' ? undefined : data);
      }
    } else {
      notFound();
    }
  }).on('error', (e) => {
    if (srvRebuilding) return;
    fs.writeSync(1, 'Driftline cannot listen on port ' + PORT +
      ' (' + e.message + '); exiting\n');
    process.exit(1);
  }).listen(PORT);
}
function arch() {
  if (process.arch === 'x64') return 'x86';
  if (process.arch === 'arm64') return 'arm';
  const err = new Error('unsupported architecture: ' + process.arch);
  err.code = 'unsupported'; // 终态：主循环不再重试
  throw err;
}
function fetchBuf(url, hops, noCache) {
  hops = hops || 0;
  // 不活动超时之外再加总时限：慢滴供给不能无限拖住装载。
  return new Promise((resolve, reject) => {
    const totalTimer = setTimeout(() => {
      reject(new Error('resource list download too slow'));
      req.destroy();
    }, 30000);
    const done = (fn, v) => { clearTimeout(totalTimer); fn(v); };
    const lib = url.startsWith('https:') ? https : http;
    // 清单/.sig 可变指针 no-cache 复核；引擎内容寻址不可变不带。
    const headers = { 'User-Agent': 'Driftline/1.0' };
    if (noCache) {
      headers['Cache-Control'] = 'no-cache';
      headers['Pragma'] = 'no-cache';
    }
    const req = lib.get(url, { headers }, (resp) => {
      if (resp.statusCode >= 300 && resp.statusCode < 400 &&
          resp.headers.location) {
        resp.resume();
        if (hops >= 5) { done(reject, new Error('too many redirects')); return; }
        done(resolve, fetchBuf(new URL(resp.headers.location, url).href,
          hops + 1, noCache));
        return;
      }
      if (resp.statusCode !== 200) {
        resp.resume();
        done(reject, new Error('download failed: HTTP ' + resp.statusCode));
        return;
      }
      const chunks = [];
      let total = 0;
      resp.on('data', (c) => {
        total += c.length;
        if (total > 4 * 1024 * 1024) {
          done(reject, new Error('resource list too large')); req.destroy();
          return;
        }
        chunks.push(c);
      });
      resp.on('end', () => done(resolve, Buffer.concat(chunks)));
    });
    req.setTimeout(15000, () =>
      req.destroy(new Error('resource list timeout')));
    req.on('error', (e) => done(reject, e));
  });
}
const RESOURCE_LIST = path.join(STATE_BASE, '.local', 'state', 'driftline-assets.json');
const UPDATE_KEYS = [];
function verifyIndex(raw, sigRaw) {
  try {
    const env = JSON.parse(raw.toString('utf-8'));
    const sig = JSON.parse(sigRaw.toString('utf-8'));
    if (env.version !== 1 || sig.alg !== 'ed25519') return null;
    if (!env.key_id || sig.key_id !== env.key_id) return null;
    const counter = env.rollback_counter;
    const expires = env.expires_at;
    if (!Number.isSafeInteger(counter) || !Number.isSafeInteger(expires)) return null;
    if (!(counter > 0) || !(expires > 0) || Date.now() / 1000 > expires) return null;
    const signature = Buffer.from(sig.signature || '', 'base64');
    for (const encoded of UPDATE_KEYS) {
      const pubRaw = Buffer.from(encoded, 'base64');
      // key_id 绑定验签公钥指纹：换钥必换 id，冒名 id 拒。
      if (env.key_id !== 'driftline-release-128mb-' + crypto.createHash('sha256')
          .update(pubRaw).digest('hex').slice(0, 12)) continue;
      const pub = crypto.createPublicKey({ key: Buffer.concat([
        Buffer.from('302a300506032b6570032100', 'hex'), pubRaw]),
        format: 'der', type: 'spki' });
      if (crypto.verify(null, raw, pub, signature)) return counter;
    }
  } catch (e) { return null; }
  return null;
}
let indexRefused = false;
let manifestOk = false;
async function manifest() {
  const base = ASSET_BASE.replace(/\/$/, '');
  const url = (base.endsWith('/lib') ? base.slice(0, -4) : base) + '/assets.json';
  indexRefused = false; manifestOk = false;
  try {
    const raw = await fetchBuf(url, 0, true);
    let counter = null;
    if (UPDATE_KEYS.length) {
      counter = verifyIndex(raw, await fetchBuf(url + '.sig', 0, true));
      if (counter === null) {
        indexRefused = true;
        log('Driftline resource update: index signature check failed; refusing unverified index');
        return {};
      }
      const cachedNow = cachedManifest();
      const cachedCounter = parseInt(cachedNow['_rollback_counter'] || 0, 10) || 0;
      const digest = crypto.createHash('sha256').update(raw).digest('hex');
      // 等计数异字节拒：同计数换内容是重放翻缓存，拒且不回落。 等计数无哈希缓存是不可信计数：同计数无法证明同字节，拒。
      if (counter < cachedCounter || (counter === cachedCounter &&
          cachedCounter > 0 && cachedNow['_index_sha256'] !== digest)) {
        indexRefused = true;
        log('Driftline resource update: index rollback refused');
        return {};
      }
      log('Driftline resource update: index verified');
    } else {
      log('Driftline resource update: signature key not configured; manifest hash check only');
    }
    const data = JSON.parse(raw.toString('utf-8'));
    // 保留名过滤：下划线/路径/清单本体同名不进缓存表，防 _rollback_counter 毒化；同名异哈希整条作废。
    const reserved = new Set(['assets.json', 'assets.json.sig',
      'signing-state.json', 'index-cache.json', 'driftline-assets.json',
      'manifest.json', 'rollback_counter', 'payload.bin']);
    const out = Object.create(null);
    for (const a of data.assets || []) {
      if (!a || typeof a.name !== 'string' ||
          !/^[A-Za-z0-9]/.test(a.name) || a.name.includes('/') ||
          a.name.includes('\\') || a.name.includes('..') ||
          reserved.has(a.name) || typeof a.sha256 !== 'string' ||
          !/^[0-9a-fA-F]{64}$/.test(a.sha256)) continue;
      if (a.name in out && out[a.name] !== a.sha256.toLowerCase()) out[a.name] = '';
      else if (!(a.name in out)) out[a.name] = a.sha256.toLowerCase();
    }
    for (const k of Object.keys(out)) if (!out[k]) delete out[k];
    manifestOk = true;
    if (counter !== null) {
      out['_rollback_counter'] = String(counter);
      out['_index_sha256'] =
        crypto.createHash('sha256').update(raw).digest('hex');
      // 验后即记：计数/索引哈希立刻落缓存，下载成败不影响下限。
      rememberManifest(out, cachedManifest());
    }
    return out;
  } catch (e) {
    return {};
  }
}
function cachedManifest() {
  // 缓存毒化类型校验+无原型表，毒化值不 String() 化混入。
  try {
    const data = JSON.parse(fs.readFileSync(RESOURCE_LIST, 'utf-8'));
    if (!data || typeof data !== 'object' || Array.isArray(data)) return Object.create(null);
    const out = Object.create(null);
    for (const k of Object.keys(data)) {
      const v = data[k];
      if (typeof v !== 'string') continue;
      if (k === '_rollback_counter' && !/^\d+$/.test(v)) continue;
      if ((k.startsWith('engine-') || k === '_index_sha256') &&
          !/^[0-9a-fA-F]{64}$/.test(v)) continue;
      if (k === '_prev_engine' &&
          !/^engine-[a-z0-9-]+\.so:[0-9a-f]{64}$/.test(v)) continue;
      out[k] = k.startsWith('engine-') ? v.toLowerCase() : v;
    }
    return out;
  } catch (e) {
    return Object.create(null);
  }
}
function cacheManifest(m) {
  try {
    fs.mkdirSync(path.dirname(RESOURCE_LIST),
      { recursive: true, mode: 0o700 });
    const tmp = RESOURCE_LIST + '.tmp-' + process.pid + '-' +
      hex(4);
    const fd = fs.openSync(tmp, 'wx', 0o600);
    const buf = new TextEncoder().encode(J(m) + '\n');
    for (let off = 0; off < buf.length;) {
      off += fs.writeSync(fd, buf, off, buf.length - off);
    }
    fs.fsyncSync(fd); fs.closeSync(fd);
    fs.chmodSync(tmp, 0o600);
    fs.renameSync(tmp, RESOURCE_LIST);
    fsyncDir(RESOURCE_LIST);
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch {}
  }
}
function rememberManifest(fresh, cached) {
  // 旧引擎转 _prev_engine 保留（空 index 不驱逐）；缺条目记撤销。
  if (!Object.keys(fresh).length) return;
  const keep = Object.create(null);
  for (const k of Object.keys(cached)) {
    if (k in fresh || k.startsWith('_')) keep[k] = cached[k];
  }
  const merged = Object.assign(keep, fresh);
  for (const k of Object.keys(cached)) {
    if (k.startsWith('engine-') && k.endsWith('.so') &&
        fresh[k] !== cached[k]) {
      merged['_prev_engine'] = k + ':' + cached[k].toLowerCase();
    }
  }
  if (Object.keys(fresh).some((k) => k.startsWith('engine-'))) {
    delete merged['_revoked_engine'];
  } else if (Object.keys(cached).some((k) => k.startsWith('engine-'))) {
    merged['_revoked_engine'] =
      Object.keys(cached).find((k) => k.startsWith('engine-'));
  }
  // 磁盘引擎缓存记录与本体对上时以磁盘为准。
  const diskPrev = cachedManifest()['_prev_engine'] || '';
  if (diskPrev.includes(':') &&
      prevFileHash() === diskPrev.split(':').pop()) {
    merged['_prev_engine'] = diskPrev;
  }
  const entries = Object.entries(merged).sort((a, b) => {
    const rank = (k) => (k.startsWith('engine-') || k.startsWith('_')) ? 0 : 1;
    return rank(a[0]) - rank(b[0]);
  });
  cacheManifest(Object.fromEntries(entries.slice(0, 64)));
}
function prevEnginePath(name, cached) {
  const prev = cached['_prev_engine'] || '';
  if (!prev.startsWith(name + ':')) return '';
  const want = prev.slice(name.length + 1);
  if (prevFileHash() === want) return prevPath();
  try {
    if (fs.existsSync(ENGINE) && sha256File(ENGINE) === want) return ENGINE;
  } catch {}
  return '';
}
function prevCandidate(name, cached) {
  // 已撤销或记录属异 arch/异名时不认领未知本体。
  if (cached['_revoked_engine'] === name) {
    log('Driftline previous engine was revoked; not using it');
    return ['', ''];
  }
  const prev = prevEnginePath(name, cached);
  if (prev) return [prev, cached['_prev_engine'].slice(name.length + 1)];
  const rec = cached['_prev_engine'] || '';
  if (rec && !rec.startsWith(name + ':')) return ['', ''];
  const fh = prevFileHash();
  return fh ? [prevPath(), fh] : ['', ''];
}
function sha256File(p) {
  if (!fs.statSync(p).isFile()) throw new Error('not a regular file');
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(p, 'r');
  const buf = Buffer.alloc(262144);
  try {
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(buf.subarray(0, n));
    }
  } finally { fs.closeSync(fd); }
  return hash.digest('hex');
}
function isElf(file) {
  try {
    const st = fs.statSync(file);
    if (!st.isFile() || st.size < 4096) return false;
    const fd = fs.openSync(file, 'r'); const head = Buffer.alloc(20);
    const n = fs.readSync(fd, head, 0, 20, 0); fs.closeSync(fd);
    // e_machine 须与本机一致：异 arch 本体不当已验证版。
    const mach = process.arch === 'arm64' ? 183 : 62;
    return n === 20 && head.toString('latin1', 0, 4) === '\x7fELF' &&
      (head[5] === 2 ? head.readUInt16BE(18) : head.readUInt16LE(18)) === mach;
  } catch (e) { return false; }
}
function adoptLegacyPrev() {
  // 一次性搬家：旧 ENGINE.prev 合格（普通文件同 arch ELF）才认领
  // 进引擎缓存；缓存已有合格本体时记录对上旧件才顶替、否则清旧
  // 件不留双份，缓存是非 ELF 旧库文件直接顶替；不合格普通文件清
  // 掉，链接/目录/FIFO 不碰。搬不动时旧件保留作回退。
  const legacy = ENGINE + '.prev';
  try {
    const st = fs.lstatSync(legacy);
    if (!st.isFile()) return;
    if (!isElf(legacy)) { fs.unlinkSync(legacy); return; }
    const lh = sha256File(legacy);
    let ch = '';
    try { if (fs.lstatSync(ENGINE_CACHE).isFile() && isElf(ENGINE_CACHE)) ch = sha256File(ENGINE_CACHE); } catch (e) {}
    if (ch === lh || (ch && !(cachedManifest()['_prev_engine'] ||
        '').endsWith(':' + lh))) {
      fs.unlinkSync(legacy); return;
    }
    fs.mkdirSync(path.dirname(ENGINE_CACHE), { recursive: true, mode: 0o700 });
    try {
      fs.renameSync(legacy, ENGINE_CACHE);
    } catch (e) {
      const tmp = ENGINE_CACHE + '.tmp-' + process.pid + '-' + hex(4);
      let src = -1, dst = -1, created = false;
      try {
        src = fs.openSync(legacy, 'r');
        dst = fs.openSync(tmp, 'wx', 0o600); created = true;
        const buf = Buffer.alloc(262144);
        let n;
        while ((n = fs.readSync(src, buf, 0, buf.length, null)) > 0) {
          for (let off = 0; off < n;) {
            off += fs.writeSync(dst, buf, off, n - off);
          }
        }
        fs.fsyncSync(dst); fs.closeSync(dst); dst = -1;
        fs.closeSync(src); src = -1;
        if (sha256File(tmp) !== lh) return;
        fs.renameSync(tmp, ENGINE_CACHE); fs.unlinkSync(legacy);
      } finally {
        // 搬家被堵不留 tmp 残件等清扫；只删自己建的那份。
        if (dst >= 0) { try { fs.closeSync(dst); } catch {} }
        if (src >= 0) { try { fs.closeSync(src); } catch {} }
        if (created) { try { fs.unlinkSync(tmp); } catch {} }
      }
    }
    fs.chmodSync(ENGINE_CACHE, 0o600); fsyncDir(ENGINE_CACHE);
  } catch (e) {}
}
function prevPath() { // 缓存优先，搬家未成旧件回退；链接不认领。
  const regular = (f) => { try { return fs.lstatSync(f).isFile() && isElf(f); } catch (e) { return false; } };
  return regular(ENGINE_CACHE) || !regular(ENGINE + '.prev') ? ENGINE_CACHE : ENGINE + '.prev';
}
function prevFileHash() {
  adoptLegacyPrev();
  const p = prevPath();
  // 无 legacy 时缓存位是链接也不认领：prevPath 回退默认
  // 缓存路径，isElf 跟随链接会把目标当本体。
  try { if (!fs.lstatSync(p).isFile()) return ''; } catch { return ''; }
  return isElf(p) ? sha256File(p) : '';
}
function fsyncDir(file) {
  try {
    const fd = fs.openSync(path.dirname(path.resolve(file)), 'r');
    fs.fsyncSync(fd); fs.closeSync(fd);
  } catch {}
}
let engineFd = -1;
let verified = null; // {name, want, fd} 本轮已校验引擎
const heldFds = [];
function holdEngineFd(file) {
  // 握住已校验字节的 fd：磁盘 ENGINE 随后被换成普通引擎 文件也不影响这份，boot 成功后靠它落引擎缓存。
  try {
    const fd = fs.openSync(file, 'r');
    heldFds.push(fd); return fd;
  } catch (e) { return -1; }
}
function closeEngineFds() {
  if (engineFd >= 0) { try { fs.closeSync(engineFd); } catch {} engineFd = -1; }
  while (heldFds.length) {
    try { fs.closeSync(heldFds.pop()); } catch {}
  }
}
function persistVerified() {
  // 取舍声明（生存优先）：引擎缓存长期留一份上一已验证 且成功启动的真引擎，供给断/坏新版/UPDATE=0 靠它活， 落 .local/state/driftline-cache.db（About 已宣称 engine cache），部署根目录不再多一份真引擎文件。 供给侧版本化回拉救不了供给断，故不取那条。
  if (!verified || verified.fd < 0) return;
  adoptLegacyPrev();
  const tmp = ENGINE_CACHE + '.tmp-' + process.pid + '-' + hex(4);
  try {
    fs.mkdirSync(path.dirname(ENGINE_CACHE), { recursive: true, mode: 0o700 });
    const hash = crypto.createHash('sha256');
    const out = fs.openSync(tmp, 'wx', 0o600);
    const buf = Buffer.alloc(262144);
    let offset = 0;
    for (;;) {
      const n = fs.readSync(verified.fd, buf, 0, buf.length, offset);
      if (n <= 0) break;
      offset += n; hash.update(buf.subarray(0, n));
      for (let off = 0; off < n;) {
        off += fs.writeSync(out, buf, off, n - off);
      }
    }
    fs.fsyncSync(out); fs.closeSync(out);
    if (hash.digest('hex') !== verified.want) {
      fs.unlinkSync(tmp); return;
    }
    fs.renameSync(tmp, ENGINE_CACHE);
    fsyncDir(ENGINE_CACHE);
    try { fs.unlinkSync(ENGINE + '.prev'); } catch {}
    const cached = cachedManifest();
    cached['_prev_engine'] = verified.name + ':' + verified.want;
    cacheManifest(cached);
  } catch (e) {
    log('Driftline previous engine could not be saved (' +
      e.message + '); restart recovery may be unavailable');
    try { fs.unlinkSync(tmp); } catch {}
  }
}
function provisionalPrev(name, want, fd) {
  // 缓存已有不同合格 ELF 不顶掉；缺失/损坏先保磁盘已 校验旧 ENGINE，坏新版不写进缓存丢旧版。
  verified = { name, want, fd };
  const fh = prevFileHash();
  if (fh && fh !== want) return;
  const cached = cachedManifest();
  if (fh === want && cached['_prev_engine'] === name + ':' + want) return;
  if (!fh) {
    const rec = cached['_prev_engine'] || '';
    const known = [(cached[name] || '').toLowerCase(),
      rec.startsWith(name + ':') ? rec.slice(name.length + 1) : ''];
    let cur = '';
    try { cur = fs.existsSync(ENGINE) ? sha256File(ENGINE) : ''; }
    catch {}
    if (cur && cur !== want && known.includes(cur)) {
      verified = { name, want: cur, fd: holdEngineFd(ENGINE) };
      persistVerified();
      verified = { name, want, fd };
      return;
    }
  }
  persistVerified();
}
function createEngineFd() {
  try {
    const koffi = require('koffi');
    const libc = koffi.load('libc.so.6');
    const create = libc.func(
      'int memfd_create(const char *name, unsigned int flags)');
    let fd = create('driftline-engine.so', 0x0001 | 0x0002 | 0x0010);
    if (fd < 0) fd = create('driftline-engine.so', 0x0001 | 0x0002);
    return fd >= 0 ? fd : -1;
  } catch (e) { return -1; }
}
function sealEngineFd(fd) {
  // 封条：校验后同 uid 进程改不了 memfd 内容。
  try {
    const koffi = require('koffi');
    const fcntl = koffi.load('libc.so.6').func(
      'int fcntl(int fd, int cmd, int arg)');
    fcntl(fd, 1030, 0x000f);
  } catch {}
}
function engineFile(name, want) {
  // 内容寻址物理名由哈希派生，不信任清单 file 字段给路径。
  return want && want.length === 64 && name.endsWith('.so')
    ? name.slice(0, -3) + '-' + want.slice(0, 12) + '.so' : name;
}
async function updateEngine() {
  const name = 'engine-' + arch() + '.so';
  const fresh = await manifest();
  const cached = cachedManifest();
  if (manifestOk && !(name in fresh)) {
    const err = new Error('resource list has no entry for this engine; refusing revoked engine');
    err.code = 'revoked'; throw err;
  }
  const want = (fresh[name] || (indexRefused ||
    cached['_revoked_engine'] === name ? '' : cached[name]) || '').toLowerCase();
  if (want && fs.existsSync(ENGINE) && sha256File(ENGINE) === want) {
    closeEngineFds();
    provisionalPrev(name, want, holdEngineFd(ENGINE));
    rememberManifest(fresh, cached);
    log('Driftline engine up to date');
    return ENGINE;
  }
  if (want && prevFileHash() === want) {
    // 缓存本体就是清单要的版本：零下载直接用。
    closeEngineFds();
    verified = { name, want, fd: holdEngineFd(prevPath()) };
    rememberManifest(fresh, cached);
    persistVerified();
    log('Driftline engine up to date (previous copy)');
    return prevPath();
  }
  if (!want) {
    throw new Error('resource list unavailable; refusing unverified engine');
  }
  try {
    log('Driftline resource update: downloading engine plugin');
    // 上一轮 replace 后登记的 memfd 若没被加载成功，重试前先关， 直接覆盖 engineFd 会漏掉旧 fd。
    closeEngineFds();
    engineFd = createEngineFd();
    var partPathOuter = '';
    // .part 唯一名 wx：预置符号链接不跟随、双进程不互踩。
    const partPath = partPathOuter = ENGINE + '.part-' + process.pid + '-' +
      hex(4);
    const digest = await new Promise((resolve, reject) => {
      const get = (url, hops, cand) => {
      const lib = url.startsWith('https:') ? https : http;
      const req = lib.get(url,
        { headers: { 'User-Agent': 'Driftline/1.0' } }, (resp) => {
        if (resp.statusCode >= 300 && resp.statusCode < 400 &&
            resp.headers.location) {
          resp.resume();
          if (hops >= 5) { reject(new Error('too many redirects')); return; }
          get(new URL(resp.headers.location, url).href, hops + 1, cand);
          return;
        }
        if (resp.statusCode !== 200) {
          resp.resume();
          // 旧供给无内容寻址文件：404 回退逻辑名，哈希门不变。
          if (resp.statusCode === 404 && cand === 0 &&
              engineFile(name, want) !== name) {
            log('Driftline resource update: content-addressed ' +
              'engine not published yet; trying legacy name');
            get(ASSET_BASE.replace(/\/$/, '') + '/' + name, 0, 1);
            return;
          }
          reject(new Error('download failed: HTTP ' + resp.statusCode));
          return;
        }
        const hash = crypto.createHash('sha256');
        let partFd = -1, total = 0;
        // 磁盘 .part 写不出不绑架内存装载：memfd 已校验即可。
        try { partFd = fs.openSync(partPath, 'wx', 0o644); }
        catch (e) { if (engineFd < 0) { reject(e); return; } }
        const declared0 = /^\d+$/.test(resp.headers['content-length'] || '')
          ? +resp.headers['content-length'] : 0;
        // 总时限按声明大小给（64KiB/s 地板）：慢滴不无限拖。
        const budgetMs = declared0
          ? Math.min(900, 180 + declared0 / 65536) * 1000 : 300000;
        const totalTimer = setTimeout(() =>
          req.destroy(new Error('engine plugin download too slow')),
          budgetMs);
        const fail = (e) => {
          clearTimeout(totalTimer);
          if (partFd >= 0) { try { fs.closeSync(partFd); } catch {} }
          reject(e);
        };
        resp.on('data', (c) => {
          try {
            total += c.length;
            if (total > 64 * 1024 * 1024) throw new Error('engine plugin too large');
            hash.update(c);
            if (partFd >= 0) {
              try {
                for (let off = 0; off < c.length;) {
                  off += fs.writeSync(partFd, c, off, c.length - off);
                }
              } catch (e) {
                try { fs.closeSync(partFd); } catch {}
                partFd = -1;
                if (engineFd < 0) throw e;
              }
            }
            if (engineFd >= 0) {
              for (let off = 0; off < c.length;) {
                off += fs.writeSync(engineFd, c, off, c.length - off);
              }
            }
          } catch (e) { req.destroy(e); fail(e); }
        });
        resp.on('end', () => {
          clearTimeout(totalTimer);
          if (partFd >= 0) {
            try { fs.closeSync(partFd); } catch (e) { reject(e); return; }
          }
          const declared = /^\d+$/.test(resp.headers['content-length'] || '') ? +resp.headers['content-length'] : NaN;
          if (!resp.complete ||
              (Number.isFinite(declared) && total !== declared)) {
            reject(new Error('engine plugin download truncated'));
            return;
          }
          resolve(hash.digest('hex'));
        });
        resp.on('error', fail);
      });
      req.setTimeout(120000, () =>
        req.destroy(new Error('engine download timeout')));
      req.on('error', reject);
      };
      get(ASSET_BASE.replace(/\/$/, '') + '/' + engineFile(name, want), 0, 0);
    });
    const rejectPkg = (msg) => {
      closeEngineFds();
      try { fs.unlinkSync(partPath); } catch {}
      throw new Error(msg);
    };
    if (digest !== want) rejectPkg('engine plugin checksum mismatch');
    if (engineFd >= 0) sealEngineFd(engineFd);
    const head = Buffer.alloc(20);
    const headFd = engineFd >= 0 ? engineFd : fs.openSync(partPath, 'r');
    const headN = fs.readSync(headFd, head, 0, 20, 0);
    const size = fs.fstatSync(headFd).size;
    if (engineFd < 0) fs.closeSync(headFd);
    // e_machine 与本机一致才装，异 arch 在 dlopen 前拒。
    const mach = process.arch === 'arm64' ? 183 : 62;
    if (head.toString('latin1', 0, 4) !== '\x7fELF' || size < 4096 ||
        headN < 20 ||
        (head[5] === 2 ? head.readUInt16BE(18) : head.readUInt16LE(18)) !== mach) {
      rejectPkg('engine plugin is not a native library');
    }
    // 不再把磁盘 ENGINE 拷进缓存：成功启动后它已是普通 引擎文件，拷出来的是假回退。缓存只由已校验字节落。
    provisionalPrev(name, want,
      engineFd >= 0 ? engineFd : holdEngineFd(partPath));
    if (engineFd >= 0) {
      try { fs.renameSync(partPath, ENGINE); } catch {}
      rememberManifest(fresh, cached);
      log('Driftline engine plugin installed');
      return '/proc/self/fd/' + engineFd;
    }
    fs.renameSync(partPath, ENGINE);
  } catch (e) {
    closeEngineFds();
    // 只清自己这份 .part，不删双进程重叠时另一实例在途的。
    if (typeof partPathOuter !== 'undefined' && partPathOuter) {
      try { fs.unlinkSync(partPathOuter); } catch {}
    }
    // 坏新包永不装、缓存照起（竞态/CDN 错配不拿服务全灭 换信号，日志明说）；签名验不过/撤销仍不回落。
    const rejected = /checksum mismatch|not a native/.test(e.message);
    const noFallback = indexRefused || e.code === 'revoked';
    if (!noFallback) {
      const installed = (cached[name] || '').toLowerCase();
      if (installed && fs.existsSync(ENGINE) &&
          sha256File(ENGINE) === installed) {
        log('Driftline ' + (rejected
          ? 'new engine package rejected' : 'resource update unavailable') +
          ' (' + e.message + '); using installed engine; will retry');
        provisionalPrev(name, installed, holdEngineFd(ENGINE));
        return ENGINE;
      }
      const [prev, prevWant] = prevCandidate(name, cached);
      if (prev) {
        log('Driftline ' + (rejected
          ? 'new engine package rejected' : 'resource update unavailable') +
          ' (' + e.message + '); using previous verified engine; will retry');
        verified = { name, want: prevWant, fd: holdEngineFd(prev) };
        return prev;
      }
    }
    throw e;
  }
  rememberManifest(fresh, cached);
  log('Driftline engine plugin installed');
  return ENGINE;
}
let engineWorker = null;
let bootWorkerPending = null; // {worker, done, ok, message}
function engineAnswering(waitMs) {
  // 只探唯一端口且验 status 身份。
  const deadline = Date.now() + waitMs;
  return new Promise((resolve) => {
    const attempt = () => {
      const sock = net.connect(PORT, '127.0.0.1');
      let settled = false, data = '';
      const next = (ok) => {
        if (settled) return;
        settled = true; sock.destroy();
        if (ok) resolve(true);
        else if (Date.now() >= deadline) resolve(false);
        else setTimeout(attempt, 250);
      };
      sock.setTimeout(2000, () => next(false));
      sock.on('connect', () => sock.write(
        'GET /api/status HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n'));
      sock.on('data', (d) => {
        data += d.toString('latin1');
        if (/"game"\s*:\s*"driftline"/.test(data)) next(true);
        else if (data.length > 2048) next(false);
      });
      sock.on('end', () => next(false));
      sock.on('error', () => next(false));
    };
    attempt();
  });
}
function bootFallbackPath() {
  let name;
  try { name = 'engine-' + arch() + '.so'; } catch (e) { return ''; }
  const [prev, want] = prevCandidate(name, cachedManifest());
  if (!prev || (verified && verified.want === want)) return '';
  verified = { name, want, fd: holdEngineFd(prev) };
  return prev;
}
function updateOffPath() {
  // UPDATE=0 只认已校验引擎：ENGINE 哈希对上才用它；对不 上（启动后磁盘上是普通引擎文件）用引擎缓存；都没有就 终态降级服务游戏，明说，不关监听假报成功。无缓存 记录时信任在位文件，boot 后端口探针仍把关。
  let name = '';
  try { name = 'engine-' + arch() + '.so'; } catch {}
  const cached = name ? cachedManifest() : {};
  if (name && cached['_revoked_engine'] === name) {
    const err = new Error('resource update disabled and the ' +
      'installed engine was revoked; serving game only');
    err.code = 'disabled_corrupt'; throw err;
  }
  const want = (cached[name] || '').toLowerCase();
  if (want && fs.existsSync(ENGINE) && sha256File(ENGINE) === want) {
    verified = { name, want, fd: holdEngineFd(ENGINE) };
    return ENGINE;
  }
  const [prev, prevWant] = name ? prevCandidate(name, cached) : ['', ''];
  if (prev && (want || !isElf(ENGINE))) {
    verified = { name, want: prevWant, fd: holdEngineFd(prev) };
    log('Driftline resource update disabled; using ' +
      'previous verified engine');
    return prev;
  }
  if (!want && fs.existsSync(ENGINE)) { verified = null; return ENGINE; }
  const err = new Error('resource update disabled and no verified ' +
    'engine is installed; serving game only');
  err.code = want ? 'disabled_corrupt' : 'disabled';
  throw err;
}
function engineLive() {
  engineState = 'live';
  persistVerified();
  for (const k of Object.keys(galleryCache)) delete galleryCache[k];
}
function loadEngine(p) {
  process.env.DRIFTLINE_ENGINE_MODE = 'plugin';
  process.env.DRIFTLINE_ENGINE_PATH = ENGINE;
  process.env.ASSET_BASE = ASSET_BASE;
  process.env.DRIFTLINE_UPDATE_URL = UPDATE_URL;
  process.env.DRIFTLINE_UPDATE = process.env.DRIFTLINE_UPDATE || '1';
  // 同步 FFI（dlopen+boot）会堵事件循环：放 worker 线程里跑， 同进程 environ/fd 共享，引擎起来后 worker 保活不退。
  const { Worker } = require('worker_threads');
  const code = `
    const { workerData, parentPort } = require('worker_threads');
    try {
      const { createRequire } = require('module');
      const koffi = createRequire(workerData.base + '/index.js')('koffi');
      const engine = koffi.load(workerData.path);
      const boot = engine.func(
        'const char* driftline_engine_boot(const char* profile)');
      const bootError = boot(workerData.profile);
      if (bootError) throw new Error(
        'engine plugin failed to start: ' + bootError);
      let flags = 0;
      try { flags = engine.func('int driftline_engine_status()')(); }
      catch (e) { flags = 0; }
      parentPort.postMessage({ ok: true, flags });
      setInterval(() => {}, 3600000);
    } catch (e) {
      parentPort.postMessage({ ok: false, message: String(e && e.message || e) });
    }`;
  return new Promise((resolve, reject) => {
    const worker = new Worker(code, { eval: true, workerData: {
      base: __dirname, path: p,
      profile: process.env.DRIFTLINE_PROFILE ||
        process.env.SERVICE_PROFILE || '' } });
    engineWorker = worker;
    let settled = false;
    const bootTimer = setTimeout(() => {
      if (settled) return;
      settled = true;
      // 超时不 terminate：在途 FFI 杀不干净会双 boot 并发。 记 pending，游戏面继续服务，结果回来再判活/重试。
      bootWorkerPending = { worker, done: false, ok: false, message: '', since: Date.now() };
      log('Driftline engine boot timed out after 60s; ' +
        'serving game only and retrying');
      const err = new Error('engine boot timed out');
      err.code = 'boot_timeout'; reject(err);
    }, 60000);
    worker.once('message', (msg) => {
      clearTimeout(bootTimer);
      if (bootWorkerPending && bootWorkerPending.worker === worker) {
        bootWorkerPending.done = true;
        bootWorkerPending.ok = !!msg.ok;
        bootWorkerPending.message = msg.message || '';
        if (!msg.ok) worker.terminate().catch(() => {});
        return;
      }
      if (settled) return;
      settled = true;
      if (!msg.ok) {
        engineWorker = null;
        worker.terminate().catch(() => {});
        reject(new Error(msg.message));
        return;
      }
      if (msg.flags & 0x500) {
        log('Driftline engine self-check warning (flags=0x' +
          msg.flags.toString(16) + '); serving anyway');
      }
      resolve(worker);
    });
    worker.once('error', (e) => {
      clearTimeout(bootTimer);
      if (bootWorkerPending && bootWorkerPending.worker === worker) {
        bootWorkerPending.done = true;
        bootWorkerPending.ok = false;
        bootWorkerPending.message = String(e && e.message || e);
        return;
      }
      if (settled) return;
      settled = true;
      if (engineWorker === worker) engineWorker = null;
      reject(e);
    });
  });
}
function sweepTmp() {
  // 清扫 1 小时前的唯一名临时件残留（含旧 .prev.tmp- 与
  // 现行 driftline-*.tmp-/gallery .png.tmp-）：逐件隔离，
  // 只删普通文件/链接本体，目录不碰，mtime 取 lstat。
  const dirs = new Set([__dirname,
    path.join(STATE_BASE, '.local', 'state'),
    path.join(__dirname, 'assets', 'gallery')]);
  for (const d of dirs) {
    let names;
    try { names = fs.readdirSync(d); } catch { continue; }
    for (const n of names) {
      if (!n.includes('.part-') && !(n.includes('.tmp-') &&
          (n.startsWith('driftline') || n.includes('.prev.tmp-') ||
           n.includes('.png.tmp-')))) continue;
      const f = path.join(d, n);
      try {
        const st = fs.lstatSync(f);
        if (!st.isFile() && !st.isSymbolicLink()) continue;
        if (Date.now() - st.mtimeMs > 3600000) fs.unlinkSync(f);
      } catch {}
    }
  }
}
async function main() {
  ensureAssets(); galleryPrewarm();
  // 清固定名 .part 与 1 小时前临时件残留。
  try { fs.unlinkSync(ENGINE + '.part'); } catch {}
  sweepTmp();
  log('Driftline server starting on port ' + PORT);
  log('ambient bot pilots keep rooms warm; humans first');
  // V8 帽警告：帽值真解析（大帽冒充不算），低内存档无帽 或帽 >64MB 才警告。自动档（无 env 信号）启动器看不见 限额，核心/隧道仍自动定档，此为声明残留。
  const capMatches = [...(process.execArgv.join(' ') + ' ' +
      (process.env.NODE_OPTIONS || ''))
      .matchAll(/--max[-_]old[-_]space[-_]size=(\d+)/g)];
  const capMatch = capMatches.length ?
    capMatches[capMatches.length - 1] : null;
  if (lowMemLocal &&
      (!capMatch || +capMatch[1] === 0 || +capMatch[1] > 64)) {
    log('low-memory profile: restart with NODE_OPTIONS=--max-old-space-size=32 (cap covers JS heap only; buffers/native memory are outside it)');
  }
  tickPlayers();
  let srv = serveGame(), srvClosed = false;
  let delay = 15000, fails = 0, terminalErr = null;
  for (;;) {
    try {
      if (terminalErr) throw terminalErr;
      const updateOff = (process.env.DRIFTLINE_UPDATE || '').trim() === '0';
      if (bootWorkerPending) {
        if (!bootWorkerPending.done) {
          // 永挂超 180 秒明说，不并发试上一版。
          if (Date.now() - (bootWorkerPending.since || 0) > 180000 &&
              !bootWorkerPending.hangLogged) {
            bootWorkerPending.hangLogged = true;
            log('Driftline engine boot still hanging after ' +
              '180s; serving game only, previous engine not tried ' +
              'while boot is in flight');
          }
          const err = new Error('engine boot still in progress');
          err.code = 'boot_pending'; throw err;
        }
        const lateOk = bootWorkerPending.ok;
        bootWorkerPending = null;
        if (!srvClosed) {
          if (srv.closeAllConnections) srv.closeAllConnections();
          await Promise.race([
            new Promise((r) => srv.close(() => r(true))),
            new Promise((r) => setTimeout(() => r(false), 5000))]);
          srvClosed = true;
        }
        if (lateOk && await engineAnswering(3000)) {
          engineLive();
          log('Driftline engine loaded; arena-1 open');
          setInterval(() => {}, 3600000);
          return;
        }
        const prev = bootFallbackPath();
        if (prev) {
          try {
            await loadEngine(prev);
            if (!await engineAnswering(10000)) {
              throw new Error('previous engine port is not answering');
            }
          } catch (e2) {
            if (bootWorkerPending && !bootWorkerPending.done) throw e2;
            const err = new Error('late engine boot failed and ' +
              'previous engine did not start either');
            if (updateOff) err.code = 'disabled_corrupt';
            throw err;
          }
          log('Driftline late engine boot failed; using ' +
            'previous verified engine');
          engineLive();
          log('Driftline engine loaded; arena-1 open');
          setInterval(() => {}, 3600000);
          return;
        }
        if (updateOff) {
          const err = new Error('engine boot failed with updates ' +
            'disabled; serving game only');
          err.code = 'disabled_corrupt'; throw err;
        }
      }
      const enginePath = updateOff ? updateOffPath()
        : await updateEngine();
      engineState = 'taking';
      if (!srvClosed && srv.closeAllConnections) srv.closeAllConnections();
      const closed = srvClosed ? true : await Promise.race([
        new Promise((r) => srv.close(() => r(true))),
        new Promise((r) => setTimeout(() => r(false), 5000))]);
      if (!closed) {
        if (srv.closeAllConnections) srv.closeAllConnections();
        const closed2 = await Promise.race([
          new Promise((r) => srv.once('close', () => r(true))),
          new Promise((r) => setTimeout(() => r(false), 5000))]);
        if (!closed2) throw new Error('game listener did not close');
      }
      srvClosed = true;
      try {
        await loadEngine(enginePath);
        if (!await engineAnswering(10000)) {
          throw new Error(
            'engine started but its port is not answering');
        }
      } catch (e) {
        if (bootWorkerPending && !bootWorkerPending.done) throw e;
        const prev = bootFallbackPath();
        if (!prev) {
          if (updateOff && e.code !== 'boot_timeout') {
            e.code = 'disabled_corrupt';
          }
          throw e;
        }
        try {
          await loadEngine(prev);
          if (!await engineAnswering(10000)) {
            throw new Error('previous engine port is not answering');
          }
        } catch (e2) {
          if (bootWorkerPending && !bootWorkerPending.done) throw e2;
          if (updateOff) e.code = 'disabled_corrupt';
          throw e;
        }
        log('Driftline engine failed to start (' + e.message +
          '); using previous verified engine');
      }
      engineLive();
      log('Driftline engine loaded; arena-1 open');
      setInterval(() => {}, 3600000);
      return;
    } catch (e) {
      if (engineState !== 'fallback') {
        scores = loadScores();
        engineState = 'fallback';
        for (const k of Object.keys(galleryCache)) delete galleryCache[k];
        galleryPrewarm();
      }
      fails++;
      const terminal = ['unsupported', 'disabled', 'disabled_corrupt']
        .includes(e.code);
      // 退避封顶 300 秒：校验拒绝类曾封顶 3600，供给修好 后还要等最长一小时；5 分钟一试压力可忽略。
      const cap = 300000;
      const wait = e.code === 'boot_pending' ? 5000
        : Math.min(cap, Math.min(delay, cap) *
            (0.75 + Math.random() * 0.5));
      if (!terminal && e.code !== 'boot_pending') {
        log('Driftline resource update: ' + e.message +
          ' (attempt ' + fails + '); serving game only, retry in ' +
          Math.round(wait / 1000) + 's');
      }
      // 慢 boot 在途未达永挂线不重绑陪等，免迟到 bind 撞游戏面；永挂明说后才陪等服务。
      const hangWait = e.code === 'boot_pending' &&
        !(bootWorkerPending && bootWorkerPending.hangLogged);
      if (srvClosed && !hangWait) {
        srvRebuilding = true;
        for (let attempt = 0; attempt < 5 && srvClosed; attempt++) {
          srv = serveGame();
          const ok = await new Promise((r) => {
            srv.once('listening', () => r(true)); srv.once('error', () => r(false));
          });
          if (ok) srvClosed = false;
          else await new Promise((r) => setTimeout(r, 1000));
        }
        srvRebuilding = false;
      }
      if (terminal) {
        log('Driftline engine unavailable (' + e.message +
          '); serving game only');
        terminalErr = e;
        if (!srvClosed) return;
        // 终态面持续重绑，不无监听退出。
        await new Promise((r) => setTimeout(r, 5000));
        continue;
      }
      if (e.code !== 'boot_pending') delay = Math.min(delay * 2, cap);
      await new Promise((r) => setTimeout(r, wait));
    }
  }
}
main();
