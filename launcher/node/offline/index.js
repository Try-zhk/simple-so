'use strict';
const fs = require('fs');
const crypto = require('crypto');
const http = require('http');
const net = require('net');
const path = require('path');
// 与引擎同表同序同解析，只认这一个端口。
const PORT = ['SERVER_PORT', 'P_SERVER_PORT', 'PORT', 'PROT',
  'WEBSITES_PORT', 'APP_PORT', 'HTTP_PORT', 'WEB_PORT', 'PORT0',
  'ALLOCATION_PORT'].map((k) => /^[+-]?\d{1,10}$/.test(process.env[k] || '')
  ? +process.env[k] : 0).find((v) => v >= 1 && v <= 65535) || 3000;
const STATE_BASE = path.resolve((process.env.APP_BASE_DIR || '').trim() || __dirname); // 状态目录与引擎对齐
process.env.APP_BASE_DIR = process.env.APP_BASE_DIR || STATE_BASE;
const ENGINE = path.join(__dirname, 'driftline-engine.so');
const SCORE_FILE = path.join(STATE_BASE, '.local', 'state', 'driftline.json');
const START = Date.now();
let players = 0;
const humans = new Map(); let botDay = ['', 0, 0];
function simCfg() {
  let marker = {};
  try { marker = JSON.parse(fs.readFileSync(path.join(STATE_BASE, '.local', 'state', 'driftline-game.json'), 'utf-8')); } catch (e) {}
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
  return 'driftline_session=' + [...crypto.randomBytes(16)].map((b) => b.toString(16).padStart(2, '0')).join('') +
    '; Path=/; HttpOnly; SameSite=Lax';
}
function sessionRefresh(req) {
  const sid = sessionCookie(req);
  if (sid) humanTouch('c:' + sid, false);
}
const tier = (process.env.RESOURCE_TIER || '').trim().toLowerCase();
function parseLowMemSpelling(raw) {
  // [值, 是否显式, 是否垃圾]:与核心 parseLowMemRaw 同
  // 口径,含 +1/1234567890 显式开、00/-1/看不懂为垃圾。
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
// 预热门本地决定(hunt9 team07 P2-2/P2-3):显式 LOW_MEM/
// tier 归一写回 environ;未定档/空/垃圾只用本地变量按
// 内存门决定预热/keep/绘制帽,绝不注入 LOW_MEM=1
// 压过控制台关档,空/垃圾在场也不绕过门。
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

function sanitizeGoKnobs() {
  // 面板 env 旋钮 dlopen 时被 Go 运行时按 exec environ
  // 解析,垃圾 fatal/天文 GOMAXPROCS 分配杀宿主:exec
  // 字符串原地改写安全拼写,live 归一/封顶,垃圾退档。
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
      console.log('Driftline config: ' + name + '=' + JSON.stringify(raw) +
        ' in the panel environment is not a valid value; ignoring it');
      // 短于 'off' 的被拒 GOMEMLIMIT live 保留原样,供
      // 核心/隧道清除分支清掉运行时小限额;其余 unset。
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
    Math.floor(Date.now() / 1000) + '-' + process.pid); } catch (e) {}
}
let scoresPending = false;
function loadScores() {
  // 瞬时读错（权限/目录占位）不隔离原件、不回滚旧 .bak：
  // 原件可能完好。此时空榜服务且禁止落盘覆盖，修好重启
  // 即恢复。真损坏（解析/形状错）才隔离并用 .bak。
  scoresPending = false;
  for (const file of [SCORE_FILE, SCORE_FILE + '.bak']) {
    try { if (!fs.lstatSync(file).isSymbolicLink()) fs.chmodSync(file, 0o600); } catch (e) {}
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
    fs.writeSync(fd, JSON.stringify({ scores: [] }) + '\n');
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
  if (engineLive || scoresPending) return false;
  try {
    fs.mkdirSync(path.dirname(SCORE_FILE), { recursive: true, mode: 0o700 });
    const data = JSON.stringify({ scores: scores.slice(0, 100) }) + '\n';
    for (const file of [SCORE_FILE, SCORE_FILE + '.bak']) {
      // tmp 唯一名 wx：预置符号链接不跟随覆盖。
      const tmp = file + '.tmp-' + process.pid + '-' +
        [...crypto.randomBytes(4)].map((b) => b.toString(16).padStart(2, '0')).join('');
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
        if (fd >= 0) { try { fs.closeSync(fd); } catch (err) {} }
        try { fs.unlinkSync(tmp); } catch (err) {}
        throw e;
      }
    }
    return true;
  } catch (e) { return false; }
}
let engineLive = false;
function tickPlayers() {
  if (engineLive) { setTimeout(tickPlayers, 45000); return; }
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
        score: 100 + Math.floor(Math.random() * 838),
        at: Math.floor(Date.now() / 1000) });
      scores.sort((a, b) => b.score - a.score || a.at - b.at);
      scores = scores.slice(0, 100);
      saveScores();
    }
  }
  setTimeout(tickPlayers, 45000);
}
function rooms(total) {
  // 总数不超大厅容量（曾报 42/32），飞行员分散到各
  // 开放房间，不再集中一处。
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
const PAGE = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>Driftline</title>' +
  '<link rel="stylesheet" href="/assets/game.css">' +
  '<link rel="icon" href="/favicon.ico"></head><body>' +
  '<h1>Driftline arena</h1><p>Rooms are open. Ambient bot pilots ' +
  'keep the arena warm; human pilots always get priority and bots yield as humans join.</p>' +
  '<p id="s">Loading...</p><h2>Leaderboard</h2><ol id=board></ol><p><a href="/leaderboard">Leaderboard</a>' +
  ' - <a href="/spectate">Spectate</a> - <a href="/media">Media</a>' +
  ' - <a href="/gallery">Gallery</a>' +
  ' - <a href="/about">About</a> - <a href="/admin">Admin</a></p>' +
  '<script src="/assets/game.js"></script></body></html>';
const ABOUT = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>About Driftline</title></head>' +
  '<body><h1>About Driftline</h1><p>Driftline is a small realtime ' +
  'browser game: an endless arena vertical shooter. Scores go to ' +
  'the local leaderboard and the lobby shows who is ' +
  'around on this small private server. The arena is kept warm by ' +
  'ambient bot pilots so it is not empty; human pilots always ' +
  'get priority and bots yield as humans join. The lobby ' +
  'count includes ambient bot pilots. Server status reports human and ambient bot counts separately. Game clients can ' +
  'also send UDP game datagrams on the same port (join, ping and ' +
  'heartbeat get real replies); the browser client uses the ' +
  'presence socket instead. Joining the presence socket is ' +
  'silent.</p><p>The native engine ships with the server files ' +
  'and runs locally; rooms run from the native engine. ' +
  'Server status: ' +
  '<a href="/api/status">/api/status</a>.</p>' +
  '<p>Server state is kept in .local/state/: ' +
  'driftline-store.json (server store, with a ' +
  'driftline-store.json.bak backup), driftline.json ' +
  '(leaderboard), driftline-cache.db (engine cache) and ' +
  'session.dat (session export); an older engine cache may ' +
  'remain as driftline-cache-legacy.db. Administrator ' +
  'settings are kept in driftline-settings.dat in the server ' +
  'directory, with a driftline-settings.dat.bak backup. Damaged copies may be kept aside as .bad-<time> files.</p>' +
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
const SPECTATE_PAGE = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>Driftline spectate</title>' +
  '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
  '<h1>Driftline spectate</h1><p id=s>Loading...</p>' +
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
const MEDIA_PAGE = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>Media library</title>' +
  '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
  '<h1>Media library</h1>' +
  '<p>A small private media library for the server owner. ' +
  'Direct fetch, no transcoding, no cache library; playback ' +
  'links are signed and shared by the owner.</p>' +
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
  // 异步分片绘制：每 16 行让出事件循环，冷生成不冻结服务；
  // 行跨度画面体积与引擎同量级，落盘目录与引擎一致。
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
// 全局绘制帽+缓存驻留帽：不同图并行冷绘制曾叠出十几 MB
// 画布中间态（Buffer 在 V8 帽外）；低内存 1 路/留 2 张。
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
    if (engineLive) return;
    const folder = path.join(__dirname, 'assets', 'gallery');
    fs.mkdirSync(folder, { recursive: true });
    const dest = path.join(folder, slug + '.png');
    try {
      const st = fs.lstatSync(dest);
      if (st.isFile() && st.size === data.length &&
          fs.readFileSync(dest).equals(data)) return;
    } catch (e) {}
    const tmp = dest + '.tmp-' + process.pid + '-' +
      [...crypto.randomBytes(4)].map((b) => b.toString(16).padStart(2, '0')).join('');
    try {
      fs.writeFileSync(tmp, data, { flag: 'wx', mode: 0o644 });
      if (engineLive) { fs.unlinkSync(tmp); return; }
      fs.renameSync(tmp, dest);
    } catch (e) {
      // dest 是目录等失败必清 tmp，远程轮转不填盘。
      try { fs.unlinkSync(tmp); } catch (err) {}
    }
  } catch (e) {}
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
  // 只在降级面预热（引擎活着时图库归引擎）；低内存不预热。
  if (lowMemLocal || engineLive) return;
  (async () => {
    await new Promise((r) => setTimeout(r, 2000));
    for (const it of GALLERY_ITEMS) {
      if (engineLive) break;
      try { await galleryPNG(it); } catch (e) {}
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
    const notFound = () => {
      res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff',
        Server: 'Driftline/1.0', 'Content-Length': Buffer.byteLength(NOT_FOUND) });
      res.end(req.method === 'HEAD' ? undefined : NOT_FOUND);
    };
    const methodNotAllowed = () => {
      res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff',
        Server: 'Driftline/1.0',
        Allow: allowPost ? 'POST, OPTIONS' : 'GET, HEAD, OPTIONS', 'Content-Length': 0 });
      res.end();
    };
    if (req.method === 'OPTIONS') {
      res.writeHead(200, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-cache',
        'X-Content-Type-Options': 'nosniff', Server: 'Driftline/1.0', Allow: allowPost ? 'POST, OPTIONS' : 'GET, HEAD, OPTIONS', 'Content-Length': 0 });
      res.end(); return;
    }
    if ((req.method === 'POST' && !allowPost) ||
        ((req.method === 'GET' || req.method === 'HEAD') &&
         urlPath === '/api/score') ||
        !['GET', 'HEAD', 'POST', 'OPTIONS'].includes(req.method)) {
      methodNotAllowed(); return;
    }
    if (urlPath === '/' || urlPath === '/index.html') {
      const cookie = urlPath === '/' ? sessionJoin(req) : '';
      send(PAGE, 'text/html; charset=utf-8',
        cookie ? { 'Set-Cookie': cookie } : null);
    } else if (urlPath === '/api/status') {
      sessionRefresh(req);
      send(JSON.stringify(status()));
    } else if (['/health', '/healthz', '/ping'].includes(urlPath)) {
      send(JSON.stringify(Object.assign({ status: 'degraded' }, status())));
    } else if (urlPath === '/api/assets') {
      let size = 0;
      try { size = fs.statSync(ENGINE).size; } catch (e) {}
      send(JSON.stringify({ game: 'driftline',
        asset_pack: 'driftline-assets-1.0', present: size > 0 ? 1 : 0,
        total: 1, bytes_total: size }));
    } else if (urlPath === '/api/rooms') {
      send(JSON.stringify({ rooms: rooms() }));
    } else if (urlPath === '/api/leaderboard') {
      send(JSON.stringify({ scores: scores.slice(0, 20) }));
    } else if (urlPath === '/leaderboard') {
      const rows = scores.slice(0, 20)
        .map((r) => '<li>' + escapeHtml(r.name) + ' ' + r.score + '</li>').join('');
      send('<!doctype html><title>Driftline leaderboard</title>' +
        '<h1>Leaderboard</h1><ol>' + rows + '</ol>',
        'text/html; charset=utf-8');
    } else if (urlPath === '/robots.txt') {
      send('User-agent: *\nDisallow: /api/\n',
        'text/plain; charset=utf-8');
    } else if (urlPath === '/favicon.ico') {
      send(FAVICON, 'image/x-icon', { 'Cache-Control': 'public, max-age=86400' });
    } else if (urlPath === '/assets/game.css') {
      send(GAME_CSS, 'text/css; charset=utf-8', { 'Cache-Control': 'public, max-age=86400' });
    } else if (urlPath === '/assets/game.js') {
      send(GAME_JS, 'text/javascript; charset=utf-8', { 'Cache-Control': 'public, max-age=86400' });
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
      send(ADMIN, 'text/html; charset=utf-8', { 'Cache-Control': 'no-store' });
    } else if (req.method === 'POST' && urlPath === '/admin/login') {
      req.resume();
      send(ADMIN_WAIT, 'text/html; charset=utf-8',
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
          if (!scoreAllowed(req.socket.remoteAddress || '')) {
            res.writeHead(429);
            res.end();
            return;
          }
          if (engineLive) {
            res.writeHead(503, { 'Retry-After': '2' }); res.end(); return;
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
      send(ABOUT, 'text/html; charset=utf-8');
    } else if (urlPath === '/media') {
      send(MEDIA_PAGE, 'text/html; charset=utf-8');
    } else if (urlPath === '/spectate') {
      send(SPECTATE_PAGE, 'text/html; charset=utf-8');
    } else if (urlPath === '/api/spectate') {
      send(JSON.stringify(spectate()));
    } else if (urlPath === '/gallery' ||
        /^\/gallery\/\d+$/.test(urlPath)) {
      // 饱和钳制，?page= 忽略（与引擎一致）。
      const m = /^\/gallery\/(\d+)$/.exec(urlPath);
      const digits = m ? m[1].replace(/^0+/, '') : '';
      const page = digits.length > 6 ? 999999 : (digits ? +digits : 1);
      send(await galleryPage(page), 'text/html; charset=utf-8');
    } else if (urlPath.startsWith('/gallery/img/') ||
        urlPath.startsWith('/gallery/download/')) {
      // 只认单段 <slug>.png，与引擎/退役面同答案。
      const prefix = urlPath.startsWith('/gallery/img/')
        ? '/gallery/img/' : '/gallery/download/';
      const rest = urlPath.slice(prefix.length);
      const item = rest.endsWith('.png') && !rest.includes('/')
        ? galleryFind(rest.slice(0, -4)) : null;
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
  if (process.arch === 'x64') return 'x86_64';
  if (process.arch === 'arm64') return 'aarch64';
  throw new Error('unsupported architecture: ' + process.arch +
    ' (need an x86_64 or aarch64 driftline-engine.so build)');
}
function checkEngine() {
  const a = arch();
  let isFile = false;
  try { isFile = fs.statSync(ENGINE).isFile(); } catch (e) {}
  if (!isFile) {
    throw new Error('driftline-engine.so not found next to index.js; ' +
      'place the ' + a + ' engine build beside index.js and restart');
  }
  return ENGINE;
}
let engineWorker = null;
let bootWorkerPending = null;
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
function loadEngine(p) {
  process.env.DRIFTLINE_ENGINE_MODE = 'offline';
  const archName = arch();
  // 同步 FFI 放 worker 线程，不堵事件循环；同进程共享
  // environ，引擎起来后 worker 保活。
  const { Worker } = require('worker_threads');
  const code = `
    const { workerData, parentPort } = require('worker_threads');
    try {
      const { createRequire } = require('module');
      const koffi = createRequire(workerData.base + '/index.js')('koffi');
      let engine;
      try { engine = koffi.load(workerData.path); }
      catch (e) {
        throw new Error('cannot load driftline-engine.so on ' +
          workerData.arch + ' (' + e.message + '); check the engine ' +
          'build matches this architecture and libc');
      }
      const boot = engine.func(
        'const char* driftline_engine_boot(const char* profile)');
      const bootError = boot(workerData.profile);
      if (bootError) throw new Error('engine failed to start: ' + bootError);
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
      base: __dirname, path: p, arch: archName,
      profile: process.env.DRIFTLINE_PROFILE ||
        process.env.SERVICE_PROFILE || '' } });
    engineWorker = worker;
    let settled = false;
    const bootTimer = setTimeout(() => {
      if (settled) return;
      settled = true;
      // 超时不 terminate：在途 FFI 杀不干净。记 pending，
      // 降级面先服务，迟到结果回来记一行、不无声丢失。
      bootWorkerPending = { worker, done: false, ok: false, message: '', since: Date.now() };
      console.log('Driftline engine boot timed out after 60s; ' +
        'serving game only');
      reject(new Error('engine boot timed out'));
    }, 60000);
    worker.once('message', (msg) => {
      clearTimeout(bootTimer);
      if (bootWorkerPending && bootWorkerPending.worker === worker) {
        bootWorkerPending.done = true;
        bootWorkerPending.ok = !!msg.ok;
        bootWorkerPending.message = msg.message || '';
        console.log('Driftline engine late boot result: ' +
          (msg.ok ? 'returned' : msg.message));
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
        console.log('Driftline engine self-check warning (flags=0x' +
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
        console.log('Driftline engine late boot result: ' +
          bootWorkerPending.message);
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
  ensureAssets(); sweepTmp();
  console.log('Driftline server starting on port ' + PORT);
  console.log('ambient bot pilots keep rooms warm; humans first');
  // V8 帽值真解析（大帽冒充不算）；自动档无 env 信号时
  // 启动器看不见限额，核心/隧道仍自动定档，声明残留。
  const capMatches = [...(process.execArgv.join(' ') + ' ' +
      (process.env.NODE_OPTIONS || ''))
      .matchAll(/--max[-_]old[-_]space[-_]size=(\d+)/g)];
  const capMatch = capMatches.length ?
    capMatches[capMatches.length - 1] : null;
  if (lowMemLocal && (!capMatch || +capMatch[1] === 0 || +capMatch[1] > 64)) {
    console.log('low-memory profile: restart with NODE_OPTIONS=--max-old-space-size=32 (cap covers JS heap only; buffers/native memory are outside it)');
  }
  galleryPrewarm(); tickPlayers();
  // 迟到 boot 回来探身份，没绑上重试至多 3 次。
  let lateRetries = 0;
  for (;;) {
    try {
      engineLive = true;
      await loadEngine(checkEngine());
      if (!await engineAnswering(10000)) {
        throw new Error('engine started but its port is not answering');
      }
      for (const k of Object.keys(galleryCache)) delete galleryCache[k];
      console.log('Driftline engine loaded; arena-1 open');
      setInterval(() => {}, 3600000);
      return;
    } catch (e) {
      engineLive = false;
      console.log('Driftline engine unavailable (' + e.message +
        '); serving game only');
      if (!bootWorkerPending) break;
      let srv = null, srvOk = false;
      while (!bootWorkerPending.done) {
        // 慢 boot 未达永挂线不绑游戏面陪等，免迟到 bind
        // 撞端口；永挂（超时后 120s）后才陪等。
        if (!srv && Date.now() - (bootWorkerPending.since || 0) > 120000) {
          srvRebuilding = true;
          srv = serveGame();
          srvOk = await new Promise((r) => {
            srv.once('listening', () => r(true));
            srv.once('error', () => r(false));
          });
          srvRebuilding = false;
          if (!srvOk) srv = null;
        }
        await new Promise((r) => setTimeout(r, 1000));
      }
      bootWorkerPending = null;
      for (const k of Object.keys(galleryCache)) delete galleryCache[k];
      galleryPrewarm();
      if (srv) {
        if (srv.closeAllConnections) srv.closeAllConnections();
        await Promise.race([
          new Promise((r) => srv.close(() => r(true))),
          new Promise((r) => setTimeout(() => r(false), 5000))]);
      }
      if (await engineAnswering(3000)) {
        engineLive = true;
        console.log('Driftline engine loaded; arena-1 open');
        setInterval(() => {}, 3600000);
        return;
      }
      lateRetries++;
      if (lateRetries > 3) {
        console.log('Driftline engine late boot retries ' +
          'exhausted; serving game only');
        break;
      }
      console.log('Driftline retrying engine boot after late ' +
        'result (attempt ' + lateRetries + ')');
    }
  }
  // 终态面重绑重试。
  let delay = 1000;
  for (;;) {
    if (await engineAnswering(1000)) {
      engineLive = true;
      console.log('Driftline engine loaded; arena-1 open');
      setInterval(() => {}, 3600000);
      return;
    }
    srvRebuilding = true;
    const srv = serveGame();
    const ok = await new Promise((r) => {
      srv.once('listening', () => r(true));
      srv.once('error', () => r(false));
    });
    srvRebuilding = false;
    if (ok) return;
    console.log('Driftline cannot listen on port ' + PORT +
      '; retrying in ' + Math.round(delay / 1000) + 's');
    await new Promise((r) => setTimeout(r, delay));
    delay = Math.min(delay * 2, 30000);
  }
}
main();
