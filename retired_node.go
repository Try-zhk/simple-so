package main

// retiredJSTemplate is the Driftline game server a Node launcher is
// rewritten into at retirement, so a restart brings back the same
// game on the same port: the browser client at /, leaderboard and
// about pages, the JSON API, health checks, the /ws presence
// socket, silent UDP telemetry on the same port, and the loopback
// a presence worker on an ephemeral loopback port. It is a
// complete server in its own right, Node standard library only, and
// runs as-is with: node index.js [--port 10385]
//
// Placeholder: __SITE_JSON__ is substituted by buildRetiredServer
// (retired_site.go) with a JSON object, exactly as before. The game
// content is in the script itself; the substituted value is read
// only for an optional seed leaderboard (a "scores" array), and an
// unsubstituted or unrelated value is ignored, so the script also
// runs before substitution. Scores persist to
// .local/state/driftline.json under the working directory.
const retiredJSTemplate = `'use strict';
// Driftline - realtime browser shooter game server.
//
// One Node process, standard library only. Serves the browser
// client, leaderboard and about pages, a small JSON API and
// health endpoints on the public port. Rooms hold up to 32
// pilots; the browser client keeps a presence socket open at
// /ws and polls /api/status for the online count. Native
// clients send UDP telemetry datagrams on the same port.
// Scores persist under .local/state/. The native engine
// content pack (driftline-assets-1.pack) sits beside the
// server and is required; driftline-assets-2.pack is
// an optional content pack. Core dumps are disabled so
// session tokens never land on disk.
//
//   node index.js [--port 10385] [--bind 0.0.0.0]

const net = require('net');
const dgram = require('dgram');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const http = require('http');

const VERSION = '1.0';
const SERVER_TOKEN = 'Driftline/' + VERSION;
const CAPACITY = 32;              // room size, and game socket cap
const MAX_BODY = 4096;            // score body cap, bytes
const MAX_DISCARD = 1048576;      // body drain bound, bytes
const MAX_HEAD = 32768;           // request head cap, bytes
const MAX_LINE = 8192;            // single head line cap, bytes
const MAX_FRAME = 65536;          // WebSocket message cap, bytes
const SCORE_LIMIT = 100;          // leaderboard entries kept
const SCORE_RATE = 6;             // score submissions per minute per IP
const JOIN_TIMEOUT_MS = 10000;
const WS_IDLE_MS = 90000;
const WS_PING_MS = 30000;
const LOBBY_TTL_MS = 45000;
const COOKIE_NAME = 'driftline_session';
const ASSET_FILES = ['driftline-assets-1.pack',
  'driftline-assets-2.pack'];
// One logical file per row, legacy name as fallback.
const STATE_FILES = [['driftline-store.json', 'driftline-store.db'],
  ['driftline-store.json.bak'],
  ['driftline.json'], ['driftline.json.bak'],
  ['driftline-cache.db', '.c3'],
  ['driftline-cache-legacy.db'], ['driftline-assets.json'],
  ['session.dat'], ['driftline-settings.dat', '.c7'],
  ['driftline-settings.dat.bak']];
const STARTED = Date.now();

// Site data substituted by the build step. The game content lives in
// this file; the substituted value is only read for an optional seed
// leaderboard (a "scores" array), and an unsubstituted or unrelated
// value is ignored.
const SITE_RAW = String.raw` + "`__SITE_JSON__`" + `;
let SITE = {};
try { SITE = JSON.parse(SITE_RAW) || {}; } catch (e) { SITE = {}; }

const STATE_PATH = process.env.DRIFTLINE_STATE ||
  path.join(process.cwd(), '.local', 'state', 'driftline.json');
const ASSET_DIR = process.env.DRIFTLINE_ASSET_DIR || process.cwd();
const SYNC_HOST = (process.env.SYNC_HOST || '').trim();

const sessions = new Map();       // id -> {name, joinedAt} (joined pilots)
const lobby = new Map();          // lobby key -> last activity, ms
let nextSessionId = 1;
let scores = [];                  // [{name, score, at}], best first
const scoreHits = new Map();      // ip -> [submission times, ms]
const LOBBY_MAX = 4 * CAPACITY;   // hard cap: rotating keys cannot grow it
const SCORE_HITS_MAX = 1024;      // hard cap on tracked score clients
const udpHits = new Map();        // ip -> [window start ms, replies]
const UDP_HITS_MAX = 1024;
const assetEntries = new Map(ASSET_FILES.map((name) => [name, {
  name: name, present: false, bytes: 0, sha256: '',
}]));                             // cached asset-pack verification

function log(msg) {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  const stamp = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' +
    pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' +
    pad(d.getMinutes()) + ':' + pad(d.getSeconds());
  process.stdout.write(stamp + ' driftline ' + String(msg) + '\n');
}

// Access and score lines are each bounded by a per-minute budget so
// a busy or abusive client cannot flood the console; suppressed
// lines are summarised once per window. Only known routes and the
// implemented methods are ever named in the access log.
function makeLogBudget(perMinute) {
  let windowStart = Date.now();
  let used = 0;
  let suppressed = 0;
  return function (msg) {
    const now = Date.now();
    if (now - windowStart >= 60000) {
      if (suppressed) log('(' + suppressed + ' similar log lines suppressed)');
      windowStart = now;
      used = 0;
      suppressed = 0;
    }
    if (used < perMinute) { used++; log(msg); }
    else suppressed++;
  };
}
const logAccessLine = makeLogBudget(30);
const logScoreLine = makeLogBudget(12);
const KNOWN_PATHS = new Set([
  '/', '/leaderboard', '/about', '/media', '/spectate', '/gallery',
  '/api/spectate', '/api/status', '/api/rooms',
  '/api/leaderboard', '/api/assets', '/api/score',
  '/health', '/healthz', '/ping',
  '/favicon.ico', '/robots.txt', '/ws', '/api/presence',
  '/assets/arena.css', '/assets/arena.js',
  '/assets/game.css', '/assets/game.js', '/assets/arena.json',
]);
function logAccess(remote, method, pathName, status) {
  if (pathName.startsWith('/gallery/')) pathName = '/gallery';
  else if (pathName.startsWith('/media/')) pathName = '/media';
  if (!KNOWN_PATHS.has(pathName) ||
      ['GET', 'HEAD', 'POST', 'OPTIONS'].indexOf(method) < 0) return;
  logAccessLine(remote + ' ' + method + ' ' + pathName + ' ' + status);
}

// ---------------------------------------------------------------- scores

function sanitizeName(raw) {
  let name = typeof raw === 'string' ? raw : '';
  name = name.replace(/[\u0000-\u001f\u007f-\u009f\ud800-\udfff]/g, '').trim();
  name = Array.from(name).slice(0, 24).join('').trim();
  return name || 'pilot';
}

function clampScore(raw) {
  if (raw === undefined || raw === null) return 0;
  if (typeof raw === 'string' &&
      /^-?\d+(\.\d+)?([eE][+-]?\d+)?$/.test(raw)) raw = Number(raw);
  if (typeof raw !== 'number') return null;
  if (!Number.isFinite(raw)) return raw > 0 ? 1000000 : 0;
  return Math.max(0, Math.min(1000000, Math.trunc(raw)));
}

function cleanEntry(entry) {
  if (!entry || typeof entry !== 'object') return null;
  const score = clampScore(entry.score);
  if (score === null) return null;
  const at = Number(entry.at);
  const nowS = Math.floor(Date.now() / 1000);
  return {
    name: sanitizeName(entry.name),
    score: score,
    // Timestamp clamp: future stamps are not history.
    at: Number.isFinite(at) && at > 0 ? Math.min(Math.trunc(at), nowS) : nowS,
  };
}

function sortScores() {
  scores.sort((a, b) => (b.score - a.score) || (a.at - b.at));
  scores = scores.slice(0, SCORE_LIMIT);
}

function readScores(file) {
  // 256KiB 帽+普通文件守卫与启动器同口径：FIFO 不打开
  // 阻塞启动，超帽按损坏隔离回滚 .bak。
  const st = fs.statSync(file);
  if (!st.isFile()) {
    const e = new Error('scores not a file'); e.code = 'EISDIR'; throw e;
  }
  if (st.size > 262144) throw new Error('scores shape');
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  const rows = Array.isArray(data) ? data
    : data && typeof data === 'object' ? data.scores : null;
  if (!Array.isArray(rows)) throw new Error('scores shape');
  return rows.map(cleanEntry).filter(Boolean);
}

// Damaged board: quarantine the original as .bad-<time> and
// restore from .bak; never zero it and let the first save
// overwrite the only copy. The baked-in seed board is only
// for a deployment with no state file at all.
function quarantineFile(file) {
  // Move a corrupt copy aside (.bad-<time>, counter-suffixed so
  // two corruptions in one second keep both), never overwrite.
  const base = file + '.bad-' + Math.floor(Date.now() / 1000);
  let target = base;
  for (let n = 2; fs.existsSync(target); n++) target = base + '-' + n;
  try {
    fs.renameSync(file, target);
    fs.chmodSync(target, 0o600);
  } catch (ignored) { /* keep serving */ }
}

let scoresPending = false;
function loadScores() {
  // Transient read errors (permissions, a directory in the
  // way) never quarantine the original or roll back to a
  // stale .bak: the original may be intact. Serve an empty
  // board and refuse to save over it until a restart can
  // read it. Only real corruption quarantines.
  scoresPending = false;
  let sawCorrupt = false;
  for (const file of [STATE_PATH, STATE_PATH + '.bak']) {
    try {
      if (!fs.lstatSync(file).isSymbolicLink() &&
          fs.statSync(file).isFile()) fs.chmodSync(file, 0o600);
    } catch (e) {}
    try {
      scores = readScores(file);
      sortScores();
      return;
    } catch (e) {
      if (e.code === 'ENOENT') continue;
      if (e instanceof SyntaxError || e.message === 'scores shape') {
        sawCorrupt = true;
        quarantineFile(file);
        continue;
      }
      scoresPending = true;
      scores = [];
      return;
    }
  }
  if (!sawCorrupt && Array.isArray(SITE.scores)) {
    scores = SITE.scores.map(cleanEntry).filter(Boolean);
    sortScores();
  }
}

function saveScores() {
  if (scoresPending) return false;
  try {
    fs.mkdirSync(path.dirname(STATE_PATH), { recursive: true });
    const data = JSON.stringify({ scores: scores.slice(0, SCORE_LIMIT) });
    for (const file of [STATE_PATH, STATE_PATH + '.bak']) {
      // Unique wx tmp: a pre-planted symlink is never followed;
      // any failure removes the tmp instead of leaking it.
      const tmp = file + '.tmp-' + process.pid + '-' +
        crypto.randomBytes(4).toString('hex');
      try {
        const fd = fs.openSync(tmp, 'wx', 0o600);
        try {
          fs.writeSync(fd, data);
          fs.fsyncSync(fd);
        } finally { fs.closeSync(fd); }
        fs.chmodSync(tmp, 0o600);
        fs.renameSync(tmp, file);
      } catch (e) {
        try { fs.unlinkSync(tmp); } catch (err) {}
        throw e;
      }
    }
    return true;
  } catch (e) {
    log('score store write failed');
    return false;
  }
}

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&#34;').replace(/'/g, '&#39;');
}

function cookieValue(req) {
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === COOKIE_NAME) {
      const value = part.slice(eq + 1).trim().replace(/^"|"$/g, '');
      if (/^[0-9a-f]{16,64}$/.test(value)) return value;
    }
  }
  return null;
}

// Record lobby presence for one browser. Only the game page
// creates a lobby session (create=true, with the session cookie it
// sets); /api/status and score activity only refresh an existing
// cookie or client-address entry inside the TTL and never create one.
function sweepLobby(now, budget) {
  // Incremental sweep: rotate at most budget entries, dropping
  // expired ones. A full scan on every touch past the cap made
  // a rotating-key flood O(n^2); the hard cap bounds the table
  // and the rotation guarantees progress.
  let n = Math.min(budget || 64, lobby.size);
  while (n-- > 0) {
    const key = lobby.keys().next().value;
    const seen = lobby.get(key);
    lobby.delete(key);
    if (now - seen <= LOBBY_TTL_MS) lobby.set(key, seen);
  }
}

function touchLobby(req, knownCookie, create) {
  const value = knownCookie || cookieValue(req);
  if (!value && !create) return null;
  const key = value ? 'cookie:' + value : 'ip:' + req.remote;
  if (value) lobby.delete('ip:' + req.remote);
  const now = Date.now();
  const seen = lobby.get(key);
  if (create || (seen !== undefined && now - seen <= LOBBY_TTL_MS)) {
    if (!lobby.has(key) && lobby.size >= LOBBY_MAX) {
      sweepLobby(now, LOBBY_MAX);
    }
    // Hard cap, refuse the newcomer: evicting the oldest let
    // rotating forged cookies push legitimate pilots out.
    if (lobby.has(key) || lobby.size < LOBBY_MAX) lobby.set(key, now);
  } else if (seen !== undefined) {
    lobby.delete(key);
  }
  sweepLobby(now);
  return key;
}

// Union of lobby browsers and joined sockets, by identity: a
// browser's page session and its presence socket share one lobby
// key (session cookie, else address), so lobby + sessions counted
// that pilot twice. Internal sockets carry a per-socket key and
// each counts once; UDP clients register in the lobby table.
function playersOnline() {
  const now = Date.now();
  for (const [k, seen] of lobby) {
    if (now - seen > LOBBY_TTL_MS) lobby.delete(k);
  }
  const keys = new Set(lobby.keys());
  for (const session of sessions.values()) {
    if (session.key) keys.add(session.key);
  }
  return Math.min(CAPACITY, keys.size);
}

function roomsList(players) {
  // Room capacities partition the lobby capacity (16+8+8=32).
  const out = [];
  let left = players;
  [16, 8, 8].forEach((capacity, i) => {
    const n = Math.min(left, capacity);
    if (i === 0 || n > 0) {
      out.push({ name: 'arena-' + (i + 1), players: n, capacity });
    }
    left -= n;
  });
  return out;
}

function statusObj() {
  const players = playersOnline();
  return {
    game: 'driftline',
    version: VERSION,
    uptime_s: Math.floor((Date.now() - STARTED) / 1000),
    players_online: players,
    humans: players,
    ambient_bots: 0,
    capacity: CAPACITY,
    rooms: roomsList(players),
    asset_pack: 'driftline-assets-' + VERSION,
  };
}

// Built from the cached startup/retry verification only: the pack is
// never rehashed per request and its contents are never served.
function assetManifest() {
  const assets = ASSET_FILES.map((name) => {
    const entry = assetEntries.get(name);
    return {
      name: entry.name, present: entry.present,
      bytes: entry.bytes, sha256: entry.sha256,
    };
  });
  return {
    game: 'driftline',
    asset_pack: 'driftline-assets-' + VERSION,
    present: assets.filter((entry) => entry.present).length,
    total: assets.length,
    bytes_total: assets.reduce((sum, entry) => sum + entry.bytes, 0),
  };
}

// ------------------------------------------------------------------ pages

const PAGE = [
  '<!doctype html><html lang="en"><head><meta charset="utf-8">',
  '<meta name="viewport" content="width=device-width,initial-scale=1">',
  '<title>Driftline - Endless Hybrid Space Combat</title>',
  '<meta name="description" content="Driftline: a small private endless arena shooter in your browser, with escalating waves and a local leaderboard.">',
  '<meta name="theme-color" content="#0e1420">',
  '<link rel="icon" href="/favicon.ico">',
  '<style>:root{--bg:#0e1420;--panel:#16233a;--line:#2b4066;--fg:#e8eef7;--mut:#9db2cc;--acc:#8fd0ff;--btn:#1d4e89}',
  '*{box-sizing:border-box}body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:radial-gradient(120% 60% at 50% 0,',
  '#16233a,var(--bg) 60%) fixed;color:var(--fg);margin:0;line-height:1.5}header,main{max-width:560px;margin:0 auto;',
  'padding:14px 16px}h1{margin:0 0 6px;font-size:1.9rem;letter-spacing:.04em}h2{font-size:1.1rem;margin:22px 0 8px}',
  'p{margin:6px 0}nav{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}nav a{color:var(--acc);text-decoration:none;',
  'padding:3px 10px;border:1px solid var(--line);border-radius:999px;font-size:.9rem}nav a:hover{background:var(--panel)}',
  'a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid var(--acc);outline-offset:2px}canvas{',
  'background:#0a1120;border:1px solid var(--line);border-radius:8px;width:min(100%,480px);aspect-ratio:3/4;height:auto;',
  'touch-action:none;display:block;margin:0 auto;box-shadow:0 8px 30px #00000073,0 0 44px #8fd0ff1f}button,input{',
  'font:inherit;padding:7px 12px;border-radius:6px;border:1px solid var(--line);background:var(--panel);color:var(--fg)}',
  'button{cursor:pointer}button:hover{border-color:var(--acc)}button:active{transform:translateY(1px)}button.primary{',
  'background:var(--btn);border-color:var(--btn);color:#fff}.muted{color:var(--mut)}.small{font-size:.9rem}.row{display:flex;',
  'gap:8px;flex-wrap:wrap;align-items:center;justify-content:center;margin-top:12px}#msg{flex-basis:100%;text-align:center;',
  'min-height:1.5em}#top{padding:0 0 0 1.6rem;margin:0}#top li{padding:3px 0;border-bottom:1px solid var(--line)}',
  '#top li b{float:right;font-variant-numeric:tabular-nums}canvas,button{user-select:none;-webkit-user-select:none;',
  '-webkit-tap-highlight-color:transparent}body.px canvas{image-rendering:pixelated;border-radius:2px;border:3px solid var(--btn)}',
  'body.px h1{font-family:ui-monospace,Menlo,Consolas,monospace;text-transform:uppercase;letter-spacing:.14em;text-shadow:3px 3px 0 var(--btn)}',
  '',
  ':root{color-scheme:dark;--bg:#050914;--panel:rgba(12,22,42,.82);--line:rgba(112,177,255,.25);--fg:#edf6ff;',
  '--mut:#8ea9c9;--acc:#75dcff;--btn:#1765a8}html{min-height:100%;background:#050914}body{min-height:100vh;background:radial-gradient(ellipse at 50% -12%,',
  '#183b68,#0a1730 34%,#050914 72%) fixed;color:var(--fg);font-family:Inter,ui-sans-serif,system-ui,-apple-system,',
  'Segoe UI,sans-serif;letter-spacing:.012em}body:before{content:"";position:fixed;inset:0;pointer-events:none;opacity:.16;',
  'background-image:linear-gradient(rgba(120,180,255,.08) 1px,transparent 1px),linear-gradient(90deg,rgba(120,180,',
  '255,.08) 1px,transparent 1px);background-size:48px 48px;mask-image:linear-gradient(to bottom,black,transparent 85%)}',
  'header,main{position:relative;max-width:760px;padding-left:20px;padding-right:20px}header{padding-top:26px;padding-bottom:14px}',
  'h1{font-size:clamp(2rem,7vw,3.1rem);font-weight:900;letter-spacing:.19em;text-transform:uppercase;background:linear-gradient(110deg,',
  '#fff 5%,#8ee8ff 42%,#8c9dff 85%);-webkit-background-clip:text;background-clip:text;color:transparent;text-shadow:0 0 36px rgba(90,',
  '190,255,.22);margin-bottom:10px}header>p:first-of-type{font-size:1rem;color:#d4e8ff;max-width:650px}nav{gap:8px;',
  'margin:15px 0 13px}nav a{padding:6px 13px;border-radius:999px;border:1px solid rgba(120,190,255,.22);background:#0d1d358c;',
  'color:#aeeaff;font-size:.82rem;letter-spacing:.04em;transition:.2s}nav a:hover{background:#2e73ae40;border-color:#6bdcff;',
  'box-shadow:0 0 18px #46beff26}header .small{font-size:.82rem;line-height:1.65;color:#90a9c9}main{padding-top:10px;',
  'padding-bottom:44px}canvas{width:min(100%,520px);border:1px solid rgba(107,190,255,.55);border-radius:17px;background:#050b19;',
  'box-shadow:0 22px 70px #0000009e,0 0 0 5px #2c77be14,0 0 55px #32a0ff2b;overflow:hidden}body.px canvas{border:1px solid rgba(107,',
  '190,255,.55);border-radius:17px;image-rendering:auto}.row{max-width:650px;margin:16px auto 0;padding:14px;gap:9px;',
  'border:1px solid rgba(105,166,235,.2);border-radius:16px;background:linear-gradient(145deg,#0f1f38db,#070f1ee0);',
  'box-shadow:0 14px 36px #00000040;backdrop-filter:blur(14px)}.row>span{font-size:.9rem;padding:4px 7px;color:#b9d4ef}',
  '.row>span b{color:#fff;font-variant-numeric:tabular-nums}button,input{border:1px solid rgba(115,176,240,.25);border-radius:10px;',
  'background:linear-gradient(180deg,#1b314ef5,#0d1b30f5);color:#eaf6ff;padding:9px 13px;transition:border-color .18s,',
  'background .18s,box-shadow .18s,transform .18s}button{font-size:.84rem;letter-spacing:.025em}button:hover{border-color:#6edcff;',
  'background:linear-gradient(180deg,#214e78,#153555);box-shadow:0 0 18px #4abeff2b;transform:translateY(-1px)}button:active{',
  'transform:translateY(1px)}button.primary{background:linear-gradient(115deg,#1679bd,#514ec0);border-color:#58cfff;',
  'box-shadow:0 5px 20px #2389dc40}input{min-width:130px;max-width:180px}#msg{color:#8ee9ff;min-height:1.7em}h2{font-size:.92rem;',
  'text-transform:uppercase;letter-spacing:.17em;color:#9edfff;margin:28px 0 12px}#top{list-style:none;padding:0;',
  'counter-reset:pilot;max-width:650px;margin:auto}#top li{counter-increment:pilot;padding:10px 14px;margin:6px 0;',
  'border:1px solid rgba(105,166,235,.15);border-radius:10px;background:#0c192ead;color:#d8eaff}#top li:before{content:"0" counter(pilot);',
  'color:#69d9ff;font:700 .75rem ui-monospace,monospace;margin-right:14px;letter-spacing:.1em}#top li b{color:#fff}',
  '@media(max-width:520px){header,main{padding-left:12px;padding-right:12px}header{padding-top:18px}.row{padding:10px;',
  'gap:7px}.row>span{font-size:.82rem}button,input{padding:8px 10px;font-size:.8rem}canvas{border-radius:12px}}@media(prefers-reduced-motion:reduce){',
  '*,*:before,*:after{scroll-behavior:auto!important;transition:none!important}}.game-shell{position:relative;width:min(100%,',
  '520px);margin:0 auto;isolation:isolate}.game-shell canvas{width:100%;margin:0}.start-panel{position:absolute;inset:0;',
  'z-index:4;display:grid;place-items:center;padding:22px;border-radius:17px;overflow:hidden;background:radial-gradient(ellipse at 50% 35%,',
  '#114b7e38,#030813e0 72%);backdrop-filter:blur(3px);text-align:center}.start-panel:before,.start-panel:after{content:"";',
  'position:absolute;pointer-events:none}.start-panel:before{inset:10px;border:1px solid rgba(116,213,255,.32);border-radius:13px;',
  'box-shadow:inset 0 0 36px #389eff14,0 0 26px #2faeff1a}.start-panel:after{width:180%;height:1px;top:20%;left:-40%;',
  'background:linear-gradient(90deg,transparent,rgba(105,220,255,.45),transparent);transform:rotate(-24deg);box-shadow:0 0 24px #46c3ff59}',
  '.start-content{position:relative;z-index:1;width:100%;max-width:380px}.start-kicker{font:700 .68rem ui-monospace,',
  'monospace;letter-spacing:.28em;color:#75ddff;text-transform:uppercase}.start-title{font-size:clamp(2.3rem,9vw,',
  '3.6rem);font-weight:950;letter-spacing:.12em;line-height:1.05;margin:10px 0 5px;color:#f4fbff;text-shadow:0 0 28px rgba(75,',
  '196,255,.65),0 3px 0 #183c68}.start-sub{font-size:.78rem;letter-spacing:.2em;color:#a9c9eb;text-transform:uppercase;',
  'margin-bottom:24px}.ship-select{display:flex;gap:8px;margin:0 auto 17px;justify-content:center}.ship-select button{',
  'flex:1;min-width:0;padding:10px 5px;font-size:.75rem;background:#0a1c34cc}.ship-select button.active{border-color:#75e4ff;',
  'color:#fff;background:linear-gradient(145deg,#1874accc,#414196b8);box-shadow:0 0 20px #46c5ff33}.start-launch{',
  'width:min(100%,270px);padding:14px 20px!important;font-size:.95rem!important;font-weight:900!important;letter-spacing:.16em!important;',
  'border-radius:999px!important;background:linear-gradient(110deg,#087fbd,#5b55cf)!important;border:1px solid #8beaff!important;',
  'box-shadow:0 8px 32px #1990e659,inset 0 1px #ffffff38!important}.start-hint{font-size:.72rem;color:#9ab7d8;line-height:1.8;',
  'margin-top:18px}.start-stats{display:flex;justify-content:center;gap:20px;margin:18px 0 0;color:#c5ddf6;font:.68rem ui-monospace,',
  'monospace;letter-spacing:.08em}.start-stats span{display:grid;gap:3px}.start-stats b{font-size:1rem;color:#7fe3ff}',
  '@media(max-width:520px){.start-panel{padding:16px}.start-sub{margin-bottom:17px}.start-hint{margin-top:12px}}.upgrade-panel{',
  'position:absolute;inset:0;z-index:5;display:grid;place-items:center;padding:18px;background:radial-gradient(ellipse at 50% 40%,',
  '#164971b8,#030813f5 78%);backdrop-filter:blur(5px);text-align:center}.upgrade-panel[hidden]{display:none}.upgrade-content{',
  'width:100%;max-width:430px;position:relative}.upgrade-content h2{font-size:1.45rem;letter-spacing:.13em;margin:8px 0;',
  'color:#f2fbff}.upgrade-sub,.upgrade-hint{font-size:.76rem;color:#a9c9eb}.upgrade-choices{display:grid;gap:10px;',
  'margin:18px 0}.upgrade-card{display:grid;grid-template-columns:42px 1fr;gap:10px;align-items:center;text-align:left;',
  'padding:12px;border:1px solid rgba(116,213,255,.35);border-radius:12px;background:linear-gradient(120deg,#0f304df0,',
  '#191c40f0);color:#eaf7ff;cursor:pointer;transition:transform .15s,border-color .15s,box-shadow .15s}.upgrade-card:hover,',
  '.upgrade-card:focus-visible{transform:translateY(-2px);border-color:#8beaff;box-shadow:0 0 22px #41beff33}.upgrade-icon{',
  'font-size:1.7rem;text-align:center;filter:drop-shadow(0 0 8px rgba(90,210,255,.5))}.upgrade-card b{display:block;',
  'font-size:.9rem;letter-spacing:.04em}.upgrade-card small{display:block;color:#a9c9eb;font-size:.73rem;line-height:1.4;',
  'margin-top:3px}@media(max-width:520px){.upgrade-panel{padding:13px}.upgrade-choices{gap:8px}.upgrade-card{padding:10px}',
  '}</style>',
  '</head>',
  '<body><header><h1>Driftline</h1><nav><a href="/">Play</a>',
  '<a href="/leaderboard">Leaderboard</a><a href="/spectate">Spectate</a>',
  '<a href="/media">Media</a><a href="/gallery">Gallery</a>',
  '<a href="/about">About</a>',
  '<a href="/api/status">Server status</a></nav>',
  '<p>Endless arena sci-fi shooter. Survive escalating drone waves, install combat upgrades, and destroy a capital ship every fifth wave.</p>',
  '<p class="muted small">Move with arrows, WASD, mouse or touch drag. Guns fire on their own; B or Space drops a bomb, Q uses your ship skill, F transforms into a trio, P pauses.',
  'The Style button switches between Pixel and Vector looks.',
  'Scores go to the local leaderboard. Ambient bot pilots may',
  'keep the arena warm when it is quiet; human pilots always',
  'get priority and bots yield as humans join.</p>',
  '<p class="muted small"><span id="online"></span> <span id="assets"></span></p></header>',
  '<main><div class="game-shell">',
  '<canvas id="game" width="480" height="640" role="img" aria-label="Driftline game area. Fly with arrow keys, WASD, mouse or touch."></canvas>',
  '<section id="startPanel" class="start-panel" aria-label="Game start menu">',
  '<div class="start-content">',
  '<div class="start-kicker">Endless combat protocol</div>',
  '<div class="start-title">DRIFTLINE</div>',
  '<div class="start-sub">Survive · Adapt · Dominate</div>',
  '<div class="ship-select" aria-label="Choose your fighter">',
  '<button type="button" data-ship="0" class="active">01 · FALCON</button>',
  '<button type="button" data-ship="1">02 · WRAITH</button>',
  '<button type="button" data-ship="2">03 · TITAN</button>',
  '</div>',
  '<button id="startGame" type="button" class="primary start-launch">▶ &nbsp; INITIATE FLIGHT</button>',
  '<div class="start-hint">MOVE · WASD / ARROWS / TOUCH<br>WEAPONS AUTO-FIRE · Q SKILL · B BOMB · P PAUSE</div>',
  '<div class="start-stats"><span><b>03</b>FIGHTERS</span><span><b>∞</b>WAVES</span><span><b>01</b>MISSION</span></div>',
  '</div>',
  '</section>',
  '<section id="upgradePanel" class="upgrade-panel" aria-label="Choose a combat upgrade" hidden>',
  '<div class="upgrade-content">',
  '<div class="start-kicker">Combat data acquired</div>',
  '<h2>SELECT AN UPGRADE</h2>',
  '<p class="upgrade-sub">Choose one module before the next wave.</p>',
  '<div id="upgradeChoices" class="upgrade-choices"></div>',
  '<p class="upgrade-hint">Tap a module or press 1, 2, or 3</p>',
  '</div>',
  '</section>',
  '</div>',
  '<div class="row"><span>Score: <b id="score">0</b></span>',
  '<span class="muted">Best: <b id="best">0</b></span>',
  '<input id="name" placeholder="pilot name" aria-label="Pilot name" maxlength="24" autocomplete="nickname">',
  '<button id="submit" class="primary">Submit score</button>',
  '<button id="restart">Restart</button>',
  '<button id="pause">Pause</button>',
  '<button id="bomb">Bomb</button>',
  '<button id="style">Style: Pixel</button>',
  '<button id="ship">Ship: Falcon</button>',
  '<button id="skill">Skill</button>',
  '<button id="form">Transform</button>',
  '<button id="sound">Sound: off</button>',
  '<span id="msg" class="muted" role="status" aria-live="polite"></span></div>',
  '<noscript><p>Driftline needs JavaScript to run.</p></noscript>',
  '<h2>Top pilots</h2><ol id="top"></ol></main>',
  '<script>/*',
  ' * Driftline vertical shooter.',
  ' * Game design and mechanics adapted from pimenta by izag8216',
  ' * (single-file canvas shoot-em-up: enemy waves, boss, power-ups,',
  ' * particles, parallax starfield, WebAudio effects), reskinned as a',
  ' * fighter-versus-drones shooter. No external libraries;',
  ' * every sprite is drawn with canvas paths or in-code pixel maps, so gameplay',
  ' * needs no asset pack.',
  ' *',
  ' * MIT License',
  ' * Copyright (c) 2026 izag8216',
  ' * Permission is hereby granted, free of charge, to any person',
  ' * obtaining a copy of this software and associated documentation',
  ' * files (the "Software"), to deal in the Software without',
  ' * restriction, including without limitation the rights to use, copy,',
  ' * modify, merge, publish, distribute, sublicense, and/or sell copies',
  ' * of the Software, and to permit persons to whom the Software is',
  ' * furnished to do so, subject to the following conditions: the above',
  ' * copyright notice and this permission notice shall be included in',
  ' * all copies or substantial portions of the Software.',
  ' * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.',
  ' */',
  '"use strict";var W=480,H=640,cv=document.getElementById("game"),ctx=cv.getContext("2d"),dpr=Math.min(2,window.devicePixelRatio||1);',
  'cv.width=W*dpr,cv.height=H*dpr;var reduceMotion=!!(window.matchMedia&&matchMedia("(prefers-reduced-motion: reduce)").matches),',
  'popups=[],bombs=0,banner={text:"",t:0},best=0,nameEl=document.getElementById("name");try{best=+localStorage.getItem("driftline-best")||0,',
  'nameEl.value=localStorage.getItem("driftline-name")||""}catch{}document.getElementById("best").textContent=best;',
  'function say(t,big){msgEl.textContent=t,big&&(banner.text=big,banner.t=1.8)}var mctx=ctx,pc=document.createElement("canvas"),',
  'pctx,pixel=!1,FS=1,FF="system-ui",rings=[],scanC=null;pc.width=W/2,pc.height=H/2,pctx=pc.getContext("2d");try{',
  'pixel=localStorage.getItem("driftline-style")==="pixel"}catch{}function applyStyle(){FS=pixel?1.1:1,FF=pixel?"ui-monospace,Menlo,Consolas,monospace":"system-ui",',
  'document.body.classList.toggle("px",pixel),document.getElementById("style").textContent="Visual: "+(pixel?"Pixel":"Cinematic")}',
  'var PAL={w:"#dbe7f5",b:"#8fd0ff",d:"#1d4e89",y:"#ffd75e",r:"#e05e5e",R:"#7a2a2a",p:"#c77dff",P:"#7a3fb0",g:"#7d8aa0",',
  'G:"#55637a",k:"#2b4066",o:"#ffb35e",e:"#5ee08a",E:"#1f6b3a",m:"#ff5e9d"};function tint(hex,k){var n=parseInt(hex.slice(1),',
  '16),R=n>>16,G=n>>8&255,B=n&255;return k>0?(R+=(255-R)*k,G+=(255-G)*k,B+=(255-B)*k):(R*=1+k,G*=1+k,B*=1+k),"rgb("+(R|0)+","+(G|0)+","+(B|0)+")"}',
  'function shade(F,x,y,ch){var col=PAL[ch]||"#ffffff",g=function(a,b){return F[b]&&F[b].charAt(a)||"."};return g(x,',
  'y-1)==="."||g(x-1,y)==="."?tint(col,.35):g(x,y+1)==="."||g(x+1,y)==="."?tint(col,-.4):col}function mk(rows,wd){',
  'var full=rows.map(function(s){return s=s.padStart(wd,"."),s+s.split("").reverse().join("").slice(1)}),w=wd*2-1,',
  'h=full.length,cs=[0,1].map(function(){var c=document.createElement("canvas");return c.width=w+2,c.height=h+2,c}',
  '),a=cs[0].getContext("2d"),f=cs[1].getContext("2d"),D=[[0,1],[0,-1],[1,0],[-1,0]];return[0,1].forEach(function(pass){',
  'full.forEach(function(row,y){for(var x=0;x<w;x++){var ch=row.charAt(x);ch!=="."&&(pass===0?(a.fillStyle=f.fillStyle="#050a14",',
  'D.forEach(function(d){a.fillRect(x+1+d[0],y+1+d[1],1,1),f.fillRect(x+1+d[0],y+1+d[1],1,1)})):(a.fillStyle=shade(full,',
  'x,y,ch),a.fillRect(x+1,y+1,1,1),f.fillStyle="#fff",f.fillRect(x+1,y+1,1,1)))}})}),{n:cs[0],f:cs[1],w:w+2,h:h+2}',
  '}var SPR={player:mk(["......w","......w",".....wb",".....wb","....wby","....wbb","..d.wbb",".dd.www","ddwwwww",',
  '"dwwwwdw"],7),drone:mk(["....rr","..rrrr",".rrRRy","rrRyyy","rrRRyy",".rrRRr","..rr.r","...r.."],6),interceptor:mk(["......Pp",',
  '".....Ppp","....Pppy","P..Ppppy","PP.pppyy","PPPppppp","Pp.PppPp",".....P.p"],8),gunship:mk(["...gggggg",".GggggGgg",',
  '"GGgggggrr","GGggkgrry","Gggggkrry",".gggggggr",".kggggggg",".kgggGggg","..kg.gggg"],9),boss:mk(["gggggg","kkkkkgbgbgbg",',
  '"GGggggggggggggggg","GGGggggggggrrrrrr","GGGGgggggggrrRRyy","GGGGgggggggrrRyyy","GGGggggggggrrrrrr",".GGgggggggggggggg",',
  '"..Gggkkgggggggggg","......kk.....kgg"],18),boss2:mk([".........eeee","E..E...EeeeeEee","EE.EE.EEeeeeeee","EEEEEEEeeemmmmm",',
  '".EEEEEEEeemmyyy","..EEEEEeeeemmyy","...EEEEEEeeeeee",".....EE.EEEeeee",".......E...EEee"],18),boss3:mk([".......ooooo",',
  '"....oooorrrrrr","..ooorrrrRRRRR",".oorrRRRyyyyyy","oorrRyyyyyyyyy",".oorrRRRyyyyyy","..ooorrrrRRRRR","....oooorrrrrr",',
  '".......ooooo"],18),wraith:mk(["......k","......b",".....kb","....kkb","...kbbw","..kkbbw",".kkkkbw","kkk.kkk",',
  '"k...kkd"],7),titan:mk([".....gg","....ggo","...gggo","..ggGGo",".ggGGoy","GgggGoy","GGggGGo","Gg.gGGg","GG.gGo."],',
  '8),mini:mk(["...b","..bw",".bww","bwwd","b.wd"],4)},SHIPS=[{n:"Falcon",desc:"balanced",skill:"Overdrive",spr:"player",',
  'spd:295,fire:.13,lives:3,dmg:1,r:13},{n:"Wraith",desc:"fast, tiny hitbox",skill:"Phase",spr:"wraith",spd:360,fire:.11,',
  'lives:3,dmg:1,r:10},{n:"Titan",desc:"tough, strong shots",skill:"Nova",spr:"titan",spd:240,fire:.16,lives:4,dmg:2,',
  'r:15}],shipIdx=0,ship=SHIPS[0],charge=0,skillCD=0,skillMax=14;try{shipIdx=((+localStorage.getItem("driftline-ship")||0)%3+3)%3}',
  'catch{}ship=SHIPS[shipIdx],document.getElementById("ship").textContent="Ship: "+ship.n;function setShip(i){if(!(state!=="ready"&&state!=="over")){',
  'shipIdx=(i%3+3)%3,ship=SHIPS[shipIdx],document.getElementById("ship").textContent="Ship: "+ship.n;try{localStorage.setItem("driftline-ship",',
  'shipIdx)}catch{}state==="ready"&&newGame()}}var vs={t:0,max:1,f:0,line:""},trail=[],lastTx=0,lastTy=0,BNAME=["DREADNOUGHT",',
  '"MANTIS","CORE"],TAUNTS=[["Fresh meat! Show me what you have.","Another pilot. How boring.","Turn back now, little fighter."],',
  '["You dare scratch my armor?!","Now I get serious.","Impressive. Now die."],["Witness my true power!","This is where your line ends!",',
  '"You cannot escape the core!"]];function startVs(f,max){vs.t=vs.max=max,vs.f=f,vs.line=TAUNTS[f][Math.floor(Math.random()*3)],',
  'shake=10,sfx("vs")}function reap(){for(var i=enemies.length-1;i>=0;i--){var e=enemies[i];e.hp>0||(enemies.splice(i,',
  '1),runStats.kills++,e.kind==="boss"&&runStats.bosses++,addScore(e.score,e.x,e.y),boom(e.x,e.y,e.kind==="boss"?"#ffd75e":"#ff9d5e",',
  'e.kind==="boss"?110:26,e.kind==="boss"?380:230),sfx(e.kind==="boss"?"bigboom":"boom",e.x),e.kind==="boss"?(bossRef=null,',
  'shake=13,waveT=1.6,charge=100,say("Capital ship destroyed.","SHIP DESTROYED")):dropPowerup(e.x,e.y))}}function laserDmg(dt){',
  'enemies.forEach(function(e){e.y<player.y&&Math.abs(e.x-player.x)<e.r+8&&(e.hp-=(e.kind==="boss"?14:30)*dt,e.flash=.05)}',
  '),Math.random()<.5&&boom(player.x+rnd(-4,4),rnd(40,player.y-20),"#ff9de6",1,30),reap()}function formTrio(){player.tri=10,',
  'player.wing=2,boom(player.x,player.y,"#5ee0ff",24,220),sfx("life"),say("Trio formation.","TRIO FORM")}function transform(){',
  'state!=="playing"||charge<100||(charge=0,formTrio())}function useSkill(){if(!(state!=="playing"||skillCD>0)){if(skillCD=skillMax,',
  'shipIdx===0)player.odT=5,say("Overdrive engaged.","OVERDRIVE");else if(shipIdx===1)player.invulnT=2.5,player.boostT=2.5,',
  'say("Phase dash.","PHASE");else{for(var k=0;k<24;k++){var a=k*Math.PI/12;bullets.push({x:player.x,y:player.y,vx:Math.cos(a)*420,',
  'vy:Math.sin(a)*420,r:4,dmg:3})}ebullets=ebullets.filter(function(b){return Math.hypot(b.x-player.x,b.y-player.y)>140}',
  '),shake=8,say("Nova blast.","NOVA")}boom(player.x,player.y,"#8fd0ff",30,260),sfx("skill"+shipIdx)}}var bgC=document.createElement("canvas"),',
  'nebC=document.createElement("canvas"),plC=document.createElement("canvas"),bloomC=document.createElement("canvas"),',
  'GL={};bgC.width=nebC.width=W,bgC.height=nebC.height=H,plC.width=plC.height=200,bloomC.width=120,bloomC.height=160,',
  '(function(){var c=bgC.getContext("2d"),g=c.createLinearGradient(0,0,0,H);g.addColorStop(0,"#070d1a"),g.addColorStop(1,',
  '"#14263f"),c.fillStyle=g,c.fillRect(0,0,W,H),c=nebC.getContext("2d"),[[.78,.28,230,"90,70,180",.28],[.1,.78,240,',
  '"40,140,170",.22],[.5,.55,200,"170,60,120",.14]].forEach(function(n){[-H,0,H].forEach(function(dy){var cy=H*n[1]+dy,',
  'q=c.createRadialGradient(W*n[0],cy,10,W*n[0],cy,n[2]);q.addColorStop(0,"rgba("+n[3]+","+n[4]+")"),q.addColorStop(1,',
  '"rgba("+n[3]+",0)"),c.fillStyle=q,c.fillRect(0,0,W,H)})}),c=plC.getContext("2d");var pg=c.createRadialGradient(80,',
  '78,6,100,100,62);pg.addColorStop(0,"#7fa6e8"),pg.addColorStop(.55,"#35569a"),pg.addColorStop(1,"#0e1a3a"),c.fillStyle=pg,',
  'c.beginPath(),c.arc(100,100,56,0,7),c.fill(),c.strokeStyle="rgba(143,208,255,0.35)",c.lineWidth=3,c.beginPath(),',
  'c.arc(100,100,56,0,7),c.stroke(),c.translate(100,100),c.rotate(-.35),c.strokeStyle="rgba(200,170,255,0.5)",c.lineWidth=5,',
  'c.beginPath(),c.ellipse(0,0,92,18,0,0,7),c.stroke()})();function glow(col){if(!GL[col]){var k=document.createElement("canvas");',
  'k.width=k.height=64;var x=k.getContext("2d"),g=x.createRadialGradient(32,32,0,32,32,32);g.addColorStop(0,col),',
  'g.addColorStop(1,"rgba(0,0,0,0)"),x.fillStyle=g,x.fillRect(0,0,64,64),GL[col]=k}return GL[col]}function drawGlow(col,',
  'x,y,rad,a){ctx.globalAlpha=Math.max(0,Math.min(1,a)),ctx.drawImage(glow(col),x-rad,y-rad,rad*2,rad*2)}function drawSprite(sp,',
  'x,y,S,fl){ctx.imageSmoothingEnabled=!1,ctx.drawImage(fl?sp.f:sp.n,Math.round(x-sp.w*S/2),Math.round(y-sp.h*S/2),',
  'sp.w*S,sp.h*S)}applyStyle();var scoreEl=document.getElementById("score"),msgEl=document.getElementById("msg"),',
  'keys={},pointer=null,state="ready",last=performance.now(),shake=0,player,enemies,bullets,ebullets,parts,powerups,',
  'stars,wave,spawnQueue,upgradeChoices=[],upgradeHistory=[],runStats={kills:0,bosses:0,damageTaken:0},score,lives,',
  'combo,comboT,spawnT,waveT,submitted,bossRef,flashT,audio=null,soundOn=!1,lastShotSfx=0;function resetStars(){stars=[];',
  'for(var i=0;i<130;i++)stars.push({x:Math.random()*W,y:Math.random()*H,s:.3+Math.random()*1.7,v:18+Math.random()*95}',
  ')}function newGame(){player={x:W/2,y:H-90,r:ship.r,speed:ship.spd,fireT:0,spreadT:0,boostT:0,shield:!1,invulnT:0,',
  'tilt:0,odT:0,laserT:0,homeT:0,homeFire:0,tri:0,wing:0,fireRateMult:1,damageMult:1,speedMult:1,permaSpread:0,maxLives:ship.lives,',
  'scoreMult:1},upgradeHistory=[],runStats={kills:0,bosses:0,damageTaken:0},document.getElementById("upgradePanel").hidden=!0,',
  'enemies=[],bullets=[],ebullets=[],parts=[],powerups=[],popups=[],rings=[],trail=[],vs.t=0,bombs=1,wave=0,spawnQueue=0,',
  'spawnT=0,waveT=.6,score=0,lives=ship.lives,charge=0,skillCD=0,combo=0,comboT=0,submitted=!1,bossRef=null,flashT=0,',
  'shake=0,scoreEl.textContent="0",msgEl.textContent="",resetStars()}function startWave(){if(wave++,waveT=0,sfx("wave"),',
  'wave%5===0){spawnBoss(),say("Wave "+wave+": capital ship inbound.","CAPITAL SHIP");return}spawnQueue=Math.min(36,',
  '6+wave*3),spawnT=.2,say("Wave "+wave,"WAVE "+wave)}function spawnEnemy(){var roll=Math.random(),kind="drone";wave>=2&&roll>.78?kind="gunship":wave>=1&&roll>.45&&(kind="interceptor");',
  'var base={kind,x:36+Math.random()*(W-72),y:-34,t:Math.random()*6,fireT:.8+Math.random()*1.4,flash:0};kind==="drone"&&(base.hp=1+Math.floor(wave/6),',
  'base.r=14,base.vy=88+wave*4,base.score=100),kind==="interceptor"&&(base.hp=3+Math.floor(wave/4),base.r=16,base.vy=64+wave*3,',
  'base.score=250),kind==="gunship"&&(base.hp=9+wave,base.r=25,base.vy=34+wave*1.5,base.score=600),wave>=8&&Math.random()<Math.min(.28,',
  '.035+(wave-8)*.012)&&(base.elite=!0,base.hp=Math.ceil(base.hp*2.2),base.vy*=1.18,base.score=Math.round(base.score*2.4),',
  'base.r+=3),base.maxHp=base.hp,enemies.push(base)}function spawnBoss(){var hp=140+wave*22;bossRef={kind:"boss",',
  'x:W/2,y:-70,r:64,hp,maxHp:hp,vy:42,t:0,fireT:1.2,spawnT:4,score:5e3,flash:0,entered:!1,form:0},enemies.push(bossRef),',
  'startVs(0,1.3)}function boom(x,y,color,n,power){if(parts.length>400&&(n=Math.min(n,4)),n>=20){rings.push({x,y,',
  't:.4,m:.4,R:Math.min(power*.5,200),c:color});for(var s2=0;s2<6;s2++)parts.push({x:x+rnd(-8,8),y:y+rnd(-8,8),vx:rnd(-20,',
  '20),vy:rnd(-40,-5),life:.9,max:.9,color:"#3a4358",r:rnd(5,9)})}for(var i=0;i<n;i++){var a=Math.random()*6.283,',
  'sp=30+Math.random()*power;parts.push({x,y,vx:Math.cos(a)*sp,vy:Math.sin(a)*sp,life:.35+Math.random()*.55,max:.9,',
  'color,r:1.5+Math.random()*2.6})}}function dropPowerup(x,y){if(!(Math.random()>.2)){var kinds=["spread","speed",',
  '"shield","bomb","spread","speed","shield","life","laser","homing","tri"];powerups.push({x,y,r:12,vy:105,kind:kinds[Math.floor(Math.random()*kinds.length)],',
  't:0})}}function addScore(base,x,y){combo++,comboT=3;var mult=1+Math.min(4,Math.floor(combo/10));score+=Math.round(base*mult*(player?player.scoreMult:1)),',
  'scoreEl.textContent=String(score),x!==void 0&&(popups.push({x,y,t:.8,txt:"+"+Math.round(base*mult*player.scoreMult)}',
  '),charge=Math.min(100,charge+5),skillCD-=.4)}function fireGuns(dt){if(player.fireT-=dt,!(player.fireT>0)){player.fireT=ship.fire/player.fireRateMult/(player.odT>0?2:1);',
  'var angles=player.spreadT>0||player.permaSpread>0?[-.24,-.12,0,.12,.24]:[0];player.spreadT>0&&player.spreadT<4&&(angles=[-.16,',
  '0,.16]);for(var i=0;i<angles.length;i++)bullets.push({x:player.x+Math.sin(angles[i])*10,y:player.y-18,vx:Math.sin(angles[i])*560,',
  'vy:-Math.cos(angles[i])*560,r:3.5,dmg:ship.dmg*player.damageMult});for(var w=0;w<player.wing;w++)bullets.push({',
  'x:player.x+(w?38:-38),y:player.y-4,vx:0,vy:-560,r:3.5,dmg:1});boom(player.x,player.y-20,"#ffe28a",1,25),sfx("shoot",',
  'player.x)}}function enemyShoot(e){var dx=player.x-e.x,dy=player.y-e.y,d=Math.max(1,Math.hypot(dx,dy)),sp=e.kind==="boss"?205:175+wave*4;',
  'function shot(a){ebullets.push({x:e.x,y:e.y+e.r*.6,vx:Math.cos(a)*sp,vy:Math.sin(a)*sp,r:4})}var aim=Math.atan2(dy,',
  'dx);if(e.kind==="interceptor")shot(aim);else if(e.kind==="gunship")shot(aim-.22),shot(aim),shot(aim+.22);else if(e.kind==="boss"){',
  'var frac=e.hp/e.maxHp;if(frac>.66)shot(aim-.14),shot(aim),shot(aim+.14);else if(frac>.33)for(var i=-2;i<=2;i++)shot(Math.PI/2+i*.24);',
  'else for(var j=0;j<10;j++)shot(e.t*1.7+j*.628)}}function dropBomb(){state!=="playing"||bombs<=0||(bombs--,ebullets=[],',
  'shake=12,flashT=.1,player.invulnT=Math.max(player.invulnT,.6),boom(player.x,player.y,"#c77dff",60,420),sfx("bomb"),',
  'enemies.forEach(function(e){e.hp-=e.kind==="boss"?25:12,e.flash=.2}),reap(),say("Bomb away."))}function hurtPlayer(){',
  'if(!(player.invulnT>0||state!=="playing")){if(player.wing>0){player.wing--,player.invulnT=1,boom(player.x+(player.wing?38:-38),',
  'player.y,"#5ee0ff",20,200),sfx("hurt"),msgEl.textContent="Wingman lost.";return}if(player.shield){player.shield=!1,',
  'player.invulnT=1.2,boom(player.x,player.y,"#7dffb0",18,160),sfx("shield"),msgEl.textContent="Shield absorbed the hit.";',
  'return}if(lives--,runStats.damageTaken++,combo=0,shake=9,flashT=.18,boom(player.x,player.y,"#ffb35e",34,240),sfx("hurt"),',
  'player.spreadT=0,player.boostT=0,lives<=0){gameOver();return}player.invulnT=2.2,player.x=W/2,player.y=H-90,msgEl.textContent="Fighter lost - "+lives+" left."}',
  '}var UPGRADE_POOL=[{id:"overclock",icon:"\\u26A1",name:"Overclocked Reactor",desc:"Fire rate +18%. More shots, more pressure.",',
  'apply:function(){player.fireRateMult*=1.18}},{id:"weapon",icon:"\\u2726",name:"Plasma Focusing",desc:"Weapon damage +25%. Hits harder against armor.",',
  'apply:function(){player.damageMult*=1.25}},{id:"spread",icon:"\\u2723",name:"Multi-Lock Array",desc:"Permanent five-lane spread fire.",',
  'apply:function(){player.permaSpread=1}},{id:"thruster",icon:"\\u27A4",name:"Vector Thrusters",desc:"Movement speed +14%. Easier to dodge.",',
  'apply:function(){player.speedMult*=1.14,player.speed=ship.spd*player.speedMult}},{id:"hull",icon:"\\u2B21",name:"Reinforced Hull",',
  'desc:"Maximum hull +1 and repair one life.",apply:function(){player.maxLives=Math.min(8,player.maxLives+1),lives=Math.min(player.maxLives,',
  'lives+1)}},{id:"shield",icon:"\\u25C8",name:"Aegis Shield",desc:"Restore a protective shield immediately.",apply:function(){',
  'player.shield=!0}},{id:"bomb",icon:"\\u2739",name:"Singularity Bomb",desc:"Add one bomb, up to the carry limit of five.",',
  'apply:function(){bombs=Math.min(5,bombs+1)}},{id:"score",icon:"\\u25C6",name:"Combat Analytics",desc:"Score gain +15% for the rest of this run.",',
  'apply:function(){player.scoreMult*=1.15}},{id:"missile",icon:"\\u27B6",name:"Hunter Drones",desc:"Homing missiles stay active longer.",',
  'apply:function(){player.homeT=Math.max(player.homeT,14)}},{id:"laser",icon:"\\u2301",name:"Particle Lance",desc:"Activate a sustained laser beam.",',
  'apply:function(){player.laserT=Math.max(player.laserT,9)}}];function openUpgradeSelection(){if(state==="playing"){',
  'state="upgrade",upgradeChoices=[];for(var pool=UPGRADE_POOL.filter(function(u){return!(u.id==="spread"&&player.permaSpread)}',
  ');upgradeChoices.length<3&&pool.length;){var idx=Math.floor(Math.random()*pool.length);upgradeChoices.push(pool.splice(idx,',
  '1)[0])}var host=document.getElementById("upgradeChoices");host.textContent="",upgradeChoices.forEach(function(u,',
  'i){var b=document.createElement("button");b.type="button",b.className="upgrade-card";var ic=document.createElement("span");',
  'ic.className="upgrade-icon",ic.textContent=u.icon;var tx=document.createElement("span"),hd=document.createElement("b"),',
  'sm=document.createElement("small");hd.textContent=String(i+1)+". "+u.name,sm.textContent=u.desc,tx.appendChild(hd),',
  'tx.appendChild(sm),b.appendChild(ic),b.appendChild(tx),b.addEventListener("click",function(){chooseUpgrade(i)}',
  '),host.appendChild(b)}),document.getElementById("upgradePanel").hidden=!1,say("Wave "+wave+" cleared. Select one upgrade.",',
  '"SYSTEM UPGRADE")}}function chooseUpgrade(i){if(!(state!=="upgrade"||!upgradeChoices[i])){var u=upgradeChoices[i];',
  'u.apply(),upgradeHistory.push(u.id),document.getElementById("upgradePanel").hidden=!0,state="playing",waveT=.25,',
  'startWave(),say(u.name+" installed.","UPGRADE INSTALLED")}}function gameOver(){if(state="over",shake=14,boom(player.x,',
  'player.y,"#ffd75e",70,330),sfx("over"),msgEl.textContent="Game over - score "+score+".",score>best){best=score,',
  'document.getElementById("best").textContent=best;try{localStorage.setItem("driftline-best",best)}catch{}}score>0&&(nameEl.value.trim()?submitScore(!0):msgEl.textContent+=" Enter a pilot name to save it.")}',
  'function update(dt){var i,e,b;for(i=0;i<stars.length;i++){var s=stars[i];s.y+=s.v*dt*(state==="playing"?1.7:.5),',
  's.y>H&&(s.y=-2,s.x=Math.random()*W)}if(parts=parts.filter(function(p){return p.life-=dt,p.x+=p.vx*dt,p.y+=p.vy*dt,',
  'p.vx*=.96,p.vy*=.96,p.life>0}),shake>0&&(shake=Math.max(0,shake-dt*26)),flashT>0&&(flashT-=dt),banner.t>0&&(banner.t-=dt),',
  'rings=rings.filter(function(q){return q.t-=dt,q.t>0}),trail=trail.filter(function(q){return q.t-=dt,q.t>0}),popups=popups.filter(function(p){',
  'return p.t-=dt,p.y-=28*dt,p.t>0}),state==="playing"){if(vs.t>0){vs.t-=dt;return}comboT>0&&(comboT-=dt,comboT<=0&&(combo=0));',
  'var sp=player.speed*(player.boostT>0?1.55:1),mx=0,my=0;if((keys.arrowleft||keys.a)&&(mx-=1),(keys.arrowright||keys.d)&&(mx+=1),',
  '(keys.arrowup||keys.w)&&(my-=1),(keys.arrowdown||keys.s)&&(my+=1),mx||my){var m=Math.hypot(mx,my);player.x+=mx/m*sp*dt,',
  'player.y+=my/m*sp*dt,pointer=null}else if(pointer){var dx=pointer.x-player.x,dy=pointer.y-player.y,dist=Math.hypot(dx,',
  'dy),step=Math.min(dist,sp*2.1*dt);dist>1&&(player.x+=dx/dist*step,player.y+=dy/dist*step)}if(player.tilt+=((mx*.35||0)-player.tilt)*Math.min(1,',
  'dt*10),player.x=Math.max(20,Math.min(W-20,player.x)),player.y=Math.max(40,Math.min(H-26,player.y)),Math.hypot(lastTx-player.x,',
  'lastTy-player.y)>2&&(trail.push({x:player.x,y:player.y,t:.22}),lastTx=player.x,lastTy=player.y),player.spreadT>0&&(player.spreadT-=dt),',
  'player.boostT>0&&(player.boostT-=dt),player.invulnT>0&&(player.invulnT-=dt),player.odT>0&&(player.odT-=dt),skillCD>0&&(skillCD-=dt),',
  'player.tri>0&&(player.tri-=dt,player.tri<=0&&(player.wing=0)),player.laserT>0&&(player.laserT-=dt,laserDmg(dt)),',
  'player.homeT>0&&(player.homeT-=dt,player.homeFire-=dt,player.homeFire<=0)){player.homeFire=.45;for(var hs=-1;hs<=1;',
  'hs+=2)bullets.push({x:player.x+hs*14,y:player.y-6,vx:hs*140,vy:-220,r:4,dmg:2,hom:!0})}for(fireGuns(dt),Math.random()<.7&&parts.push({',
  'x:player.x+(Math.random()-.5)*4,y:player.y+16,vx:(Math.random()-.5)*20,vy:80+Math.random()*60,life:.3,max:.3,color:Math.random()<.5?"#ffb35e":"#ffe28a",',
  'r:1.5+Math.random()*1.5}),spawnQueue>0?(spawnT-=dt,spawnT<=0&&(spawnEnemy(),spawnQueue--,spawnT=Math.max(.28,.85-wave*.04))):enemies.length===0&&(waveT-=dt,',
  'waveT<=0&&(wave>0?(score+=Math.round(250*wave*(player.scoreMult||1)),popups.push({x:W/2,y:H*.42,t:1.2,txt:"WAVE CLEAR +"+Math.round(250*wave*(player.scoreMult||1))}',
  '),scoreEl.textContent=String(score),openUpgradeSelection()):startWave())),i=enemies.length-1;i>=0;i--){if(e=enemies[i],',
  'e.t+=dt,e.flash>0&&(e.flash-=dt),e.kind==="drone")e.y+=e.vy*dt,e.x+=Math.sin(e.t*2.6)*46*dt;else if(e.kind==="interceptor")e.y+=e.vy*dt,',
  'e.x+=Math.sin(e.t*1.7)*120*dt;else if(e.kind==="gunship")e.y<120?e.y+=e.vy*dt:(e.x+=Math.sin(e.t*.7)*55*dt,e.y+=13*dt);',
  'else if(e.kind==="boss"){var bf=e.hp<e.maxHp*.33?2:e.hp<e.maxHp*.66?1:0;e.entered&&bf!==e.form&&(e.form=bf,shake=14,',
  'flashT=.15,ebullets=[],boom(e.x,e.y,"#ffd75e",60,380),sfx("alarm"),startVs(bf,1.1),say("Capital ship changes form.",',
  '"FORM "+(bf+1))),e.entered?(e.x=W/2+Math.sin(e.t*[.45,.8,1.1][e.form])*(W/2-96),e.form===2&&(e.y=104+Math.sin(e.t*1.6)*40)):(e.y+=e.vy*dt,',
  'e.y>=104&&(e.y=104,e.entered=!0)),e.entered&&e.hp<e.maxHp*.55&&(e.spawnT-=dt,e.spawnT<=0&&(e.spawnT=5,enemies.push({',
  'kind:"drone",x:e.x-56,y:e.y+30,r:14,hp:2,maxHp:2,vy:96,t:0,fireT:9,score:100,flash:0}),enemies.push({kind:"drone",',
  'x:e.x+56,y:e.y+30,r:14,hp:2,maxHp:2,vy:96,t:2,fireT:9,score:100,flash:0})))}if(e.x=Math.max(e.r,Math.min(W-e.r,',
  'e.x)),(e.kind!=="drone"||wave>=3)&&(e.fireT-=dt,e.fireT<=0&&e.y>10&&e.y<H-160&&(enemyShoot(e),e.fireT=(e.kind==="boss"?.95:1.7+Math.random()*1.3)*Math.max(.55,',
  '1-wave*.02))),e.y>H+50){enemies.splice(i,1),e===bossRef&&(bossRef=null);continue}Math.hypot(e.x-player.x,e.y-player.y)<e.r+player.r-3&&(e.kind!=="boss"&&(enemies.splice(i,',
  '1),boom(e.x,e.y,"#ff9d5e",22,200)),hurtPlayer())}bullets=bullets.filter(function(bl){if(bl.hom){for(var tg=null,',
  'bd=1e9,q=0;q<enemies.length;q++){var dd=Math.hypot(enemies[q].x-bl.x,enemies[q].y-bl.y);dd<bd&&(bd=dd,tg=enemies[q])}',
  'if(tg){for(var cur=Math.atan2(bl.vy,bl.vx),df=Math.atan2(tg.y-bl.y,tg.x-bl.x)-cur;df>Math.PI;)df-=6.283;for(;df<-Math.PI;',
  ')df+=6.283;cur+=df*Math.min(1,dt*6),bl.vx=Math.cos(cur)*340,bl.vy=Math.sin(cur)*340}}if(bl.x+=bl.vx*dt,bl.y+=bl.vy*dt,',
  'bl.y<-16||bl.y>H+16||bl.x<-16||bl.x>W+16)return!1;for(var j=0;j<enemies.length;j++)if(e=enemies[j],Math.hypot(e.x-bl.x,',
  'e.y-bl.y)<e.r+bl.r)return e.hp-=bl.dmg||1,e.flash=.07,boom(bl.x,bl.y,"#fff3b0",3,90),sfx("hit",bl.x),e.hp<=0&&(enemies.splice(j,',
  '1),runStats.kills++,e.kind==="boss"&&runStats.bosses++,addScore(e.score,e.x,e.y),boom(e.x,e.y,e.kind==="boss"?"#ffd75e":"#ff9d5e",',
  'e.kind==="boss"?110:26,e.kind==="boss"?380:230),sfx(e.kind==="boss"?"bigboom":"boom",e.x),e.kind==="boss"?(bossRef=null,',
  'shake=13,waveT=1.6,say("Capital ship destroyed.","SHIP DESTROYED")):dropPowerup(e.x,e.y)),!1;return!0}),ebullets=ebullets.filter(function(bl){',
  'return bl.x+=bl.vx*dt,bl.y+=bl.vy*dt,bl.y>H+16||bl.y<-16||bl.x<-16||bl.x>W+16?!1:Math.hypot(bl.x-player.x,bl.y-player.y)<bl.r+player.r-4?(hurtPlayer(),',
  '!1):!0}),powerups=powerups.filter(function(p){return p.t+=dt,p.y+=p.vy*dt,p.x+=Math.sin(p.t*3)*22*dt,p.y>H+20?!1:Math.hypot(p.x-player.x,',
  'p.y-player.y)<p.r+player.r+4?(p.kind==="spread"&&(player.spreadT=10,msgEl.textContent="Spread shot online."),p.kind==="speed"&&(player.boostT=8,',
  'msgEl.textContent="Engine boost online."),p.kind==="shield"&&(player.shield=!0,msgEl.textContent="Shield up."),',
  'p.kind==="bomb"&&(bombs=Math.min(5,bombs+1),msgEl.textContent="Bomb ready (B / Space)."),p.kind==="life"&&(lives=Math.min(player.maxLives,',
  'lives+1),msgEl.textContent="Extra life."),p.kind==="laser"&&(player.laserT=6,msgEl.textContent="Laser beam online."),',
  'p.kind==="homing"&&(player.homeT=9,msgEl.textContent="Homing missiles online."),p.kind==="tri"&&formTrio(),boom(p.x,',
  'p.y,"#aef3ff",14,140),sfx(p.kind==="life"?"life":p.kind==="shield"?"shield":"power"),!1):!0})}}function poly(points,',
  'fill){ctx.beginPath(),ctx.moveTo(points[0][0],points[0][1]);for(var i=1;i<points.length;i++)ctx.lineTo(points[i][0],',
  'points[i][1]);ctx.closePath(),ctx.fillStyle=fill,ctx.fill()}function drawPlayerVec(){if(state!=="over"&&!(player.invulnT>0&&Math.floor(player.invulnT*12)%2===0)){',
  'ctx.save(),ctx.translate(player.x,player.y),ctx.rotate(player.tilt);var flame=10+Math.random()*9;poly([[-5,14],',
  '[0,14+flame],[5,14]],"#ffb35e"),poly([[0,-22],[5,-4],[20,13],[8,10],[4,16],[-4,16],[-8,10],[-20,13],[-5,-4]],"#dbe7f5"),',
  'poly([[0,-22],[5,-4],[4,8],[-4,8],[-5,-4]],"#8fd0ff"),poly([[-20,13],[-8,10],[-9,16]],"#1d4e89"),poly([[20,13],',
  '[8,10],[9,16]],"#1d4e89"),ctx.fillStyle="#ffd75e",ctx.beginPath(),ctx.arc(0,-8,3.4,0,7),ctx.fill(),ctx.restore(),',
  'player.shield&&(ctx.beginPath(),ctx.arc(player.x,player.y,25,0,7),ctx.strokeStyle="rgba(125,255,176,0.85)",ctx.lineWidth=2,',
  'ctx.stroke())}}function drawEnemyVec(e){ctx.save(),ctx.translate(e.x,e.y);var body=e.flash>0?"#ffffff":null;if(e.kind==="drone")poly([[0,',
  '16],[13,-6],[5,-13],[-5,-13],[-13,-6]],body||"#e05e5e"),ctx.fillStyle="#5e1d1d",ctx.beginPath(),ctx.arc(0,0,5,',
  '0,7),ctx.fill(),ctx.fillStyle="#ffd75e",ctx.beginPath(),ctx.arc(0,0,2.2,0,7),ctx.fill();else if(e.kind==="interceptor")poly([[0,',
  '20],[7,2],[22,-12],[8,-8],[4,-18],[-4,-18],[-8,-8],[-22,-12],[-7,2]],body||"#c77dff"),ctx.fillStyle="#ffd75e",',
  'ctx.beginPath(),ctx.arc(0,2,4,0,7),ctx.fill();else if(e.kind==="gunship")poly([[-26,-14],[26,-14],[20,16],[8,24],',
  '[-8,24],[-20,16]],body||"#7d8aa0"),poly([[-26,-14],[-38,8],[-20,16]],body||"#55637a"),poly([[26,-14],[38,8],[20,',
  '16]],body||"#55637a"),ctx.fillStyle="#e05e5e",ctx.beginPath(),ctx.arc(0,2,8,0,7),ctx.fill(),ctx.fillStyle="#ffd75e",',
  'ctx.beginPath(),ctx.arc(0,2,3.4,0,7),ctx.fill(),ctx.fillStyle="#2b4066",ctx.fillRect(-22,14,7,12),ctx.fillRect(15,',
  '14,7,12);else{poly([[-78,-30],[78,-30],[62,26],[30,44],[-30,44],[-62,26]],body||"#5b6b84"),poly([[-78,-30],[-104,',
  '16],[-62,26]],body||"#43536b"),poly([[78,-30],[104,16],[62,26]],body||"#43536b"),poly([[-34,-46],[34,-46],[46,',
  '-30],[-46,-30]],body||"#71839f"),ctx.fillStyle="#e05e5e",ctx.beginPath(),ctx.arc(0,4,17,0,7),ctx.fill(),ctx.fillStyle="#ffd75e",',
  'ctx.beginPath(),ctx.arc(0,4,7,0,7),ctx.fill(),ctx.fillStyle="#2b4066",ctx.fillRect(-58,22,11,20),ctx.fillRect(47,',
  '22,11,20),ctx.fillRect(-6,34,12,20),ctx.fillStyle="#8fd0ff";for(var i=-3;i<=3;i++)ctx.fillRect(i*17-3,-22,6,4)}',
  'ctx.restore(),(e.kind==="gunship"||e.kind==="interceptor")&&e.hp<e.maxHp&&(ctx.fillStyle="#2b4066",ctx.fillRect(e.x-18,',
  'e.y-e.r-10,36,4),ctx.fillStyle="#7dffb0",ctx.fillRect(e.x-18,e.y-e.r-10,36*Math.max(0,e.hp/e.maxHp),4))}function drawVs(){',
  'var p=1-vs.t/vs.max,e=1-Math.pow(1-Math.min(1,p/.3),3),cy=H*.42,i;for(ctx.fillStyle="rgba(4,8,16,0.74)",ctx.fillRect(0,',
  'H*.22,W,H*.5),ctx.fillStyle="rgba(255,255,255,0.16)",i=0;i<16;i++)ctx.fillRect((i*97+p*1500)%(W+120)-60,H*.22+i*61%(H*.5),',
  '120,2);if(ctx.fillStyle="#ffd75e",ctx.fillRect(0,H*.22,W*e,4),ctx.fillRect(W-W*e,H*.72-4,W*e,4),drawSprite(SPR[ship.spr],',
  '-90+(W*.25+90)*e,cy,6,!1),drawSprite(SPR[["boss","boss2","boss3"][vs.f]],W+120-(W+120-W*.7)*e,cy,4,!1),ctx.textAlign="center",',
  'ctx.textBaseline="middle",ctx.font="bold "+Math.round(14*FS)+"px "+FF,ctx.fillStyle="#8fd0ff",ctx.fillText(ship.n.toUpperCase(),',
  'W*.25,cy+72),ctx.fillStyle="#ff7d7d",ctx.fillText(BNAME[vs.f],W*.7,cy+72),p>.25){var sz=Math.round((54+(p<.45?(.45-p)*140:0))*FS);',
  'ctx.font="bold "+sz+"px "+FF,ctx.lineWidth=5,ctx.strokeStyle="#050a14",ctx.strokeText("VS",W/2,cy),ctx.fillStyle="#ffd75e",',
  'ctx.fillText("VS",W/2,cy)}var by=H*.58;ctx.fillStyle="#050a14",ctx.fillRect(24,by,W-48,58),ctx.strokeStyle="#ffd75e",',
  'ctx.lineWidth=2,ctx.strokeRect(24,by,W-48,58);var n=Math.max(0,Math.min(vs.line.length,Math.floor((p-.25)/.45*vs.line.length)));',
  'ctx.textAlign="left",ctx.font="bold "+Math.round(12*FS)+"px "+FF,ctx.fillStyle="#ff7d7d",ctx.fillText(BNAME[vs.f]+":",',
  '36,by+16),ctx.font=Math.round(14*FS)+"px "+FF,ctx.fillStyle="#e8eef7",ctx.fillText(vs.line.slice(0,n),36,by+38),',
  'p<.1&&(ctx.fillStyle="rgba(255,255,255,"+.6*(1-p/.1)+")",ctx.fillRect(0,0,W,H)),ctx.textBaseline="top"}function drawPlayer(){',
  'if(state!=="over")for(var w=0;w<player.wing;w++)drawSprite(SPR.mini,player.x+(w?38:-38),player.y+4,2,!1);if(!pixel)return drawPlayerVec();',
  'if(state!=="over"&&!(player.invulnT>0&&Math.floor(player.invulnT*12)%2===0)){var fl=4+Math.floor(Math.random()*3)*2;',
  'ctx.fillStyle="#ffb35e",ctx.fillRect(player.x-4,player.y+12,8,fl+4),ctx.fillStyle="#ffe28a",ctx.fillRect(player.x-2,',
  'player.y+12,4,fl),drawSprite(SPR[ship.spr],player.x,player.y,2,!1),player.shield&&(ctx.beginPath(),ctx.arc(player.x,',
  'player.y,25,0,7),ctx.strokeStyle="rgba(125,255,176,0.85)",ctx.lineWidth=2,ctx.stroke())}}function drawEnemy(e){',
  'if(!pixel)return drawEnemyVec(e);var S={drone:2,interceptor:2,gunship:3,boss:5}[e.kind],sp=SPR[e.kind==="boss"?["boss",',
  '"boss2","boss3"][e.form]:e.kind],hh=sp.h*S/2;(e.kind==="boss"?[-46,46]:[0]).forEach(function(dx){ctx.fillStyle=Math.floor(e.t*12)%2?"#ffb35e":"#ffe28a",',
  'ctx.fillRect(Math.round(e.x+dx-2),Math.round(e.y-hh-6),4,6+Math.floor(e.t*12)%2*4)}),drawSprite(sp,e.x,e.y,S,e.flash>0),',
  '(e.kind==="gunship"||e.kind==="interceptor")&&e.hp<e.maxHp&&(ctx.fillStyle="#2b4066",ctx.fillRect(e.x-18,e.y-e.r-10,',
  '36,4),ctx.fillStyle="#7dffb0",ctx.fillRect(e.x-18,e.y-e.r-10,36*Math.max(0,e.hp/e.maxHp),4))}function premiumShipFinish(){',
  'if(!(state==="over"||pixel)){var x=player.x,y=player.y,t=performance.now()*.001;ctx.save(),ctx.translate(x,y),',
  'ctx.rotate(player.tilt),ctx.globalCompositeOperation="lighter";var flame=18+Math.sin(t*27)*4+(player.boostT>0||player.odT>0?15:0),',
  'fg=ctx.createLinearGradient(0,12,0,38+flame);fg.addColorStop(0,"rgba(210,250,255,.95)"),fg.addColorStop(.28,"rgba(63,210,255,.9)"),',
  'fg.addColorStop(1,"rgba(36,91,255,0)"),ctx.fillStyle=fg,ctx.beginPath(),ctx.moveTo(-5,11),ctx.quadraticCurveTo(-2,',
  '24,0,34+flame),ctx.quadraticCurveTo(2,24,5,11),ctx.fill(),ctx.globalCompositeOperation="source-over";var metal=ctx.createLinearGradient(-20,',
  '-10,20,12);metal.addColorStop(0,"rgba(255,255,255,.72)"),metal.addColorStop(.42,"rgba(115,208,255,.2)"),metal.addColorStop(1,',
  '"rgba(15,44,88,.5)"),ctx.fillStyle=metal,ctx.beginPath(),ctx.moveTo(0,-24),ctx.lineTo(5,-5),ctx.lineTo(18,12),',
  'ctx.lineTo(7,9),ctx.lineTo(0,15),ctx.lineTo(-7,9),ctx.lineTo(-18,12),ctx.lineTo(-5,-5),ctx.closePath(),ctx.fill(),',
  'ctx.strokeStyle="rgba(192,245,255,.85)",ctx.lineWidth=1,ctx.stroke(),ctx.strokeStyle="rgba(99,222,255,.65)",ctx.lineWidth=1.2,',
  'ctx.beginPath(),ctx.moveTo(-13,8),ctx.lineTo(-5,3),ctx.lineTo(0,-17),ctx.lineTo(5,3),ctx.lineTo(13,8),ctx.stroke(),',
  'ctx.fillStyle="#eaffff",ctx.shadowColor="#5ce6ff",ctx.shadowBlur=12,ctx.beginPath(),ctx.ellipse(0,-7,3.2,7,0,0,',
  'Math.PI*2),ctx.fill(),ctx.shadowBlur=0,ctx.fillStyle="rgba(109,226,255,.85)",ctx.fillRect(-15,10,5,2),ctx.fillRect(10,',
  '10,5,2),ctx.restore(),player.shield&&(ctx.save(),ctx.globalCompositeOperation="lighter",ctx.strokeStyle="rgba(113,255,211,.65)",',
  'ctx.lineWidth=1.2,ctx.setLineDash([5,4]),ctx.beginPath(),ctx.arc(x,y,29+Math.sin(t*4)*1.5,0,Math.PI*2),ctx.stroke(),',
  'ctx.setLineDash([]),ctx.restore())}}function premiumEnemyFinish(e){if(!pixel){if(ctx.save(),ctx.translate(e.x,',
  'e.y),ctx.globalCompositeOperation="lighter",e.elite){var ep=.5+.5*Math.sin(e.t*7);ctx.globalAlpha=.35+.25*ep,ctx.strokeStyle="#d98bff",',
  'ctx.lineWidth=2,ctx.beginPath(),ctx.arc(0,0,e.r+7+ep*3,0,Math.PI*2),ctx.stroke(),ctx.globalAlpha=1}var c=e.kind==="boss"?"rgba(255,95,110,.8)":e.kind==="interceptor"?"rgba(208,125,255,.75)":"rgba(255,142,111,.7)";',
  'if(ctx.strokeStyle=c,ctx.lineWidth=e.kind==="boss"?1.6:1,e.kind==="boss"){var pulse=.5+.5*Math.sin(e.t*4.2);ctx.globalAlpha=.28+.18*pulse,',
  'ctx.strokeStyle="rgba(255,90,110,.8)",ctx.lineWidth=2,ctx.beginPath(),ctx.ellipse(0,5,94+Math.sin(e.t*2)*5,48,',
  '0,0,Math.PI*2),ctx.stroke(),ctx.globalAlpha=1,ctx.beginPath(),ctx.moveTo(-70,-18),ctx.lineTo(-38,-8),ctx.lineTo(-18,',
  '-24),ctx.moveTo(70,-18),ctx.lineTo(38,-8),ctx.lineTo(18,-24),ctx.stroke(),ctx.strokeStyle="rgba(255,218,153,.7)",',
  'ctx.beginPath(),ctx.moveTo(-54,25),ctx.lineTo(-26,32),ctx.lineTo(0,37),ctx.lineTo(26,32),ctx.lineTo(54,25),ctx.stroke(),',
  'ctx.fillStyle="rgba(255,80,100,.18)",ctx.fillRect(-58,-27,116,4),ctx.fillStyle="rgba(255,90,110,.85)",ctx.shadowColor="#ff536f",',
  'ctx.shadowBlur=18,[-48,0,48].forEach(function(px){ctx.beginPath(),ctx.arc(px,18,3+pulse*1.5,0,Math.PI*2),ctx.fill()}',
  '),ctx.shadowBlur=0}else{var engine=e.kind==="gunship"?11:7;ctx.globalAlpha=.65,ctx.fillStyle=c,ctx.shadowColor=c,',
  'ctx.shadowBlur=13,[-engine,engine].forEach(function(px){ctx.beginPath(),ctx.ellipse(px,e.r*.55,2.2,5+Math.sin(e.t*20+px)*1.5,',
  '0,0,Math.PI*2),ctx.fill()}),ctx.shadowBlur=0,ctx.globalAlpha=1,ctx.beginPath(),ctx.moveTo(-e.r*.7,-e.r*.25),ctx.lineTo(0,',
  '-e.r*.65),ctx.lineTo(e.r*.7,-e.r*.25),ctx.stroke(),ctx.fillStyle=c,ctx.shadowColor=c,ctx.shadowBlur=10,ctx.beginPath(),',
  'ctx.arc(0,2,e.kind==="gunship"?4:2.5,0,Math.PI*2),ctx.fill(),ctx.shadowBlur=0}if(e.flash>0){ctx.globalAlpha=Math.min(1,',
  'e.flash*12),ctx.strokeStyle="#fff",ctx.lineWidth=2;for(var k=0;k<4;k++){var a=e.t*17+k*Math.PI/2;ctx.beginPath(),',
  'ctx.moveTo(Math.cos(a)*e.r*.45,Math.sin(a)*e.r*.45),ctx.lineTo(Math.cos(a)*(e.r+8),Math.sin(a)*(e.r+8)),ctx.stroke()}',
  '}ctx.restore()}}function premiumSpaceOverlay(){if(!pixel){var t=performance.now()*.001;ctx.save(),ctx.globalCompositeOperation="screen",',
  'ctx.strokeStyle="rgba(94,170,255,.075)",ctx.lineWidth=1;for(var i=0;i<3;i++)ctx.beginPath(),ctx.ellipse(W*.5,H*.48,',
  '120+i*48,210+i*60,Math.sin(t*.08+i)*.08,0,Math.PI*2),ctx.stroke();var haze=ctx.createRadialGradient(W*.5,H*.78,',
  '4,W*.5,H*.78,260);haze.addColorStop(0,"rgba(30,105,180,.08)"),haze.addColorStop(1,"rgba(30,105,180,0)"),ctx.fillStyle=haze,',
  'ctx.fillRect(0,0,W,H),ctx.restore()}}function draw(){var startPanel=document.getElementById("startPanel");startPanel&&(startPanel.style.display=state==="ready"?"grid":"none");',
  'var m=pixel;ctx=m?pctx:mctx,m?(ctx.setTransform(.5,0,0,.5,0,0),ctx.imageSmoothingEnabled=!1):ctx.setTransform(dpr,',
  '0,0,dpr,0,0),ctx.save(),shake>0&&!reduceMotion&&ctx.translate((Math.random()-.5)*shake,(Math.random()-.5)*shake);',
  'var b;ctx.drawImage(bgC,-16,-16,W+32,H+32);var oy=Date.now()/90%H,py=Date.now()/160%(H+360)-180;ctx.drawImage(nebC,',
  '0,oy),ctx.drawImage(nebC,0,oy-H),ctx.drawImage(plC,W*.18-100,py-100),premiumSpaceOverlay();for(var i=0;i<stars.length;',
  'i++){var s=stars[i];ctx.fillStyle=s.s>1.5?"#e8eef7":i%7===0?"#ffd9a0":i%5===0?"#9fd0ff":"#7f97b8",ctx.globalAlpha=.55+.45*Math.sin(Date.now()/300+i),',
  '!m&&state==="playing"&&s.v>75?ctx.fillRect(s.x,s.y,s.s,Math.min(20,s.v*.105)):ctx.fillRect(s.x,s.y,s.s,s.s*2.4),',
  'ctx.globalAlpha=1}for(i=0;i<powerups.length;i++){var p=powerups[i],col={spread:"#ff7d7d",speed:"#ffb35e",shield:"#7dffb0",',
  'bomb:"#c77dff",life:"#8fd0ff",laser:"#ff5ec8",homing:"#ffd75e",tri:"#5ee0ff"}[p.kind];ctx.globalCompositeOperation="lighter",',
  'drawGlow(col,p.x,p.y,28,.45+.25*Math.sin(p.t*8)),ctx.globalCompositeOperation="source-over",ctx.globalAlpha=1,',
  'ctx.beginPath(),ctx.arc(p.x,p.y,p.r,0,7),ctx.fillStyle="#16233a",ctx.fill(),ctx.strokeStyle=col,ctx.lineWidth=2.4,',
  'ctx.stroke(),ctx.fillStyle=col,ctx.font="bold "+Math.round(13*FS)+"px "+FF,ctx.textAlign="center",ctx.textBaseline="middle",',
  'ctx.fillText({spread:"S",speed:"E",shield:"O",bomb:"B",life:"+",laser:"L",homing:"H",tri:"T"}[p.kind],p.x,p.y+1)}',
  'for(ctx.globalCompositeOperation="lighter",i=0;i<enemies.length;i++){var ge=enemies[i];drawGlow(ge.kind==="boss"?"rgba(255,90,90,0.7)":ge.kind==="interceptor"?"rgba(199,125,255,0.7)":"rgba(255,110,80,0.6)",',
  'ge.x,ge.y,ge.r*2.2,.35+.1*Math.sin(ge.t*6))}for(ctx.globalAlpha=1,ctx.globalCompositeOperation="source-over",i=0;',
  'i<enemies.length;i++)drawEnemy(enemies[i]),premiumEnemyFinish(enemies[i]);if(player.laserT>0&&state==="playing"){',
  'ctx.globalCompositeOperation="lighter";var lw=8+Math.sin(Date.now()/40)*2;ctx.fillStyle="rgba(255,94,200,0.55)",',
  'ctx.fillRect(player.x-lw,0,lw*2,player.y-18),ctx.fillStyle="rgba(255,255,255,0.9)",ctx.fillRect(player.x-2,0,4,',
  'player.y-18),ctx.globalCompositeOperation="source-over"}for(ctx.fillStyle="#ffe28a",ctx.globalCompositeOperation="lighter",',
  'i=0;i<bullets.length;i++){b=bullets[i];var bc=b.hom?"rgba(255,215,94,.95)":b.dmg>1?"rgba(255,145,86,.95)":"rgba(255,235,164,.95)";',
  'ctx.strokeStyle=bc,ctx.lineCap="round",ctx.lineWidth=b.dmg>1?4:2.5,ctx.globalAlpha=.72,ctx.beginPath(),ctx.moveTo(b.x-b.vx*.075,',
  'b.y-b.vy*.075),ctx.lineTo(b.x,b.y+7),ctx.stroke(),ctx.globalAlpha=1,ctx.fillStyle="#fff7d7",ctx.fillRect(b.x-1.3,',
  'b.y-4,2.6,8),drawGlow(b.hom?"rgba(255,190,70,.9)":b.dmg>1?"rgba(255,115,70,.9)":"rgba(255,210,100,.9)",b.x,b.y,',
  'b.dmg>1?19:13,.58)}for(ctx.lineCap="butt",i=0;i<ebullets.length;i++)b=ebullets[i],ctx.globalAlpha=.18,ctx.beginPath(),',
  'ctx.arc(b.x,b.y,b.r+6,0,7),ctx.fillStyle="#ff315f",ctx.fill(),drawGlow("rgba(255,55,105,0.95)",b.x,b.y,19,.7),',
  'ctx.globalAlpha=.65,ctx.strokeStyle="rgba(255,160,180,.8)",ctx.lineWidth=1.2,ctx.beginPath(),ctx.arc(b.x,b.y,b.r+2,',
  '0,7),ctx.stroke(),ctx.globalAlpha=.35,ctx.strokeStyle="#ff5e7d",ctx.lineWidth=b.r*1.6,ctx.beginPath(),ctx.moveTo(b.x,',
  'b.y),ctx.lineTo(b.x-b.vx*.05,b.y-b.vy*.05),ctx.stroke(),ctx.globalAlpha=1,ctx.beginPath(),ctx.arc(b.x,b.y,b.r,',
  '0,7),ctx.fillStyle="#ff5e7d",ctx.fill(),ctx.beginPath(),ctx.arc(b.x,b.y,1.8,0,7),ctx.fillStyle="#fff",ctx.fill();',
  'if(state==="playing"){for(ctx.globalCompositeOperation="lighter",i=0;i<trail.length;i++){var tq=trail[i];ctx.globalAlpha=tq.t/.22*(player.boostT>0||player.odT>0?.5:.2),',
  'drawSprite(SPR[ship.spr],tq.x,tq.y+(1-tq.t/.22)*6,2,!0)}drawGlow("rgba(143,208,255,0.8)",player.x,player.y,34,',
  '.3),drawGlow("rgba(255,160,70,0.9)",player.x,player.y+20,18,.5),ctx.globalAlpha=1}for(ctx.globalCompositeOperation="source-over",',
  'drawPlayer(),premiumShipFinish(),i=0;i<rings.length;i++){var rg=rings[i];ctx.globalCompositeOperation="lighter",',
  'drawGlow(rg.c,rg.x,rg.y,rg.R*.5*(2-rg.t/rg.m),rg.t/rg.m*.8),drawGlow("#ffffff",rg.x,rg.y,rg.R*.2,Math.pow(rg.t/rg.m,',
  '2)),ctx.globalCompositeOperation="source-over",ctx.globalAlpha=rg.t/rg.m*.8;var rp=1-rg.t/rg.m,rr=rg.R*rp+4;ctx.strokeStyle=rg.c,',
  'ctx.lineWidth=3.5*(1-rp*.45),ctx.beginPath(),ctx.arc(rg.x,rg.y,rr,0,7),ctx.stroke(),ctx.globalAlpha=rg.t/rg.m*.42,',
  'ctx.lineWidth=1.2,ctx.beginPath(),ctx.arc(rg.x,rg.y,rr+8+rp*12,0,7),ctx.stroke(),ctx.globalAlpha=rg.t/rg.m*.24,',
  'ctx.beginPath(),ctx.arc(rg.x,rg.y,rr*.72,0,7),ctx.stroke()}for(i=0;i<parts.length;i++){var pt=parts[i],pa=Math.max(0,',
  'pt.life/pt.max);if(ctx.globalAlpha=pa,ctx.fillStyle=pt.color,m){var q=Math.max(2,Math.round(pt.r/2)*2);ctx.fillRect(Math.round(pt.x/2)*2,',
  'Math.round(pt.y/2)*2,q,q)}else pt.r>3&&(ctx.strokeStyle=pt.color,ctx.lineWidth=Math.max(1,pt.r*.55),ctx.beginPath(),',
  'ctx.moveTo(pt.x,pt.y),ctx.lineTo(pt.x-pt.vx*.035,pt.y-pt.vy*.035),ctx.stroke()),ctx.beginPath(),ctx.arc(pt.x,pt.y,',
  'pt.r*(.55+.45*pa),0,7),ctx.fill(),pt.r>2.4&&pa>.35&&(ctx.fillStyle="rgba(255,245,215,.75)",ctx.beginPath(),ctx.arc(pt.x,',
  'pt.y,pt.r*.28,0,7),ctx.fill())}for(ctx.globalAlpha=1,ctx.font="bold "+Math.round(13*FS)+"px "+FF,ctx.textAlign="center",',
  'ctx.textBaseline="middle",ctx.fillStyle="#ffe28a",i=0;i<popups.length;i++){var pp=popups[i];ctx.globalAlpha=Math.min(1,',
  'pp.t*2),ctx.fillText(pp.txt,pp.x,pp.y)}ctx.globalAlpha=1,ctx.textBaseline="top",ctx.fillStyle="rgba(5,10,20,0.5)",',
  'ctx.fillRect(0,0,W,46),ctx.fillStyle="#2b4066",ctx.fillRect(0,46,W,1),ctx.shadowColor="rgba(0,0,0,0.85)",ctx.shadowOffsetX=ctx.shadowOffsetY=m?2:1,',
  'ctx.fillStyle="#e8eef7",ctx.font="bold "+Math.round(16*FS)+"px "+FF,ctx.textAlign="left",ctx.textBaseline="top",',
  'ctx.fillText("SCORE "+score,12,10),ctx.textAlign="right",ctx.fillText("ENDLESS  \\xB7  WAVE "+Math.max(1,wave),',
  'W-12,10),ctx.textAlign="left",ctx.font=""+Math.round(13*FS)+"px "+FF,ctx.fillStyle="#9db2cc";var hud="Bomb x"+bombs;',
  'for(combo>=5&&(hud+="   Combo x"+(1+Math.min(4,Math.floor(combo/10)))+" ("+combo+")"),player.spreadT>0&&(hud+="   Spread "+Math.ceil(player.spreadT)+"s"),',
  'player.boostT>0&&(hud+="   Boost "+Math.ceil(player.boostT)+"s"),player.shield&&(hud+="   Shield"),upgradeHistory.length&&(hud+="   Mods "+upgradeHistory.length),',
  'i=0;i<lives;i++)poly([[0,-6],[5,5],[0,3],[-5,5]].map(function(q2){return[q2[0]+19+i*16,q2[1]+39]}),"#8fd0ff");',
  'ctx.fillStyle="#9db2cc",ctx.fillText(hud,104,32);var by=H-18,fx=[];if(ctx.fillStyle="#2b4066",ctx.fillRect(12,',
  'by,110,8),ctx.fillRect(W-122,by,110,8),ctx.fillStyle=skillCD<=0?"#7dffb0":"#8fd0ff",ctx.fillRect(12,by,110*(1-Math.max(0,',
  'skillCD)/skillMax),8),ctx.fillStyle=charge>=100?"#ffd75e":"#c77dff",ctx.fillRect(W-122,by,110*charge/100,8),ctx.font=Math.round(11*FS)+"px "+FF,',
  'ctx.fillStyle="#9db2cc",ctx.fillText("Q "+ship.skill+(skillCD<=0?" ready":""),12,by-14),player.laserT>0&&fx.push("Laser "+Math.ceil(player.laserT)),',
  'player.homeT>0&&fx.push("Homing "+Math.ceil(player.homeT)),player.tri>0&&fx.push("Trio "+Math.ceil(player.tri)),',
  'player.odT>0&&fx.push("Overdrive"),ctx.textAlign="right",ctx.fillText("F transform"+(charge>=100?" ready":""),',
  'W-12,by-14),ctx.textAlign="center",ctx.fillText(fx.join("  "),W/2,by-30),ctx.textAlign="left",ctx.shadowColor="transparent",',
  'ctx.shadowOffsetX=ctx.shadowOffsetY=0,bossRef&&bossRef.entered&&(ctx.fillStyle="#2b4066",ctx.fillRect(60,54,W-120,',
  '10),ctx.fillStyle="#e05e5e",ctx.fillRect(60,54,(W-120)*Math.max(0,bossRef.hp/bossRef.maxHp),10),ctx.fillStyle="#e8eef7",',
  'ctx.font="bold "+Math.round(11*FS)+"px "+FF,ctx.textAlign="center",ctx.fillText(["DREADNOUGHT","MANTIS","CORE"][bossRef.form],',
  'W/2,66)),banner.t>0&&state==="playing"&&vs.t<=0&&(ctx.globalAlpha=Math.min(1,banner.t),ctx.fillStyle="#e8eef7",',
  'ctx.font="bold "+Math.round(28*FS)+"px "+FF,ctx.textAlign="center",ctx.textBaseline="middle",ctx.fillText(banner.text,',
  'W/2,H*.32),ctx.globalAlpha=1,ctx.textBaseline="top"),flashT>0&&!reduceMotion&&(ctx.fillStyle="rgba(255,80,80,0.22)",',
  'ctx.fillRect(0,0,W,H)),vs.t>0&&state==="playing"&&drawVs(),ctx.textAlign="center",state==="ready"?(ctx.fillStyle="rgba(6,10,18,0.55)",',
  'ctx.fillRect(0,0,W,H),ctx.fillStyle="#e8eef7",ctx.font="bold "+Math.round(34*FS)+"px "+FF,ctx.fillText("DRIFTLINE",',
  'W/2,H/2-70),["player","wraith","titan"].forEach(function(k,i2){ctx.globalAlpha=i2===shipIdx?1:.4,drawSprite(SPR[k],',
  'W/2+(i2-1)*90,H/2-135,i2===shipIdx?4:3,!1)}),ctx.globalAlpha=1,ctx.font=""+Math.round(16*FS)+"px "+FF,ctx.fillStyle="#c8d7ec",',
  'ctx.fillText("Click, tap or press Enter to launch",W/2,H/2-28),ctx.font=""+Math.round(13*FS)+"px "+FF,ctx.fillStyle="#9db2cc",',
  'ctx.fillText("WASD / arrows / mouse / touch - guns auto-fire",W/2,H/2+2),ctx.fillText("Pickups: S spread, E boost, O shield, B bomb, + life",',
  'W/2,H/2+26),ctx.fillText("B / Space drops a bomb. Capital ship every fifth wave",W/2,H/2+50),ctx.fillText("Ship "+(shipIdx+1)+"/3 "+ship.n+": "+ship.desc+", "+ship.skill,',
  'W/2,H/2+78),ctx.fillText("1/2/3 ship, Q skill, F transform trio",W/2,H/2+100),ctx.fillText("Pickups also: L laser, H homing, T trio",',
  'W/2,H/2+122)):state==="upgrade"?(ctx.fillStyle="rgba(4,9,20,0.35)",ctx.fillRect(0,0,W,H)):state==="paused"?(ctx.fillStyle="rgba(6,10,18,0.55)",',
  'ctx.fillRect(0,0,W,H),ctx.fillStyle="#e8eef7",ctx.font="bold "+Math.round(30*FS)+"px "+FF,ctx.fillText("PAUSED",',
  'W/2,H/2-16),ctx.font=""+Math.round(14*FS)+"px "+FF,ctx.fillStyle="#9db2cc",ctx.fillText("P or Pause button to resume",',
  'W/2,H/2+16)):state==="over"&&(ctx.fillStyle="rgba(6,10,18,0.55)",ctx.fillRect(0,0,W,H),ctx.fillStyle="#e8eef7",',
  'ctx.font="bold "+Math.round(32*FS)+"px "+FF,ctx.fillText("GAME OVER",W/2,H/2-46),ctx.font=""+Math.round(18*FS)+"px "+FF,',
  'ctx.fillText("Score "+score+" - wave "+wave+(score>0&&score>=best?" - new best!":""),W/2,H/2-8),ctx.font=""+Math.round(14*FS)+"px "+FF,',
  'ctx.fillStyle="#9db2cc",ctx.fillText("Kills "+runStats.kills+"  \\xB7  Bosses "+runStats.bosses+"  \\xB7  Modules "+upgradeHistory.length,',
  'W/2,H/2+24),ctx.fillText("Enter or Restart to fly again",W/2,H/2+50),ctx.fillText("Ship: "+ship.n+" (press 1/2/3 to switch)",',
  'W/2,H/2+74)),ctx.restore(),m){if(mctx.setTransform(1,0,0,1,0,0),mctx.imageSmoothingEnabled=!1,mctx.drawImage(pc,',
  '0,0,cv.width,cv.height),!scanC){scanC=document.createElement("canvas"),scanC.width=cv.width,scanC.height=cv.height;',
  'var sc=scanC.getContext("2d");sc.fillStyle="rgba(0,0,0,0.13)";for(var y=0;y<cv.height;y+=4*dpr)sc.fillRect(0,y,',
  'cv.width,dpr);var vg=sc.createRadialGradient(cv.width/2,cv.height/2,cv.height*.35,cv.width/2,cv.height/2,cv.height*.75);',
  'vg.addColorStop(0,"rgba(0,0,0,0)"),vg.addColorStop(1,"rgba(0,0,0,0.35)"),sc.fillStyle=vg,sc.fillRect(0,0,cv.width,',
  'cv.height)}mctx.drawImage(scanC,0,0)}var bx=bloomC.getContext("2d");bx.globalCompositeOperation="copy",bx.drawImage(m?pc:cv,',
  '0,0,bloomC.width,bloomC.height),mctx.setTransform(1,0,0,1,0,0),mctx.imageSmoothingEnabled=!0,mctx.globalCompositeOperation="lighter",',
  'mctx.globalAlpha=.2,mctx.drawImage(bloomC,0,0,cv.width,cv.height),mctx.globalAlpha=1,mctx.globalCompositeOperation="source-over"}',
  'function frame(now){var dt=Math.min(.05,(now-last)/1e3);last=now,update(dt),draw(),requestAnimationFrame(frame)}',
  'var master=null,noiseBuf=null,musicT=0,musicStep=0,musicTimer=null,lastHitSfx=0,lastBoomSfx=0;function ensureAudio(){',
  'if(soundOn){if(!audio)try{audio=new(window.AudioContext||window.webkitAudioContext);var comp=audio.createDynamicsCompressor();',
  'master=audio.createGain(),master.gain.value=.9,master.connect(comp),comp.connect(audio.destination),noiseBuf=audio.createBuffer(1,',
  'audio.sampleRate,audio.sampleRate);for(var d=noiseBuf.getChannelData(0),i=0;i<d.length;i++)d[i]=Math.random()*2-1}',
  'catch{audio=null}audio&&audio.state==="suspended"&&audio.resume(),audio&&!musicTimer&&(musicTimer=setInterval(music,',
  '100))}}function out(x){if(x===void 0||!audio.createStereoPanner)return master;var p=audio.createStereoPanner();',
  'return p.pan.value=Math.max(-.8,Math.min(.8,(x-W/2)/(W/2))),p.connect(master),p}function rnd(a,b){return a+Math.random()*(b-a)}',
  'function tone(freq,dur,type,vol,slide,dest,delay){if(!(!audio||!soundOn)){var t=audio.currentTime+(delay||0),osc=audio.createOscillator(),',
  'gain=audio.createGain();osc.type=type,osc.frequency.setValueAtTime(freq,t),slide&&osc.frequency.exponentialRampToValueAtTime(Math.max(30,',
  'freq+slide),t+dur),gain.gain.setValueAtTime(vol,t),gain.gain.exponentialRampToValueAtTime(.001,t+dur),osc.connect(gain),',
  'gain.connect(dest||master),osc.start(t),osc.stop(t+dur+.02)}}function noise(dur,vol,f0,f1,type,dest,delay){if(!(!audio||!soundOn)){',
  'var t=audio.currentTime+(delay||0),s=audio.createBufferSource(),f=audio.createBiquadFilter(),g=audio.createGain();',
  's.buffer=noiseBuf,s.loop=!0,f.type=type||"lowpass",f.frequency.setValueAtTime(f0,t),f.frequency.exponentialRampToValueAtTime(Math.max(40,',
  'f1),t+dur),g.gain.setValueAtTime(vol,t),g.gain.exponentialRampToValueAtTime(.001,t+dur),s.connect(f),f.connect(g),',
  'g.connect(dest||master),s.start(t,Math.random()*.5),s.stop(t+dur+.02)}}function sfx(kind,x){if(!(!soundOn||!audio)){',
  'var now=performance.now(),o=out(x),v=rnd(.9,1.1),f;if(kind==="shoot"){if(now-lastShotSfx<80)return;lastShotSfx=now,',
  'f=rnd(780,980),tone(f,.07,"square",.02,-f*.6,o),tone(f*.5,.05,"sawtooth",.012,-f*.2,o)}else if(kind==="hit"){if(now-lastHitSfx<45)return;',
  'lastHitSfx=now,noise(.04,.05,4e3,1500,"bandpass",o),tone(rnd(300,420),.04,"triangle",.03,-120,o)}else if(kind==="boom"){',
  'if(now-lastBoomSfx<50)return;lastBoomSfx=now,noise(rnd(.3,.42),.22,rnd(1600,2400),160,"lowpass",o),tone(rnd(110,',
  '150)*v,.3,"sine",.2,-80,o)}else if(kind==="bigboom")noise(1.1,.35,3e3,90,"lowpass",o),tone(70,.9,"sine",.35,-40,',
  'o),noise(.5,.15,900,200,"bandpass",o,.15),tone(45,1.2,"triangle",.2,-15,o,.05);else if(kind==="hurt")noise(.35,',
  '.3,2500,150,"lowpass",o),tone(200,.35,"sawtooth",.12,-150,o),tone(90,.5,"sine",.25,-50,o);else if(kind==="bomb")tone(180,',
  '.5,"sawtooth",.1,900,o),noise(.9,.4,5e3,100,"lowpass",o,.25),tone(60,1,"sine",.35,-30,o,.25);else if(kind==="power")[523,',
  '659,784,1047].forEach(function(q,i2){tone(q,.11,"square",.04,0,o,i2*.06)});else if(kind==="life")[392,523,659,',
  '784,1047].forEach(function(q,i2){tone(q,.14,"triangle",.08,0,o,i2*.07)});else if(kind==="shield")tone(420,.25,',
  '"sine",.1,500,o),noise(.25,.06,6e3,1200,"bandpass",o);else if(kind==="skill0")tone(200,.5,"sawtooth",.07,1400,',
  'o),[440,554,659,880].forEach(function(q,i2){tone(q,.12,"square",.04,0,o,.05*i2)}),noise(.4,.08,800,6e3,"bandpass",',
  'o);else if(kind==="skill1")noise(.45,.14,500,7e3,"bandpass",o),tone(900,.4,"sine",.1,-700,o),tone(1200,.2,"triangle",',
  '.06,800,o,.05);else if(kind==="skill2")tone(80,.25,"sawtooth",.1,300,o),noise(.8,.4,5e3,120,"lowpass",o,.22),tone(55,',
  '.9,"sine",.4,-25,o,.22),tone(1500,.4,"square",.03,-1200,o,.22);else if(kind==="vs")tone(90,.6,"sawtooth",.14,-40,',
  'o),noise(.5,.25,3500,200,"lowpass",o),tone(180,.2,"square",.06,-100,o,.05),[220,277,330].forEach(function(q){tone(q,',
  '.5,"sawtooth",.04,0,o,.15)});else if(kind==="wave")noise(.7,.09,300,3e3,"bandpass",o),tone(220,.5,"triangle",.05,',
  '220,o);else if(kind==="alarm")for(var i=0;i<4;i++)tone(420,.2,"sawtooth",.07,-120,o,i*.28),tone(330,.2,"sawtooth",',
  '.05,-90,o,i*.28+.14);else kind==="over"&&([330,262,196,131].forEach(function(q,i2){tone(q,.4,"sawtooth",.1,-q*.3,',
  'o,i2*.28)}),noise(1,.2,1500,60,"lowpass",o,.2))}}function music(){if(!(!audio||!soundOn)){var step=bossRef?.16:.21;',
  'for(musicT<audio.currentTime&&(musicT=audio.currentTime+.05);musicT<audio.currentTime+.4;){var dl=musicT-audio.currentTime,',
  'i=musicStep%8,bar=Math.floor(musicStep/8)%4;if(state==="playing"){var root=[55,43.65,49,41.2][bar];tone(root*(i%4===2?2:1),',
  'step*.9,"triangle",.09,0,master,dl),i%2===0&&noise(.03,.025,7e3,5e3,"highpass",master,dl),(i===0||i===4)&&tone(120,',
  '.1,"sine",.14,-80,master,dl),tone(root*8*[1,1.2,1.5,1.2,1,1.5,1.78,1.5][i],step*.8,"square",.012,0,master,dl)}',
  'musicT+=step,musicStep++}}}function launch(){state!=="upgrade"&&(ensureAudio(),state==="ready"?(state="playing",',
  'waveT=.4):state==="over"?(newGame(),state="playing",waveT=.4):state==="paused"&&(state="playing"))}function togglePause(){',
  'state!=="upgrade"&&(state==="playing"?state="paused":state==="paused"&&(state="playing"))}addEventListener("keydown",',
  'function(e){var tg=e.target&&e.target.tagName;if(tg==="INPUT"){e.key==="Enter"&&submitScore(!1);return}if(!(tg==="BUTTON"&&(e.key==="Enter"||e.key===" "))){',
  'var k=e.key.toLowerCase();if(keys[k]=!0,["arrowleft","arrowright","arrowup","arrowdown"," "].indexOf(k)>=0&&e.preventDefault(),',
  'ensureAudio(),state==="upgrade"&&k>="1"&&k<="3"){chooseUpgrade(+k-1);return}k==="enter"&&launch(),(k==="b"||k===" ")&&dropBomb(),',
  'k==="q"&&useSkill(),k==="f"&&transform(),(k==="1"||k==="2"||k==="3")&&setShip(+k-1),(k==="p"||k==="escape")&&togglePause()}',
  '}),addEventListener("keyup",function(e){keys[e.key.toLowerCase()]=!1}),addEventListener("blur",function(){keys={',
  '},state==="playing"&&togglePause()}),document.addEventListener("visibilitychange",function(){document.hidden&&state==="playing"&&togglePause()}',
  ');function pointerPos(e){var r=cv.getBoundingClientRect();return{x:(e.clientX-r.left)*W/r.width,y:(e.clientY-r.top)*H/r.height-46}',
  '}cv.addEventListener("mousemove",function(e){pointer=pointerPos(e)}),cv.addEventListener("mousedown",function(e){',
  'pointer=pointerPos(e),launch()}),cv.addEventListener("touchstart",function(e){e.preventDefault(),pointer=pointerPos(e.touches[0]),',
  'launch()},{passive:!1}),cv.addEventListener("touchmove",function(e){e.preventDefault(),pointer=pointerPos(e.touches[0])}',
  ',{passive:!1}),cv.addEventListener("touchend",function(e){e.preventDefault()},{passive:!1}),document.getElementById("startGame").onclick=function(){',
  'launch()},document.querySelectorAll(".ship-select button").forEach(function(btn){btn.classList.toggle("active",',
  'Number(btn.getAttribute("data-ship"))===shipIdx),btn.addEventListener("click",function(){setShip(Number(btn.getAttribute("data-ship"))),',
  'document.querySelectorAll(".ship-select button").forEach(function(b){b.classList.toggle("active",b===btn)})})}',
  '),document.getElementById("restart").onclick=function(){newGame(),state="playing",waveT=.4,ensureAudio()},document.getElementById("pause").onclick=function(){',
  'togglePause()},document.getElementById("bomb").onclick=function(){dropBomb()},document.getElementById("ship").onclick=function(){',
  'setShip(shipIdx+1)},document.getElementById("skill").onclick=function(){useSkill()},document.getElementById("form").onclick=function(){',
  'transform()},document.getElementById("style").onclick=function(){pixel=!pixel;try{localStorage.setItem("driftline-style",',
  'pixel?"pixel":"vector")}catch{}applyStyle()},document.getElementById("sound").onclick=function(){soundOn=!soundOn,',
  'this.textContent="Sound: "+(soundOn?"on":"off"),ensureAudio()};function refreshTop(){fetch(\'/api/leaderboard\').then(function(r){',
  'return r.json()}).then(function(data){var list=document.getElementById("top");if(list.textContent="",(data.scores||[]).slice(0,',
  '5).forEach(function(row){var li2=document.createElement("li"),sc=document.createElement("b");sc.textContent=row.score,',
  'li2.appendChild(sc),li2.appendChild(document.createTextNode(row.name)),list.appendChild(li2)}),!data.scores||!data.scores.length){',
  'var li=document.createElement("li");li.textContent="No scores yet. Yours could be first.",list.appendChild(li)}',
  '}).catch(function(){})}function submitScore(auto){if(submitted){auto||(msgEl.textContent="Score already saved.");',
  'return}if(score<=0){auto||(msgEl.textContent="Score some points first.");return}submitted=!0;var name=nameEl.value.trim()||"pilot";',
  'try{localStorage.setItem("driftline-name",name)}catch{}fetch(\'/api/score\',{method:"POST",headers:{"Content-Type":"application/json"}',
  ',body:JSON.stringify({name,score})}).then(function(r){msgEl.textContent=r.ok?"Score saved to leaderboard.":"Submit failed.",',
  'r.ok||(submitted=!1),refreshTop()}).catch(function(){submitted=!1,msgEl.textContent="Submit failed."})}document.getElementById("submit").onclick=function(){',
  'submitScore(!1)};function pollStatus(){document.hidden||fetch(\'/api/status\').then(function(r){return r.json()}',
  ').then(function(s){document.getElementById("online").textContent=s.players_online+(s.players_online===1?" pilot":" pilots")+" online: "+s.humans+" human, "+s.ambient_bots+" ambient bots, rooms "+s.rooms.map(function(r){return r.name+" "+r.players+"/"+r.capacity}).join(", ")+"."}',
  ').catch(function(){})}newGame(),requestAnimationFrame(frame),pollStatus(),setInterval(pollStatus,5e3),refreshTop(),',
  'fetch(\'/api/assets\').then(function(r){if(!r.ok)throw new Error("assets");return r.json()}).then(function(a){document.getElementById("assets").textContent="Asset pack "+a.asset_pack+": "+a.present+"/"+a.total+" verified."}',
  ').catch(function(){document.getElementById("assets").textContent="Asset pack verification unavailable."});try{',
  'var wsRetry=1e3;function connectPresence(){var ws=new WebSocket((location.protocol==="https:"?"wss://":"ws://")+location.host+"/api/presence");ws.onopen=function(){wsRetry=1e3;',
  'try{ws.send(JSON.stringify({type:"join",name:"browser"}))}catch{}};ws.onerror=function(){try{ws.close()}catch{}};ws.onclose=function(){',
  'setTimeout(connectPresence,wsRetry);wsRetry=Math.min(wsRetry*2,3e4)}}connectPresence()}catch{}</script></body></html>',
].join('\n');

function splitPage(page) {
  const styles = [];
  let rest = page;
  for (;;) {
    const i = rest.indexOf('<style>');
    if (i < 0) break;
    const j = rest.indexOf('</style>', i);
    if (j < 0) break;
    styles.push(rest.slice(i + 7, j));
    rest = rest.slice(0, i) + rest.slice(j + 8);
  }
  const css = styles.join('\n');
  let js = '';
  const i = rest.indexOf('<script>');
  if (i >= 0) {
    const j = rest.indexOf('</script>', i);
    if (j >= 0) {
      js = rest.slice(i + 8, j);
      rest = rest.slice(0, i) + '@@GAME_JS@@' + rest.slice(j + 9);
    }
  }
  const ver = crypto.createHash('sha256').update(css + js, 'utf8')
    .digest('hex').slice(0, 8);
  // PAGE carries one merged <style> block where the historical
  // page had two; the separator newline between those blocks
  // survives in the live shell as a second blank line before
  // the stylesheet link, so restore it here or the retired
  // homepage is one byte short of the live one.
  rest = rest.replace('</head>',
    '\n<link rel="stylesheet" href="/assets/arena.css?v=' + ver +
    '"></head>');
  rest = rest.replace('@@GAME_JS@@',
    '<script src="/assets/arena.js?v=' + ver + '"></script>');
  return [rest, css, js];
}

const [PAGE_SHELL, ARENA_CSS, ARENA_JS] = splitPage(PAGE);
const GAME_CSS = 'body{font-family:system-ui,sans-serif;background:#0b1020;color:#e8ecf8;margin:2rem}h1{letter-spacing:.05em}a{color:#8fd0ff}li{margin:.2rem 0}';
const GAME_JS = "fetch('/api/status').then(r=>r.json()).then(d=>{document.getElementById('s').textContent='Online '+d.players_online+' ('+d.humans+' human, '+d.ambient_bots+' ambient bots) - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ')});fetch('/api/leaderboard').then(r=>r.json()).then(d=>{document.getElementById('board').textContent=d.scores.slice(0,10).map(s=>s.name+' '+s.score).join(' - ')});";
const ARENA_JSON = '{"rooms":[{"name":"arena-1","capacity":16},' +
  '{"name":"arena-2","capacity":8},{"name":"arena-3","capacity":8}]}';

const ABOUT = [
  '<!doctype html><html lang="en"><head><meta charset="utf-8">',
  '<meta name="viewport" content="width=device-width,initial-scale=1">',
  '<title>About Driftline</title><link rel="icon" href="/favicon.ico"><style>body{font-family:system-ui,sans-serif;background:#0e1420;color:#e8eef7;max-width:760px;margin:0 auto;padding:20px;line-height:1.5}a{color:#8fd0ff}</style></head><body><h1>About Driftline</h1>',
  '<p>Driftline is a small realtime browser game: an endless arena',
  'vertical shooter. Choose Falcon, Wraith or Titan, each with its own skill, and fly through waves of enemy drones,',
  'interceptors and gunships, grab spread-shot, engine-boost, shield, bomb, extra-life, laser, homing and trio-ship',
  'power-ups, and take on the capital ship every fifth wave, which changes form as it takes damage. The game',
  'runs in your browser with an endless progression loop: after each cleared wave,',
  'pilots select one combat upgrade; elite enemies begin appearing in later waves,',
  'and the capital ship keeps returning. Scores go to the local leaderboard and the',
  'lobby shows who is around on this small private server. Ambient',
  'bot pilots may keep the arena warm when it is quiet;',
  'human pilots always get priority and bots yield as humans join.',
  'Game clients can also send UDP game datagrams on the same port',
  '(join, ping and heartbeat get real replies); the',
  'browser client uses the presence socket instead.</p>',
  '<p>Scores go to the local leaderboard. The lobby count shows how',
  'many pilots are around: human pilots are counted from browsers',
  'in the lobby (game, status and score activity, told apart by a',
  'session cookie), joined presence sockets and UDP game clients',
  'that join or heartbeat on the game port; ambient bot pilots are',
  'counted on top, and the status API reports the human and',
  'ambient bot counts separately. The count comes from polling',
  'the status API. Joining the presence socket is silent --',
  'there is no welcome or state message. Server status:',
  '<a href="/api/status">/api/status</a>.</p>',
  '<p>The browser client is embedded in the server script. The',
  'native engine content pack is downloaded on first start and',
  'verified at startup; rooms run from the native engine.',
  'Pack status: <a href="/api/assets">/api/assets</a>.</p>',
  '<p>Game design adapted from pimenta by izag8216, used under the',
  'MIT License; sprites are drawn in code. The packs carry',
  'native engine content, not browser artwork.</p>',
  '<p>Watch the arena live from <a href="/spectate">Spectate</a>: rooms, pilots online and the current top scores, refreshed every few seconds. The server also hosts a small <a href="/media">media library</a> for the owner -- direct fetch, no transcoding, playback by signed link.</p>',
  '<p>Server state is kept in .local/state/: driftline-store.json (server store, with a driftline-store.json.bak backup), driftline.json (leaderboard, with a driftline.json.bak backup), driftline-cache.db (engine cache), driftline-assets.json (resource list) and session.dat (session export); an older engine cache may remain as driftline-cache-legacy.db.',
  'Administrator settings are kept in driftline-settings.dat in the',
  'server directory, with a driftline-settings.dat.bak backup. Damaged copies may be kept aside as .bad-<time> files.</p>',
  '<p><a href="/">Play</a> - <a href="/leaderboard">Leaderboard</a> - <a href="/spectate">Spectate</a> - <a href="/media">Media</a> - <a href="/gallery">Gallery</a></p></body></html>',
].join('\n');

function leaderboardPage() {
  const rows = scores.slice(0, 20);
  const items = rows.length
    ? rows.map((s) => '<li>' + escapeHtml(s.name) + ' \u2014 ' +
        s.score + '</li>').join('')
    : '<li>No scores yet.</li>';
  return '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<title>Driftline leaderboard</title><style>body{font-family:system-ui,sans-serif;background:#0e1420;color:#e8eef7;max-width:760px;margin:0 auto;padding:20px;line-height:1.5}a{color:#8fd0ff}</style>' +
    '</head><body><h1>Leaderboard</h1><ol>' + items + '</ol>' +
    '<p><a href="/">Play</a> - <a href="/spectate">Spectate</a> - <a href="/media">Media</a> - <a href="/about">About</a></p></body></html>';
}

const SPECTATE_PAGE = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>Driftline spectate</title>' +
  '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
  '<h1>Driftline spectate</h1><p id=s>Loading...</p>' +
  '<ol id=board></ol><p><a href="/">Play</a> - ' +
  '<a href="/leaderboard">Leaderboard</a> - ' +
  '<a href="/media">Media</a> - <a href="/gallery">Gallery</a> - ' +
  '<a href="/about">About</a></p><script>' +
  "var busy=false,delay=3000;function poll(){if(busy||document.hidden){setTimeout(poll,delay);return}busy=true;var ctl=window.AbortController?new AbortController():null;var timer=ctl?setTimeout(()=>ctl.abort(),10000):0;fetch('/api/spectate',ctl?{signal:ctl.signal}:undefined).then(r=>{if(!r.ok)throw 0;return r.json()}).then(d=>{delay=3000;document.getElementById('" +
  "s').textContent='Online '+d.players_online+' ('+d.humans+' human, '+d.ambient_bots+' ambient bots) - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ');document.getElementById('board').textContent=d.top.scores.map(s=>s.name+' '+s.score).join(' - ')}).catch(()" +
  "=>{delay=Math.min(delay*2,30000);document.getElementById('s').textContent='Reconnecting...'}).then(()=>{clearTimeout(timer);busy=false;setTimeout(poll,delay)})}poll()" +
  '</script></body></html>';
const MEDIA_PAGE = '<!doctype html><html lang="en"><head>' +
  '<meta charset="utf-8"><title>Media library</title>' +
  '<link rel="stylesheet" href="/assets/game.css"></head><body>' +
  '<h1>Media library</h1>' +
  '<p>A small private media library for the server owner. ' +
  'Direct fetch, no transcoding, no cache library; playback ' +
  'links are signed and shared by the owner.</p>' +
  '<p><a href="/">Play</a> - <a href="/spectate">Spectate</a> - ' +
  '<a href="/gallery">Gallery</a> - ' +
  '<a href="/leaderboard">Leaderboard</a> - ' +
  '<a href="/about">About</a></p></body></html>';
function spectateObj() {
  const body = statusObj();
  body.top = { scores: scores.slice(0, 10) };
  body.at = body.uptime_s;
  return body;
}

// Gallery: the same catalogue (titles, kinds, sizes, seeds) in
// every form of the game. Pictures are drawn by this server and
// counted at their real encoded size; the disk copies under
// assets/gallery/ are the same bytes this server serves. The
// drawing matches the Python form pixel for pixel.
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
const galleryCache = {};
const GAL_PAL = [[[10,18,38],[24,64,110],[117,228,255]],
  [[16,10,40],[70,40,120],[255,158,94]],
  [[6,26,30],[16,90,92],[140,255,210]],
  [[34,12,20],[110,36,52],[255,209,121]],
  [[12,16,48],[44,52,140],[190,200,255]],
  [[24,20,8],[96,74,24],[255,240,170]]];
function galleryPNG(item) {
  // Row-span drawing, same picture as the launcher form:
  // cold generation is an order of magnitude faster than the
  // old per-pixel loop and the encoded size is comparable.
  const [slug, , , w, h, seed] = item;
  if (galleryCache[slug]) return galleryCache[slug];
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
        Math.floor(w / 2) + (Math.floor(w / 14) - dy),
        [232, 238, 247]);
    }
  }
  const crcTable = galleryPNG.crc || (galleryPNG.crc = (() => {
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
    chunk('IDAT', zlib.deflateSync(raw, { level: 6, memLevel: 8 })),
    chunk('IEND', Buffer.alloc(0))]);
  galleryCache[slug] = png;
  return png;
}
function galleryPage(page) {
  const pages = Math.ceil(GALLERY_ITEMS.length / 6);
  page = Math.min(Math.max(page || 1, 1), pages);
  // Catalogue-constant total, cold or warm (measured sum).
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
      it[3] + 'x' + it[4] + ', ' + galleryPNG(it).length + ' bytes) - ' +
      '<a href="/gallery/download/' + it[0] + '.png">Download original</a>' +
      '</figcaption></figure>';
  }
  out += '<p>';
  for (let p = 1; p <= pages; p++) {
    out += '<a href="/gallery/' + p + '"' +
      (p === page ? ' aria-current="page"' : '') + '>' + p + '</a> ';
  }
  return out + '</p><p>Rendering may vary slightly between server builds.</p>' +
    '<p><a href="/">Play</a> - <a href="/spectate">Spectate</a> - ' +
    '<a href="/media">Media</a> - <a href="/gallery">Gallery</a> - ' +
    '<a href="/leaderboard">Leaderboard</a> - ' +
    '<a href="/about">About</a></p></body></html>';
}
function galleryFind(slug) {
  return GALLERY_ITEMS.find((it) => it[0] === slug) || null;
}

// Write the served asset bytes under assets/ on disk: arena/game
// scripts, room list, favicon and every gallery picture, exactly
// the bytes this server serves, so the disk listing and the site
// agree. Files that already match are left alone; a read-only
// disk just skips the copy. One file per turn of the event loop:
// drawing the gallery must never freeze the game or delay the
// listening line.
function materializeAssets() {
  const base = path.join(ASSET_DIR, 'assets');
  const files = [
    ['arena.css', Buffer.from(ARENA_CSS, 'utf8')],
    ['arena.js', Buffer.from(ARENA_JS, 'utf8')],
    ['arena.json', Buffer.from(ARENA_JSON, 'utf8')],
    ['game.css', Buffer.from(GAME_CSS, 'utf8')],
    ['game.js', Buffer.from(GAME_JS, 'utf8')],
    ['favicon.ico', FAVICON],
  ];
  for (const item of GALLERY_ITEMS) {
    files.push([path.join('gallery', item[0] + '.png'), null, item]);
  }
  let i = 0;
  const step = () => {
    if (i >= files.length) return;
    const [name, body, item] = files[i++];
    try {
      const data = body || galleryPNG(item);
      const target = path.join(base, name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      let same = false;
      try {
        // Size first: a pre-planted huge file is never read whole.
        same = fs.statSync(target).size === data.length &&
          fs.readFileSync(target).equals(data);
      } catch (e) {}
      if (!same) {
        const tmp = target + '.tmp-' + process.pid + '-' +
          crypto.randomBytes(4).toString('hex');
        try {
          fs.writeFileSync(tmp, data, { flag: 'wx' });
          fs.renameSync(tmp, target);
        } catch (e) {
          // dest is a directory etc.: never leak the tmp.
          try { fs.unlinkSync(tmp); } catch (err) {}
          throw e;
        }
      }
    } catch (e) { /* read-only disk: serving continues */ }
    setImmediate(step);
  };
  setImmediate(step);
}

const ROBOTS = 'User-agent: *\nDisallow: /api/\n';

// The Driftline mark, generated once in memory: a pale plane over
// a gold ring on the game's dark blue, as a 32x32 32bpp icon
// (ICONDIR, one ICONDIRENTRY, BITMAPINFOHEADER with doubled
// height and no AND mask, then bottom-up BGRA pixels).
const FAVICON = (() => {
  const w = 32, h = 32, body = w * h * 4;
  const buf = Buffer.alloc(22 + 40 + body);
  buf.writeUInt16LE(0, 0);          // reserved
  buf.writeUInt16LE(1, 2);          // icon type
  buf.writeUInt16LE(1, 4);          // one image
  buf[6] = w; buf[7] = h;           // 32x32
  buf[8] = 0; buf[9] = 0;           // palette, reserved
  buf.writeUInt16LE(1, 10);         // planes
  buf.writeUInt16LE(32, 12);        // bits per pixel
  buf.writeUInt32LE(40 + body, 14); // image bytes
  buf.writeUInt32LE(22, 18);        // image offset
  buf.writeUInt32LE(40, 22);        // bitmap header size
  buf.writeInt32LE(w, 26);          // width
  buf.writeInt32LE(h * 2, 30);      // height (image + mask)
  buf.writeUInt16LE(1, 34);
  buf.writeUInt16LE(32, 36);
  buf.writeUInt32LE(body, 42);      // image size
  const px = 22 + 40;
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const i = px + ((h - 1 - y) * w + x) * 4;
      const corner = (x < 4 || x > w - 5) && (y < 4 || y > h - 5);
      const dx = x - 15, dy = y - 15;
      const ring = dx * dx + dy * dy >= 90 && dx * dx + dy * dy <= 150;
      const plane = y >= 8 && y <= 23 &&
        x >= 15 - Math.floor((y - 8) / 2) &&
        x <= 16 + Math.floor((y - 8) / 2);
      const rgba = corner ? [0, 0, 0, 0]
        : plane ? [247, 238, 232, 255]
        : ring ? [94, 215, 255, 255]
        : [58, 35, 22, 255];
      buf[i] = rgba[0]; buf[i + 1] = rgba[1];
      buf[i + 2] = rgba[2]; buf[i + 3] = rgba[3];
    }
  }
  return buf;
})();

// -------------------------------------------------------------- HTTP core

const REASONS = {
  304: 'Not Modified',
  200: 'OK', 201: 'Created', 400: 'Bad Request', 404: 'Not Found',
  405: 'Method Not Allowed', 408: 'Request Timeout',
  413: 'Payload Too Large',
  414: 'URI Too Long', 426: 'Upgrade Required',
  429: 'Too Many Requests',
  500: 'Internal Server Error', 503: 'Service Unavailable',
};
function allowFor(p) {
  // Allow names only what the route implements: POST is the
  // score route alone.
  return p === '/api/score' ? 'POST, OPTIONS'
    : 'GET, HEAD, OPTIONS';
}

function keepAliveWanted(req) {
  const c = (req.headers.connection || '').toLowerCase();
  if (req.version === '1.0') return /(^|,)\s*keep-alive\s*(,|$)/.test(c);
  return !/(^|,)\s*close\s*(,|$)/.test(c);
}

// Write one response. Returns true when the socket stays open for the
// next request on the connection.
function send(socket, req, status, body, ctype, extra, forceClose) {
  if (!Buffer.isBuffer(body)) body = Buffer.from(String(body), 'utf8');
  const stay = !forceClose && !req.closeAfter && keepAliveWanted(req);
  const lines = [
    'HTTP/1.1 ' + status + ' ' + (REASONS[status] || 'Error'),
    'Server: ' + SERVER_TOKEN,
    'Date: ' + new Date().toUTCString(),
    'Content-Type: ' + ctype,
    'Content-Length: ' + body.length,
     'Cache-Control: ' + ((extra && extra['Cache-Control']) || 'no-cache'),
    'X-Content-Type-Options: nosniff',
  ];
  if (!stay) lines.push('Connection: close');
  if (extra) for (const k of Object.keys(extra)) { if (k !== 'Cache-Control') lines.push(k + ': ' + extra[k]); }
  lines.push('', '');
  socket.write(Buffer.from(lines.join('\r\n'), 'ascii'));
  if (req.method !== 'HEAD' && body.length) socket.write(body);
  if (!req.suppressLog) logAccess(req.remote, req.method, req.path, status);
  return stay;
}

// Bare internal-protocol answer: status line, Date, length 0.
// Internal requests are never access-logged.
function sendBare(socket, req, status) {
  try {
    socket.write('HTTP/1.1 ' + status + ' ' + (REASONS[status] || 'Error') +
      '\r\nDate: ' + new Date().toUTCString() +
      '\r\nContent-Length: 0\r\n\r\n');
  } catch (e) { /* socket already gone */ }
  return keepAliveWanted(req) && !req.closeAfter ? 'open' : 'close';
}

// Plain-text 400 for a malformed presence-worker request.
function sendPlain400(socket) {
  try {
    socket.write('HTTP/1.1 400 Bad Request\r\n' +
      'Content-Type: text/plain; charset=utf-8\r\n' +
      'Connection: close\r\n\r\n400 Bad Request');
  } catch (e) { /* socket already gone */ }
}

// Plain-text 400 for a non-upgrade /ws presence request.
function sendHandshakeError(socket, req) {
  const body = 'handshake error: bad "Upgrade" header';
  try {
    socket.write('HTTP/1.1 400 Bad Request\r\n' +
      'Content-Type: text/plain; charset=utf-8\r\n' +
      'Content-Length: ' + Buffer.byteLength(body) + '\r\n\r\n' + body);
  } catch (e) { /* socket already gone */ }
  return keepAliveWanted(req) && !req.closeAfter ? 'open' : 'close';
}

function sendJson(socket, req, status, obj, extra, forceClose) {
  return send(socket, req, status, JSON.stringify(obj), 'application/json',
    extra, forceClose);
}

function sendHtml(socket, req, status, html, extra) {
  return send(socket, req, status, html, 'text/html; charset=utf-8', extra);
}

function notFound(socket, req) {
  if (req.path.startsWith('/api/')) {
    return sendJson(socket, req, 404, { error: 'not found', path: req.path });
  }
  return sendHtml(socket, req, 404,
    appErrorPage(404, 'Not found', 'page not found'));
}

// Every 405 is the same JSON document with the implemented Allow set,
// whatever the path: a wrong method is an API-shaped answer even on a
// page route.
function methodNotAllowed(socket, req) {
  return sendJson(socket, req, 405, { error: 'method not allowed' },
    { Allow: allowFor(req.path) });
}

// The HTML error page for a request that never parsed (or whose head
// was oversized): no trustworthy path, so no JSON API shape.
function appErrorPage(status, title, heading) {
  return '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<title>' + title + '</title><style>body{font-family:system-ui,sans-serif;background:#0e1420;color:#e8eef7;max-width:760px;margin:0 auto;padding:20px;line-height:1.5}a{color:#8fd0ff}</style>' +
    '</head><body><h1>' + status + ' — ' + heading + '</h1>' +
    '<p><a href="/">Back to Driftline</a></p></body></html>';
}

// Optional leaderboard sync: only when SYNC_HOST is set, each saved score is
// posted to that peer. Inbound synced scores are not forwarded again.
function syncScore(entry, inboundSynced) {
  if (!SYNC_HOST || inboundSynced) return;
  const m = /^([^:\/]+)(?::([0-9]+))?$/.exec(SYNC_HOST);
  if (!m) { log('leaderboard sync unreachable'); return; }
  const body = JSON.stringify(entry);
  const req = http.request({
    host: m[1], port: m[2] ? Number(m[2]) : 80, path: '/api/score',
    method: 'POST', timeout: 2000,
    headers: {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
      'X-Driftline-Sync': '1',
    },
  }, (res) => {
    res.resume();
    log('leaderboard sync connected to ' + m[1] + ':' +
      (m[2] ? Number(m[2]) : 80));
  });
  req.on('timeout', () => req.destroy());
  req.on('error', () => log('leaderboard sync unreachable'));
  req.end(body);
}

function handleScore(socket, req) {
  touchLobby(req);
  if (req.bodyTooLarge) {
    return sendJson(socket, req, 413, { error: 'payload too large' });
  }
  let data;
  try { data = JSON.parse(req.body.toString('utf8')); }
  catch (e) { return sendJson(socket, req, 400, { error: 'bad score payload' }); }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return sendJson(socket, req, 400, { error: 'bad score payload' });
  }
  // Explicit null name/score is a non-submission, not a
  // pilot/0 row (a missing field keeps the old default).
  if (data.name === null || data.score === null ||
      (data.name !== undefined && typeof data.name !== 'string')) {
    return sendJson(socket, req, 400, { error: 'bad score payload' });
  }
  const score = clampScore(data.score);
  if (score === null) {
    return sendJson(socket, req, 400, { error: 'bad score payload' });
  }
  const now = Date.now();
  if (!scoreHits.has(req.remote) && scoreHits.size >= SCORE_HITS_MAX) {
    // Incremental sweep: rotate a bounded slice, drop expired.
    // Sweeping only past 10000 with a full scan was O(n^2)
    // under a rotating-address flood and never bounded memory.
    let n = Math.min(256, scoreHits.size);
    while (n-- > 0) {
      const ip = scoreHits.keys().next().value;
      const times = scoreHits.get(ip);
      scoreHits.delete(ip);
      if (times.some((t) => now - t < 60000)) scoreHits.set(ip, times);
    }
    if (scoreHits.size >= SCORE_HITS_MAX) {
      return sendJson(socket, req, 429, { error: 'too many requests' },
        { 'Retry-After': '60' });
    }
  }
  const hits = (scoreHits.get(req.remote) || []).filter((t) => now - t < 60000);
  if (hits.length >= SCORE_RATE) {
    scoreHits.set(req.remote, hits);
    return sendJson(socket, req, 429, { error: 'too many requests' },
      { 'Retry-After': '60' });
  }
  hits.push(now);
  scoreHits.set(req.remote, hits);
  const entry = {
    name: sanitizeName(data.name),
    score: score,
    at: Math.floor(now / 1000),
  };
  scores.push(entry);
  sortScores();
  // Trimmed straight off a full board is not saved.
  const saved = scores.indexOf(entry) >= 0;
  const persisted = saveScores() && saved;
  logScoreLine('score submitted score=' + entry.score);
  syncScore(entry, req.headers['x-driftline-sync'] === '1');
  return sendJson(socket, req, 201,
    { saved: saved, persisted: persisted,
      name: entry.name, score: entry.score });
}

// Route one parsed request. Returns 'open', 'close', or 'upgraded'.
function route(socket, req, internal, rest) {
  const p = req.path;
  if (internal) {
    // Minimal internal protocol: the exact /ws upgrade serves the
    // presence socket; every plain HTTP request, whatever its path
    // or method, gets the bare 404 and the connection closes.
    if (req.method === 'GET' && p === '/api/presence' && req.rawPath === '/api/presence') {
      return handleUpgrade(socket, req, rest, true);
    }
    return sendBare(socket, req, 404);
  }
  if (req.method === 'OPTIONS') {
    return send(socket, req, 200, '', 'text/plain',
      { Allow: allowFor(p) }) ? 'open' : 'close';
  }
  if (['GET', 'HEAD', 'POST'].indexOf(req.method) < 0) {
    return methodNotAllowed(socket, req) ? 'open' : 'close';
  }
  const isGet = req.method === 'GET' || req.method === 'HEAD';

  if (p === '/api/presence') {
    if (req.rawPath !== '/api/presence' || req.authority) {
      // Only the exact /ws spelling upgrades; a normalised variant
      // (/ws/, //ws, an encoded spelling) is an unknown route and
      // is never access-logged.
      req.suppressLog = true;
      return notFound(socket, req) ? 'open' : 'close';
    }
    if (!isGet) return methodNotAllowed(socket, req) ? 'open' : 'close';
    // Only GET upgrades: HEAD /ws is the HTML app 404, headers only,
    // like a plain non-upgrade GET.
    if (req.method !== 'GET') {
      return notFound(socket, req) ? 'open' : 'close';
    }
    return handleUpgrade(socket, req, rest, false);
  }
  if (p === '/api/score') {
    if (req.method !== 'POST') {
      return methodNotAllowed(socket, req) ? 'open' : 'close';
    }
    return handleScore(socket, req) ? 'open' : 'close';
  }

  const jsonRoutes = {
    '/api/status': () => statusObj(),
    '/api/rooms': () => ({ rooms: statusObj().rooms }),
    '/api/leaderboard': () => ({ scores: scores.slice(0, 20) }),
    '/api/spectate': () => spectateObj(),
    '/api/assets': () => assetManifest(),
    '/health': () => Object.assign({ status: 'ok' }, statusObj()),
    '/healthz': () => Object.assign({ status: 'ok' }, statusObj()),
    '/ping': () => Object.assign({ status: 'ok' }, statusObj()),
  };
  if (Object.prototype.hasOwnProperty.call(jsonRoutes, p)) {
    if (!isGet) return methodNotAllowed(socket, req) ? 'open' : 'close';
    if ((p === '/health' || p === '/healthz' || p === '/ping') &&
        (req.rawPath !== p || req.authority)) {
      return notFound(socket, req) ? 'open' : 'close';
    }
    if (p === '/api/status') touchLobby(req);
    return sendJson(socket, req, 200, jsonRoutes[p]()) ? 'open' : 'close';
  }

  if (!isGet) {
    // POST anywhere but /api/score (handled above) is a 405, known
    // route or not.
    return methodNotAllowed(socket, req) ? 'open' : 'close';
  }
  if (p === '/') {
    const presented = cookieValue(req);
    const value = presented || crypto.randomBytes(16).toString('hex');
    touchLobby(req, presented, true);
    const extra = presented ? null : {
      'Set-Cookie': COOKIE_NAME + '=' + value +
        '; Path=/; HttpOnly; SameSite=Lax',
    };
    return sendHtml(socket, req, 200, PAGE_SHELL, extra) ? 'open' : 'close';
  }
  if (p === '/about') return sendHtml(socket, req, 200, ABOUT) ? 'open' : 'close';
  if (p === '/media') return sendHtml(socket, req, 200, MEDIA_PAGE) ? 'open' : 'close';
  if (p === '/spectate') return sendHtml(socket, req, 200, SPECTATE_PAGE) ? 'open' : 'close';
  if ((p === '/gallery' || /^\/gallery\/\d+$/.test(p)) &&
      req.rawPath === p && !req.authority) {
    // ?page= ignored, matching the engine; huge page numbers
    // saturate into the clamp instead of overflowing.
    const m = /^\/gallery\/(\d+)$/.exec(p);
    const digits = m ? m[1].replace(/^0+/, '') : '';
    const page = digits.length > 6 ? 999999 : (digits ? +digits : 1);
    return sendHtml(socket, req, 200, galleryPage(page)) ? 'open' : 'close';
  }
  if (p.startsWith('/gallery/img/') || p.startsWith('/gallery/download/')) {
    // Exact spelling checked before any drawing, canonical
    // <slug>.png form only -- matching the engine matrix.
    const m = /^\/gallery\/(?:img|download)\/([a-z0-9-]+)\.png$/.exec(p);
    const item = m && req.rawPath === p && !req.authority
      ? galleryFind(m[1]) : null;
    if (!item) return notFound(socket, req) ? 'open' : 'close';
    const extra = { 'Cache-Control': 'public, max-age=86400' };
    if (p.startsWith('/gallery/download/')) {
      extra['Content-Disposition'] =
        'attachment; filename="' + item[0] + '.png"';
    }
    return send(socket, req, 200, galleryPNG(item), 'image/png', extra)
      ? 'open' : 'close';
  }
  if (p === '/leaderboard') {
    return sendHtml(socket, req, 200, leaderboardPage()) ? 'open' : 'close';
  }
  if (p === '/assets/arena.css' || p === '/assets/arena.js' ||
      p === '/assets/game.css' || p === '/assets/game.js') {
    const body = { '/assets/arena.css': ARENA_CSS,
      '/assets/arena.js': ARENA_JS, '/assets/game.css': GAME_CSS,
      '/assets/game.js': GAME_JS }[p];
    const kind = p.endsWith('.css') ? 'text/css; charset=utf-8'
      : 'text/javascript; charset=utf-8';
    const extra = { 'Cache-Control': 'public, max-age=86400' };
    return send(socket, req, 200, body, kind, extra)
      ? 'open' : 'close';
  }
  if (p === '/assets/arena.json') {
    return send(socket, req, 200, ARENA_JSON, 'application/json')
      ? 'open' : 'close';
  }
  if (p === '/favicon.ico') {
    return send(socket, req, 200, FAVICON, 'image/x-icon') ? 'open' : 'close';
  }
  if (p === '/robots.txt') {
    return send(socket, req, 200, ROBOTS, 'text/plain')
      ? 'open' : 'close';
  }
  return notFound(socket, req) ? 'open' : 'close';
}

// ------------------------------------------------------------- WebSocket

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function wsFrame(opcode, payload) {
  if (!Buffer.isBuffer(payload)) payload = Buffer.from(String(payload), 'utf8');
  let header;
  if (payload.length < 126) {
    header = Buffer.from([0x80 | opcode, payload.length]);
  } else if (payload.length < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode; header[1] = 126;
    header.writeUInt16BE(payload.length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode; header[1] = 127;
    header.writeBigUInt64BE(BigInt(payload.length), 2);
  }
  return Buffer.concat([header, payload]);
}

function wsKeyValid(key) {
  // A Sec-WebSocket-Key is base64 for exactly 16 bytes, canonically
  // padded; anything else is a handshake error, not an upgrade.
  const decoded = Buffer.from(key, 'base64');
  return decoded.length === 16 && decoded.toString('base64') === key;
}

function handleUpgrade(socket, req, rest, internal) {
  const upgrade = (req.headers.upgrade || '').trim().toLowerCase();
  const connection = (req.headers.connection || '').toLowerCase();
  const connTokens = connection.split(',').map((t) => t.trim());
  const key = (req.headers['sec-websocket-key'] || '').trim();
  const version = (req.headers['sec-websocket-version'] || '').trim();
  if (internal) {
    if (upgrade !== 'websocket' || connTokens.indexOf('upgrade') < 0 ||
        !key || (version && version !== '13')) {
      return sendHandshakeError(socket, req);
    }
  } else if (upgrade !== 'websocket') {
    return notFound(socket, req) ? 'open' : 'close';
  } else if (connTokens.indexOf('upgrade') < 0 || !wsKeyValid(key) ||
      !version) {
    // A malformed public handshake is the application's own error,
    // with the Driftline header set and the HTML error page,
    // closing the connection.
    send(socket, req, 400, appErrorPage(400, 'Bad request', 'bad request'),
      'text/html; charset=utf-8', null, true);
    return 'close';
  } else if (version !== '13') {
    send(socket, req, 426,
      appErrorPage(426, 'Upgrade Required', 'upgrade required'),
      'text/html; charset=utf-8', { 'Sec-WebSocket-Version': '13' },
      true);
    return 'close';
  }
  // Capacity counts distinct pilots, not sockets: another tab
  // of a joined browser is admitted when full.
  const upgradeCookie = cookieValue(req);
  const upgradeKey = upgradeCookie ? 'cookie:' + upgradeCookie
    : internal ? null : 'ip:' + req.remote;
  const nowMs = Date.now();
  for (const [k, seen] of lobby) {
    if (nowMs - seen > LOBBY_TTL_MS) lobby.delete(k);
  }
  const knownKeys = new Set(lobby.keys());
  const sessionKeys = new Set();
  for (const other of sessions.values()) {
    if (other.key) { knownKeys.add(other.key); sessionKeys.add(other.key); }
  }
  // The already-known branch still checks capacity: a forged
  // lobby session must not open sockets past the distinct cap.
  if (upgradeKey !== null &&
      ((!knownKeys.has(upgradeKey) && knownKeys.size >= CAPACITY) ||
       (!sessionKeys.has(upgradeKey) && sessionKeys.size >= CAPACITY))) {
    if (internal) { sendBare(socket, req, 503); return 'close'; }
    return sendJson(socket, req, 503,
      { error: 'room full', capacity: CAPACITY }) ? 'open' : 'close';
  }
  const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
  const lines = ['HTTP/1.1 101 Switching Protocols'];
  if (!internal) {
    lines.push('Server: ' + SERVER_TOKEN);
    lines.push('Date: ' + new Date().toUTCString());
  }
  lines.push('Upgrade: websocket', 'Connection: Upgrade',
    'Sec-WebSocket-Accept: ' + accept, '', '');
  socket.write(lines.join('\r\n'));
  if (!internal) logAccess(req.remote, 'GET', '/api/presence', 101);
  socket.setTimeout(0);
  runPresenceSocket(socket, req, rest, internal);
  return 'upgraded';
}

function runPresenceSocket(socket, req, rest, internal) {
  let buf = rest && rest.length ? Buffer.from(rest) : Buffer.alloc(0);
  let sessionId = null;
  let closeSent = false;
  let finished = false;
  const frameTimes = [];
  let fragOpcode = null;
  let fragParts = [];
  let fragSize = 0;

  const idleTimer = { t: null };
  function armIdle() {
    clearTimeout(idleTimer.t);
    idleTimer.t = setTimeout(() => sendClose(1001, 'idle'), WS_IDLE_MS);
    if (idleTimer.t.unref) idleTimer.t.unref();
  }
  // Server ping well inside the idle deadline: the browser pongs
  // on its own, and that pong re-arms the idle timer, so a healthy
  // silent socket no longer idle-drops. The lobby entry is
  // refreshed only inside its TTL (never revived past it); the
  // joined socket itself keeps the pilot in the union.
  const pingTimer = setInterval(() => {
    if (sessionId === null || finished || closeSent) return;
    try {
      if (socket.writable) socket.write(wsFrame(9, Buffer.alloc(0)));
    } catch (e) { socket.destroy(); return; }
    touchLobby(req, null, false);
  }, WS_PING_MS);
  if (pingTimer.unref) pingTimer.unref();
  const joinTimer = setTimeout(() => {
    if (sessionId === null) sendClose(1008, 'join timeout');
  }, JOIN_TIMEOUT_MS);
  if (joinTimer.unref) joinTimer.unref();
  armIdle();

  function sendClose(code, reason) {
    if (closeSent || finished) return;
    closeSent = true;
    const payload = Buffer.alloc(2 + Buffer.byteLength(reason || ''));
    payload.writeUInt16BE(code, 0);
    payload.write(reason || '', 2);
    try {
      if (socket.writable) socket.end(wsFrame(8, payload));
      else socket.destroy();
    } catch (e) { socket.destroy(); }
    const t = setTimeout(() => socket.destroy(), 1000);
    if (t.unref) t.unref();
    cleanup();
  }
  function cleanup() {
    if (finished) return;
    finished = true;
    clearTimeout(joinTimer);
    clearTimeout(idleTimer.t);
    clearInterval(pingTimer);
    if (sessionId !== null) {
      sessions.delete(sessionId);
      sessionId = null;
    }
  }
  socket.on('close', cleanup);
  socket.on('error', cleanup);

  // Joining registers presence silently; every other text message is
  // accepted without a reply. The online count is polled from
  // /api/status, never pushed on this socket.
  function onMessage(text) {
    let msg;
    try { msg = JSON.parse(text); } catch (e) { return; }
    if (!msg || typeof msg !== 'object') return;
    if (msg.type !== 'join' || sessionId !== null) return;
    const cookie = cookieValue(req);
    const id = nextSessionId++;
    const key = cookie ? 'cookie:' + cookie
      : internal ? 'ws:' + id : 'ip:' + req.remote;
    // Refresh-only: an expired lobby entry is not revived by the
    // socket; the union counts it by key while it lives.
    touchLobby(req, null, false);
    const nowMs = Date.now();
    for (const [k, seen] of lobby) {
      if (nowMs - seen > LOBBY_TTL_MS) lobby.delete(k);
    }
    const known = new Set(lobby.keys());
    for (const other of sessions.values()) {
      if (other.key) known.add(other.key);
    }
    let sameKey = 0;
    let sameIp = 0;
    const sessionKeys = new Set();
    for (const other of sessions.values()) {
      if (other.key === key) sameKey++;
      if (other.ip === req.remote) sameIp++;
      if (other.key) sessionKeys.add(other.key);
    }
    if (sameKey >= 8 || sameIp >= 32 ||
        (!sessionKeys.has(key) && sessionKeys.size >= CAPACITY) ||
        (!known.has(key) && known.size >= CAPACITY)) {
      sendClose(1013, 'room full');
      return;
    }
    sessionId = id;
    const name = sanitizeName(msg.name);
    sessions.set(sessionId, { name: name, joinedAt: Date.now(), key: key,
      ip: req.remote });
    clearTimeout(joinTimer);
    // Lifetime rotation: the client reconnects with backoff.
    const rotateTimer = setTimeout(() => sendClose(1001, 'rotate'),
      1800000);
    if (rotateTimer.unref) rotateTimer.unref();
  }

  function pump() {
    for (;;) {
      if (finished || closeSent) return;
      if (buf.length < 2) return;
      const b0 = buf[0], b1 = buf[1];
      const fin = (b0 & 0x80) !== 0;
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let length = b1 & 0x7f;
      let offset = 2;
      if (length === 126) {
        if (buf.length < offset + 2) return;
        length = buf.readUInt16BE(offset); offset += 2;
      } else if (length === 127) {
        if (buf.length < offset + 8) return;
        const big = buf.readBigUInt64BE(offset); offset += 8;
        if (big > BigInt(MAX_FRAME)) { sendClose(1009, 'message too large'); return; }
        length = Number(big);
      }
      if (rsv) { sendClose(1002, 'protocol error'); return; }
      if (!masked) { sendClose(1002, 'unmasked frame'); return; }
      if (length > MAX_FRAME) { sendClose(1009, 'message too large'); return; }
      if (opcode >= 8 && (!fin || length > 125)) {
        sendClose(1002, 'protocol error'); return;
      }
      if (buf.length < offset + 4 + length) return;
      const mask = buf.subarray(offset, offset + 4);
      const payload = Buffer.from(buf.subarray(offset + 4, offset + 4 + length));
      for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      buf = buf.subarray(offset + 4 + length);

      const now = Date.now();
      frameTimes.push(now);
      while (frameTimes.length && now - frameTimes[0] > 10000) frameTimes.shift();
      if (frameTimes.length > 60) { sendClose(1008, 'frame rate'); return; }
      armIdle();

      if (opcode === 8) {
        const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1000;
        sendClose(code >= 1000 && code < 5000 ? code : 1000, '');
        return;
      }
      if (opcode === 9) {
        if (socket.writable) socket.write(wsFrame(10, payload));
        continue;
      }
      if (opcode === 10) continue;
      if (opcode === 0) {
        if (fragOpcode === null) { sendClose(1002, 'protocol error'); return; }
        fragParts.push(payload);
        fragSize += payload.length;
        if (fragSize > MAX_FRAME) { sendClose(1009, 'message too large'); return; }
        if (!fin) continue;
        const whole = Buffer.concat(fragParts);
        const wholeOpcode = fragOpcode;
        fragOpcode = null; fragParts = []; fragSize = 0;
        if (wholeOpcode === 1) onMessage(whole.toString('utf8'));
        continue;
      }
      if (opcode === 1 || opcode === 2) {
        if (!fin) {
          if (fragOpcode !== null) { sendClose(1002, 'protocol error'); return; }
          fragOpcode = opcode;
          fragParts = [payload];
          fragSize = payload.length;
          continue;
        }
        if (fragOpcode !== null) { sendClose(1002, 'protocol error'); return; }
        if (opcode === 1) onMessage(payload.toString('utf8'));
        // Binary telemetry frames are accepted and dropped silently.
        continue;
      }
      // Unknown data opcodes are dropped silently.
    }
  }

  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (buf.length > MAX_FRAME + 16384) { sendClose(1009, 'message too large'); return; }
    pump();
  });
  if (buf.length) pump();
}

// One status count line every five minutes.
setInterval(() => {
  const status = statusObj();
  log('status players_online=' + status.players_online +
    ' capacity=' + status.capacity + ' uptime_s=' + status.uptime_s +
    ' scores=' + scores.length);
}, 300000).unref();

// -------------------------------------------------------- request parsing

function validPort(port) {
  if (!/^[0-9]{1,5}$/.test(port)) return false;
  const n = Number(port);
  return n >= 1 && n <= 65535;
}

function validAuthority(authority) {
  if (!authority || /[\s@\\]/.test(authority)) return false;
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']');
    if (end < 0 || !net.isIPv6(authority.slice(1, end))) return false;
    const rest = authority.slice(end + 1);
    if (!rest) return true;
    const m = /^:([0-9]+)$/.exec(rest);
    return !!m && validPort(m[1]);
  }
  const m = /^[A-Za-z0-9._-]+(?::([0-9]+))?$/.exec(authority);
  return !!m && (m[1] === undefined || validPort(m[1]));
}

function validPercent(text) {
  return !/%(?![0-9A-Fa-f]{2})/.test(text);
}

// Turn a request target into a routed path, or null when malformed.
// Origin-form is the norm; absolute-form http://host/path routes on
// its path with the authority standing in for Host; authority-form
// (CONNECT host:port) and asterisk-form (*) are kept so the method
// gate can answer them. The un-normalised path spelling is kept as
// rawPath so routes that require an exact spelling can check it.
function parseTarget(target, method) {
  let rest = target;
  let authority = '';
  if (target === '*') return { path: '*', rawPath: '*', authority: '' };
  if (method === 'CONNECT' && !target.startsWith('/') &&
      target.indexOf('://') < 0) {
    if (!validAuthority(target)) return null;
    return { path: target, rawPath: target, authority: '' };
  }
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(target)) {
    const idx = target.indexOf('://');
    if (target.slice(0, idx).toLowerCase() !== 'http') return null;
    rest = target.slice(idx + 3);
    const cut = rest.search(/[/?]/);
    if (cut < 0) { authority = rest; rest = '/'; }
    else {
      authority = rest.slice(0, cut);
      rest = rest.slice(cut);
      if (rest.startsWith('?')) rest = '/' + rest;
    }
    if (!validAuthority(authority)) return null;
  }
  if (!rest.startsWith('/')) return null;
  if (rest.indexOf('#') >= 0) return null;
  // An invalid percent escape anywhere in path or query is a 400.
  if (!validPercent(rest)) return null;
  let rawPath = rest.split('?')[0];
  let decoded;
  try { decoded = decodeURIComponent(rawPath); }
  catch (e) { return null; }
  if (/[\u0000-\u001f\u007f\\]/.test(decoded)) return null;
  const parts = [];
  for (const seg of decoded.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') { parts.pop(); continue; }
    parts.push(seg);
  }
  let p = '/' + parts.join('/');
  if ((decoded.endsWith('/') || decoded.endsWith('/.') ||
       decoded.endsWith('/..')) && p !== '/') p += '/';
  return { path: p, rawPath: rawPath, authority: authority };
}

// Parse a complete head. Returns {req} or {error: status}.
function parseHead(head, remote) {
  const lines = head.toString('latin1').replace(/\r\n/g, '\n').split('\n');
  while (lines.length && lines[lines.length - 1] === '') lines.pop();
  // The method must be a token; a recognised method in the wrong case
  // (or an unknown one) is the router's 405, not a parser 400.
  const m = /^([!#$%&'*+\-.^_\x60|~0-9A-Za-z]+) ([^ ]+) HTTP\/(1\.[01])$/
    .exec(lines[0] || '');
  if (!m) return { error: 400 };
  const method = m[1], target = m[2], version = m[3];
  if (target.length > MAX_LINE) return { error: 414 };
  const parsed = parseTarget(target, method);
  if (!parsed) return { error: 400 };
  if (Buffer.byteLength(parsed.path, 'utf8') > 4096) {
    return { error: 414, path: parsed.path };
  }

  const headers = Object.create(null);
  for (const line of lines.slice(1)) {
    if (!line) continue;
    if (line[0] === ' ' || line[0] === '\t') return { error: 400 };
    const idx = line.indexOf(':');
    if (idx <= 0) return { error: 400 };
    const name = line.slice(0, idx);
    // A space before the colon makes the name invalid, as it should.
    if (!/^[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+$/.test(name)) return { error: 400 };
    const value = line.slice(idx + 1).trim();
    if (/[\u0000-\u0008\u000b-\u001f\u007f]/.test(value)) return { error: 400 };
    const lower = name.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(headers, lower)) {
      // Identical duplicate Host / Content-Length (a proxy
      // restating what it forwarded) is one value said twice; a
      // conflicting repeat is ambiguous framing.
      if (lower === 'host' || lower === 'content-length') {
        const same = headers[lower] === value ||
          (lower === 'host' &&
            headers[lower].toLowerCase() === value.toLowerCase());
        if (!same) return { error: 400 };
      } else {
        headers[lower] = headers[lower] + ', ' + value;
      }
    } else {
      headers[lower] = value;
    }
  }
  if (version === '1.1' && !parsed.authority && !(headers.host || '').trim()) {
    return { error: 400 };
  }
  if (headers.host !== undefined && !validAuthority(headers.host.trim())) {
    return { error: 400 };
  }
  let contentLength = null;
  if (headers['content-length'] !== undefined) {
    // A comma-joined repeat of the same length is one length said
    // twice; conflicting values are ambiguous framing.
    const lengths = new Set();
    for (const part of headers['content-length'].split(',')) {
      const p = part.trim();
      if (!/^[0-9]+$/.test(p)) return { error: 400 };
      lengths.add(Number(p));
    }
    if (lengths.size !== 1) return { error: 400 };
    contentLength = [...lengths][0];
  }
  let chunked = false;
  if (headers['transfer-encoding'] !== undefined) {
    if (headers['transfer-encoding'].trim().toLowerCase() !== 'chunked') {
      return { error: 400 };
    }
    // A Content-Length riding along with chunked encoding (a tunnel
    // or proxy ingress restating the length it de-chunked) is
    // dropped and the chunked framing wins, as the live frontend
    // does.
    chunked = true;
  }
  return {
    req: {
      method: method, target: target, path: parsed.path,
      rawPath: parsed.rawPath, authority: parsed.authority,
      version: version,
      headers: headers, remote: remote, contentLength: contentLength,
      chunked: chunked, body: Buffer.alloc(0),
    },
  };
}

function headEnd(buf) {
  const crlf = buf.indexOf('\r\n\r\n');
  const lf = buf.indexOf('\n\n');
  let end = -1;
  if (crlf >= 0) end = crlf + 4;
  if (lf >= 0 && (end < 0 || lf + 2 < end)) end = lf + 2;
  return end;
}

// Try to read a chunked body from buf. Returns {body, used},
// {needMore:true}, or {error:status}.
function readChunked(buf) {
  let offset = 0;
  const chunks = [];
  let total = 0;
  for (;;) {
    const nl = buf.indexOf('\n', offset);
    if (nl < 0) {
      if (buf.length - offset > MAX_LINE) return { error: 400 };
      return { needMore: true };
    }
    let sizeLine = buf.subarray(offset, nl).toString('latin1');
    if (sizeLine.endsWith('\r')) sizeLine = sizeLine.slice(0, -1);
    const sizeText = sizeLine.split(';')[0].trim();
    if (!/^[0-9a-fA-F]+$/.test(sizeText)) return { error: 400 };
    const size = parseInt(sizeText, 16);
    offset = nl + 1;
    if (size === 0) {
      // Trailers end at a blank line.
      for (;;) {
        const tnl = buf.indexOf('\n', offset);
        if (tnl < 0) {
          if (buf.length - offset > MAX_HEAD) return { error: 400 };
          return { needMore: true };
        }
        let line = buf.subarray(offset, tnl).toString('latin1');
        if (line.endsWith('\r')) line = line.slice(0, -1);
        offset = tnl + 1;
        if (line === '') return { body: Buffer.concat(chunks), used: offset };
        if (offset > MAX_HEAD) return { error: 400 };
      }
    }
    total += size;
    if (total > MAX_DISCARD) return { error: 413 };
    if (buf.length < offset + size) return { needMore: true };
    chunks.push(buf.subarray(offset, offset + size));
    offset += size;
    // Chunk data is followed by CRLF (a bare LF is tolerated).
    if (buf.length < offset + 1) return { needMore: true };
    if (buf[offset] === 13) {
      if (buf.length < offset + 2) return { needMore: true };
      if (buf[offset + 1] !== 10) return { error: 400 };
      offset += 2;
    } else if (buf[offset] === 10) {
      offset += 1;
    } else {
      return { error: 400 };
    }
  }
}

let mainSockets = 0;
let internalSockets = 0;
let overflowSockets = 0;

function handleConnection(socket, internal) {
  socket.on('error', () => { /* resets are ordinary client behaviour */ });
  const remote = socket.remoteAddress || 'unknown';
  let overCapacity = false;
  if (internal) {
    if (internalSockets >= CAPACITY) {
      const stub = {
        method: '-', path: '/', version: '1.1',
        headers: {}, remote: remote, suppressLog: true,
      };
      sendBare(socket, stub, 503);
      socket.end();
      return;
    }
    internalSockets++;
    socket.on('close', () => { internalSockets--; });
  } else if (mainSockets >= CAPACITY) {
    // Over the room cap: the connection is parsed inside a bounded
    // overflow pool, and only a status or health read is served
    // (see pump); everything else gets the room-full 503. Past the
    // overflow pool as well, the 503 is immediate.
    if (overflowSockets >= CAPACITY) {
      const stub = {
        method: '-', path: '/', version: '1.1',
        headers: {}, remote: remote, suppressLog: true,
      };
      sendJson(socket, stub, 503, { error: 'room full', capacity: CAPACITY },
        null, true);
      socket.end();
      return;
    }
    overflowSockets++;
    socket.on('close', () => { overflowSockets--; });
    overCapacity = true;
  } else {
    mainSockets++;
    socket.on('close', () => { mainSockets--; });
  }
  socket.setTimeout(5000, () => {
    if (!done && buf.length) fail(408);
    else socket.destroy();
  });
  let buf = Buffer.alloc(0);
  let done = false;
  let served = 0;   // responses on this connection; the 100th closes it

  function fail(status, path) {
    if (done) return;
    done = true;
    if (overCapacity) {
      // Over the cap, a head that does not parse is shed with the
      // room-full 503, like every other non-status request there.
      const stub = {
        method: '-', path: '/', version: '1.1',
        headers: {}, remote: remote, suppressLog: true,
      };
      try {
        sendJson(socket, stub, 503,
          { error: 'room full', capacity: CAPACITY }, null, true);
      } catch (e) { /* socket already gone */ }
      socket.end();
      return;
    }
    const stub = {
      method: '-', path: '/', version: '1.1',
      headers: {}, remote: remote, suppressLog: true,
    };
    try {
      if (internal) {
        // The presence worker answers malformed input with the
        // plain-text 400, no application page.
        if (status === 413) sendBare(socket, stub, status);
        else sendPlain400(socket);
        socket.end();
        return;
      }
      if (status === 414 && path && path.startsWith('/api/')) {
        sendJson(socket, stub, 414, { error: 'uri too long' }, null, true);
      } else if (status === 400 || status === 414) {
        // Malformed/framing errors and an oversized request line get
        // the HTML app error page, never the JSON API shape: the
        // request never parsed, so there is no trustworthy path.
        const page = status === 400
          ? appErrorPage(400, 'Bad request', 'bad request')
          : appErrorPage(414, 'URI too long', 'uri too long');
        send(socket, stub, status, page, 'text/html; charset=utf-8',
          null, true);
      } else {
        const message = status === 413 ? 'payload too large' : status === 408 ? 'request timeout' : 'bad request';
        sendJson(socket, stub, status, { error: message }, null, true);
      }
    } catch (e) { /* socket already gone */ }
    socket.end();
  }

  function pump() {
    for (;;) {
      if (done) return;
      if (!buf.length) return;
      // A leading blank line is a bad request, not something to skip:
      // no method token starts with CR or LF.
      if (buf[0] === 13 || buf[0] === 10) { fail(400); return; }
      const end = headEnd(buf);
      // Size limits as the head stands, complete or not: a request
      // line past 8 KiB is 414, a header line past 8 KiB or a head
      // past 32 KiB is 400.
      const headBytes = end < 0 ? buf : buf.subarray(0, end);
      const headLines = headBytes.toString('latin1').split('\n');
      for (let i = 0; i < headLines.length; i++) {
        let lineLength = headLines[i].length;
        if (lineLength && headLines[i][lineLength - 1] === '\r') lineLength--;
        if (lineLength > MAX_LINE) { fail(i === 0 ? 414 : 400); return; }
      }
      if (end < 0) {
        if (buf.length > MAX_HEAD) { fail(400); return; }
        return;   // wait for the rest of the head
      }
      if (end > MAX_HEAD) { fail(400); return; }
      const head = buf.subarray(0, end);
      const parsed = parseHead(head, remote);
      if (parsed.error) { fail(parsed.error, parsed.path); return; }
      const req = parsed.req;
      let rest = buf.subarray(end);

      if ((req.headers.expect || '').toLowerCase() === '100-continue') {
        socket.write('HTTP/1.1 100 Continue\r\n\r\n');
      }
      if (req.chunked) {
        const got = readChunked(rest);
        if (got.needMore) {
          if (rest.length > MAX_HEAD + MAX_DISCARD) { fail(413); return; }
          return;
        }
        if (got.error) { fail(got.error); return; }
        req.body = got.body;
        rest = rest.subarray(got.used);
      } else if (req.contentLength !== null && req.contentLength > 0) {
        if (req.contentLength > MAX_DISCARD) { fail(413); return; }
        if (rest.length < req.contentLength) return;  // wait for body
        req.body = rest.subarray(0, req.contentLength);
        rest = rest.subarray(req.contentLength);
      }
      // A score body past the score cap (but drained) is the 413
      // score answer; other routes simply discard their bodies.
      req.bodyTooLarge = req.method === 'POST' &&
        req.path === '/api/score' && req.body.length > MAX_BODY;
      buf = rest;
      if (overCapacity) {
        // The cap gates joins and game connections, not the poll
        // that reports the room full: a status or health read is
        // served as one Connection: close response, everything
        // else is the room-full 503. The status route matches on
        // the normalised path, the health trio on the exact
        // spelling only, exactly as the router serves them.
        const readable = (req.method === 'GET' || req.method === 'HEAD') &&
          (req.path === '/api/status' ||
            ((req.path === '/health' || req.path === '/healthz' ||
              req.path === '/ping') &&
              req.rawPath === req.path && !req.authority));
        if (!readable) {
          req.suppressLog = true;
          // The shed answer carries its body whatever the method,
          // as the immediate room-full 503 past the overflow pool
          // does; HEAD does not turn it into a headers-only reply.
          req.method = 'GET';
          sendJson(socket, req, 503,
            { error: 'room full', capacity: CAPACITY }, null, true);
          done = true;
          socket.end();
          return;
        }
        req.closeAfter = true;
      }
      // The connection closes after 100 responses instead of being
      // held open without limit; the 100th is still served in full.
      served++;
      req.closeAfter = req.closeAfter || served >= 100;
      let outcome;
      try {
        outcome = route(socket, req, internal, buf);
      } catch (e) {
        fail(500);
        return;
      }
      if (outcome === 'upgraded') { done = true; return; }
      if (outcome === 'close') {
        done = true;
        socket.end();
        return;
      }
      // Keep-alive: loop for a pipelined request already in buf.
    }
  }

  socket.on('data', (chunk) => {
    if (done) return;
    buf = Buffer.concat([buf, chunk]);
    pump();
  });
  socket.on('error', () => { done = true; });
}

// ------------------------------------------------------ workers and UDP

// Bind a loopback worker on an ephemeral port (the OS picks a free
// high port, so workers do not sit in a recognisable fixed block),
// then run done so the startup lines land in their fixed order.
function listenLoopback(makeServer, label, done) {
  const server = makeServer();
  let bound = false;
  server.once('error', () => {
    if (bound) return;
    log(label + ' worker: no free loopback port');
    if (done) done();
  });
  server.listen(0, '127.0.0.1', () => {
    bound = true;
    log(label + ' worker listening on 127.0.0.1:' +
      server.address().port);
    if (done) done();
  });
}

function startWorkers(done) {
  listenLoopback(
    () => net.createServer((socket) => handleConnection(socket, true)),
    'presence', () => {
      // The session worker serves on the public port; it binds
      // no loopback socket of its own.
      log('session worker ready');
      if (done) done();
    });
}

// Driftline UDP game protocol: "DLG1" | ver | type (1 ping, 2 join,
// 3 heartbeat, 4 rooms) | seq u32 | nonce 8B | zero padding | crc32.
// Join/heartbeat register the sender in the lobby count so the UDP
// answer and /health count the same pilots. Short requests earn no
// reply, so a spoofed source never pulls more bytes than it sent.
const CRC32_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function udpGameReply(data, rinfo) {
  if (data.length < 64 || data.length > 512) return null;
  if (data.toString('latin1', 0, 4) !== 'DLG1' || data[4] !== 1) return null;
  const typ = data[5];
  if (typ < 1 || typ > 4 || (typ === 4 && data.length < 128)) return null;
  for (let i = 18; i < data.length - 4; i++) if (data[i] !== 0) return null;
  if (crc32(data.subarray(0, data.length - 4)) !== data.readUInt32BE(data.length - 4)) return null;
  // Rate limit per client address (not IP:port), hard-capped
  // table: replies are work inside the receive loop.
  const nowMs = Date.now();
  if (!udpHits.has(rinfo.address) && udpHits.size >= UDP_HITS_MAX) {
    let n = Math.min(256, udpHits.size);
    while (n-- > 0) {
      const ip = udpHits.keys().next().value;
      const win = udpHits.get(ip);
      udpHits.delete(ip);
      if (nowMs - win[0] < 1000) udpHits.set(ip, win);
    }
  }
  let win = udpHits.get(rinfo.address);
  if (!win || nowMs - win[0] >= 1000) {
    if (!win && udpHits.size >= UDP_HITS_MAX) return null;
    win = [nowMs, 0];
    udpHits.set(rinfo.address, win);
  }
  if (win[1] >= 60) return null;
  win[1]++;
  if (typ === 2 || typ === 3) {
    const key = 'udp:' + rinfo.address;
    if (!lobby.has(key) && lobby.size >= LOBBY_MAX) {
      sweepLobby(nowMs, LOBBY_MAX);
    }
    if (lobby.has(key) || lobby.size < LOBBY_MAX) {
      lobby.set(key, nowMs);
    }
  }
  const reply = Buffer.alloc(40);
  reply.write('DLG1', 0, 'latin1');
  reply[4] = 1;
  reply[5] = typ | 0x80;
  data.copy(reply, 6, 6, 18);
  reply.writeUInt16BE(playersOnline(), 18);
  reply.writeUInt16BE(1, 20);
  reply.writeUInt16BE(CAPACITY, 22);
  reply.writeUInt32BE(Math.floor((Date.now() - STARTED) / 1000) >>> 0, 24);
  reply.writeBigUInt64BE(BigInt(Date.now()), 28);
  reply.writeUInt32BE(crc32(reply.subarray(0, 36)), 36);
  return reply;
}

function startUdp(port, bind, attempt, done) {
  const sock = dgram.createSocket('udp4');
  let bound = false;
  sock.on('message', (data, rinfo) => {
    // Game packets get a real reply; telemetry is dropped silently.
    const reply = udpGameReply(data, rinfo);
    if (reply) { try { sock.send(reply, rinfo.port, rinfo.address); } catch (err) { /* best effort */ } }
  });
  sock.on('error', () => {
    try { sock.close(); } catch (err) { /* already closed */ }
    if (bound) {
      log('udp telemetry unavailable on ' + port);
      return;
    }
    if (attempt < 5) {
      const t = setTimeout(
        () => startUdp(port, bind, attempt + 1, done), 1000);
      if (t.unref) t.unref();
    } else {
      log('udp telemetry unavailable on ' + port);
      if (done) done();
    }
  });
  sock.bind(port, bind, () => {
    bound = true;
    log('udp telemetry listening on ' + port);
    if (done) done();
  });
}

// Read a file fully, streaming; done({size, prefix}) or done(null).
function hashFile(file, done) {
  const hash = crypto.createHash('sha256');
  let size = 0;
  const stream = fs.createReadStream(file);
  stream.on('data', (chunk) => { size += chunk.length; hash.update(chunk); });
  stream.on('error', () => done(null));
  stream.on('end', () => done({
    size: size, prefix: hash.digest('hex').slice(0, 12),
  }));
}


// The cached asset pack: driftline-assets-1.pack and -2.pack
// each read and hashed
// verified, retrying a bounded number of times while either is
// missing or empty.
function checkAssetPack(attempt, remaining, done) {
  // The first pass runs in the startup sequence (done fires after
  // it); while a file is missing the bounded retries continue in
  // the background so the game still opens on time.
  const queue = (remaining || ASSET_FILES).slice();
  const stillMissing = [];
  let verified = 0;
  let verifiedBytes = 0;
  function finish() {
    if (done) { done(verified, verifiedBytes); return; }
    if (verified) {
      log('game files verified, ' + verified + ' files, ' +
        verifiedBytes + ' bytes total');
    }
  }
  function next() {
    if (!queue.length) {
      if (!stillMissing.length) { finish(); return; }
      if (attempt >= 5) {
        log('asset pack still missing ' + stillMissing.join(', ') +
          ' after 5 retries; the game runs without the cached pack');
        finish();
        return;
      }
      log('asset pack missing ' + stillMissing.join(', ') +
        ', retry ' + (attempt + 1) + '/5 in 10s');
      const t = setTimeout(
        () => checkAssetPack(attempt + 1, stillMissing), 10000);
      if (t.unref) t.unref();
      if (done) done(verified, verifiedBytes);
      return;
    }
    const name = queue.shift();
    let assetPath = path.join(ASSET_DIR, name);
    hashFile(assetPath, (result) => {
      if (result && result.size > 0) {
        assetEntries.set(name, {
          name: name, present: true,
          bytes: result.size, sha256: result.prefix,
        });
        verified++;
        verifiedBytes += result.size;
      } else {
        assetEntries.set(name, {
          name: name, present: false, bytes: 0, sha256: '',
        });
        stillMissing.push(name);
      }
      next();
    });
  }
  next();
}

// Integrity-check the server state files: store, leaderboard,
// engine cache and session export in the state directory, .c7 in
// the working directory.
// Each file present is opened, counted and hashed; contents are
// never parsed or logged. Successes merge with the asset-pack
// count into one game-files line.
function checkStateFiles(prior, done) {
  const dir = path.dirname(STATE_PATH);
  const queue = STATE_FILES.slice();
  let present = prior ? prior[0] : 0;
  let total = prior ? prior[1] : 0;
  function next() {
    if (!queue.length) {
      log('game files verified, ' + present + ' files, ' +
        total + ' bytes total');
      if (done) done();
      return;
    }
    const names = queue.shift();
    const tryName = (i) => {
      if (i >= names.length) { next(); return; }
      const name = names[i];
      hashFile(path.join(name === '.c7' ||
        name.startsWith('driftline-settings.dat')
        ? process.cwd() : dir, name),
        (result) => {
          if (result) {
            present++;
            total += result.size;
            next();
          } else {
            tryName(i + 1);
          }
        });
    };
    tryName(0);
  }
  next();
}

// ------------------------------------------------------------------- main

function main() {
  const argv = process.argv.slice(2);
  let port = parseInt(process.env.PORT || '10385', 10);
  let bind = '0.0.0.0';
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--port' && argv[i + 1]) port = parseInt(argv[i + 1], 10);
    if (argv[i] === '--bind' && argv[i + 1]) bind = argv[i + 1];
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    log('bad port');
    process.exit(1);
  }
  loadScores();

  // Main sockets accepted during the startup sequence wait until
  // the listening line has gone out, so no access line can land
  // inside the startup order.
  let startupDone = false;
  const pendingMain = [];
  const server = net.createServer((socket) => {
    if (!startupDone) {
      socket.on('error', () => {});
      pendingMain.push(socket);
      return;
    }
    handleConnection(socket, false);
  });
  let attempts = 0;
  server.on('error', (e) => {
    if (e && e.code === 'EADDRINUSE' && attempts < 20) {
      attempts++;
      const t = setTimeout(() => server.listen(port, bind), 500);
      if (t.unref) t.unref();
      return;
    }
    log('cannot bind ' + bind + ':' + port);
    process.exit(1);
  });
  server.listen(port, bind, () => {
    // Startup lines in one fixed order: presence worker, session
    // worker, UDP telemetry, asset pack, state files, leaderboard
    // sync, then the listening line.
    startWorkers(() => {
      startUdp(port, bind, 1, () => {
        checkAssetPack(0, null, (verified, verifiedBytes) => {
          checkStateFiles([verified, verifiedBytes], () => {
            if (SYNC_HOST) {
              log('leaderboard sync enabled for ' + SYNC_HOST);
            } else {
              log('leaderboard sync off');
            }
            log('listening on http://' + bind + ':' + port +
              ' (tcp+udp), capacity ' + CAPACITY);
            startupDone = true;
            materializeAssets();
            for (const socket of pendingMain) {
              handleConnection(socket, false);
            }
            pendingMain.length = 0;
          });
        });
      });
    });
  });
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => { log('shutdown'); process.exit(0); });
  }
}

main();
`
