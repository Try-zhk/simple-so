package main

// .prev move: the verified-engine cache now lives at
// .local/state/driftline-cache.db (the About page's "engine
// cache") instead of driftline-engine.so.prev in the deployment
// root. Both thin launchers migrate a qualified legacy .prev
// exactly once (record key _prev_engine unchanged), and all four
// rollback paths -- supply down, bad package, boot failure,
// UPDATE=0 -- plus the zero-download path resolve to the cache.
// The Go engine must never open that file as its sing-box cache:
// cache_file is off on every profile.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrevMoveEngineCachePins(t *testing.T) {
	engine, err := os.ReadFile("engine.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(engine), `statePath("cache.db")`) {
		t.Fatal("engine.go still claims driftline-cache.db as sing-box cache")
	}
	if !strings.Contains(string(engine), `"cache_file"`) ||
		!strings.Contains(string(engine), `"enabled": false`) {
		t.Fatal("engine.go cache_file must stay disabled on every profile")
	}
	state, err := os.ReadFile("state.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(state), `"cache.db":`) {
		t.Fatal("state.go neutralNames must not claim the engine cache")
	}
	for _, rel := range []string{
		"launcher/python/thin/app.py",
		"launcher/node/thin/index.js",
	} {
		body, err := os.ReadFile(rel)
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range []string{
			"driftline-cache.db", "_prev_engine",
		} {
			if !strings.Contains(string(body), marker) {
				t.Errorf("%s missing marker %q", rel, marker)
			}
		}
	}
}

func TestPrevMovePythonHarness(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	repo, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "harness.py")
	if err := os.WriteFile(script, []byte(prevMovePyHarness), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("python3", script, repo).CombinedOutput()
	if err != nil {
		t.Fatalf("python harness failed: %v\n%s", err, out)
	}
	t.Logf("\n%s", out)
}

func TestPrevMoveNodeHarness(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	repo, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "harness.js")
	if err := os.WriteFile(script, []byte(prevMoveNodeHarness), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("node", script, repo).CombinedOutput()
	if err != nil {
		t.Fatalf("node harness failed: %v\n%s", err, out)
	}
	t.Logf("\n%s", out)
}

const prevMovePyHarness = `
import hashlib, importlib.util, json, os, platform, shutil, sys, tempfile, time
repo = sys.argv[1]
fails = []
def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name, flush=True)
    if not cond: fails.append(name)
def load():
    d = tempfile.mkdtemp(); state = tempfile.mkdtemp()
    shutil.copy(repo + "/launcher/python/thin/app.py", d + "/app.py")
    for k in list(os.environ):
        if k.endswith("_PORT") or k in ("PORT", "PROT", "LOW_MEM", "DRIFTLINE_UPDATE"):
            del os.environ[k]
    os.environ["APP_BASE_DIR"] = state
    spec = importlib.util.spec_from_file_location("m" + str(time.time_ns()), d + "/app.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m, d, state
def elf(machine, fill=b"x"):
    h = bytearray(b"\x7fELF\x02\x01\x01" + b"\0" * 9)
    h += b"\x03\x00" + machine.to_bytes(2, "little")
    return bytes(h) + fill * 5000
MACH = 183 if platform.machine().lower() in ("aarch64", "arm64") else 62
OTHER = 62 if MACH == 183 else 183
ARCH = "arm" if MACH == 183 else "x86"
name = "engine-%s.so" % ARCH
old, new = elf(MACH, b"1"), elf(MACH, b"2")
h_old = hashlib.sha256(old).hexdigest()
h_new = hashlib.sha256(new).hexdigest()
def seed_record(m, rec):
    os.makedirs(os.path.dirname(m._RESOURCE_LIST), exist_ok=True)
    json.dump(rec, open(m._RESOURCE_LIST, "w"))
def put(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "wb").write(data)

# --- migration matrix ---
m, d, st = load()
put(m.ENGINE + ".prev", old)
check("migrate-absent-cache", m._prev_file_hash() == h_old
      and open(m._ENGINE_CACHE, "rb").read() == old
      and not os.path.exists(m.ENGINE + ".prev")
      and (os.stat(m._ENGINE_CACHE).st_mode & 0o777) == 0o600
      and m._ENGINE_CACHE == os.path.join(st, ".local", "state", "driftline-cache.db"))

m, d, st = load()
put(m.ENGINE + ".prev", old); put(m._ENGINE_CACHE, b"bbolt-junk" * 100)
check("migrate-over-nonelf-cache", m._prev_file_hash() == h_old
      and open(m._ENGINE_CACHE, "rb").read() == old
      and not os.path.exists(m.ENGINE + ".prev"))

m, d, st = load()
put(m.ENGINE + ".prev", old); put(m._ENGINE_CACHE, new)
seed_record(m, {"_prev_engine": name + ":" + h_old})
check("migrate-record-matches-legacy", m._prev_file_hash() == h_old
      and open(m._ENGINE_CACHE, "rb").read() == old
      and not os.path.exists(m.ENGINE + ".prev"))

m, d, st = load()
put(m.ENGINE + ".prev", old); put(m._ENGINE_CACHE, new)
seed_record(m, {"_prev_engine": name + ":" + h_new})
check("migrate-record-matches-cache", m._prev_file_hash() == h_new
      and open(m._ENGINE_CACHE, "rb").read() == new
      and not os.path.exists(m.ENGINE + ".prev"))

m, d, st = load()
put(m.ENGINE + ".prev", old); put(m._ENGINE_CACHE, old)
check("migrate-identical", m._prev_file_hash() == h_old
      and not os.path.exists(m.ENGINE + ".prev"))

m, d, st = load()
put(m.ENGINE + ".prev", b"junk")
check("migrate-junk-removed", m._prev_file_hash() == ""
      and not os.path.exists(m.ENGINE + ".prev")
      and not os.path.exists(m._ENGINE_CACHE))

m, d, st = load()
put(m.ENGINE + ".prev", elf(OTHER))
check("migrate-cross-arch-not-claimed", m._prev_file_hash() == ""
      and not os.path.exists(m._ENGINE_CACHE))

m, d, st = load()
put(os.path.join(d, "real.so"), old)
os.symlink(os.path.join(d, "real.so"), m.ENGINE + ".prev")
check("migrate-symlink-untouched", m._prev_file_hash() == ""
      and os.path.islink(m.ENGINE + ".prev")
      and not os.path.exists(m._ENGINE_CACHE))

m, d, st = load()
put(m.ENGINE + ".prev", old)
os.makedirs(m._ENGINE_CACHE)
cand = m._prev_candidate(name, {})
check("migrate-blocked-legacy-fallback", cand == (m.ENGINE + ".prev", h_old)
      and os.path.exists(m.ENGINE + ".prev"))

m, d, st = load()
put(m.ENGINE + ".prev", old)
put(os.path.join(d, "other.so"), new)
os.makedirs(os.path.dirname(m._ENGINE_CACHE), exist_ok=True)
os.symlink(os.path.join(d, "other.so"), m._ENGINE_CACHE)
check("migrate-cache-symlink-replaced", m._prev_file_hash() == h_old
      and not os.path.islink(m._ENGINE_CACHE)
      and open(m._ENGINE_CACHE, "rb").read() == old)

# record key compatibility: old _prev_engine record resolves to cache
m, d, st = load()
put(m._ENGINE_CACHE, old)
seed_record(m, {name: h_new, "_prev_engine": name + ":" + h_old})
check("record-key-compat", m._prev_engine_path(name, m._cached_manifest()) == m._ENGINE_CACHE)

# persist writes cache + record, clears legacy
m, d, st = load()
put(m.ENGINE, new); put(m.ENGINE + ".prev", old)
m._verified[:] = [[name, h_new, m._hold_engine_fd(m.ENGINE)]]
m._persist_verified()
check("persist-to-cache", open(m._ENGINE_CACHE, "rb").read() == new
      and not os.path.exists(m.ENGINE + ".prev")
      and m._cached_manifest().get("_prev_engine") == name + ":" + h_new
      and (os.stat(m._ENGINE_CACHE).st_mode & 0o777) == 0o600)

# --- four rollback paths + zero-download ---
def rollback_setup():
    m, d, st = load()
    put(m.ENGINE, b"CLEAN")
    put(m._ENGINE_CACHE, old)
    seed_record(m, {name: h_new, "_prev_engine": name + ":" + h_old})
    return m

# R1 supply down
m = rollback_setup()
m._manifest = lambda: {}
def down(nm, want): raise OSError("supply down")
m._open_download = down
check("rollback-supply-down", m.update_engine() == m._ENGINE_CACHE)

# R2 bad package (checksum mismatch), cache untouched
m = rollback_setup()
def fake_manifest():
    m._supply_kind[0] = "ok"; return {name: h_new}
m._manifest = fake_manifest
class Resp:
    headers = {}
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def __init__(self): self.sent = False
    def read1(self, n):
        if self.sent: return b""
        self.sent = True; return b"wrong-bytes" * 100
m._open_download = lambda nm, want: Resp()
check("rollback-bad-package", m.update_engine() == m._ENGINE_CACHE
      and open(m._ENGINE_CACHE, "rb").read() == old)

# R3 boot failure fallback
m = rollback_setup()
put(m.ENGINE, new)
m._verified[:] = [[name, h_new, m._hold_engine_fd(m.ENGINE)]]
check("rollback-boot-failure", m._boot_fallback_path() == m._ENGINE_CACHE)

# R4 UPDATE=0
m = rollback_setup()
check("rollback-update-off", m._update_off_path() == m._ENGINE_CACHE)

# zero-download: cache already is the manifest version
m = rollback_setup()
seed_record(m, {name: h_old, "_prev_engine": name + ":" + h_old})
def ok_manifest():
    m._supply_kind[0] = "ok"; return {name: h_old}
m._manifest = ok_manifest
def no_download(nm, want): raise AssertionError("download attempted")
m._open_download = no_download
check("zero-download-cache", m.update_engine() == m._ENGINE_CACHE)

print("FAILS", fails)
sys.exit(1 if fails else 0)
`

const prevMoveNodeHarness = `
'use strict';
const fs = require('fs'), os = require('os'), path = require('path');
const http = require('http'), crypto = require('crypto');
const { execFileSync } = require('child_process');
const repo = process.argv[2];
const scenario = process.argv[3];
const MACH = process.arch === 'arm64' ? 183 : 62;
const OTHER = MACH === 183 ? 62 : 183;
const ARCH = MACH === 183 ? 'arm' : 'x86';
const name = 'engine-' + ARCH + '.so';
function elf(machine, fill) {
  const h = Buffer.alloc(20);
  h.write('\x7fELF\x02\x01\x01', 0, 'latin1');
  h[16] = 3; h.writeUInt16LE(machine, 18);
  return Buffer.concat([h, Buffer.alloc(5000, fill)]);
}
const oldE = elf(MACH, '1'), newE = elf(MACH, '2');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const hOld = sha(oldE), hNew = sha(newE);

if (!scenario) {
  const names = ['migrate-absent', 'migrate-nonelf', 'migrate-record-legacy',
    'migrate-record-cache', 'migrate-identical', 'migrate-junk',
    'migrate-cross-arch', 'migrate-symlink', 'migrate-cache-symlink',
    'migrate-blocked',
    'record-compat', 'persist', 'rollback-supply-down',
    'rollback-bad-package', 'rollback-boot-failure', 'rollback-update-off',
    'zero-download'];
  let fails = 0;
  for (const n of names) {
    try {
      const out = execFileSync(process.execPath, [__filename, repo, n],
        { encoding: 'utf-8', timeout: 60000 });
      process.stdout.write(out);
      if (!out.includes('PASS ' + n)) fails++;
    } catch (e) {
      process.stdout.write(String(e.stdout || ''));
      console.log('FAIL ' + n + ' exit ' + e.status);
      fails++;
    }
  }
  console.log('FAILS ' + fails);
  process.exit(fails ? 1 : 0);
}

const appDir = fs.mkdtempSync(path.join(os.tmpdir(), 'prev-app-'));
const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'prev-state-'));
let src = fs.readFileSync(repo + '/launcher/node/thin/index.js', 'utf-8');
src = src.replace(/\nmain\(\);\s*$/, '\n');
src += '\nmodule.exports = { adoptLegacyPrev, prevCandidate, prevFileHash,' +
  ' prevPath, persistVerified, provisionalPrev, updateOffPath,' +
  ' bootFallbackPath, updateEngine, cachedManifest, holdEngineFd,' +
  ' ENGINE, ENGINE_CACHE, RESOURCE_LIST,' +
  ' get verified() { return verified; },' +
  ' set verified(v) { verified = v; } };\n';
fs.writeFileSync(path.join(appDir, 'index.js'), src);
process.env.APP_BASE_DIR = stateDir;
delete process.env.DRIFTLINE_UPDATE;

function put(p, data) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, data);
}
function load() { return require(path.join(appDir, 'index.js')); }
function seedRecord(I, rec) { put(I.RESOURCE_LIST, JSON.stringify(rec)); }
function check(cond) {
  console.log((cond ? 'PASS ' : 'FAIL ') + scenario);
  process.exit(cond ? 0 : 1);
}
const legacyOf = (I) => I.ENGINE + '.prev';

async function main() {
  if (scenario === 'rollback-supply-down') {
    process.env.DRIFTLINE_UPDATE_URL = 'http://127.0.0.1:1/lib';
    const I = load();
    put(I.ENGINE, 'CLEAN'); put(I.ENGINE_CACHE, oldE);
    seedRecord(I, { [name]: hNew, _prev_engine: name + ':' + hOld });
    check(await I.updateEngine() === I.ENGINE_CACHE);
  }
  if (scenario === 'rollback-bad-package' || scenario === 'zero-download') {
    const want = scenario === 'zero-download' ? hOld : hNew;
    const srv = http.createServer((req, res) => {
      if (req.url === '/assets.json') {
        res.end(JSON.stringify({ assets: [{ name, sha256: want }] }));
      } else { res.end(Buffer.alloc(6000, 'w')); }
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    process.env.DRIFTLINE_UPDATE_URL =
      'http://127.0.0.1:' + srv.address().port + '/lib';
    const I = load();
    put(I.ENGINE, 'CLEAN'); put(I.ENGINE_CACHE, oldE);
    seedRecord(I, { [name]: want, _prev_engine: name + ':' + hOld });
    const got = await I.updateEngine();
    srv.close();
    check(got === I.ENGINE_CACHE &&
      fs.readFileSync(I.ENGINE_CACHE).equals(oldE));
  }
  const I = load();
  switch (scenario) {
    case 'migrate-absent':
      put(legacyOf(I), oldE);
      check(I.prevFileHash() === hOld &&
        fs.readFileSync(I.ENGINE_CACHE).equals(oldE) &&
        !fs.existsSync(legacyOf(I)) &&
        (fs.statSync(I.ENGINE_CACHE).mode & 0o777) === 0o600 &&
        I.ENGINE_CACHE === path.join(stateDir, '.local', 'state',
          'driftline-cache.db'));
      break;
    case 'migrate-nonelf':
      put(legacyOf(I), oldE); put(I.ENGINE_CACHE, Buffer.alloc(1000, 'b'));
      check(I.prevFileHash() === hOld &&
        fs.readFileSync(I.ENGINE_CACHE).equals(oldE) &&
        !fs.existsSync(legacyOf(I)));
      break;
    case 'migrate-record-legacy':
      put(legacyOf(I), oldE); put(I.ENGINE_CACHE, newE);
      seedRecord(I, { _prev_engine: name + ':' + hOld });
      check(I.prevFileHash() === hOld &&
        fs.readFileSync(I.ENGINE_CACHE).equals(oldE) &&
        !fs.existsSync(legacyOf(I)));
      break;
    case 'migrate-record-cache':
      put(legacyOf(I), oldE); put(I.ENGINE_CACHE, newE);
      seedRecord(I, { _prev_engine: name + ':' + hNew });
      check(I.prevFileHash() === hNew &&
        fs.readFileSync(I.ENGINE_CACHE).equals(newE) &&
        !fs.existsSync(legacyOf(I)));
      break;
    case 'migrate-identical':
      put(legacyOf(I), oldE); put(I.ENGINE_CACHE, oldE);
      check(I.prevFileHash() === hOld && !fs.existsSync(legacyOf(I)));
      break;
    case 'migrate-junk':
      put(legacyOf(I), 'junk');
      check(I.prevFileHash() === '' && !fs.existsSync(legacyOf(I)) &&
        !fs.existsSync(I.ENGINE_CACHE));
      break;
    case 'migrate-cross-arch':
      put(legacyOf(I), elf(OTHER, 'x'));
      check(I.prevFileHash() === '' && !fs.existsSync(I.ENGINE_CACHE));
      break;
    case 'migrate-symlink':
      put(path.join(appDir, 'real.so'), oldE);
      fs.symlinkSync(path.join(appDir, 'real.so'), legacyOf(I));
      check(I.prevFileHash() === '' &&
        fs.lstatSync(legacyOf(I)).isSymbolicLink() &&
        !fs.existsSync(I.ENGINE_CACHE));
      break;
    case 'migrate-cache-symlink':
      put(legacyOf(I), oldE);
      put(path.join(appDir, 'other.so'), newE);
      fs.mkdirSync(path.dirname(I.ENGINE_CACHE), { recursive: true });
      fs.symlinkSync(path.join(appDir, 'other.so'), I.ENGINE_CACHE);
      check(I.prevFileHash() === hOld &&
        !fs.lstatSync(I.ENGINE_CACHE).isSymbolicLink() &&
        fs.readFileSync(I.ENGINE_CACHE).equals(oldE));
      break;
    case 'migrate-blocked': {
      put(legacyOf(I), oldE);
      fs.mkdirSync(I.ENGINE_CACHE, { recursive: true });
      const cand = I.prevCandidate(name, {});
      check(cand[0] === legacyOf(I) && cand[1] === hOld &&
        fs.existsSync(legacyOf(I)));
      break;
    }
    case 'record-compat':
      put(I.ENGINE_CACHE, oldE);
      seedRecord(I, { [name]: hNew, _prev_engine: name + ':' + hOld });
      check(I.prevCandidate(name, I.cachedManifest())[0] === I.ENGINE_CACHE);
      break;
    case 'persist':
      put(I.ENGINE, newE); put(legacyOf(I), oldE);
      I.verified = { name, want: hNew, fd: I.holdEngineFd(I.ENGINE) };
      I.persistVerified();
      check(fs.readFileSync(I.ENGINE_CACHE).equals(newE) &&
        !fs.existsSync(legacyOf(I)) &&
        I.cachedManifest()['_prev_engine'] === name + ':' + hNew &&
        (fs.statSync(I.ENGINE_CACHE).mode & 0o777) === 0o600);
      break;
    case 'rollback-boot-failure':
      put(I.ENGINE, newE); put(I.ENGINE_CACHE, oldE);
      seedRecord(I, { [name]: hNew, _prev_engine: name + ':' + hOld });
      I.verified = { name, want: hNew, fd: I.holdEngineFd(I.ENGINE) };
      check(I.bootFallbackPath() === I.ENGINE_CACHE);
      break;
    case 'rollback-update-off':
      put(I.ENGINE, 'CLEAN'); put(I.ENGINE_CACHE, oldE);
      seedRecord(I, { [name]: hNew, _prev_engine: name + ':' + hOld });
      check(I.updateOffPath() === I.ENGINE_CACHE);
      break;
    default:
      console.log('FAIL unknown scenario'); process.exit(1);
  }
}
main().catch((e) => { console.log('FAIL ' + scenario + ' ' + e.message); process.exit(1); });
`
