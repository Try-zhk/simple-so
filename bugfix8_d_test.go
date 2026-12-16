package main

// Regression tests for bug-fix8 group D (launchers / classic /
// .prev / retirement): classic watcher generation identity
// after handle-cache reuse, .prev candidate identity (arch /
// variant / revoked), provisional .prev preserving the old
// verified engine against a bad new release, classic alias
// credential pair, cached connector reuse when the pack file
// is unavailable, packDigest file-type guard, adopt symlink
// loop, retired board surrogate/bounds, launcher POST body
// cap, gallery tmp leak and cache-hit disk convergence, and
// slow-boot companion-listener collision avoidance.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const bugfix8DPyHarness = "import hashlib, importlib.util, json, os, shutil, socket, sys, tempfile, threading, time, urllib.request, urllib.error\nrepo = sys.argv[1]\nfails = []\ndef check(name, cond):\n    print((\"PASS \" if cond else \"FAIL \") + name, flush=True)\n    if not cond: fails.append(name)\ndef load(form, env=None):\n    d = tempfile.mkdtemp()\n    shutil.copy(f\"{repo}/launcher/python/{form}/app.py\", d + \"/app.py\")\n    for k in list(os.environ):\n        if k.endswith(\"_PORT\") or k in (\"PORT\",\"PROT\",\"LOW_MEM\",\"ARGO_AUTH\",\"TUNNEL_TOKEN\",\"TUNNEL_SECRET\",\"PUBLIC_HOST\",\"ARGO_DOMAIN\",\"TUNNEL_ENABLE\",\"OFFLINE_MODE\",\"DISABLE_ARGO\",\"TUNNEL_MODE\",\"ENGINE_VARIANT\",\"DRIFTLINE_UPDATE\"):\n            del os.environ[k]\n    os.environ[\"APP_BASE_DIR\"] = d\n    if env: os.environ.update(env)\n    spec = importlib.util.spec_from_file_location(\"m\"+form+str(time.time_ns()), d+\"/app.py\")\n    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n    return m, d\ndef elf(machine, fill=b\"x\"):\n    h = bytearray(b\"\\x7fELF\\x02\\x01\\x01\" + b\"\\0\"*9)\n    h += b\"\\x03\\x00\" + machine.to_bytes(2, \"little\")\n    return bytes(h) + fill*5000\nMACH = 183 if os.uname().machine in (\"aarch64\",\"arm64\") else 62\nOTHER = 62 if MACH == 183 else 183\nARCH = \"arm\" if MACH == 183 else \"x86\"\n# classic alias pair / built alias / adopt / pack digest / watch gen\nc, cd = load(\"classic\", {\"ARGO_AUTH\": \"x\"})\ncheck(\"classic-alias-pair\", c.tunnel_requested() and not c.no_egress())\ncheck(\"classic-alias-forced\", c._tunnel_forced_by_env())\n# adopt link loop + link to dir\ndest = os.path.join(cd, c.disk_name(\"cache-x86.bin\"))\nos.symlink(dest, dest)\ncheck(\"classic-adopt-loop\", c.adopt(\"cache-x86.bin\") == dest and not os.path.lexists(dest))\nos.makedirs(os.path.join(cd, \"realdir\"))\nos.symlink(os.path.join(cd, \"realdir\"), dest)\ncheck(\"classic-adopt-linkdir\", c.adopt(\"cache-x86.bin\") == dest and not os.path.lexists(dest)\n      and os.path.isdir(os.path.join(cd, \"realdir\")))\n# watch generation: old watcher must exit, not on_stopped, after gen flip\nc._take_cstr = lambda ptr: \"\"\nc.state_of = lambda lib: \"warming\"\nclass FakeLib: pass\nlib = FakeLib(); lib.cf_host = lambda: 0\ngen = [1]; stopped = []\nt = threading.Thread(target=c.watch_host, args=(lib, \"old.example.com\"),\n    kwargs={\"poll\": .01, \"slow\": .01, \"grace\": .5,\n            \"alive\": lambda: gen[0] == 1,\n            \"on_stopped\": lambda: stopped.append(1)}, daemon=True)\nt.start(); time.sleep(.05); gen[0] = 2; t.join(2)\ncheck(\"classic-watch-gen\", not t.is_alive() and not stopped)\n# thin .prev identity\nm, d = load(\"thin\")\nheying = hasattr(m, \"_cached_index\")\nname = m._engine_name() if heying else \"engine-%s.so\" % ARCH\nopen(m.ENGINE, \"wb\").write(b\"CLEAN\")\nopen(m.ENGINE + \".prev\", \"wb\").write(elf(OTHER))\ncand = m._prev_candidate(name) if heying else m._prev_candidate(name, {})\ncheck(\"prev-cross-arch-blocked\", cand == (\"\", \"\"))\nopen(m.ENGINE + \".prev\", \"wb\").write(elf(MACH))\ncand = m._prev_candidate(name) if heying else m._prev_candidate(name, {})\ncheck(\"prev-unknown-same-arch-ok\", cand[0] == m.ENGINE + \".prev\")\nif heying:\n    # variant record blocks cross-variant claim\n    os.makedirs(os.path.dirname(m._INDEX_CACHE), exist_ok=True)\n    other = \"engine-m2-%s.so\" % ARCH if \"k7\" in name else \"engine-k7-%s.so\" % ARCH\n    json.dump({\"prev_assets\": {other: \"a\"*64}, \"assets\": {}}, open(m._INDEX_CACHE, \"w\"))\n    check(\"prev-cross-variant-blocked\", m._prev_candidate(name) == (\"\", \"\"))\n    json.dump({\"prev_assets\": {name: \"a\"*64}, \"assets\": {}, \"revoked\": True}, open(m._INDEX_CACHE, \"w\"))\n    check(\"prev-revoked-blocked\", m._prev_candidate(name) == (\"\", \"\"))\n    try:\n        m._update_off_path(); check(\"revoked-update-off-blocked\", False)\n    except RuntimeError:\n        check(\"revoked-update-off-blocked\", True)\nelse:\n    check(\"prev-other-record-blocked\",\n          m._prev_candidate(name, {\"_prev_engine\": \"engine-%s.so:\" % (\"x86\" if ARCH == \"arm\" else \"arm\") + \"a\"*64}) == (\"\", \"\"))\n    check(\"prev-revoked-blocked\",\n          m._prev_candidate(name, {\"_revoked_engine\": name}) == (\"\", \"\"))\n    # revoked update_off: seed cache record\n    os.makedirs(os.path.dirname(m._RESOURCE_LIST), exist_ok=True)\n    json.dump({\"_revoked_engine\": name}, open(m._RESOURCE_LIST, \"w\"))\n    try:\n        m._update_off_path(); check(\"revoked-update-off-blocked\", False)\n    except RuntimeError:\n        check(\"revoked-update-off-blocked\", True)\n    os.unlink(m._RESOURCE_LIST)\n# provisional bad-v2 preserves v1 when .prev missing/corrupt\nfor label, prev_bytes in [(\"missing\", None), (\"corrupt\", b\"junk\")]:\n    m2, d2 = load(\"thin\")\n    v1, v2 = elf(MACH, b\"1\"), elf(MACH, b\"2\")\n    h1, h2 = hashlib.sha256(v1).hexdigest(), hashlib.sha256(v2).hexdigest()\n    open(m2.ENGINE, \"wb\").write(v1)\n    if prev_bytes is None:\n        try: os.unlink(m2.ENGINE + \".prev\")\n        except OSError: pass\n    else:\n        open(m2.ENGINE + \".prev\", \"wb\").write(prev_bytes)\n    if heying:\n        os.makedirs(os.path.dirname(m2._INDEX_CACHE), exist_ok=True)\n        json.dump({\"assets\": {name: h1}, \"prev_assets\": {name: h1}}, open(m2._INDEX_CACHE, \"w\"))\n    else:\n        os.makedirs(os.path.dirname(m2._RESOURCE_LIST), exist_ok=True)\n        json.dump({name: h1, \"_prev_engine\": name + \":\" + h1}, open(m2._RESOURCE_LIST, \"w\"))\n    fd = os.open(os.path.join(d2, \"v2.so\"), os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o644)\n    os.write(fd, v2)\n    m2._provisional_prev(name, h2, fd)\n    got = hashlib.sha256(open(m2.ENGINE + \".prev\", \"rb\").read()).hexdigest()\n    check(\"provisional-bad-v2-keeps-v1-\" + label, got == h1)\n    check(\"provisional-verified-is-v2-\" + label, m2._verified[0][1] == h2)\n# gallery tmp leak + cache-hit reconverge (thin+offline)\nfor form in (\"thin\", \"offline\"):\n    g, gd = load(form)\n    os.makedirs(os.path.join(gd, \"assets\", \"gallery\", \"arena-dawn.png\", \"sub\"), exist_ok=True)\n    data = g._gallery_png(g.GALLERY_ITEMS[0])\n    leaks = [n for n in os.listdir(os.path.join(gd, \"assets\", \"gallery\")) if \".tmp-\" in n]\n    check(form + \"-gallery-no-tmp-leak\", not leaks)\n    shutil.rmtree(os.path.join(gd, \"assets\", \"gallery\", \"arena-dawn.png\"))\n    dest = os.path.join(gd, \"assets\", \"gallery\", \"arena-dawn.png\")\n    open(dest, \"wb\").write(b\"stale-go-bytes\")\n    g._gallery_png(g.GALLERY_ITEMS[0])  # cache hit must reconverge\n    check(form + \"-gallery-hit-reconverge\", open(dest, \"rb\").read() == data)\n# POST cap live (thin+offline handlers)\nfor form in (\"thin\", \"offline\"):\n    g, gd = load(form)\n    srv = g.ThreadingHTTPServer((\"127.0.0.1\", 0), g.Handler)\n    threading.Thread(target=srv.serve_forever, daemon=True).start()\n    port = srv.server_address[1]\n    def post(body, headers=None):\n        req = urllib.request.Request(\"http://127.0.0.1:%d/api/score\" % port,\n            data=body, headers=headers or {\"Content-Type\": \"application/json\"}, method=\"POST\")\n        try:\n            with urllib.request.urlopen(req, timeout=5) as r: return r.status\n        except urllib.error.HTTPError as e: return e.code\n    big = b'{\"name\":\"a\",\"score\":1}' + b\" \" * 100000\n    check(form + \"-post-oversize-413\", post(big) == 413)\n    check(form + \"-post-normal-201\", post(b'{\"name\":\"a\",\"score\":1}') == 201)\n    # chunked oversize via raw socket\n    with socket.create_connection((\"127.0.0.1\", port), timeout=5) as sk:\n        payload = b'{\"name\":\"b\",\"score\":2}' + b\" \" * 5000\n        sk.sendall(b\"POST /api/score HTTP/1.1\\r\\nHost: x\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n\"\n                   + (\"%x\\r\\n\" % len(payload)).encode() + payload + b\"\\r\\n0\\r\\n\\r\\n\")\n        resp = sk.recv(200)\n    check(form + \"-post-chunked-oversize-413\", b\" 413 \" in resp)\n    with socket.create_connection((\"127.0.0.1\", port), timeout=5) as sk:\n        payload = b'{\"name\":\"b\",\"score\":2}'\n        sk.sendall(b\"POST /api/score HTTP/1.1\\r\\nHost: x\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n\"\n                   + (\"%x\\r\\n\" % len(payload)).encode() + payload + b\"\\r\\n0\\r\\n\\r\\n\")\n        resp = sk.recv(200)\n    check(form + \"-post-chunked-ok-201\", b\" 201 \" in resp)\n    srv.shutdown(); srv.server_close()\n# retired python template\nsrc = open(repo + \"/retired_python.go\").read()\ntpl = src.split(\"const retiredPythonTemplate = `\", 1)[1].rsplit(\"`\", 1)[0]\nrd = tempfile.mkdtemp(); os.chdir(rd)\nopen(os.path.join(rd, \"app.py\"), \"w\").write(tpl.replace(\"__SITE_JSON__\", \"{}\"))\nspec = importlib.util.spec_from_file_location(\"retpy\", os.path.join(rd, \"app.py\"))\nr = importlib.util.module_from_spec(spec); spec.loader.exec_module(r)\ncheck(\"retired-py-surrogate\", r.sanitize_name(\"\\ud800x\") == \"x\")\ncheck(\"retired-py-c1\", r.sanitize_name(\"a\\x85b\") == \"ab\")\np = os.path.join(rd, \"s.json\")\nopen(p, \"w\").write('[{\"name\":\"a\",\"score\":5,\"at\":1}]')\ncheck(\"retired-py-bare-array\", r._read_scores(p)[0][\"name\"] == \"a\")\nopen(p, \"w\").write('{\"scores\":[' + \",\".join('{\"name\":\"x\",\"score\":1}' for _ in range(20000)) + \"]}\")\ntry:\n    r._read_scores(p); check(\"retired-py-oversize\", False)\nexcept ValueError:\n    check(\"retired-py-oversize\", True)\nfifo = os.path.join(rd, \"fifo\"); os.mkfifo(fifo)\ntry:\n    r._read_scores(fifo); check(\"retired-py-fifo\", False)\nexcept OSError:\n    check(\"retired-py-fifo\", True)\nos.makedirs(os.path.join(rd, \"assets\", \"gallery\", \"arena-dawn.png\", \"sub\"), exist_ok=True)\nr.materialize_assets()\nleaks = []\nfor base, dirs, files in os.walk(os.path.join(rd, \"assets\")):\n    leaks += [f for f in files if \".tmp-\" in f]\ncheck(\"retired-py-materialize-no-tmp-leak\", not leaks)\nprint(\"FAILS\", fails)\nsys.exit(1 if fails else 0)\n"

func TestBugfix8DLauncherPyHarness(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	repo, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "harness.py")
	if err := os.WriteFile(script, []byte(bugfix8DPyHarness), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", script, repo)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python harness failed: %v\n%s", err, out)
	}
	t.Logf("\n%s", out)
}

const bugfix8DNodeHarness = "const fs=require('fs'),os=require('os'),path=require('path'),http=require('http'),net=require('net');\nconst {spawn,execSync}=require('child_process');\nconst repo=process.argv[2];\nlet fails=[];\nconst check=(n,c)=>{console.log((c?'PASS ':'FAIL ')+n);if(!c)fails.push(n);};\nconst sleep=(ms)=>new Promise(r=>setTimeout(r,ms));\nasync function main(){\n // classic adopt/alias/watch gen\n const d=fs.mkdtempSync(path.join(os.tmpdir(),'cd8-'));\n fs.copyFileSync(repo+'/launcher/node/classic/index.js',d+'/index.js');\n process.chdir(d);process.env.APP_BASE_DIR=d;\n for(const k of ['TUNNEL_SECRET','PUBLIC_HOST','ARGO_DOMAIN','TUNNEL_ENABLE','OFFLINE_MODE','DISABLE_ARGO','TUNNEL_MODE'])delete process.env[k];\n process.env.ARGO_AUTH='x';\n delete require.cache[d+'/index.js'];\n const mod=require(d+'/index.js');const I=mod._internals;\n check('classic-alias-pair',mod.tunnelRequested()===true&&mod.noEgress()===false);\n const dest=path.join(d,I.diskName('cache-x86.bin'));\n fs.symlinkSync(dest,dest);\n check('classic-adopt-loop',I.adopt('cache-x86.bin')===dest&&!fs.existsSync(dest));\n fs.mkdirSync(path.join(d,'realdir'));fs.symlinkSync(path.join(d,'realdir'),dest);\n check('classic-adopt-linkdir',I.adopt('cache-x86.bin')===dest&&!fs.existsSync(dest)&&fs.statSync(path.join(d,'realdir')).isDirectory());\n // watch gen\n process.env.LINK_FAIL='warming';\n let gen=1,stopped=0;\n const lib={func:(sig)=>()=>null};\n I.watchHost(lib,'old.example.com',{pollMs:10,slowMs:10,graceMs:500,alive:()=>gen===1,onStopped:()=>stopped++});\n await sleep(50);gen=2;await sleep(700);\n check('classic-watch-gen',stopped===0);\n // thin/offline live POST cap + gallery tmp (UPDATE=0 terminal fallback / offline no engine)\n for(const form of ['thin','offline']){\n   const gd=fs.mkdtempSync(path.join(os.tmpdir(),'gd8-'));\n   fs.copyFileSync(repo+'/launcher/node/'+form+'/index.js',gd+'/index.js');\n   fs.mkdirSync(path.join(gd,'assets','gallery','arena-dawn.png','sub'),{recursive:true});\n   const port=19000+Math.floor(Math.random()*2000);\n   const env={...process.env,APP_PORT:String(port),APP_BASE_DIR:gd,DRIFTLINE_UPDATE:'0',LOW_MEM:'1'};\n   delete env.SERVER_PORT;delete env.PORT;\n   const child=spawn('node',[gd+'/index.js'],{cwd:gd,env,stdio:['ignore','pipe','pipe']});\n   let log='';child.stdout.on('data',c=>log+=c);child.stderr.on('data',c=>log+=c);\n   const req=(method,p,body)=>new Promise((resolve)=>{\n     const r=http.request({host:'127.0.0.1',port,path:p,method,headers:{'Content-Type':'application/json'}},(res)=>{res.resume();res.on('end',()=>resolve(res.statusCode));});\n     r.on('error',()=>resolve(0));if(body)r.write(body);r.end();\n   });\n   let up=false;\n   for(let i=0;i<50;i++){if(await req('GET','/api/status')===200){up=true;break;}await sleep(200);}\n   check(form+'-live-up',up);\n   const big='{\"name\":\"a\",\"score\":1}'+' '.repeat(100000);\n   check(form+'-post-oversize-413',await req('POST','/api/score',big)===413);\n   let postOk=false;for(let i=0;i<25;i++){if(await req('POST','/api/score','{\"name\":\"a\",\"score\":1}')===201){postOk=true;break;}await sleep(200);}check(form+'-post-normal-201',postOk);\n   for(let i=0;i<3;i++)await req('GET','/gallery/img/arena-dawn.png');\n   const leaks=fs.readdirSync(path.join(gd,'assets','gallery')).filter(n=>n.includes('.tmp-'));\n   check(form+'-gallery-no-tmp-leak',leaks.length===0);\n   child.kill('SIGKILL');\n   await sleep(100);\n }\n // retired node template: extract, run server, surrogate+oversize board+materialize leak\n const src=fs.readFileSync(repo+'/retired_node.go','utf8');\n let tpl=src.split(\"const retiredJSTemplate = `\")[1];tpl=tpl.slice(0,tpl.lastIndexOf('`')).replace('String.raw` + \"`__SITE_JSON__`\" + `',\"'{}'\");\n const rd=fs.mkdtempSync(path.join(os.tmpdir(),'rd8-'));\n fs.writeFileSync(path.join(rd,'index.js'),tpl);\n fs.mkdirSync(path.join(rd,'.local','state'),{recursive:true});\n const rows=Array.from({length:20000},()=>({name:'x',score:1,at:1}));\n fs.writeFileSync(path.join(rd,'.local','state','driftline.json'),JSON.stringify({scores:rows}));\n fs.mkdirSync(path.join(rd,'assets','gallery','arena-dawn.png','sub'),{recursive:true});\n const port=21000+Math.floor(Math.random()*2000);\n const child=spawn('node',[path.join(rd,'index.js'),'--port',String(port)],{cwd:rd,stdio:['ignore','pipe','pipe']});\n let log='';child.stdout.on('data',c=>log+=c);child.stderr.on('data',c=>log+=c);\n const req=(method,p,body)=>new Promise((resolve)=>{\n   const r=http.request({host:'127.0.0.1',port,path:p,method,headers:{'Content-Type':'application/json'}},(res)=>{let b='';res.on('data',c=>b+=c);res.on('end',()=>resolve([res.statusCode,b]));});\n   r.on('error',()=>resolve([0,'']));if(body)r.write(body);r.end();\n });\n let up=false;\n for(let i=0;i<50;i++){const [st]=await req('GET','/api/status');if(st===200){up=true;break;}await sleep(200);}\n check('retired-node-up-oversize-board',up);\n const [st1]=await req('POST','/api/score',JSON.stringify({name:'\\ud800x',score:7}));\n check('retired-node-surrogate-post',st1===201);\n const [st2,body2]=await req('GET','/leaderboard');\n check('retired-node-leaderboard-ok',st2===200&&body2.includes('x'));\n await sleep(1500);\n let leaks=[];\n const walk=(dir)=>{for(const n of fs.readdirSync(dir)){const f=path.join(dir,n);if(fs.statSync(f).isDirectory())walk(f);else if(n.includes('.tmp-'))leaks.push(f);}};\n if(fs.existsSync(path.join(rd,'assets')))walk(path.join(rd,'assets'));\n check('retired-node-materialize-no-tmp-leak',leaks.length===0);\n child.kill('SIGKILL');\n console.log('FAILS',fails);\n process.exit(fails.length?1:0);\n}\nmain().catch(e=>{console.log('ERROR',e);process.exit(1);});\n"

func TestBugfix8DLauncherNodeHarness(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	repo, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "harness.js")
	if err := os.WriteFile(script, []byte(bugfix8DNodeHarness), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("node", script, repo)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node harness failed: %v\n%s", err, out)
	}
	t.Logf("\n%s", out)
}

// Source pins for paths the harnesses cannot drive without a
// real connector/engine: generation checks at the watcher
// spawn site, cached-copy reuse, packDigest guard, slow-boot
// no-companion-bind, and retirement write guards.
func TestBugfix8DDisciplinePins(t *testing.T) {
	files := map[string][]string{
		"launcher/python/classic/app.py": {
			"gen == state[\"gen\"]", "reusing cached connector copy",
			"return _hash_file(path)", "ARGO_AUTH",
		},
		"launcher/node/classic/index.js": {
			"mineGen === state.gen", "reusing cached connector copy",
			"return hashFileSync(p)", "ARGO_AUTH", "lstatSync(current)",
		},
		"launcher/python/thin/app.py": {
			"e_machine", "was revoked; not using it",
			"hang_logged", "_score_body",
		},
		"launcher/node/thin/index.js": {
			"e_machine", "was revoked; not using it",
			"hangWait", "total > 4096",
		},
		"launcher/python/offline/app.py": {"_score_body"},
		"launcher/node/offline/index.js": {"total > 4096"},
		"retired_python.go":              {"0xD800", "262144"},
		"retired_node.go":                {"\\ud800-\\udfff", "262144"},
		"retire.go": {
			"readBoundedRegular", "O_NOFOLLOW", "CreateTemp",
		},
	}
	for rel, markers := range files {
		body, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		for _, marker := range markers {
			if !strings.Contains(string(body), marker) {
				t.Errorf("%s missing discipline marker %q", rel, marker)
			}
		}
	}
}

// Retirement reads must never block on a FIFO or read an
// oversized file unbounded, and a symlinked manifest must
// not be written through.
func TestBugfix8DRetireBoundedReads(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := exec.Command("mkfifo", fifo).Run(); err != nil {
		t.Skip("mkfifo unavailable")
	}
	done := make(chan bool, 1)
	go func() {
		_, ok := readBoundedRegular(fifo, 1<<20)
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("FIFO accepted as regular file")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readBoundedRegular blocked on FIFO")
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, make([]byte, 1<<20+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := readBoundedRegular(big, 1<<20); ok {
		t.Fatal("oversized file accepted")
	}
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "requirements.txt")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	writeManifestIfChanged(link, "replaced")
	body, err := os.ReadFile(victim)
	if err != nil || string(body) != "keep" {
		t.Fatalf("symlinked manifest written through: %q %v", body, err)
	}
}
