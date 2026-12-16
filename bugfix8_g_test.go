package main

// fix8 G组钉子（hunt9 team15 签名/撤销/prev）：net prev 只活
// 一跳（同摘要新计数清 prev、新鲜路径复查地板）、记录落盘
// 失败内存闩锁、同字节清单配坏 .sig 回落已验摘要（新字节
// 坏签名仍硬拒、封 .sig 只冻结）、openFresh 重试双期望、
// manifestDigest 逐条跳过坏条目、信封/条目键名大小写精确、
// 地板计数钳安全整数域、摘要空白不修剪。签名供给走
// httptest 真签名清单（复用 fix7 helper，三仓同文）。

import (
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bugfix8Supply is bugfix7Supply plus a corrupt-signature
// override: sigOverride, when non-nil, is served verbatim
// instead of a real signature over the current manifest.
type bugfix8Supply struct {
	priv        ed25519.PrivateKey
	keyID       string
	name        string
	manifest    []byte
	sigOverride []byte
	sigCode     int
	moduleCodes []int
	moduleHits  int
	url         string
}

func (sup *bugfix8Supply) start(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/assets.json":
				_, _ = w.Write(sup.manifest)
			case "/assets.json.sig":
				if sup.sigCode != 0 && sup.sigCode != 200 {
					w.WriteHeader(sup.sigCode)
					return
				}
				if sup.sigOverride != nil {
					_, _ = w.Write(sup.sigOverride)
					return
				}
				_, _ = w.Write(bugfix7Sig(sup.priv, sup.keyID, sup.manifest))
			case "/lib/" + sup.name:
				sup.moduleHits++
				code := 200
				if len(sup.moduleCodes) > 0 {
					code = sup.moduleCodes[0]
					if len(sup.moduleCodes) > 1 {
						sup.moduleCodes = sup.moduleCodes[1:]
					}
				}
				if code != 200 {
					w.WriteHeader(code)
					return
				}
				fmt.Fprint(w, "module-bytes")
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
	t.Cleanup(srv.Close)
	sup.url = srv.URL
	t.Setenv("DRIFTLINE_UPDATE", "")
	t.Setenv("DRIFTLINE_UPDATE_URL", srv.URL+"/lib")
}

// P2-1: prev lives exactly one hop. A newer counter that
// re-affirms the same digest clears prev (it used to keep
// prev forever, so counter100 still dlopened counter10
// bytes); re-verifying the very same manifest keeps it
// (same publish window). A launcher floor past the recorded
// counter also kills prev on the fresh path.
func TestBugfix8GPrevOneHopOnly(t *testing.T) {
	name := bugfix7ArchName(t)
	digestA := strings.Repeat("a", 64)
	digestB := strings.Repeat("b", 64)
	digestC := strings.Repeat("c", 64)
	priv, keyID := bugfix7InstallKey(t)
	sup := &bugfix8Supply{priv: priv, keyID: keyID, name: name}
	sup.start(t)
	s := bugfix7State(t)

	serve := func(counter int64, digest string) (string, string) {
		t.Helper()
		sup.manifest = bugfix7Manifest(keyID, counter,
			bugfix7Asset(name, digest))
		stream, want, prev, reason := s.openNetPluginStreamPrev()
		if stream == nil || reason != "" {
			t.Fatalf("counter%d: stream=%v reason=%q",
				counter, stream != nil, reason)
		}
		stream.Close()
		return want, prev
	}

	if want, prev := serve(10, digestA); want != digestA || prev != "" {
		t.Fatalf("counter10 want=%q prev=%q", want, prev)
	}
	if want, prev := serve(11, digestB); want != digestB || prev != digestA {
		t.Fatalf("counter11 want=%q prev=%q, want prev=A one hop", want, prev)
	}
	// Same manifest re-verified: still the same publish window.
	if _, prev := serve(11, digestB); prev != digestA {
		t.Fatalf("counter11 re-verify prev=%q, want A kept", prev)
	}
	// Newer counter, same digest: prev dies here, not at 100.
	if want, prev := serve(12, digestB); want != digestB || prev != "" {
		t.Fatalf("counter12 same digest want=%q prev=%q, want prev cleared",
			want, prev)
	}
	if rec, ok := s.loadNetManifestRecord(); !ok || rec.PrevDigest != "" {
		t.Fatalf("record after counter12 prev=%q ok=%v, want cleared",
			rec.PrevDigest, ok)
	}
	if _, prev := serve(100, digestB); prev != "" {
		t.Fatalf("counter100 prev=%q, want long dead", prev)
	}
	// A genuinely new digest gets its own one hop, then dies.
	if _, prev := serve(101, digestC); prev != digestB {
		t.Fatalf("counter101 prev=%q, want B", prev)
	}
	if _, prev := serve(102, digestC); prev != "" {
		t.Fatalf("counter102 prev=%q, want cleared", prev)
	}

	// Floor past the recorded counter kills prev on the
	// fresh path even if the record still carries it.
	s2 := bugfix7State(t)
	body10 := bugfix7Manifest(keyID, 10, bugfix7Asset(name, digestA))
	body11 := bugfix7Manifest(keyID, 11, bugfix7Asset(name, digestB))
	if !s2.checkVerifiedManifest(body10, 10, name, digestA) ||
		!s2.checkVerifiedManifest(body11, 11, name, digestB) {
		t.Fatal("floor subcase record refused")
	}
	dir := filepath.Dir(s2.relayWantPath())
	floor := fmt.Sprintf(`{"_rollback_counter":"12","_index_sha256":%q}`,
		strings.Repeat("d", 64))
	if err := os.WriteFile(filepath.Join(dir, "driftline-assets.json"),
		[]byte(floor), 0600); err != nil {
		t.Fatal(err)
	}
	stream, want, prev, reason := s2.openFreshNetModuleStream(
		sup.url+"/lib", name, digestB)
	if stream == nil || reason != "" {
		t.Fatalf("fresh past floor: stream=%v reason=%q",
			stream != nil, reason)
	}
	stream.Close()
	if want != digestB || prev != "" {
		t.Fatalf("fresh past floor want=%q prev=%q, want prev dropped",
			want, prev)
	}
}

// P2-2: a verified revocation/counter advance whose record
// cannot be persisted must latch in memory: the old record
// left on disk must not resurrect the module through the
// fallback, and a replay after the directory is writable
// again must still refuse. Once writable, re-verifying the
// latched manifest persists it (heal).
func TestBugfix8GRecordStoreFailureLatches(t *testing.T) {
	name := bugfix7ArchName(t)
	digestA := strings.Repeat("a", 64)
	digestB := strings.Repeat("b", 64)
	_, keyID := bugfix7InstallKey(t)
	body10 := bugfix7Manifest(keyID, 10, bugfix7Asset(name, digestA))
	body11B := bugfix7Manifest(keyID, 11, bugfix7Asset(name, digestB))
	body11Revoke := bugfix7Manifest(keyID, 11, "")

	failStore := func(fail bool) {
		if fail {
			netManifestRecordStoreHook = func() error {
				return fmt.Errorf("injected store failure")
			}
		} else {
			netManifestRecordStoreHook = nil
		}
	}
	t.Cleanup(func() { netManifestRecordStoreHook = nil })

	// Revocation seen, store fails: fallback and replay dead.
	s := bugfix7State(t)
	if !s.checkVerifiedManifest(body10, 10, name, digestA) {
		t.Fatal("counter10 refused")
	}
	failStore(true)
	if s.checkVerifiedManifest(body11Revoke, 11, name, "") {
		t.Fatal("revocation accepted although record could not persist")
	}
	if _, ok := s.cachedManifestDigest(name); ok {
		t.Fatal("cached fallback resurrected revoked module after store failure")
	}
	if _, ok := s.recordedVerifiedManifest(body10, name); ok {
		t.Fatal("exact-bytes fallback resurrected revoked module")
	}
	if s.checkVerifiedManifest(body10, 10, name, digestA) {
		t.Fatal("replay accepted while store failing")
	}
	failStore(false)
	if s.checkVerifiedManifest(body10, 10, name, digestA) {
		t.Fatal("replay accepted after store recovered (latch lost)")
	}
	if _, ok := s.cachedManifestDigest(name); ok {
		t.Fatal("cached fallback resurrected after store recovered")
	}
	// Re-verifying the latched revocation heals the record.
	if !s.checkVerifiedManifest(body11Revoke, 11, name, "") {
		t.Fatal("latched revocation re-verify refused after recovery")
	}
	if rec, ok := s.loadNetManifestRecordDisk(); !ok ||
		rec.Counter != 11 || !rec.Revoked {
		t.Fatalf("healed disk record = %+v ok=%v, want counter11 revoked",
			rec, ok)
	}

	// Counter advance seen, store fails: fallback freezes at
	// the NEW verified digest, never the superseded one.
	s2 := bugfix7State(t)
	if !s2.checkVerifiedManifest(body10, 10, name, digestA) {
		t.Fatal("advance subcase counter10 refused")
	}
	failStore(true)
	if s2.checkVerifiedManifest(body11B, 11, name, digestB) {
		t.Fatal("counter11 accepted although record could not persist")
	}
	if got, ok := s2.cachedManifestDigest(name); !ok || got != digestB {
		t.Fatalf("cached after failed advance = %q ok=%v, want latched B",
			got, ok)
	}
	failStore(false)
	if s2.checkVerifiedManifest(body10, 10, name, digestA) {
		t.Fatal("replay of superseded counter10 accepted after recovery")
	}
	if !s2.checkVerifiedManifest(body11B, 11, name, digestB) {
		t.Fatal("latched counter11 re-verify refused after recovery")
	}
	if rec, ok := s2.loadNetManifestRecordDisk(); !ok ||
		rec.Counter != 11 || rec.Digest != digestB ||
		rec.PrevDigest != digestA {
		t.Fatalf("healed advance record = %+v ok=%v, want 11/B prev A",
			rec, ok)
	}
}

// P3-1: a corrupt/misaligned .sig over the exact bytes
// verified before freezes at the recorded digest (same as
// blocking .sig); a bad signature over NEW bytes still
// hard-refuses, and blocking .sig only ever freezes.
func TestBugfix8GCorruptSigSameBytesFreezes(t *testing.T) {
	name := bugfix7ArchName(t)
	digestA := strings.Repeat("a", 64)
	digestB := strings.Repeat("b", 64)
	priv, keyID := bugfix7InstallKey(t)
	sup := &bugfix8Supply{priv: priv, keyID: keyID, name: name}
	sup.start(t)
	s := bugfix7State(t)

	sup.manifest = bugfix7Manifest(keyID, 10, bugfix7Asset(name, digestA))
	stream, want, reason := s.openNetPluginStream()
	if stream == nil || want != digestA || reason != "" {
		t.Fatalf("counter10 stream=%v want=%q reason=%q",
			stream != nil, want, reason)
	}
	stream.Close()

	// Same bytes, garbage .sig (200): freeze at A, no refusal.
	sup.sigOverride = []byte(`{"alg":"ed25519","key_id":"x","signature":"AAAA"}`)
	stream, want, reason = s.openNetPluginStream()
	if stream == nil || want != digestA || reason != "" {
		t.Fatalf("same bytes garbage sig: stream=%v want=%q reason=%q, "+
			"want frozen A", stream != nil, want, reason)
	}
	stream.Close()
	// Same bytes, old/misaligned .sig (valid sig, other bytes).
	other := bugfix7Manifest(keyID, 11, bugfix7Asset(name, digestB))
	sup.sigOverride = bugfix7Sig(priv, keyID, other)
	stream, want, reason = s.openNetPluginStream()
	if stream == nil || want != digestA || reason != "" {
		t.Fatalf("same bytes misaligned sig: stream=%v want=%q reason=%q",
			stream != nil, want, reason)
	}
	stream.Close()

	// New bytes, bad signature: hard refuse, no module fetch.
	sup.manifest = other
	sup.sigOverride = []byte(`{"alg":"ed25519","key_id":"x","signature":"AAAA"}`)
	hits := sup.moduleHits
	stream, _, reason = s.openNetPluginStream()
	if stream != nil || reason != "refused" || sup.moduleHits != hits {
		t.Fatalf("new bytes bad sig: stream=%v reason=%q hits=%d, "+
			"want refused/no fetch", stream != nil, reason, sup.moduleHits)
	}
	// Blocking .sig for the new manifest: freeze at A only.
	sup.sigOverride = nil
	sup.sigCode = http.StatusNotFound
	stream, want, reason = s.openNetPluginStream()
	if stream == nil || want != digestA || reason != "" {
		t.Fatalf("sig blocked: stream=%v want=%q reason=%q, want frozen A",
			stream != nil, want, reason)
	}
	stream.Close()
	sup.sigCode = 0
	// The real signature for counter11 then heals forward.
	stream, want, reason = s.openNetPluginStream()
	if stream == nil || want != digestB || reason != "" {
		t.Fatalf("counter11 healed: stream=%v want=%q reason=%q",
			stream != nil, want, reason)
	}
	stream.Close()
}

// P3-2: the prev retry after a module 404 must carry BOTH
// expectations -- the retry may serve fresh bytes (skew
// healed) or prev bytes; either must pass the load boundary.
func TestBugfix8GFreshRetryDualExpectation(t *testing.T) {
	name := bugfix7ArchName(t)
	digestA := strings.Repeat("a", 64)
	digestB := strings.Repeat("b", 64)
	priv, keyID := bugfix7InstallKey(t)
	sup := &bugfix8Supply{priv: priv, keyID: keyID, name: name}
	sup.start(t)
	s := bugfix7State(t)

	sup.manifest = bugfix7Manifest(keyID, 10, bugfix7Asset(name, digestA))
	stream, _, _ := s.openNetPluginStream()
	if stream == nil {
		t.Fatal("counter10 refused")
	}
	stream.Close()

	sup.manifest = bugfix7Manifest(keyID, 11, bugfix7Asset(name, digestB))
	sup.moduleCodes = []int{404, 200}
	stream, want, prev, reason := s.openNetPluginStreamPrev()
	if stream == nil || reason != "" {
		t.Fatalf("retry: stream=%v reason=%q", stream != nil, reason)
	}
	stream.Close()
	got := map[string]bool{want: true, prev: true}
	if !got[digestA] || !got[digestB] || want == prev {
		t.Fatalf("retry expectation want=%q prev=%q, want both A and B",
			want, prev)
	}
	if digests, ok := parseWantDigests(want + "," + prev); !ok ||
		len(digests) != 2 {
		t.Fatalf("load-boundary digests %v ok=%v, want dual", digests, ok)
	}
}

// P3-3/4/6: manifestDigest judges only this asset, entry by
// entry: a malformed unrelated entry (or case-variant keys)
// must not poison the whole table into a sticky revocation;
// a whitespace-padded digest is not trimmed into validity
// (launcher口径), uppercase still folds.
func TestBugfix8GManifestDigestPerEntry(t *testing.T) {
	a := strings.Repeat("a", 64)
	good := `{"name":"net-x86.so","sha256":"` + a + `"}`
	for name, body := range map[string]string{
		"unrelated numeric digest": `{"assets":[{"name":"engine.so","sha256":123},` + good + `]}`,
		"unrelated numeric name":   `{"assets":[{"name":123,"sha256":"` + a + `"},` + good + `]}`,
		"null and string entries":  `{"assets":[null,"junk",42,` + good + `]}`,
		"case-variant unrelated":   `{"assets":[{"Name":"net-x86.so","SHA256":"` + strings.Repeat("b", 64) + `"},` + good + `]}`,
		"uppercase digest":         `{"assets":[{"name":"net-x86.so","sha256":"` + strings.ToUpper(a) + `"}]}`,
	} {
		if got := manifestDigest([]byte(body), "net-x86.so"); got != a {
			t.Fatalf("%s: manifestDigest=%q, want %q", name, got, a)
		}
	}
	for name, body := range map[string]string{
		"assets object":     `{"assets":{"name":"net-x86.so","sha256":"` + a + `"}}`,
		"assets string":     `{"assets":"net-x86.so"}`,
		"assets null":       `{"assets":null}`,
		"case-variant top":  `{"Assets":[` + good + `]}`,
		"case-variant only": `{"assets":[{"Name":"net-x86.so","SHA256":"` + a + `"}]}`,
		"own numeric":       `{"assets":[{"name":"net-x86.so","sha256":123}]}`,
		"absent":            `{"assets":[]}`,
	} {
		if got := manifestDigest([]byte(body), "net-x86.so"); got != "" {
			t.Fatalf("%s: manifestDigest=%q, want empty", name, got)
		}
	}
	// Padded digest: not trimmed into a valid digest.
	padded := manifestDigest([]byte(
		`{"assets":[{"name":"net-x86.so","sha256":" `+a+` "}]}`),
		"net-x86.so")
	if validSHA256Hex(padded) {
		t.Fatalf("padded digest %q accepted as valid", padded)
	}
	// Blank entries still skipped in either position (fix7 pin
	// shape), padded non-blank conflicts with a good duplicate.
	blank := `{"assets":[{"name":"net-x86.so","sha256":"  "},` + good + `]}`
	if got := manifestDigest([]byte(blank), "net-x86.so"); got != a {
		t.Fatalf("blank-first manifestDigest=%q, want %q", got, a)
	}
}

// P3-4: envelope and signature keys are exact-case, the
// launcher口径. Go struct decoding used to accept
// {"Version":1,...} and let a case-variant duplicate
// override the exact key. Exact duplicate keys keep
// last-wins (py/node same; hunt9 fake, pinned not changed).
func TestBugfix8GEnvelopeExactKeys(t *testing.T) {
	priv, keyID := bugfix7InstallKey(t)
	expires := time.Now().Add(time.Hour).Unix()
	good := bugfix7Manifest(keyID, 5, "")
	if !bugfix7Verify(good, bugfix7Sig(priv, keyID, good)) {
		t.Fatal("exact-key envelope refused")
	}
	for name, body := range map[string]string{
		"all case-variant": fmt.Sprintf(
			`{"Version":1,"Key_ID":%q,"Rollback_Counter":5,"Expires_At":%d,"assets":[]}`,
			keyID, expires),
		"variant overrides exact": fmt.Sprintf(
			`{"version":2,"Version":1,"key_id":%q,"rollback_counter":5,"expires_at":%d,"assets":[]}`,
			keyID, expires),
		"variant counter only": fmt.Sprintf(
			`{"version":1,"key_id":%q,"Rollback_Counter":5,"expires_at":%d,"assets":[]}`,
			keyID, expires),
		"variant assets only": fmt.Sprintf(
			`{"version":1,"key_id":%q,"rollback_counter":5,"expires_at":%d,"Assets":[]}`,
			keyID, expires),
	} {
		b := []byte(body)
		if bugfix7Verify(b, bugfix7Sig(priv, keyID, b)) {
			t.Fatalf("%s envelope verified, want exact-key refusal", name)
		}
	}
	// Exact key wins over a case-variant extra (launchers
	// read the exact key and ignore the rest).
	b := []byte(fmt.Sprintf(
		`{"version":1,"Version":2,"key_id":%q,"rollback_counter":5,"expires_at":%d,"assets":[]}`,
		keyID, expires))
	if !bugfix7Verify(b, bugfix7Sig(priv, keyID, b)) {
		t.Fatal("exact version with variant extra refused")
	}
	// Exact duplicate keys: last wins, all segments alike.
	b = []byte(fmt.Sprintf(
		`{"version":2,"version":1,"key_id":%q,"rollback_counter":5,"expires_at":%d,"assets":[]}`,
		keyID, expires))
	if !bugfix7Verify(b, bugfix7Sig(priv, keyID, b)) {
		t.Fatal("exact duplicate last-wins refused")
	}
	// Signature envelope keys are exact too.
	sig := bugfix7Sig(priv, keyID, good)
	var sigObj struct {
		Signature string `json:"signature"`
	}
	// Rebuild a case-variant sig carrying the real signature.
	raw := string(sig)
	start := strings.Index(raw, `"signature":"`) + len(`"signature":"`)
	end := strings.Index(raw[start:], `"`) + start
	variantSig := []byte(fmt.Sprintf(
		`{"Alg":"ed25519","Key_ID":%q,"Signature":%q}`,
		keyID, raw[start:end]))
	_ = sigObj
	if bugfix7Verify(good, variantSig) {
		t.Fatal("case-variant signature envelope verified")
	}
	// Counter extraction is exact-key too.
	if counter, exp := manifestEnvelopeCounter([]byte(
		`{"Rollback_Counter":5,"Expires_At":9}`)); counter != 0 || exp != 0 {
		t.Fatalf("variant counter extraction = %d/%d, want 0/0", counter, exp)
	}
	if counter, exp := manifestEnvelopeCounter([]byte(
		`{"rollback_counter":5,"expires_at":9}`)); counter != 5 || exp != 9 {
		t.Fatalf("exact counter extraction = %d/%d, want 5/9", counter, exp)
	}
}

// P3-5: a floor counter past the JS safe-integer domain is
// poison, not a floor: no future envelope can ever reach
// it, so honouring it bricks the net segment forever. A
// poisoned first spelling must not swallow a good second.
func TestBugfix8GFloorSafeIntegerDomain(t *testing.T) {
	const maxSafe = int64(9007199254740991)
	write := func(s *runtimeState, file, body string) {
		t.Helper()
		dir := filepath.Dir(s.relayWantPath())
		if err := os.WriteFile(filepath.Join(dir, file),
			[]byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct{ file, body string }{
		"string past safe": {"driftline-assets.json",
			`{"_rollback_counter":"9007199254740993"}`},
		"numeric past safe": {"index-cache.json",
			`{"rollback_counter":9007199254740993}`},
		"string 2^53": {"driftline-assets.json",
			`{"_rollback_counter":"9007199254740992"}`},
	} {
		s := bugfix7State(t)
		write(s, tc.file, tc.body)
		if floor, _ := s.launcherCounterFloor(); floor != 0 {
			t.Fatalf("%s: floor=%d, want poison ignored (0)", name, floor)
		}
	}
	// Max safe itself is a real floor.
	s := bugfix7State(t)
	write(s, "driftline-assets.json",
		`{"_rollback_counter":"9007199254740991"}`)
	if floor, _ := s.launcherCounterFloor(); floor != maxSafe {
		t.Fatalf("max-safe floor=%d, want %d", floor, maxSafe)
	}
	// Poisoned first spelling, good second: good one wins.
	s2 := bugfix7State(t)
	write(s2, "driftline-assets.json",
		`{"_rollback_counter":"9007199254740993","rollback_counter":60}`)
	if floor, _ := s2.launcherCounterFloor(); floor != 60 {
		t.Fatalf("poison-first floor=%d, want 60", floor)
	}
	// A verified counter past the domain never records, and a
	// hand-poisoned record file is not a usable fallback.
	digest := strings.Repeat("a", 64)
	s3 := bugfix7State(t)
	if s3.checkVerifiedManifest([]byte(`{"rollback_counter":1}`),
		maxSafe+2, "net-x86.so", digest) {
		t.Fatal("past-safe counter recorded")
	}
	rec := fmt.Sprintf(`{"counter":9007199254740993,"body_sha256":%q,`+
		`"asset":"net-x86.so","digest":%q}`,
		strings.Repeat("b", 64), digest)
	if err := os.WriteFile(s3.netManifestRecordPath(),
		[]byte(rec), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := s3.cachedManifestDigest("net-x86.so"); ok {
		t.Fatal("past-safe record offered as cached fallback")
	}
}
