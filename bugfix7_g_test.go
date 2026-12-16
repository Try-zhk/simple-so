package main

// fix7 G组钉子：已验撤销记账、回落跨段地板、等计数地板、
// 记录落盘失败、net prev 摘要、信封类型统一、manifestDigest
// 空条目对称、UUID 旧派生识别全（大写/影子候选/常量种子/
// env 复活警告）。签名供给走 httptest 真签名清单，缓存样本
// 按启动器真实形状（driftline-assets.json 字符串计数 /
// index-cache.json 数字计数）。

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bugfix7InstallKey installs a fresh test signing key as the
// release key and returns its key_id. The prefix differs per
// repo (128mb/big), so probe which one verifyManifest binds.
func bugfix7InstallKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	saved := releaseKeys
	t.Cleanup(func() { releaseKeys = saved })
	releaseKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	sum := sha256.Sum256(pub)
	fp := hex.EncodeToString(sum[:])[:12]
	for _, prefix := range []string{
		"driftline-release-128mb-", "driftline-release-big-",
	} {
		keyID := prefix + fp
		body := bugfix7Manifest(keyID, 1, "")
		if bugfix7Verify(body, bugfix7Sig(priv, keyID, body)) {
			return priv, keyID
		}
	}
	t.Fatal("no key_id prefix verified for this repo")
	return nil, ""
}

func bugfix7Verify(body, sig []byte) bool {
	return verifyManifest(body, sig)
}

func bugfix7Sig(priv ed25519.PrivateKey, keyID string, body []byte) []byte {
	return []byte(fmt.Sprintf(
		`{"alg":"ed25519","key_id":%q,"signature":%q}`, keyID,
		base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))))
}

// bugfix7Manifest builds a signed-envelope body. assets is the
// raw JSON array contents ("" = no assets, i.e. revocation).
func bugfix7Manifest(keyID string, counter int64, assets string) []byte {
	return []byte(fmt.Sprintf(
		`{"version":1,"key_id":%q,"rollback_counter":%d,`+
			`"expires_at":%d,"assets":[%s]}`,
		keyID, counter, time.Now().Add(time.Hour).Unix(), assets))
}

func bugfix7Asset(name, digest string) string {
	return fmt.Sprintf(`{"name":%q,"sha256":%q}`, name, digest)
}

type bugfix7Supply struct {
	priv         ed25519.PrivateKey
	keyID        string
	name         string
	manifest     []byte
	manifestCode int
	sigCode      int
	moduleCodes  []int // consumed in order; last repeats
	moduleHits   int
}

func (sup *bugfix7Supply) start(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/assets.json":
				if sup.manifestCode != 0 && sup.manifestCode != 200 {
					w.WriteHeader(sup.manifestCode)
					return
				}
				_, _ = w.Write(sup.manifest)
			case "/assets.json.sig":
				if sup.sigCode != 0 && sup.sigCode != 200 {
					w.WriteHeader(sup.sigCode)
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
	t.Setenv("DRIFTLINE_UPDATE", "")
	t.Setenv("DRIFTLINE_UPDATE_URL", srv.URL+"/lib")
}

func bugfix7State(t *testing.T) *runtimeState {
	t.Helper()
	base := tempDirRetry(t)
	return bugfix6GState(t, base, filepath.Join(base, ".local", "state"))
}

func bugfix7ArchName(t *testing.T) string {
	t.Helper()
	arch := netArch()
	if arch == "" {
		t.Skip("unsupported arch")
	}
	return "net-" + arch + ".so"
}

// P1 (team15): a verified revocation must be recorded, or
// replaying the old manifest / blocking .sig / blocking the
// manifest resurrects the revoked module.
func TestBugfix7GVerifiedRevocationRecorded(t *testing.T) {
	name := bugfix7ArchName(t)
	digest := strings.Repeat("a", 64)
	priv, keyID := bugfix7InstallKey(t)
	sup := &bugfix7Supply{priv: priv, keyID: keyID, name: name}
	sup.start(t)
	s := bugfix7State(t)

	sup.manifest = bugfix7Manifest(keyID, 10, bugfix7Asset(name, digest))
	stream, want, reason := s.openNetPluginStream()
	if stream == nil || want != digest || reason != "" {
		t.Fatalf("counter10: stream=%v want=%q reason=%q",
			stream != nil, want, reason)
	}
	stream.Close()

	// Counter11 revokes the asset (no net entry).
	sup.manifest = bugfix7Manifest(keyID, 11, "")
	hits := sup.moduleHits
	stream, _, reason = s.openNetPluginStream()
	if stream != nil || reason != "refused" || sup.moduleHits != hits {
		t.Fatalf("revocation: stream=%v reason=%q hits=%d, want refused/no fetch",
			stream != nil, reason, sup.moduleHits)
	}
	if _, ok := s.cachedManifestDigest(name); ok {
		t.Fatal("cached digest still offered after verified revocation")
	}

	// Replay of the counter10 manifest must not resurrect it.
	sup.manifest = bugfix7Manifest(keyID, 10, bugfix7Asset(name, digest))
	stream, _, reason = s.openNetPluginStream()
	if stream != nil || reason != "refused" {
		t.Fatalf("replay after revocation: stream=%v reason=%q, want refused",
			stream != nil, reason)
	}

	// Blocking .sig after the revocation: freeze only, no revival.
	sup.manifest = bugfix7Manifest(keyID, 11, "")
	sup.sigCode = http.StatusNotFound
	stream, _, reason = s.openNetPluginStream()
	if stream != nil || reason != "download" {
		t.Fatalf("sig blocked after revocation: stream=%v reason=%q, want download",
			stream != nil, reason)
	}
	sup.sigCode = 0

	// Blocking the manifest itself: same.
	sup.manifestCode = http.StatusInternalServerError
	stream, _, reason = s.openNetPluginStream()
	if stream != nil || reason != "download" {
		t.Fatalf("manifest blocked after revocation: stream=%v reason=%q, want download",
			stream != nil, reason)
	}
	sup.manifestCode = 0

	// A newer manifest re-adding the asset heals the revocation.
	sup.manifest = bugfix7Manifest(keyID, 12, bugfix7Asset(name, digest))
	stream, want, reason = s.openNetPluginStream()
	if stream == nil || want != digest || reason != "" {
		t.Fatalf("counter12 re-add: stream=%v want=%q reason=%q",
			stream != nil, want, reason)
	}
	stream.Close()

	// Bad-digest entry is the same revocation shape.
	s2 := bugfix7State(t)
	sup.manifest = bugfix7Manifest(keyID, 10, bugfix7Asset(name, digest))
	stream, _, _ = s2.openNetPluginStream()
	if stream == nil {
		t.Fatal("bad-digest subcase counter10 refused")
	}
	stream.Close()
	sup.manifest = bugfix7Manifest(keyID, 11, bugfix7Asset(name, "zz"))
	stream, _, reason = s2.openNetPluginStream()
	if stream != nil || reason != "refused" {
		t.Fatalf("bad-digest revocation: stream=%v reason=%q", stream != nil, reason)
	}
	sup.manifestCode = http.StatusInternalServerError
	stream, _, reason = s2.openNetPluginStream()
	if stream != nil || reason != "download" {
		t.Fatalf("manifest blocked after bad-digest revocation: stream=%v reason=%q",
			stream != nil, reason)
	}
	sup.manifestCode = 0
}

// P2 (team15): fallback paths must honour the cross-segment
// launcher floor, not just the net record. Blocking the
// manifest/.sig after the floor advanced must not keep the
// old module alive. Without a revocation/floor event the
// .sig fallback still freezes (does not hard-refuse).
func TestBugfix7GFallbackRespectsLauncherFloor(t *testing.T) {
	name := bugfix7ArchName(t)
	digest := strings.Repeat("a", 64)
	priv, keyID := bugfix7InstallKey(t)
	sup := &bugfix7Supply{priv: priv, keyID: keyID, name: name}
	sup.start(t)

	writeFloor := func(s *runtimeState, counter int64, sha string) {
		t.Helper()
		dir := filepath.Dir(s.relayWantPath())
		cache := fmt.Sprintf(
			`{"engine-x86.so":%q,"_rollback_counter":%q,"_index_sha256":%q}`,
			strings.Repeat("c", 64), fmt.Sprint(counter), sha)
		if sha == "" {
			cache = fmt.Sprintf(`{"_rollback_counter":%q}`,
				fmt.Sprint(counter))
		}
		if err := os.WriteFile(filepath.Join(dir, "driftline-assets.json"),
			[]byte(cache), 0600); err != nil {
			t.Fatal(err)
		}
	}
	record10 := func(s *runtimeState) []byte {
		t.Helper()
		body := []byte(fmt.Sprintf(
			`{"version":1,"rollback_counter":10,"expires_at":%d}`,
			time.Now().Add(-time.Hour).Unix()))
		if !s.checkVerifiedManifest(body, 10, name, digest) {
			t.Fatal("record counter10 refused")
		}
		return body
	}

	// Floor advanced to 20: cached + expired fallbacks die,
	// manifest/.sig blockage yields download, never the old digest.
	s := bugfix7State(t)
	expired10 := record10(s)
	writeFloor(s, 20, strings.Repeat("b", 64))
	if _, ok := s.cachedManifestDigest(name); ok {
		t.Fatal("cached fallback below launcher floor offered")
	}
	if _, ok := s.expiredVerifiedManifest(expired10, name); ok {
		t.Fatal("expired fallback below launcher floor offered")
	}
	sup.manifest = bugfix7Manifest(keyID, 20, bugfix7Asset(name, digest))
	sup.manifestCode = http.StatusInternalServerError
	if stream, _, reason := s.openNetPluginStream(); stream != nil || reason != "download" {
		t.Fatalf("manifest blocked past floor: stream=%v reason=%q",
			stream != nil, reason)
	}
	sup.manifestCode = 0
	sup.sigCode = http.StatusNotFound
	if stream, _, reason := s.openNetPluginStream(); stream != nil || reason != "download" {
		t.Fatalf("sig blocked past floor: stream=%v reason=%q",
			stream != nil, reason)
	}
	sup.sigCode = 0

	// Equal floor, same index hash: fallback still freezes fine.
	s2 := bugfix7State(t)
	body10 := record10(s2)
	sum := sha256.Sum256(body10)
	writeFloor(s2, 10, hex.EncodeToString(sum[:]))
	if got, ok := s2.cachedManifestDigest(name); !ok || got != digest {
		t.Fatalf("equal floor same hash cached = %q ok=%v", got, ok)
	}
	// Equal floor, different hash (conflict): no fallback.
	writeFloor(s2, 10, strings.Repeat("b", 64))
	if _, ok := s2.cachedManifestDigest(name); ok {
		t.Fatal("cached fallback at equal floor with different hash offered")
	}
	// Equal floor, missing hash: no fallback (P3 equal-count floor).
	writeFloor(s2, 10, "")
	if _, ok := s2.cachedManifestDigest(name); ok {
		t.Fatal("cached fallback at equal floor without hash offered")
	}
	// Record ahead of floor: fallback fine.
	writeFloor(s2, 5, strings.Repeat("b", 64))
	if got, ok := s2.cachedManifestDigest(name); !ok || got != digest {
		t.Fatalf("record ahead of floor cached = %q ok=%v", got, ok)
	}
}

// P3-1: bad first floor key must not swallow the good second
// key; equal-counter floor without a hash refuses different
// bytes (launcher口径), a higher counter heals.
func TestBugfix7GFloorBadFirstKeyAndEqualNoHash(t *testing.T) {
	digest := strings.Repeat("a", 64)
	floorSHA := strings.Repeat("b", 64)

	s := bugfix7State(t)
	dir := filepath.Dir(s.relayWantPath())
	cache := `{"_rollback_counter":"junk","rollback_counter":60,` +
		`"_index_sha256":"junk","index_sha256":"` + floorSHA + `"}`
	if err := os.WriteFile(filepath.Join(dir, "driftline-assets.json"),
		[]byte(cache), 0600); err != nil {
		t.Fatal(err)
	}
	if floor, sha := s.launcherCounterFloor(); floor != 60 || sha != floorSHA {
		t.Fatalf("bad-first-key floor = %d %q, want 60 %q", floor, sha, floorSHA)
	}

	s2 := bugfix7State(t)
	dir2 := filepath.Dir(s2.relayWantPath())
	if err := os.WriteFile(filepath.Join(dir2, "driftline-assets.json"),
		[]byte(`{"_rollback_counter":"60"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if s2.checkVerifiedManifest(
		[]byte(`{"version":1,"rollback_counter":60}`), 60, "net-x86.so", digest) {
		t.Fatal("equal counter without floor hash accepted")
	}
	if !s2.checkVerifiedManifest(
		[]byte(`{"version":1,"rollback_counter":61}`), 61, "net-x86.so", digest) {
		t.Fatal("higher counter above hashless floor refused")
	}
}

// P3-2: record persistence failure must not silently release
// the download (replay window would reopen on restart).
func TestBugfix7GRecordStoreFailureRefuses(t *testing.T) {
	s := bugfix7State(t)
	if err := os.MkdirAll(s.netManifestRecordPath(), 0700); err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	if s.checkVerifiedManifest(
		[]byte(`{"version":1,"rollback_counter":10}`), 10, "net-x86.so", digest) {
		t.Fatal("manifest accepted although counter record could not persist")
	}
	found := false
	for _, line := range consoleLogSnapshot() {
		if strings.Contains(line, "could not be recorded") {
			found = true
		}
	}
	if !found {
		t.Fatal("record persistence failure produced no operator warning")
	}
}

// P3-3: net prev digest. After counter11 is recorded, a
// module fetch failure (CDN skew 404, then old bytes) falls
// back to the prev digest; a revocation clears prev so it
// can never resurrect through this path.
func TestBugfix7GNetPrevDigest(t *testing.T) {
	name := bugfix7ArchName(t)
	digestA := strings.Repeat("a", 64)
	digestB := strings.Repeat("b", 64)
	priv, keyID := bugfix7InstallKey(t)
	sup := &bugfix7Supply{priv: priv, keyID: keyID, name: name}
	sup.start(t)
	s := bugfix7State(t)

	sup.manifest = bugfix7Manifest(keyID, 10, bugfix7Asset(name, digestA))
	stream, want, _ := s.openNetPluginStream()
	if stream == nil || want != digestA {
		t.Fatalf("counter10 want=%q stream=%v", want, stream != nil)
	}
	stream.Close()

	// Counter11 recorded, module 404 once (skew), then serves:
	// prev digest A is the expectation for the retry.
	sup.manifest = bugfix7Manifest(keyID, 11, bugfix7Asset(name, digestB))
	sup.moduleCodes = []int{404, 200}
	stream, want, reason := s.openNetPluginStream()
	if stream == nil || want != digestA || reason != "" {
		t.Fatalf("prev fallback: stream=%v want=%q reason=%q, want prev digest",
			stream != nil, want, reason)
	}
	stream.Close()
	sup.moduleCodes = nil

	// Same counter11 again, module serves (old bytes): the
	// load expectation must include prev so old bytes dlopen
	// instead of dying on digest mismatch. Checked via the
	// prev-aware stream helper the manager uses.
	stream, want, prev, reason := s.openNetPluginStreamPrev()
	if stream == nil || want != digestB || prev != digestA || reason != "" {
		t.Fatalf("prev-aware stream: stream=%v want=%q prev=%q reason=%q",
			stream != nil, want, prev, reason)
	}
	stream.Close()
	// Load boundary accepts either digest, refuses others.
	oldBytes := "old-module-bytes"
	oldSum := sha256.Sum256([]byte(oldBytes))
	oldDigest := hex.EncodeToString(oldSum[:])
	if _, reason := loadNetPluginStream(
		strings.NewReader(oldBytes), digestB+","+oldDigest); reason == "refused" {
		t.Fatal("load refused prev-digest bytes")
	}
	if _, reason := loadNetPluginStream(
		strings.NewReader(oldBytes), digestB+","+digestA); reason != "refused" {
		t.Fatalf("load with wrong digests reason=%q, want refused", reason)
	}

	// Revocation clears prev: counter12 revokes, counter13
	// re-adds B with module 404s -- no prev to fall back to.
	sup.manifest = bugfix7Manifest(keyID, 12, "")
	if stream, _, reason := s.openNetPluginStream(); stream != nil || reason != "refused" {
		t.Fatalf("revoke counter12: stream=%v reason=%q", stream != nil, reason)
	}
	sup.manifest = bugfix7Manifest(keyID, 13, bugfix7Asset(name, digestB))
	sup.moduleCodes = []int{404}
	stream, _, reason = s.openNetPluginStream()
	if stream != nil || reason != "download" {
		t.Fatalf("re-add after revocation with module 404: stream=%v reason=%q, want download (no prev)",
			stream != nil, reason)
	}
	sup.moduleCodes = nil
}

// P3-4: envelope types unified to the strict intersection of
// the py/node launchers: plain safe integers only. Float
// spellings (5.0/1e3), bool version and >2^53 counters that
// one launcher rejects must not verify in the Go segment.
func TestBugfix7GEnvelopeStrictIntegers(t *testing.T) {
	priv, keyID := bugfix7InstallKey(t)
	expires := time.Now().Add(time.Hour).Unix()
	good := bugfix7Manifest(keyID, 5, "")
	if !bugfix7Verify(good, bugfix7Sig(priv, keyID, good)) {
		t.Fatal("plain-integer envelope refused")
	}
	for name, body := range map[string]string{
		"float counter":  fmt.Sprintf(`{"version":1,"key_id":%q,"rollback_counter":5.0,"expires_at":%d,"assets":[]}`, keyID, expires),
		"float version":  fmt.Sprintf(`{"version":1.0,"key_id":%q,"rollback_counter":5,"expires_at":%d,"assets":[]}`, keyID, expires),
		"exp counter":    fmt.Sprintf(`{"version":1,"key_id":%q,"rollback_counter":1e3,"expires_at":%d,"assets":[]}`, keyID, expires),
		"bool version":   fmt.Sprintf(`{"version":true,"key_id":%q,"rollback_counter":5,"expires_at":%d,"assets":[]}`, keyID, expires),
		"huge counter":   fmt.Sprintf(`{"version":1,"key_id":%q,"rollback_counter":9007199254740993,"expires_at":%d,"assets":[]}`, keyID, expires),
		"string counter": fmt.Sprintf(`{"version":1,"key_id":%q,"rollback_counter":"5","expires_at":%d,"assets":[]}`, keyID, expires),
	} {
		b := []byte(body)
		if bugfix7Verify(b, bugfix7Sig(priv, keyID, b)) {
			t.Fatalf("%s envelope verified, want strict refusal", name)
		}
		// Counter extraction itself is strict too, except
		// version-shape cases where the counter field is a
		// plain integer and only verification refuses.
		if !strings.Contains(name, "version") {
			if counter, _ := manifestEnvelopeCounter(b); counter != 0 {
				t.Fatalf("%s manifestEnvelopeCounter = %d, want 0", name, counter)
			}
		}
	}
}

// P3-5: manifestDigest empty-entry order symmetry.
func TestBugfix7GManifestDigestEmptyEntrySymmetry(t *testing.T) {
	a := strings.Repeat("a", 64)
	for name, body := range map[string]string{
		"empty first": `{"assets":[{"name":"net-x86.so","sha256":""},` +
			`{"name":"net-x86.so","sha256":"` + a + `"}]}`,
		"empty last": `{"assets":[{"name":"net-x86.so","sha256":"` + a +
			`"},{"name":"net-x86.so","sha256":""}]}`,
		"blank last": `{"assets":[{"name":"net-x86.so","sha256":"` + a +
			`"},{"name":"net-x86.so","sha256":"  "}]}`,
	} {
		if got := manifestDigest([]byte(body), "net-x86.so"); got != a {
			t.Fatalf("%s: manifestDigest = %q, want %q", name, got, a)
		}
	}
	// Non-empty conflicting duplicates still refuse either order.
	b := strings.Repeat("b", 64)
	for _, body := range []string{
		`{"assets":[{"name":"net-x86.so","sha256":"` + a + `"},{"name":"net-x86.so","sha256":"` + b + `"}]}`,
		`{"assets":[{"name":"net-x86.so","sha256":"` + b + `"},{"name":"net-x86.so","sha256":"` + a + `"}]}`,
	} {
		if got := manifestDigest([]byte(body), "net-x86.so"); got != "" {
			t.Fatalf("conflicting duplicates = %q, want refused", got)
		}
	}
}

// P2 (team05/team20): legacy UUID recognition -- uppercase
// disk value, shadow alloc candidate, constant host seed,
// hostname spelling variants -- all rotate; env revival of a
// legacy value warns loudly (operator value itself kept).
func TestBugfix7GUUIDLegacyRecognitionFull(t *testing.T) {
	const primary = "203.0.113.20" // TEST-NET-3
	const shadow = "203.0.113.10"
	bugfix6GClearIdentityEnv(t, primary)
	t.Setenv("PUBLIC_IP", shadow)

	rotate := func(t *testing.T, disk string) string {
		t.Helper()
		s := bugfix7State(t)
		if err := writeSealedState(s.statePath("machine.id"),
			[]byte(disk+"\n")); err != nil {
			t.Fatal(err)
		}
		got := s.resolveStableUUID()
		if strings.EqualFold(got, disk) || !isValidUUIDv4(got) {
			t.Fatalf("disk legacy %q not rotated (got %q)", disk, got)
		}
		s2 := &runtimeState{baseDir: s.baseDir, runtimeDir: s.runtimeDir,
			envOverrides: map[string]string{}}
		if got2 := s2.resolveStableUUID(); got2 != got {
			t.Fatalf("rotated uuid not stable: %q -> %q", got, got2)
		}
		return got
	}

	// Uppercase / mixed-case disk legacy value.
	legacyPrimary := uuidFromSeed("ip|" + primary)
	rotate(t, strings.ToUpper(legacyPrimary))
	rotate(t, strings.ToUpper(legacyPrimary[:18])+legacyPrimary[18:])
	// Shadow candidate: minted from PUBLIC_IP, now shadowed
	// by the higher-priority SERVER_IP.
	rotate(t, uuidFromSeed("ip|"+shadow))
	rotate(t, strings.ToUpper(uuidFromSeed("ip|"+shadow)))
	// Constant host seed stock value, public IP present.
	rotate(t, uuidFromSeed("host|app-runtime-stable-seed"))

	// Hostname candidate spelling variants: DOMAIN shadows
	// nothing here (SERVER_IP public wins primary), trailing
	// dot and case spellings of the seed all recognised.
	t.Setenv("DOMAIN", "Example.COM.")
	rotate(t, uuidFromSeed("ip|example.com"))
	rotate(t, uuidFromSeed("ip|Example.COM."))
	rotate(t, uuidFromSeed("ip|example.com."))
	t.Setenv("DOMAIN", "")

	// Operator random disk value still kept verbatim.
	const operator = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	s := bugfix7State(t)
	if err := writeSealedState(s.statePath("machine.id"),
		[]byte(operator+"\n")); err != nil {
		t.Fatal(err)
	}
	if got := s.resolveStableUUID(); got != operator {
		t.Fatalf("operator disk uuid = %q, want kept", got)
	}

	// Env revival: explicit legacy value (upper case) is kept
	// (operator decision) but warned, never silent; after the
	// env is removed the disk copy rotates.
	revived := strings.ToUpper(legacyPrimary)
	t.Setenv("UUID", revived)
	consoleLogMu.Lock()
	consoleLogLines = nil // ring cap would hide the new line
	consoleLogMu.Unlock()
	before := 0
	s3 := bugfix7State(t)
	if got := s3.resolveStableUUID(); got != revived {
		t.Fatalf("env uuid = %q, want operator value kept %q", got, revived)
	}
	warned := false
	for _, line := range consoleLogSnapshot()[before:] {
		if strings.Contains(line, "derivable from the public address") &&
			strings.Contains(line, "UUID") {
			warned = true
		}
		if strings.Contains(line, revived) {
			t.Fatal("warning leaked the identity value itself")
		}
	}
	if !warned {
		t.Fatal("env revival of legacy uuid produced no operator warning")
	}
	t.Setenv("UUID", "")
	s4 := &runtimeState{baseDir: s3.baseDir, runtimeDir: s3.runtimeDir,
		envOverrides: map[string]string{}}
	if got := s4.resolveStableUUID(); strings.EqualFold(got, revived) {
		t.Fatal("disk copy of revived legacy uuid not rotated after env removal")
	}
}
