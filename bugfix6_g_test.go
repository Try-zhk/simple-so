package main

// fix6 G组钉子：跨段计数地板（启动器真实缓存形状）、UUID 不可
// 由公开地址离线算出、签名 P3（坏首钥/重复条目/严格信封）与
// .sig 拉取失败回落。fix7 起信封严格整数、合影删死代码。缓存样本按启动器真实产出形状写：小/大影
// driftline-assets.json 全字符串表、计数是字符串；合影
// index-cache.json 计数是数字、带 assets/prev_assets/revoked。
// 禁止手写数字计数冒充小/大影形状（hunt7 第15/17队假绿根源）。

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

func bugfix6GState(t *testing.T, base, runtime string) *runtimeState {
	t.Helper()
	if err := os.MkdirAll(runtime, 0700); err != nil {
		t.Fatal(err)
	}
	return &runtimeState{baseDir: base, runtimeDir: runtime,
		envOverrides: map[string]string{}}
}

func TestBugfix6GLauncherFloorRealShapes(t *testing.T) {
	digest := strings.Repeat("a", 64)
	floorSHA := strings.Repeat("b", 64)
	body50 := []byte(`{"version":1,"rollback_counter":50}`)
	body60 := []byte(`{"version":1,"rollback_counter":60}`)
	body61 := []byte(`{"version":1,"rollback_counter":61}`)

	// 小/大影真实形状：全字符串表，计数是字符串 "60"。
	t.Run("string counter driftline-assets", func(t *testing.T) {
		base := tempDirRetry(t)
		runtime := filepath.Join(base, ".local", "state")
		s := bugfix6GState(t, base, runtime)
		cache := `{"engine-x86.so":"` + strings.Repeat("c", 64) +
			`","_rollback_counter":"60","_index_sha256":"` + floorSHA +
			`","_prev_engine":"engine-x86.so:` + strings.Repeat("d", 64) + `"}`
		if err := os.WriteFile(filepath.Join(runtime,
			"driftline-assets.json"), []byte(cache), 0600); err != nil {
			t.Fatal(err)
		}
		if floor, sha := s.launcherCounterFloor(); floor != 60 || sha != floorSHA {
			t.Fatalf("floor = %d %q, want 60 %q", floor, sha, floorSHA)
		}
		if s.checkVerifiedManifest(body50, 50, "net-x86.so", digest) {
			t.Fatal("manifest below launcher floor accepted")
		}
		if s.checkVerifiedManifest(body60, 60, "net-x86.so", digest) {
			t.Fatal("equal counter, different bytes than launcher floor accepted")
		}
		if !s.checkVerifiedManifest(body61, 61, "net-x86.so", digest) {
			t.Fatal("manifest above launcher floor refused")
		}
	})

	// 合影真实形状：index-cache.json，数字计数、无下划线字段。
	t.Run("numeric counter index-cache", func(t *testing.T) {
		base := tempDirRetry(t)
		runtime := filepath.Join(base, ".local", "state")
		s := bugfix6GState(t, base, runtime)
		cache := `{"rollback_counter":60,"index_sha256":"` + floorSHA +
			`","assets":{"engine-heying-x86.so":"` + strings.Repeat("c", 64) +
			`"},"prev_assets":{},"revoked":false}`
		if err := os.WriteFile(filepath.Join(runtime,
			"index-cache.json"), []byte(cache), 0600); err != nil {
			t.Fatal(err)
		}
		if floor, sha := s.launcherCounterFloor(); floor != 60 || sha != floorSHA {
			t.Fatalf("floor = %d %q, want 60 %q", floor, sha, floorSHA)
		}
		if s.checkVerifiedManifest(body50, 50, "net-x86.so", digest) {
			t.Fatal("manifest below heying launcher floor accepted")
		}
		if !s.checkVerifiedManifest(body61, 61, "net-x86.so", digest) {
			t.Fatal("manifest above heying launcher floor refused")
		}
	})

	// FILE_PATH 自定义时 net 记录目录与启动器 .local/state 分叉，
	// 地板仍须读到启动器真路径。
	t.Run("custom file path still finds launcher cache", func(t *testing.T) {
		base := tempDirRetry(t)
		runtime := filepath.Join(base, "custom-state")
		s := bugfix6GState(t, base, runtime)
		launcherDir := filepath.Join(base, ".local", "state")
		if err := os.MkdirAll(launcherDir, 0700); err != nil {
			t.Fatal(err)
		}
		cache := `{"_rollback_counter":"60","_index_sha256":"` + floorSHA + `"}`
		if err := os.WriteFile(filepath.Join(launcherDir,
			"driftline-assets.json"), []byte(cache), 0600); err != nil {
			t.Fatal(err)
		}
		if s.checkVerifiedManifest(body50, 50, "net-x86.so", digest) {
			t.Fatal("floor missed when FILE_PATH diverges from launcher state dir")
		}
	})

	// 等计数同字节放行；缓存哈希大写须归一（hunt7 P3-6）。
	t.Run("equal counter same bytes uppercase sha", func(t *testing.T) {
		base := tempDirRetry(t)
		runtime := filepath.Join(base, ".local", "state")
		s := bugfix6GState(t, base, runtime)
		sum := sha256.Sum256(body60)
		cache := `{"_rollback_counter":"60","_index_sha256":"` +
			strings.ToUpper(hex.EncodeToString(sum[:])) + `"}`
		if err := os.WriteFile(filepath.Join(runtime,
			"driftline-assets.json"), []byte(cache), 0600); err != nil {
			t.Fatal(err)
		}
		if !s.checkVerifiedManifest(body60, 60, "net-x86.so", digest) {
			t.Fatal("equal counter same bytes refused")
		}
	})

	// 毒化形状不成立地板：非数字字符串、浮点、负数、溢出。
	for name, cache := range map[string]string{
		"junk string":  `{"_rollback_counter":"60x","_index_sha256":"` + floorSHA + `"}`,
		"float":        `{"rollback_counter":60.5,"index_sha256":"` + floorSHA + `"}`,
		"negative":     `{"rollback_counter":-60,"index_sha256":"` + floorSHA + `"}`,
		"overflow str": `{"_rollback_counter":"99999999999999999999999","_index_sha256":"` + floorSHA + `"}`,
	} {
		t.Run("poison "+name, func(t *testing.T) {
			base := tempDirRetry(t)
			runtime := filepath.Join(base, ".local", "state")
			s := bugfix6GState(t, base, runtime)
			file := "driftline-assets.json"
			if strings.Contains(cache, `"rollback_counter"`) {
				file = "index-cache.json"
			}
			if err := os.WriteFile(filepath.Join(runtime, file),
				[]byte(cache), 0600); err != nil {
				t.Fatal(err)
			}
			if floor, _ := s.launcherCounterFloor(); floor != 0 {
				t.Fatalf("poisoned cache floor = %d, want 0", floor)
			}
		})
	}
}

func TestBugfix6GManifestDigestDuplicateConflict(t *testing.T) {
	a := strings.Repeat("a", 64)
	b := strings.Repeat("b", 64)
	dup := []byte(`{"assets":[{"name":"net-x86.so","sha256":"` + a +
		`"},{"name":"net-x86.so","sha256":"` + b + `"}]}`)
	if got := manifestDigest(dup, "net-x86.so"); got != "" {
		t.Fatalf("conflicting duplicate digest = %q, want refused empty", got)
	}
	same := []byte(`{"assets":[{"name":"net-x86.so","sha256":"` + a +
		`"},{"name":"net-x86.so","sha256":"` + strings.ToUpper(a) + `"}]}`)
	if got := manifestDigest(same, "net-x86.so"); got != a {
		t.Fatalf("identical duplicate digest = %q, want %q", got, a)
	}
}

func TestBugfix6GVerifyBadFirstKeyAndStrictEnvelope(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	saved := releaseKeys
	t.Cleanup(func() { releaseKeys = saved })
	// 坏首钥（非法 base64）+ 短钥 + 好钥：坏的跳过，好钥照验。
	releaseKeys = []string{
		"!!!not-base64!!!",
		base64.StdEncoding.EncodeToString([]byte("short")),
		base64.StdEncoding.EncodeToString(pub),
	}
	sum := sha256.Sum256(pub)
	fp := hex.EncodeToString(sum[:])[:12]
	expires := time.Now().Add(time.Hour).Unix()
	verified := 0
	for _, prefix := range []string{
		"driftline-release-128mb-", "driftline-release-big-", "heying-",
	} {
		keyID := prefix + fp
		body := []byte(fmt.Sprintf(
			`{"version":1,"key_id":%q,"rollback_counter":5,`+
				`"expires_at":%d,"assets":[]}`, keyID, expires))
		sig := []byte(fmt.Sprintf(
			`{"alg":"ed25519","key_id":%q,"signature":%q}`, keyID,
			base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))))
		if verifyManifest(body, sig) {
			verified++
		}
		// 信封类型统一（fix7）：浮点拼写 py 启动器拒
		// （type(counter) is not int），Go 段同拒，不再按
		// fix6 的错误前提接受 1.0/5.0；非整数浮点同拒。
		for _, bad := range []string{
			fmt.Sprintf(`{"version":1.0,"key_id":%q,"rollback_counter":5.0,"expires_at":%d,"assets":[]}`, keyID, expires),
			fmt.Sprintf(`{"version":1,"key_id":%q,"rollback_counter":5.5,"expires_at":%d,"assets":[]}`, keyID, expires),
		} {
			badSig := []byte(fmt.Sprintf(
				`{"alg":"ed25519","key_id":%q,"signature":%q}`, keyID,
				base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(bad)))))
			if verifyManifest([]byte(bad), badSig) {
				t.Fatalf("non-plain-integer envelope accepted for prefix %q: %s", prefix, bad)
			}
		}
		if counter, _ := manifestEnvelopeCounter(body); counter != 5 {
			t.Fatalf("manifestEnvelopeCounter = %d, want 5", counter)
		}
	}
	if verified != 1 {
		t.Fatalf("bad-first-key verify succeeded for %d prefixes, want exactly 1", verified)
	}
}

func TestBugfix6GSigFetchFailureFallsBackToVerifiedCache(t *testing.T) {
	arch := netArch()
	if arch == "" {
		t.Skip("unsupported arch")
	}
	name := "net-" + arch + ".so"
	digest := strings.Repeat("a", 64)
	sigStatus := http.StatusNotFound
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/assets.json":
				fmt.Fprintf(w, `{"version":1,"rollback_counter":61,`+
					`"assets":[{"name":%q,"sha256":%q}]}`,
					name, strings.Repeat("b", 64))
			case "/assets.json.sig":
				if sigStatus != http.StatusOK {
					w.WriteHeader(sigStatus)
					return
				}
				fmt.Fprint(w, `{"alg":"ed25519","key_id":"x","signature":"AAAA"}`)
			case "/lib/" + name:
				fmt.Fprint(w, "module-bytes")
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
	defer srv.Close()
	t.Setenv("DRIFTLINE_UPDATE", "")
	t.Setenv("DRIFTLINE_UPDATE_URL", srv.URL+"/lib")
	saved := releaseKeys
	t.Cleanup(func() { releaseKeys = saved })
	releaseKeys = []string{base64.StdEncoding.EncodeToString(
		make([]byte, ed25519.PublicKeySize))}

	base := tempDirRetry(t)
	runtime := filepath.Join(base, ".local", "state")
	s := bugfix6GState(t, base, runtime)
	s.storeNetManifestRecord(netManifestRecord{
		Counter: 60, BodySHA: strings.Repeat("c", 64),
		Asset: name, Digest: digest})

	// .sig 拉不到（404/CDN 错位）：回落已验缓存摘要，不硬拒。
	stream, want, reason := s.openNetPluginStream()
	if stream == nil || want != digest || reason != "" {
		t.Fatalf("sig fetch failure: stream=%v want=%q reason=%q, "+
			"want cached digest stream", stream != nil, want, reason)
	}
	stream.Close()

	// .sig 到手但验不过：硬拒，不回落（新字节不可信）。
	sigStatus = http.StatusOK
	stream, _, reason = s.openNetPluginStream()
	if stream != nil || reason != "refused" {
		t.Fatalf("bad signature: stream=%v reason=%q, want refused",
			stream != nil, reason)
	}
}

func bugfix6GClearIdentityEnv(t *testing.T, ip string) {
	t.Helper()
	for _, k := range []string{"UUID", "UID", "TUUID", "PASSWORD",
		"PROXY_PASSWORD", "P_SERVER_IP", "ALLOCATION_IP",
		"PTERODACTYL_IP", "DOMAIN", "PUBLIC_DOMAIN", "CF_DOMAIN",
		"RAILWAY_PUBLIC_DOMAIN", "RENDER_EXTERNAL_HOSTNAME",
		"KOYEB_PUBLIC_DOMAIN", "ZEABUR_WEB_URL", "SPACE_HOST",
		"PUBLIC_IP", "NODE_IP"} {
		t.Setenv(k, "")
	}
	t.Setenv("SERVER_IP", ip)
}

func TestBugfix6GUUIDNotPredictableLegacyRotates(t *testing.T) {
	const ip = "203.0.113.10" // TEST-NET-3
	bugfix6GClearIdentityEnv(t, ip)
	legacy := uuidFromSeed("ip|" + ip)

	// 新装：同 IP 两台不得同 UUID，且不得等于离线可算的旧派生。
	ids := map[string]bool{}
	for i := 0; i < 2; i++ {
		base := tempDirRetry(t)
		runtime := filepath.Join(base, ".local", "state")
		s := bugfix6GState(t, base, runtime)
		got := s.resolveStableUUID()
		if !isValidUUIDv4(got) {
			t.Fatalf("fresh uuid %q not v4", got)
		}
		if got == legacy {
			t.Fatal("fresh uuid equals IP-derived legacy value (HY2 password computable offline)")
		}
		if ids[got] {
			t.Fatal("two fresh installs on same IP share uuid")
		}
		ids[got] = true
		// 重启稳定；身份条目丢失/损坏后由私钥 HMAC 重派生同一值。
		s2 := bugfix6GState(t, base, runtime)
		if got2 := s2.resolveStableUUID(); got2 != got {
			t.Fatalf("uuid moved across restart: %q -> %q", got, got2)
		}
		if err := writeSealedState(s2.statePath("machine.id"),
			[]byte("not-a-uuid\n")); err != nil {
			t.Fatal(err)
		}
		s3 := bugfix6GState(t, base, runtime)
		if got3 := s3.resolveStableUUID(); got3 != got {
			t.Fatalf("uuid after identity loss = %q, want re-derived %q", got3, got)
		}
	}

	// 存量：磁盘里是旧 IP 派生值 -> 一次性轮换，之后稳定，
	// 不砖（订阅随之更新，客户端重导入一次）。
	base := tempDirRetry(t)
	runtime := filepath.Join(base, ".local", "state")
	s := bugfix6GState(t, base, runtime)
	if err := writeSealedState(s.statePath("machine.id"),
		[]byte(legacy+"\n")); err != nil {
		t.Fatal(err)
	}
	rotated := s.resolveStableUUID()
	if rotated == legacy || !isValidUUIDv4(rotated) {
		t.Fatalf("legacy stock uuid not rotated: %q", rotated)
	}
	s2 := bugfix6GState(t, base, runtime)
	if got := s2.resolveStableUUID(); got != rotated {
		t.Fatalf("rotated uuid not stable: %q -> %q", rotated, got)
	}

	// 存量里已是随机/运维自设值（非旧派生）：原样保留不轮换。
	const operator = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	base2 := tempDirRetry(t)
	runtime2 := filepath.Join(base2, ".local", "state")
	s4 := bugfix6GState(t, base2, runtime2)
	if err := writeSealedState(s4.statePath("machine.id"),
		[]byte(operator+"\n")); err != nil {
		t.Fatal(err)
	}
	if got := s4.resolveStableUUID(); got != operator {
		t.Fatalf("operator disk uuid = %q, want kept %q", got, operator)
	}
}
