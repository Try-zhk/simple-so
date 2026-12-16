package main

// Refactor group 10: policy table, slot/rate primitives,
// depth-signed pubseg, gallery page without generation.
// IP-literal targets only: no DNS, no network.

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMediaPolicyTable(t *testing.T) {
	cases := []struct {
		raw     string
		pol     mediaFetchPolicy
		wantErr bool
	}{
		// Public: 80/443 only, private always refused.
		{"https://8.8.8.8/x.mp4", mediaPolicyPublic, false},
		{"http://8.8.8.8:80/x.mp4", mediaPolicyPublic, false},
		{"https://8.8.8.8:8443/x.mp4", mediaPolicyPublic, true},
		{"https://127.0.0.1/x.mp4", mediaPolicyPublic, true},
		{"https://169.254.169.254/latest", mediaPolicyPublic, true},
		// Library: operator port freedom, blocked ports and
		// private addresses still refused.
		{"https://8.8.8.8:8443/x.mp4", mediaPolicyLibrary, false},
		{"https://8.8.8.8:6379/x.mp4", mediaPolicyLibrary, true},
		{"http://10.0.0.5/x.mp4", mediaPolicyLibrary, true},
		// HLS extra port: own port only.
		{"https://8.8.8.8:8443/seg.ts",
			mediaFetchPolicy{extraPort: 8443}, false},
		{"https://8.8.8.8:9999/seg.ts",
			mediaFetchPolicy{extraPort: 8443}, true},
		// Img policy is strict like public.
		{"https://8.8.8.8:8443/x.png", mediaPolicyImg, true},
	}
	for _, c := range cases {
		u, _ := url.Parse(c.raw)
		_, err := mediaValidateTarget(context.Background(), u, c.pol)
		if (err != nil) != c.wantErr {
			t.Errorf("validate %s pol=%+v err=%v wantErr=%v",
				c.raw, c.pol, err, c.wantErr)
		}
	}
	// Downgrade rules stated once in the table.
	if !mediaPolicyPublic.refuseDowngrade ||
		mediaPolicyLibrary.refuseDowngrade ||
		mediaPolicyImg.refuseDowngrade {
		t.Error("downgrade policy drifted from declared table")
	}
	lib := mediaHLSFetch{item: &mediaItem{ID: "i"}}
	if p := mediaPolicyHLS(lib, 8443); p.extraPort != 8443 ||
		!p.refuseDowngrade || p.strictPorts {
		t.Errorf("library HLS policy = %+v", p)
	}
	if p := mediaPolicyHLS(lib, 0); p.refuseDowngrade {
		t.Errorf("prog-refetch HLS policy must allow downgrade: %+v", p)
	}
	if p := mediaPolicyHLS(mediaHLSFetch{public: true}, 8443); p != mediaPolicyPublic {
		t.Errorf("public HLS policy = %+v, want strict public", p)
	}
}

func TestMediaSlotAndRatePrimitives(t *testing.T) {
	n := 0
	if !mediaSlotAcquire(&n, 2) || !mediaSlotAcquire(&n, 2) ||
		mediaSlotAcquire(&n, 2) {
		t.Fatal("slot budget not enforced")
	}
	mediaSlotRelease(&n)
	if !mediaSlotAcquire(&n, 2) {
		t.Fatal("released slot not reusable")
	}
	mediaSlotRelease(&n)
	mediaSlotRelease(&n)
	mediaSlotRelease(&n) // floor at zero
	if n != 0 {
		t.Fatalf("slot counter = %d, want 0", n)
	}

	now := time.Now()
	buckets := map[string][]time.Time{}
	for i := 0; i < 3; i++ {
		if !mediaRateAllow(buckets, "k", 3, now) {
			t.Fatalf("hit %d refused under limit", i)
		}
	}
	if mediaRateAllow(buckets, "k", 3, now) {
		t.Fatal("over-limit hit allowed")
	}
	if !mediaRateAllow(buckets, "k", 3, now.Add(61*time.Second)) {
		t.Fatal("window did not slide")
	}
	// Hard cap: 1024 fresh keys, the next new key waits;
	// a known key still works.
	full := map[string][]time.Time{}
	for i := 0; i < 1024; i++ {
		full[fmt.Sprintf("k%d", i)] = []time.Time{now}
	}
	if mediaRateAllow(full, "new-key", 10, now) {
		t.Fatal("hard cap not enforced")
	}
	if !mediaRateAllow(full, "k0", 10, now) {
		t.Fatal("known key refused at cap")
	}
	// Sweep: >512 expired keys are dropped on next call.
	stale := map[string][]time.Time{}
	for i := 0; i < 600; i++ {
		stale[fmt.Sprintf("old%d", i)] =
			[]time.Time{now.Add(-2 * time.Minute)}
	}
	if !mediaRateAllow(stale, "fresh", 10, now) {
		t.Fatal("fresh key refused")
	}
	if len(stale) != 1 {
		t.Fatalf("sweep left %d keys, want 1", len(stale))
	}
}

func TestMediaPubSegDepthSigned(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	target := "https://8.8.8.8/v/seg.ts"
	exp := time.Now().Add(time.Hour).Unix()
	sig := s.mediaSign("pubseg", mediaPubSegSubject(target, 2), exp)
	if sig == "" {
		t.Fatal("empty signature (no key?)")
	}
	if !s.mediaVerifyPubSeg(target, 2, sig, exp) {
		t.Fatal("valid depth-signed link refused")
	}
	if s.mediaVerifyPubSeg(target, 0, sig, exp) {
		t.Fatal("depth reset accepted on new link")
	}
	if s.mediaVerifyPubSeg(target+"x", 2, sig, exp) {
		t.Fatal("target tamper accepted")
	}
	if s.mediaVerifyPubSeg(target, 2, sig, exp-7200) {
		t.Fatal("expired link accepted")
	}
	// Legacy target-only subject still verifies (<=2h
	// upgrade window), at any depth it was minted under.
	legacy := s.mediaSign("pubseg", target, exp)
	if !s.mediaVerifyPubSeg(target, 2, legacy, exp) {
		t.Fatal("legacy link refused inside upgrade window")
	}
	// Rewrite mints the depth-signed form.
	out := s.mediaHLSRewrite("#EXTM3U\nseg.ts\n",
		"https://8.8.8.8/v/list.m3u8", "", 0)
	_ = out // library rewrite shape covered elsewhere
	pub, ok := s.mediaHLSRewriteMode("#EXTM3U\nseg.ts\n",
		"https://8.8.8.8/v/list.m3u8", 0, exp,
		mediaHLSFetch{public: true})
	if !ok || !strings.Contains(pub, "seg?u=") ||
		!strings.Contains(pub, "&d=1") {
		t.Fatalf("public rewrite = %q ok=%v", pub, ok)
	}
	// Extract sig and verify it binds depth 1.
	q := pub[strings.Index(pub, "?")+1:]
	vals, _ := url.ParseQuery(strings.TrimSpace(q))
	gotExp, _ := strconv.ParseInt(vals.Get("exp"), 10, 64)
	if !s.mediaVerifyPubSeg(target, 1, vals.Get("sig"), gotExp) {
		t.Fatal("rewritten seg sig does not bind depth 1")
	}
	if s.mediaVerifyPubSeg(target, 0, vals.Get("sig"), gotExp) {
		t.Fatal("rewritten seg sig accepts depth reset")
	}
}

func TestGalleryPageDoesNotGenerate(t *testing.T) {
	for _, it := range galleryItems[:galleryPerPage] {
		galleryEvict(it.Slug)
	}
	page := galleryPage(1)
	for i, it := range galleryItems[:galleryPerPage] {
		if galleryCache[i].data.Load() != nil {
			t.Fatalf("page render generated %s", it.Slug)
		}
		want := fmt.Sprintf("%d bytes", it.Size)
		if !strings.Contains(page, want) {
			t.Errorf("page missing pinned size %q for %s",
				want, it.Slug)
		}
	}
}
