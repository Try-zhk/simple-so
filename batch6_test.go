package main

// Batch 6 tests: .c7 shard coverage from the deployment root (6 of 6)
// and the /api/assets manifest derived from the cached pack
// verification.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBatch6StartupSixOfSixAndManifest(t *testing.T) {
	assetDir := tempDirRetry(t)
	stateDir := tempDirRetry(t)
	baseDir := tempDirRetry(t)
	asset1 := []byte("asset-one")
	asset2 := []byte("asset-two-longer")
	for name, content := range map[string][]byte{
		"driftline-assets-1.pack": asset1, "driftline-assets-2.pack": asset2,
	} {
		if err := os.WriteFile(filepath.Join(assetDir, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Store in the state directory, settings in the deployment
	// root; a legacy fragment beside them is not counted.
	shards := map[string][]byte{
		"driftline-store.json": []byte("55555"), "driftline-settings.dat": []byte("777777"),
		".c1": []byte("1"),
	}
	for name, content := range shards {
		dir := stateDir
		if name == "driftline-settings.dat" {
			dir = baseDir // deployment root, not the state directory
		}
		if err := os.WriteFile(filepath.Join(dir, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("ASSET_CACHE_DIR", assetDir)
	t.Setenv("SYNC_HOST", "")
	s := &runtimeState{port: 10385, hy2Port: 10385, argoPort: 18801,
		inRealPort: 19001, runtimeDir: stateDir, baseDir: baseDir}
	buf := batch5Capture(s)
	s.logStartup()
	got := batch5Messages(t, buf.String())
	for _, want := range []string{
		fmt.Sprintf("game files verified, 4 files, %d bytes total",
			len(asset1)+len(asset2)+5+6),
	} {
		found := false
		for _, line := range got {
			if line == want {
				found = true
			}
		}
		if !found {
			t.Errorf("startup lines %q missing %q", got, want)
		}
	}

	wantBody := fmt.Sprintf(`{"game":"driftline","asset_pack":"driftline-assets-1.0",`+
		`"present":2,"total":2,"bytes_total":%d}`,
		len(asset1)+len(asset2))
	resp := driftRespond(t, s, "GET", "/api/assets", "192.0.2.9:1", nil, "")
	if !strings.Contains(resp, " 200 ") || respBody(resp) != wantBody {
		t.Errorf("GET /api/assets = %q, want body %q", resp, wantBody)
	}
	assertDriftHeaders(t, "GET /api/assets", resp)
	head := driftRespond(t, s, "HEAD", "/api/assets", "192.0.2.9:1", nil, "")
	if !strings.Contains(head, " 200 ") || respBody(head) != "" {
		t.Errorf("HEAD /api/assets = %q", head)
	}
	post := driftRespond(t, s, "POST", "/api/assets", "192.0.2.9:1", nil, "{}")
	if !strings.Contains(post, " 405 ") {
		t.Errorf("POST /api/assets = %q, want 405", post)
	}
	// The manifest route is a known cover route for the access log.
	s.logAccessLine("192.0.2.9", "GET", "/api/assets", 200)
	if !strings.Contains(buf.String(), "192.0.2.9 GET /api/assets 200") {
		t.Errorf("access log missing /api/assets line: %q", buf.String())
	}
	// The game client genuinely uses the manifest.
	if !strings.Contains(driftlineArenaPage, "fetch('/api/assets')") {
		t.Errorf("game page does not fetch /api/assets")
	}
}

func TestBatch6ManifestMissingAsset(t *testing.T) {
	t.Setenv("ASSET_CACHE_DIR", tempDirRetry(t))
	s := &runtimeState{port: 10385, runtimeDir: tempDirRetry(t), baseDir: tempDirRetry(t)}
	resp := driftRespond(t, s, "GET", "/api/assets", "192.0.2.10:1", nil, "")
	want := `{"game":"driftline","asset_pack":"driftline-assets-1.0",` +
		`"present":0,"total":2,"bytes_total":0}`
	if respBody(resp) != want {
		t.Errorf("missing-asset manifest = %q, want %q", respBody(resp), want)
	}
}
