package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Round 6 (formal-round mouse fixes): country cache no longer
// self-reports as geo-*.dat; a legacy geo file migrates forward
// to misc-<same suffix>.dat and is removed.
func TestCountryCacheLegacyGeoMigrationRound6(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("STATE_DIR", dir)
	plain, _ := json.Marshal(countryCache{CC: "HK", At: time.Now().Unix()})
	legacyPath := filepath.Join(dir, legacyGeoBase+"-a1b2c3.dat")
	if err := os.WriteFile(legacyPath, encodeForSuffix("a1b2c3", geoBase, plain), 0o600); err != nil {
		t.Fatal(err)
	}
	cc, fresh := loadCountryCache()
	if cc != "HK" || !fresh {
		t.Fatalf("legacy cache = %q fresh=%v, want HK fresh", cc, fresh)
	}
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatal("legacy geo file left behind after migration")
	}
	path, suffix, found := findVariantFile(geoBase, "dat")
	if !found || suffix != "a1b2c3" || !strings.HasPrefix(filepath.Base(path), "misc-") {
		t.Fatalf("migrated cache = %q suffix=%q found=%v, want misc-a1b2c3.dat", path, suffix, found)
	}
	// Save path also cleans a reappearing legacy copy.
	if err := os.WriteFile(legacyPath, encodeForSuffix("a1b2c3", geoBase, plain), 0o600); err != nil {
		t.Fatal(err)
	}
	saveCountryCache("JP")
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatal("legacy geo file left behind after save")
	}
	if cc, _ := loadCountryCache(); cc != "JP" {
		t.Fatalf("cache after save = %q, want JP", cc)
	}
}

// Per-file suffixes and blob widths are domain-separated: one
// deployment's cache/notes/scores names do not share a suffix,
// and wrap widths are not forced identical across files.
func TestPerFileSuffixAndWidthSeparationRound6(t *testing.T) {
	distinctSuffix, distinctWidth := 0, 0
	for i := 0; i < 24; i++ {
		e := &engine{st: &state{VariantSalt: fmt.Sprintf("round6-salt-%d-0123456789abcdef", i)}}
		sufs := map[string]bool{
			e.fileSuffixFor("cache"): true, e.fileSuffixFor("notes"): true,
			e.fileSuffixFor("scores"): true,
		}
		if len(sufs) == 3 {
			distinctSuffix++
		}
		plain := []byte(strings.Repeat("x", 400))
		widths := map[int]bool{}
		for _, d := range []string{"cache", "notes", "settings", "misc"} {
			first := strings.Split(string(e.encodeBlobVariantFor(d, plain)), "\n")[0]
			widths[len(first)] = true
			// Every width still decodes.
			back, err := decodeBlob(e.encodeBlobVariantFor(d, plain))
			if err != nil || string(back) != string(plain) {
				t.Fatalf("blob domain %s does not round-trip", d)
			}
		}
		if len(widths) > 1 {
			distinctWidth++
		}
	}
	if distinctSuffix < 20 {
		t.Fatalf("per-file suffixes rarely distinct: %d/24", distinctSuffix)
	}
	if distinctWidth < 12 {
		t.Fatalf("per-file blob widths rarely distinct: %d/24", distinctWidth)
	}
}

// The 404 door script skeleton varies across deployments
// (trigger/binding/variable names/action construction), while
// staying byte-stable within one.
func Test404ScriptSkeletonVariantsRound6(t *testing.T) {
	skeletons := map[string]bool{}
	for i := 0; i < 24; i++ {
		e := &engine{st: &state{VariantSalt: fmt.Sprintf("round6-404-%d-0123456789abcdef", i)}}
		page := e.notFoundPage()
		if page != e.notFoundPage() {
			t.Fatal("404 page not stable within a deployment")
		}
		start := strings.Index(page, "<script>")
		if start < 0 {
			t.Fatal("404 page lost its script")
		}
		skeletons[page[start:]] = true
		if !strings.Contains(page, `.name="password"`) || !strings.Contains(page, `+"/login"`) {
			t.Fatal("404 door script lost the login form")
		}
	}
	if len(skeletons) < 12 {
		t.Fatalf("404 script skeletons barely vary: %d distinct of 24", len(skeletons))
	}
}
