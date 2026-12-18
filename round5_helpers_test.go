package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// variantPath locates the single base-<6hex>.ext file in dir.
func variantPath(t *testing.T, dir, base, ext string) string {
	t.Helper()
	matches, _ := filepath.Glob(filepath.Join(dir, base+"-*."+ext))
	var out []string
	for _, m := range matches {
		if !strings.Contains(m, ".bad-") {
			out = append(out, m)
		}
	}
	if len(out) != 1 {
		t.Fatalf("want exactly one %s-*.%s in %s, got %v", base, ext, dir, out)
	}
	return out[0]
}

// badVariantFiles lists .bad backups of variant files in dir.
func badVariantFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	var out []string
	for _, en := range entries {
		if strings.Contains(en.Name(), ".bad-") {
			out = append(out, filepath.Join(dir, en.Name()))
		}
	}
	return out
}
