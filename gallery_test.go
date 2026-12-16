package main

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Gallery: real PNG library, paginated page with honest byte
// counts, original + download routes, disk materialization
// byte-identical to served bytes, tunnel cover allowed.
func TestGalleryLibrary(t *testing.T) {
	s := &runtimeState{runtimeDir: tempDirRetry(t)}
	if !strings.Contains(driftlineArenaPage, `<a href="/gallery">Gallery</a>`) {
		t.Fatal("homepage nav missing Gallery")
	}
	total := 0
	for _, it := range galleryItems {
		data, item := galleryPNG(it.Slug)
		if item == nil || len(data) == 0 {
			t.Fatalf("gallery item %s empty", it.Slug)
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil || cfg.Width != it.W || cfg.Height != it.H {
			t.Fatalf("%s PNG = %+v err=%v, want %dx%d", it.Slug, cfg, err, it.W, it.H)
		}
		total += len(data)
	}
	if total != galleryTotalBytes() || total == 0 {
		t.Fatalf("gallery total %d != %d", total, galleryTotalBytes())
	}
	page1 := driftRespond(t, s, "GET", "/gallery", "192.0.2.50:1", nil, "")
	page2 := driftRespond(t, s, "GET", "/gallery/2", "192.0.2.50:1", nil, "")
	if !strings.Contains(page1, "12 pictures") ||
		!strings.Contains(page1, "arena-dawn") ||
		strings.Contains(page1, "wallpaper-victory") ||
		!strings.Contains(page2, "wallpaper-victory") {
		t.Fatalf("gallery pagination wrong:\n%.300q\n%.300q", page1, page2)
	}
	img := driftRespond(t, s, "GET", "/gallery/img/arena-dawn.png", "192.0.2.50:1", nil, "")
	if !strings.Contains(img, "image/png") || !strings.Contains(img, "\x89PNG") {
		t.Fatalf("gallery img wrong: %.120q", img)
	}
	dl := driftRespond(t, s, "GET", "/gallery/download/arena-dawn.png", "192.0.2.50:1", nil, "")
	if !strings.Contains(dl, "Content-Disposition: attachment") {
		t.Fatalf("gallery download missing disposition: %.200q", dl)
	}
	if resp := driftRespond(t, s, "GET", "/gallery/img/nope.png", "192.0.2.50:1", nil, ""); !strings.Contains(resp, "404") {
		t.Fatal("unknown gallery slug not 404")
	}
	// Disk materialization matches served bytes.
	dir := tempDirRetry(t)
	materializeArenaAssets(dir)
	for _, it := range galleryItems {
		disk, err := os.ReadFile(filepath.Join(dir, "assets", "gallery", it.Slug+".png"))
		if err != nil {
			t.Fatalf("gallery disk file %s: %v", it.Slug, err)
		}
		served, _ := galleryPNG(it.Slug)
		if !bytes.Equal(disk, served) {
			t.Fatalf("gallery disk bytes differ for %s", it.Slug)
		}
	}
	// Tunnel cover whitelist includes gallery.
	if !isCoverPath("/gallery") || !isCoverPath("/gallery/img/arena-dawn.png") {
		t.Fatal("gallery not in tunnel cover whitelist")
	}
}
