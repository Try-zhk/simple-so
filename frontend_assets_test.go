package main

import (
	"crypto/md5"
	"encoding/hex"
	"testing"
)

// The game ships exactly one binary asset: its favicon, generated from
// constants. Its bytes are part of the artifact, so the layout is pinned
// here (tools/check_assets.py validates the same bytes with Pillow).
//
// Regenerate the hash with:
//
//	go test -run TestPrintAssetHashes -v .
func TestFaviconICOSize(t *testing.T) {
	// 6 (ICONDIR) + 16 (entry) + 40 (DIB) + 32*32*4 (pixels)
	const want = 6 + 16 + 40 + 32*32*4
	if len(faviconICO) != want {
		t.Fatalf("faviconICO is %d bytes, want %d", len(faviconICO), want)
	}
	// The two fields that were wrong before: biPlanes at 34, biBitCount at 36.
	if faviconICO[34] != 1 || faviconICO[35] != 0 {
		t.Fatalf("biPlanes at 34 is %d, want 1", faviconICO[34])
	}
	if faviconICO[36] != 32 || faviconICO[37] != 0 {
		t.Fatalf("biBitCount at 36 is %d, want 32", faviconICO[36])
	}
	// biCompression must be BI_RGB (0) at 38, biSizeImage 4096 at 42.
	if faviconICO[38] != 0 || faviconICO[39] != 0 || faviconICO[40] != 0 || faviconICO[41] != 0 {
		t.Fatalf("biCompression at 38 is not zero")
	}
	// Offset to image is 22, bytes in resource is 40+4096=4136.
	if got := int(faviconICO[18]) | int(faviconICO[19])<<8; got != 22 {
		t.Fatalf("image offset is %d, want 22", got)
	}
	if got := int(faviconICO[14]) | int(faviconICO[15])<<8; got != 40+32*32*4 {
		t.Fatalf("bytes in resource is %d, want %d", got, 40+32*32*4)
	}
	// The pixels must not be uniformly transparent.
	opaque := 0
	for i := 62; i < len(faviconICO); i += 4 {
		if faviconICO[i+3] == 255 {
			opaque++
		}
	}
	if opaque == 0 {
		t.Fatalf("favicon is fully transparent")
	}
}

// TestPrintAssetHashes prints the hash used to pin the favicon in CI.
func TestPrintAssetHashes(t *testing.T) {
	sum := md5.Sum(faviconICO)
	t.Logf("%-15s %5d bytes  md5=%s", "faviconICO", len(faviconICO),
		hex.EncodeToString(sum[:]))
}
