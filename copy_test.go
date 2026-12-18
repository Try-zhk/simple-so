package main

import (
	"strings"
	"testing"
)

// The console is often reached over plain HTTP (panel IP:port),
// where navigator.clipboard is unavailable (not a secure
// context). copyText must fall back to a temporary textarea +
// execCommand('copy') before asking for a manual long-press.
func TestConsoleCopyFallback(t *testing.T) {
	page := (&engine{}).consolePage()
	for _, want := range []string{
		"window.isSecureContext",
		"navigator.clipboard.writeText",
		"copyFallback",
		"document.createElement('textarea')",
		"ta.readOnly=true",
		"ta.style.position='fixed'",
		"ta.setSelectionRange(0,ta.value.length)",
		"document.execCommand('copy')",
		"复制失败，请长按手动复制",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("console page missing copy fallback marker %q", want)
		}
	}
}
