package main

import (
	"strings"
	"testing"
)

// HY2 link bandwidth is client-perspective: directions swap
// against the server-side hy2_up/hy2_down settings, and an
// unconfigured side ships no parameter at all.
func TestHY2LinkBandwidth(t *testing.T) {
	hy2 := func(e *engine) string {
		for _, l := range e.nodes() {
			if strings.HasPrefix(l, "hysteria2://") {
				return l
			}
		}
		t.Fatal("no hysteria2 link")
		return ""
	}
	e := testEngine()
	if got := hy2(e); strings.Contains(got, "mbps") {
		t.Fatalf("unconfigured link must stay plain: %s", got)
	}
	e.saved.HY2Up, e.saved.HY2Down = "50", "100"
	got := hy2(e)
	if !strings.Contains(got, "&downmbps=50") || !strings.Contains(got, "&upmbps=100") {
		t.Fatalf("client-perspective swap wrong: %s", got)
	}
	e.saved.HY2Down = ""
	got = hy2(e)
	if !strings.Contains(got, "&downmbps=50") || strings.Contains(got, "upmbps") {
		t.Fatalf("single side must ship alone: %s", got)
	}
	e.saved.HY2Up = "junk"
	if got := hy2(e); strings.Contains(got, "mbps") {
		t.Fatalf("invalid value must ship nothing: %s", got)
	}
}
