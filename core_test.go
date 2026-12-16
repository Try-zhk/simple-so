package main

import "testing"

func TestRegionFromASTag(t *testing.T) {
	cases := map[string]string{
		"example.com-US": "US",
		"as123-org-JP":   "JP",
		"US":             "US",
		"example.com":    "",
		"as123-org":      "",
		"0":              "",
		"":               "",
	}
	for raw, want := range cases {
		if got := regionFromASTag(raw); got != want {
			t.Errorf("regionFromASTag(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestTagNameUsesRegion(t *testing.T) {
	s := &runtimeState{}
	if got, want := s.tagName("VMESS", "example.com-US"), "US-VMESS"; got != want {
		t.Errorf("tagName = %q, want %q", got, want)
	}
	if got, want := s.tagName("HY2", "example.com"), "HY2"; got != want {
		t.Errorf("tagName without region = %q, want %q", got, want)
	}
}

func TestSubscriptionURLDirectIP(t *testing.T) {
	t.Setenv("SUB_TOKEN", "")
	s := &runtimeState{serverIP: "203.0.113.10", port: 8080, subPath: "zhkarc"}
	if got, want := s.subscriptionURL(), "http://203.0.113.10:8080/zhkarc"; got != want {
		t.Errorf("subscriptionURL = %q, want %q", got, want)
	}
}

func TestSubscriptionURLTokenAndIPv6(t *testing.T) {
	t.Setenv("SUB_TOKEN", "a b")
	s := &runtimeState{serverIP: "2001:db8::1", port: 8080, subPath: "/zhkarc"}
	if got, want := s.subscriptionURL(), "http://[2001:db8::1]:8080/zhkarc?token=a+b"; got != want {
		t.Errorf("subscriptionURL = %q, want %q", got, want)
	}
}
