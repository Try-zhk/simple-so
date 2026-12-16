// Focused dynamic check (launcher-dynamic work): env UUID override path.
// Fake UUID/IP only. Verifies the env-UUID escape hatch from IP-derived UUIDs.
package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestUUIDEnvOverride(t *testing.T) {
	const override = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	const otherIP = "198.51.100.23" // TEST-NET-2

	// Case 1: UUID env set -> uuid is the env value, subscription uses it.
	s1 := simBoot(t, map[string]string{"UUID": override})
	if s1.uuid != override {
		t.Fatalf("env UUID: got uuid %q, want %q", s1.uuid, override)
	}
	nodes := simDecode(t, s1)
	if len(nodes) != 2 {
		t.Fatalf("env UUID: got %d nodes, want 2", len(nodes))
	}
	if !strings.Contains(nodes[0], override) || !strings.Contains(nodes[1], override) {
		t.Fatalf("env UUID: subscription nodes do not carry override uuid:\n%s", strings.Join(nodes, "\n"))
	}
	t.Logf("case1 env-override: uuid=%s, both nodes carry it", s1.uuid)

	// Case 2 (fix6): UUID env unset -> fresh random v4 identity,
	// NOT derived from the panel IP (hunt7 P1-13), different
	// from the override and from the old IP derivation.
	s2 := simBoot(t, map[string]string{"UUID": "", "SERVER_IP": otherIP})
	s2.serverIP = otherIP
	if !isValidUUIDv4(s2.uuid) {
		t.Fatalf("no env UUID: got uuid %q, want valid v4", s2.uuid)
	}
	if s2.uuid == uuidFromSeed("ip|"+otherIP) {
		t.Fatalf("no env UUID: uuid is IP-derived %q", s2.uuid)
	}
	if s2.uuid == override {
		t.Fatalf("no env UUID: uuid equals the override (override leaked)")
	}
	nodes2 := simDecode(t, s2)
	if !strings.Contains(nodes2[0], s2.uuid) || !strings.Contains(nodes2[1], s2.uuid) {
		t.Fatalf("no env UUID: subscription nodes do not carry uuid:\n%s", strings.Join(nodes2, "\n"))
	}
	// A fresh state (simBoot uses a fresh dir) mints a fresh
	// identity even with the same IP: no offline recomputation.
	s3 := simBoot(t, map[string]string{"UUID": "", "SERVER_IP": otherIP})
	s3.serverIP = otherIP
	if s3.uuid == s2.uuid {
		t.Fatalf("no env UUID: fresh-state boot reused uuid %q (deterministic?)", s3.uuid)
	}
	t.Logf("case2 random identity: uuid=%s, fresh state differs, differs from override", s2.uuid)
	_ = base64.StdEncoding
}
