package main

import "testing"

func TestABIV1RegisterPathRejectsEmpty(t *testing.T) {
	if driftline_engine_register_path(nil) != -1 {
		t.Fatal("nil path not rejected")
	}
}

func TestABIV1StatusPlainZero(t *testing.T) {
	if driftline_engine_status() != 0 {
		t.Fatal("plain status not zero")
	}
}

func TestABIV2VersionAndHealth(t *testing.T) {
	if driftline_engine_abi_version() != 2 {
		t.Fatal("abi version not 2")
	}
	if h := slotHealth(); h < 0 || h > 2 {
		t.Fatalf("slot health %d out of range", h)
	}
	if driftline_engine_diag() == nil {
		t.Fatal("diag returned nil")
	}
}
