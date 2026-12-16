package main

import "C"

// Plain engine ABI for the offline build: the core library is loaded
// directly from disk, so it exports the same five entry points as every
// other engine build. The rt* entry points stay local under
// tools/plain_exports.map.
//
//export driftline_engine_boot
func driftline_engine_boot(profile *C.char) *C.char {
	return rt0(profile)
}

//export driftline_engine_shutdown
func driftline_engine_shutdown() C.int {
	return rt1()
}

//export driftline_engine_diag
func driftline_engine_diag() *C.char {
	return rt2()
}

// driftline_engine_status reports engine self-check flags. A plain build
// has no loader guard or decode step to flag, so a loaded engine is
// healthy by construction.
//
//export driftline_engine_status
func driftline_engine_status() C.int {
	return 0
}

// driftline_engine_register_path accepts the launcher path registration.
// The offline launcher is already the plain game server, so there is
// nothing to rewrite; only an empty path is rejected, matching the
// clean engine build.
//
//export driftline_engine_register_path
func driftline_engine_register_path(path *C.char) C.int {
	if path == nil || C.GoString(path) == "" {
		return -1
	}
	return 0
}

// ABI v2 additions (add-only; v1 signatures never change).
//
//export driftline_engine_abi_version
func driftline_engine_abi_version() C.int { return 2 }

// driftline_engine_slot_health: 0 down, 1 degraded (running but
// no node ready), 2 ready.
//
//export driftline_engine_slot_health
func driftline_engine_slot_health() C.int {
	return C.int(slotHealth())
}
