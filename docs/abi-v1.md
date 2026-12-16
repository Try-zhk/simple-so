# Engine ABI contract (v1 frozen, v2 add-only)

Five v1 entry points, exported by every engine build
(`engine_abi.go` plain form; packed form exposes `rt0`–`rt3`
under `tools/core_exports.map`, same semantics):

| Entry | Signature | Semantics |
|---|---|---|
| `driftline_engine_boot` | `boot(profile *C.char) *C.char` | NULL = success; non-NULL = C string error. Repeat boot on a running instance returns NULL without re-running setup. |
| `driftline_engine_shutdown` | `shutdown() C.int` | Stops listeners/nodes; safe to call when down. |
| `driftline_engine_diag` | `diag() *C.char` | JSON diagnostics object. Contains live credentials for the disk-secret checker only; never print wholesale. |
| `driftline_engine_status` | `status() C.int` | Plain form always 0 (healthy by construction). Packed form returns self-check flags; launchers test `flags & 0x500`. |
| `driftline_engine_register_path` | `register_path(path *C.char) C.int` | Empty/nil path returns -1; otherwise 0. |

Rules: v1 signatures never change. New capability arrives as
new entries only. `rt0/rt1/rt2/rt3` are internal names, not ABI.

## v2 additions

| Entry | Semantics |
|---|---|
| `driftline_engine_abi_version() C.int` | Returns 2. Absent symbol = v1 engine; launchers must treat absence as v1, and refuse versions they do not understand rather than guessing. |
| `driftline_engine_slot_health() C.int` | 0 down, 1 running-but-degraded, 2 ready. Read-only mapping of existing readiness state; no parameters, no secrets cross the ABI. |

Every form exports both v2 entries: plain/offline directly
(`engine_abi.go`), packed builds through the loader, which
forwards slot health to the core's `rt4` entry (absent in an
older core, the loader reports 1 once loaded, 0 before). The
clean engine exports both as well.
