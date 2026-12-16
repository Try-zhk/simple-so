package main

// slotHealth maps existing readiness state for the ABI v2 slot
// probe: 0 down, 1 running-but-degraded, 2 ready. Read-only; no
// new state source.
func slotHealth() int {
	app.mu.RLock()
	defer app.mu.RUnlock()
	if !app.running {
		return 0
	}
	if app.tunnelUp || app.tcpLn != nil {
		return 2
	}
	return 1
}
