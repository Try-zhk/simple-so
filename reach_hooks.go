package main

// Plain-form hooks for reach.go (xiaoying/daying): direct nodes
// always compiled, single /ws channel, subscription endpoint on.

func reachDirectCap(s *runtimeState) bool { return true }
func reachHy2Cap(s *runtimeState) bool    { return true }
func reachWebhookActive(s *runtimeState) bool {
	return false
}
func reachHookPath(s *runtimeState) string { return "" }
func reachWSPaths(s *runtimeState) []string {
	return []string{"/ws"}
}
func reachSubEndpoint(s *runtimeState) bool { return true }

// reachTunnelModeOff: simple logic (2026-12-16) -- a stock
// TUNNEL_MODE=off no longer overrides the tunnel switch;
// only OFFLINE/DISABLE_ARGO hard-off and the switch decide.
func reachTunnelModeOff(s *runtimeState) bool {
	// Simple logic: TUNNEL_MODE no longer decides; tunnel switch does.
	return false
}
func reachWSLabel(s *runtimeState) string { return "VMess-WS" }
func reachPublishWord(s *runtimeState) string {
	return "订阅公布"
}

// reachCardPlan: which direct cards render + muted note.
func reachCardPlan(s *runtimeState) (tcp, udp bool, note string) {
	return true, true, ""
}

// adminToggleDefaultOn is the code default of a toggle field when
// nothing is configured, so the console displays (and an unchanged
// save compares against) the real effective state instead of the
// empty environment.
func adminToggleDefaultOn(key string) bool {
	switch key {
	case "NOTIFY_ON", "SIM_PLAYERS", "UDP_GAME", "UDP_LAX", "MEDIA_ENABLE",
		"MEDIA_PUBLIC_FETCH":
		return true
	}
	return false
}
