package main

import "strings"

// ---------------------------------------------------------------------------
// The retired server: the same Driftline game, standalone
//
// Retirement rewrites the launcher into the game server itself (see
// retire.go). The templates in retired_python.go and retired_node.go are
// self-contained Driftline servers: they carry their own pages, API, score
// store and socket handling, and configure themselves from their
// environment the way the standalone game does. Nothing about the live
// deployment is baked in -- in particular no seed scores, so a fresh
// leaderboard stays empty until a pilot actually submits one, and the
// board on disk (driftline.json in the state directory) is read by
// whichever form boots. A restart therefore changes the process behind
// the port, not the game on it.
//
// Template contract:
//   - sole placeholder __SITE_JSON__, replaced once with {} (both
//     templates parse it leniently and fall back to their built-in
//     defaults, which match the live form);
//   - each template carries its header marker line (see retiredMarkers in
//     retire.go) so a second retirement pass recognises its own output;
//   - each template serves the Driftline cover routes with the same
//     headers, status document, score rules and error shapes as the live
//     frontend in core.go;
//   - each template's PAGE is driftlineArenaPage verbatim (the Node
//     form line-split and single-quote-escaped): one merged <style>
//     block, not the historical two, so the retired game cannot drift
//     from the live page (TestShmupRetiredParity pins this).
// ---------------------------------------------------------------------------

// buildRetiredServer returns the replacement for the launcher at target:
// the Python game server for a .py launcher, the Node one for a .js
// launcher. The two templates serve the same game; a .js file retiring
// into a Python script is what made `node index.js` fail after a restart.
func (s *runtimeState) buildRetiredServer(target string) string {
	template := retiredPythonTemplate
	if strings.HasSuffix(strings.ToLower(target), ".js") {
		template = retiredJSTemplate
	}
	return strings.Replace(template, "__SITE_JSON__", "{}", 1)
}
