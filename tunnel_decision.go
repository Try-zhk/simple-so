package main

import "strings"

// ============================================================================
// The one tunnel decision (refactor group 03)
// ============================================================================
//
// Simple logic (user ruling, 2026-12-16/17). One pure function answers the
// only three tunnel questions there are -- run or not, fixed or quick, which
// host/protocol -- and every other layer (core form derivation, connector
// watchdog, tunnelwrap start, publish/subscription/TG) executes or displays
// the answer instead of re-deciding it.
//
// The whole rule, table outside of which there are no rules:
//
//	hard off (OFFLINE_MODE / DISABLE_ARGO)      -> off, beats everything
//	switch explicitly off (TUNNEL_ENABLE=0...)  -> off
//	switch on or unset (default: three nodes)   -> run
//	  complete pair (token + fixed domain)      -> fixed
//	  complete pair but fixed failed this run   -> quick, forced http2
//	  no pair / half pair / temp-name residue   -> quick
//
// TUNNEL_MODE is never read: stock quick/fixed/off values are inert.
// An empty TUNNEL_ENABLE is "unset", never "off" (a whole-form console save
// writes empty spellings; empty killing the default was a live regression).
// A temporary (*.trycloudflare.com) hostname is registration output, never
// configuration, so it is cleared during normalisation and can never form
// half of a pair or be republished as a fixed host.
//
// DecideTunnel is stateless: same input, same output, no environ, no clock,
// no LINK_FAIL vocabulary. The single piece of cross-decision memory --
// "fixed registration already failed during this process run" -- arrives as
// the FixedFailed input, owned by the connector state machine. Settings keep
// the credential pair untouched, so a process restart clears the latch and
// fixed is tried first again.

// TunnelMode is the decided connector mode. The string values are the words
// the connector and console already speak.
type TunnelMode string

const (
	TunnelOff   TunnelMode = "off"
	TunnelFixed TunnelMode = "fixed"
	TunnelQuick TunnelMode = "quick"
)

// TunnelSwitch is the operator's TUNNEL_ENABLE, three-valued on purpose:
// unset is not off, because the default deployment runs three nodes.
type TunnelSwitch int

const (
	TunnelSwitchUnset TunnelSwitch = iota // empty / never set -> default on
	TunnelSwitchOn
	TunnelSwitchOff
)

// TunnelInput is the normalised fact set. Build it with
// tunnelInputFromEnv (or by hand in tests); DecideTunnel trusts it as-is.
type TunnelInput struct {
	// HardOff: OFFLINE_MODE or DISABLE_ARGO truthy. No connector, no
	// outbound probe, beats switch and pair alike.
	HardOff bool
	// Switch: TUNNEL_ENABLE as the operator left it.
	Switch TunnelSwitch
	// Token: fixed-tunnel credential, "" when unconfigured. Never logged.
	Token string
	// Domain: normalised fixed hostname, "" when unconfigured, invalid,
	// or a temporary-name residue.
	Domain string
	// Protocol: configured connector transport (quic/http2/auto),
	// already defaulted to http2 when unset or unrecognised.
	Protocol string
	// FixedFailed: this process run already watched a complete pair
	// fail to register. Degrades to quick for the rest of the run.
	FixedFailed bool
}

// TunnelDecision is the complete instruction to the execution layer.
// Token is populated only for TunnelFixed; Host only for TunnelFixed
// (a quick host exists only after registration assigns one).
type TunnelDecision struct {
	Run      bool
	Mode     TunnelMode
	Host     string
	Token    string
	Protocol string
	// Degraded marks quick-because-fixed-failed, so the console can say
	// so in plain words and the restart will retry fixed.
	Degraded bool
	// Reason is a stable diagnostic word for console/log display only.
	// Nothing may branch on it; branch on Mode.
	Reason string
}

// DecideTunnel is the single decision table. See the file header.
func DecideTunnel(in TunnelInput) TunnelDecision {
	if in.HardOff {
		return TunnelDecision{Mode: TunnelOff, Reason: "hard-off"}
	}
	if in.Switch == TunnelSwitchOff {
		return TunnelDecision{Mode: TunnelOff, Reason: "switch-off"}
	}
	// Switch on or unset: the tunnel runs (default three nodes).
	paired := in.Token != "" && in.Domain != ""
	switch {
	case paired && !in.FixedFailed:
		return TunnelDecision{
			Run: true, Mode: TunnelFixed,
			Host: in.Domain, Token: in.Token,
			Protocol: in.Protocol, Reason: "fixed",
		}
	case paired && in.FixedFailed:
		// Fixed could not register this run: quick temporary tunnel,
		// transport forced to http2 (a stock quic/auto on a host whose
		// outbound UDP 7844 is blocked fails registration the same
		// way). The pair stays in settings; restart retries fixed.
		return TunnelDecision{
			Run: true, Mode: TunnelQuick,
			Protocol: "http2", Degraded: true,
			Reason: "quick-fixed-failed",
		}
	case in.Token == "" && in.Domain == "":
		return TunnelDecision{
			Run: true, Mode: TunnelQuick,
			Protocol: in.Protocol, Reason: "quick-no-pair",
		}
	default:
		// Half pair (token xor domain): quick, never a config-dead
		// refusal. The missing half is not an error to report.
		return TunnelDecision{
			Run: true, Mode: TunnelQuick,
			Protocol: in.Protocol, Reason: "quick-half-pair",
		}
	}
}

// tunnelInputFromEnv normalises raw configuration into TunnelInput. It is
// the only place alias spellings, empty-value semantics and hostname
// normalisation for the decision live. get resolves one variable name to
// its configured value ("" when unset); the caller decides the source
// layers (panel env, console overrides) -- the decision does not care who
// wrote a value, only what it says, which is what makes launcher-header
// defaults and provenance archaeology irrelevant here.
//
// TUNNEL_MODE is deliberately never queried.
func tunnelInputFromEnv(get func(string) string, fixedFailed bool) TunnelInput {
	in := TunnelInput{FixedFailed: fixedFailed}

	// Hard off: each spelling checked separately, so OFFLINE_MODE=false
	// sitting next to DISABLE_ARGO=1 still means off (an alias chain
	// would return the "false" first and never see the "1").
	in.HardOff = envTruthy(get("OFFLINE_MODE")) || envTruthy(get("DISABLE_ARGO"))

	// Switch: empty is unset (default on), truthy is on, anything else
	// non-empty (0/off/false/no, or garbage) is an explicit off.
	switch v := strings.TrimSpace(get("TUNNEL_ENABLE")); {
	case v == "":
		in.Switch = TunnelSwitchUnset
	case envTruthy(v):
		in.Switch = TunnelSwitchOn
	default:
		in.Switch = TunnelSwitchOff
	}

	// Token: canonical alias order TUNNEL_SECRET > ARGO_AUTH >
	// TUNNEL_TOKEN, first non-empty wins.
	for _, k := range []string{"TUNNEL_SECRET", "ARGO_AUTH", "TUNNEL_TOKEN"} {
		if v := strings.TrimSpace(get(k)); v != "" {
			in.Token = v
			break
		}
	}

	// Domain: each spelling judged on its own (a wrong PUBLIC_HOST must
	// not shadow a correct ARGO_DOMAIN), normalised, and a temporary
	// name in any spelling cleared -- it is a previous registration's
	// output, never half of a configured pair.
	for _, k := range []string{"PUBLIC_HOST", "ARGO_DOMAIN"} {
		host := normalizeRelayHost(get(k))
		if host == "" || isTempRelayHost(host) {
			continue
		}
		in.Domain = host
		break
	}

	// Protocol: validated here so a typo degrades to the http2 default
	// instead of making the connector reject its argv. http2 is the
	// default because most containers block outbound UDP 7844.
	in.Protocol = "http2"
	switch p := strings.ToLower(strings.TrimSpace(firstNonEmpty(get, "CDN_PROTOCOL", "ARGO_PROTOCOL"))); p {
	case "quic", "http2", "auto":
		in.Protocol = p
	}
	return in
}

func firstNonEmpty(get func(string) string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(get(k)); v != "" {
			return v
		}
	}
	return ""
}

// nextFixedFailed advances the one latch. It sets only when the running
// decision was fixed and registration failed (warming timeout or connector
// death before up); it never clears within a run -- clearing is what a
// process restart is for, and a pair saved mid-run after a degradation
// takes effect on that restart, not by silently un-degrading.
func nextFixedFailed(prev bool, running TunnelDecision, registrationFailed bool) bool {
	if prev {
		return true
	}
	return running.Mode == TunnelFixed && registrationFailed
}

// tunnelPublishable is the whole publish rule for the tunnel node:
// registered (up, with the host registration actually assigned or
// confirmed) and the WS node not individually switched off. Fixed hosts
// are not published while merely starting -- an unregistered fixed name
// is a dead node -- and no failure vocabulary suppresses a live one.
func tunnelPublishable(up bool, registeredHost string, nodeWSOff bool) bool {
	return up && registeredHost != "" && !nodeWSOff
}
