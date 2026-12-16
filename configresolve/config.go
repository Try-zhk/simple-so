// Package configresolve is the isolated single-source configuration
// core for the simple refactor (construct group 02).
//
// Design contract (5-seat scheme, group02-config.md):
//   - Sources are tagged at ingest and never merged. Resolve is a
//     pure function: no IO, no environ reads or writes, no globals.
//   - Readers consume only the resolved Config (value + provenance).
//   - environ is a one-way delivery channel: PublishConnectorEnv is
//     the single writer, and the present-but-empty tombstone that
//     defeats the connector's snapshot fallback lives only there.
//   - Runtime signals (live quick hostname, connector death cause,
//     fixed-fallback latch) are NOT configuration and never enter
//     Config; they travel on their own channel (group 03/04).
//   - Notices carry key names and codes only, never values, so a
//     secret can never leak through diagnostics.
package configresolve

import (
	"net"
	"sort"
	"strconv"
	"strings"
)

// Layer identifies where a raw value entered the system.
type Layer int

const (
	LayerCode     Layer = iota // code default table (lowest)
	LayerBuild                 // compiled-in defaults blob
	LayerProfile               // launcher profile / classic file header
	LayerSettings              // sealed settings file (console saves)
	LayerPanel                 // panel environment at exec time
)

func (l Layer) String() string {
	switch l {
	case LayerPanel:
		return "panel"
	case LayerSettings:
		return "settings"
	case LayerProfile:
		return "profile"
	case LayerBuild:
		return "build"
	default:
		return "code"
	}
}

// Class fixes precedence and ownership semantics per key. Priority
// is a property of the class, never negotiated per key at read time.
type Class int

const (
	// ClassPanelLocked (A): panel > settings > profile > build >
	// code. A panel value locks the console field.
	ClassPanelLocked Class = iota
	// ClassConsoleOwned (B): relay / notification / token-rotation
	// families. Before the family ownership marker exists in
	// settings, precedence is as A; after a console save takes
	// ownership, settings wins over panel, empty tombstone
	// included. An explicit empty tombstone wins over panel even
	// before ownership (a console clear is a decision).
	ClassConsoleOwned
	// ClassInternal (C): password hash, ownership markers, burned
	// set, debounce records. Settings layer only; a same-named
	// panel/profile/build value is ignored, never adopted.
	ClassInternal
)

// Kind drives validation/canonicalisation in Resolve.
type Kind string

const (
	KindToggle Kind = "toggle"
	KindSelect Kind = "select"
	KindText   Kind = "text"
	KindSecret Kind = "secret"
	KindInt    Kind = "int"
	KindHost   Kind = "host" // hostname or IP literal (manual entry)
)

// FieldDef is one row of the field table. The table is the single
// declaration driving ingest, precedence, validation, console
// rendering and the feature-preservation audit: a field that is
// not in the table does not exist, and every mother-version field
// must appear here (see report.md field reconciliation).
type FieldDef struct {
	Key     string
	Kind    Kind
	Class   Class
	Family  string // B-class ownership family: relay|notify|rotation
	Default string // code default, "" = unset
	Options []string
	Min     int64 // KindInt bounds; Max<=0 means unbounded above
	Max     int64
	Secret  bool
	Restart bool // takes effect after restart (console annotation)
	// Tombstone: an explicit empty settings value is a clear
	// decision that outranks the panel layer.
	Tombstone bool
	// FailClosed toggles: an unrecognised spelling resolves to
	// "0", never to the default (media faces, notifications).
	FailClosed bool
}

// Aliases maps a canonical key to its legacy spellings, normalised
// at ingest only. Config readers never see an alias. Mirrors the
// mother version's envAliases table.
var Aliases = map[string][]string{
	"TUNNEL_SECRET":  {"ARGO_AUTH", "TUNNEL_TOKEN"},
	"PUBLIC_HOST":    {"ARGO_DOMAIN"},
	"CDN_PROTOCOL":   {"ARGO_PROTOCOL"},
	"OFFLINE_MODE":   {"DISABLE_ARGO"},
	"UPSTREAM_PROXY": {"TUNNEL_PROXY"},
	"EDGE_HOST":      {"CFIP"},
	"EDGE_PORT":      {"CFPORT"},
	"ACCESS_TOKEN":   {"SUB_TOKEN"},
	"API_PATH":       {"SUB_PATH"},
	"API_PATH_SEED":  {"SUB_PATH_RANDOM"},
	"EXPORT_FILE":    {"SUB_FILE"},
	"EXPORT_TTL":     {"SUB_FILE_TTL"},
	"NODE_PREFIX":    {"NODE_TAG"},
	"NOTIFY_TOKEN":   {"TG_BOT_TOKEN"},
	"NOTIFY_CHAT":    {"TG_CHAT_ID"},
	"NOTIFY_ON":      {"TG_NOTIFY"},
	"NOTIFY_API":     {"TG_API_BASE"},
	"NOTIFY_NAME":    {"INSTANCE_NAME"},
	"TLS_SNI":        {"REALITY_SNI"},
	"TLS_PORT":       {"REALITY_PORT"},
	"UDP_SNI":        {"HY2_SNI"},
	"UDP_PORT":       {"HY2_PORT"},
	"UDP_MASK":       {"HY2_OBFS"},
	"UDP_MASK_KEY":   {"HY2_OBFS_PWD"},
	"UDP_LAX":        {"HY2_INSECURE"},
	"UDP_BRUTAL":     {"HY2_BRUTAL"},
	"UDP_UP_MBPS":    {"HY2_UP_MBPS"},
	"UDP_DOWN_MBPS":  {"HY2_DOWN_MBPS"},
}

// OwnershipMarkers: B-family marker key in the settings layer.
var OwnershipMarkers = map[string]string{
	"relay":    "RELAY_CONSOLE",
	"notify":   "NOTIFY_CONSOLE",
	"rotation": "ACCESS_TOKEN_ROTATED",
}

// RuntimeKeys are signals, not configuration (class D). They are
// recognised at ingest so they can be refused explicitly instead
// of silently becoming settings.
var RuntimeKeys = map[string]bool{
	"LINK_FAIL": true, "HONEYPOT_PENDING": true,
}

// NeverPersistKeys must never be written to settings, from any
// layer (mother version's blacklist, kept as the last gate).
var NeverPersistKeys = map[string]bool{
	"ADMIN_PASSWORD": true, "LINK_FAIL": true, "STATE_SEAL_KEY": true,
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true,
	"SHELL": true, "TERM": true, "PWD": true, "OLDPWD": true,
	"SHLVL": true, "HOSTNAME": true, "LS_COLORS": true,
	"LANG": true, "LC_ALL": true, "LC_CTYPE": true,
	"GOTRACEBACK": true, "GOMEMLIMIT": true, "GOGC": true,
	"GOMAXPROCS": true, "NODE_ENV": true,
}

// LegacyKeys are dead sentinel-era keys: stripped at migration,
// ignored at resolve, surfaced as a notice.
var LegacyKeys = []string{"DIRECT_MODE", "PANEL_MODE", "NO_PUBLIC_PORT"}

// Fields is the field table. TUNNEL_MODE is deliberately absent:
// it no longer decides anything; Migrate converts and deletes it
// (see report.md, open question 2). Every other mother-version
// console field is present, plus non-console keys that readers
// consult (UPSTREAM_PROXY, EXPORT_*, RESOURCE_TIER) and the
// internal class-C records.
var Fields = []FieldDef{
	// --- relay family (B) ---
	{Key: "TUNNEL_ENABLE", Kind: KindToggle, Class: ClassConsoleOwned, Family: "relay", Default: "1"},
	{Key: "TUNNEL_SECRET", Kind: KindSecret, Class: ClassConsoleOwned, Family: "relay", Secret: true, Tombstone: true},
	{Key: "PUBLIC_HOST", Kind: KindText, Class: ClassConsoleOwned, Family: "relay", Tombstone: true},
	{Key: "OFFLINE_MODE", Kind: KindSelect, Class: ClassPanelLocked, Options: []string{"", "1", "0"}, Restart: true},
	{Key: "CDN_PROTOCOL", Kind: KindSelect, Class: ClassPanelLocked, Options: []string{"http2", "quic", "auto"}, Default: "http2", Restart: true},
	{Key: "UPSTREAM_PROXY", Kind: KindText, Class: ClassPanelLocked, Restart: true},

	// --- node switches / manual entry (A) ---
	{Key: "NODE_HOST", Kind: KindHost, Class: ClassPanelLocked, Tombstone: true},
	{Key: "NODE_PORT", Kind: KindInt, Class: ClassPanelLocked, Min: 1, Max: 65535, Tombstone: true},
	{Key: "NODE_TCP", Kind: KindSelect, Class: ClassPanelLocked, Options: []string{"auto", "on", "off"}, Default: "auto"},
	{Key: "NODE_UDP", Kind: KindSelect, Class: ClassPanelLocked, Options: []string{"auto", "on", "off"}, Default: "auto"},
	{Key: "NODE_WS", Kind: KindSelect, Class: ClassPanelLocked, Options: []string{"auto", "on", "off"}, Default: "auto"},
	{Key: "NODE_PREFIX", Kind: KindText, Class: ClassPanelLocked, Restart: true, Tombstone: true},
	{Key: "EDGE_HOST", Kind: KindHost, Class: ClassPanelLocked, Restart: true, Tombstone: true},
	{Key: "EDGE_PORT", Kind: KindInt, Class: ClassPanelLocked, Min: 1, Max: 65535, Restart: true, Tombstone: true},
	{Key: "AS_TAG", Kind: KindText, Class: ClassPanelLocked, Tombstone: true},

	// --- media / traffic (A) ---
	{Key: "MEDIA_ENABLE", Kind: KindToggle, Class: ClassPanelLocked, Default: "1", FailClosed: true},
	{Key: "MEDIA_PUBLIC_FETCH", Kind: KindToggle, Class: ClassPanelLocked, Default: "1", FailClosed: true},
	{Key: "MEDIA_PUBLIC_IMG", Kind: KindToggle, Class: ClassPanelLocked, Default: "0", FailClosed: true},
	{Key: "MEDIA_MAX_STREAMS", Kind: KindInt, Class: ClassPanelLocked, Min: 1, Max: 4, Default: "2"},
	{Key: "TRAFFIC_MANUAL_TOTAL_BYTES", Kind: KindInt, Class: ClassPanelLocked, Min: 0, Tombstone: true},
	{Key: "TRAFFIC_MANUAL_NOTE", Kind: KindText, Class: ClassPanelLocked, Tombstone: true},

	// --- notification family (B) ---
	{Key: "NOTIFY_ON", Kind: KindToggle, Class: ClassConsoleOwned, Family: "notify", Default: "1", FailClosed: true},
	{Key: "NOTIFY_TOKEN", Kind: KindSecret, Class: ClassConsoleOwned, Family: "notify", Secret: true, Tombstone: true},
	{Key: "NOTIFY_CHAT", Kind: KindText, Class: ClassConsoleOwned, Family: "notify", Tombstone: true},
	{Key: "NOTIFY_API", Kind: KindText, Class: ClassConsoleOwned, Family: "notify", Tombstone: true},
	{Key: "NOTIFY_NAME", Kind: KindText, Class: ClassConsoleOwned, Family: "notify", Tombstone: true},

	// --- subscription / identity / paths (A, rotation B) ---
	{Key: "ACCESS_TOKEN", Kind: KindSecret, Class: ClassConsoleOwned, Family: "rotation", Secret: true, Tombstone: true},
	{Key: "ACCESS_TOKEN_PREV", Kind: KindSecret, Class: ClassConsoleOwned, Family: "rotation", Secret: true, Tombstone: true},
	{Key: "ACCESS_TOKEN_PREV_UNTIL", Kind: KindInt, Class: ClassConsoleOwned, Family: "rotation", Min: 0, Tombstone: true},
	{Key: "ACCESS_TOKEN_PREV2", Kind: KindSecret, Class: ClassConsoleOwned, Family: "rotation", Secret: true, Tombstone: true},
	{Key: "ACCESS_TOKEN_PREV2_UNTIL", Kind: KindInt, Class: ClassConsoleOwned, Family: "rotation", Min: 0, Tombstone: true},
	{Key: "HONEYPOT_TOKEN", Kind: KindSecret, Class: ClassConsoleOwned, Family: "rotation", Secret: true, Tombstone: true},
	{Key: "API_PATH", Kind: KindText, Class: ClassPanelLocked, Restart: true, Tombstone: true},
	{Key: "API_PATH_SEED", Kind: KindSelect, Class: ClassPanelLocked, Options: []string{"", "0", "1"}, Restart: true},
	{Key: "EXPORT_FILE", Kind: KindText, Class: ClassPanelLocked, Restart: true},
	{Key: "EXPORT_TTL", Kind: KindInt, Class: ClassPanelLocked, Min: 0, Restart: true},
	{Key: "UUID", Kind: KindSecret, Class: ClassPanelLocked, Secret: true, Restart: true},

	// --- transport parameters (A) ---
	{Key: "TLS_SNI", Kind: KindHost, Class: ClassPanelLocked, Restart: true, Tombstone: true},
	{Key: "TLS_PORT", Kind: KindInt, Class: ClassPanelLocked, Min: 1, Max: 65535, Restart: true, Tombstone: true},
	{Key: "UDP_SNI", Kind: KindHost, Class: ClassPanelLocked, Restart: true, Tombstone: true},
	{Key: "UDP_PORT", Kind: KindInt, Class: ClassPanelLocked, Min: 1, Max: 65535, Restart: true, Tombstone: true},
	// UDP_BRUTAL's code default is variant calibration (big mouse
	// on, small off): supplied via Options.VariantDefaults, never
	// baked into the shared table.
	{Key: "UDP_BRUTAL", Kind: KindToggle, Class: ClassPanelLocked, Restart: true},
	{Key: "UDP_UP_MBPS", Kind: KindInt, Class: ClassPanelLocked, Min: 1, Default: "100", Restart: true},
	{Key: "UDP_DOWN_MBPS", Kind: KindInt, Class: ClassPanelLocked, Min: 1, Default: "50", Restart: true},
	{Key: "UDP_LAX", Kind: KindToggle, Class: ClassPanelLocked, Default: "1"},
	{Key: "UDP_MASK", Kind: KindToggle, Class: ClassPanelLocked, Restart: true},
	{Key: "UDP_MASK_KEY", Kind: KindSecret, Class: ClassPanelLocked, Secret: true, Restart: true},
	{Key: "DNS_FINAL", Kind: KindText, Class: ClassPanelLocked, Restart: true, Tombstone: true},
	{Key: "CONN_LIMIT", Kind: KindInt, Class: ClassPanelLocked, Min: 1, Restart: true, Tombstone: true},

	// --- sizing / diagnostics (A) ---
	{Key: "LOW_MEM", Kind: KindSelect, Class: ClassPanelLocked, Options: []string{"", "1", "0"}, Restart: true},
	{Key: "RESOURCE_TIER", Kind: KindSelect, Class: ClassPanelLocked, Options: []string{"auto", "small", "large"}, Default: "auto", Restart: true},
	{Key: "DEBUG_LOG", Kind: KindSelect, Class: ClassPanelLocked, Options: []string{"", "1", "0"}, Restart: true},

	// --- game face (A, ordinary door) ---
	{Key: "SIM_PLAYERS", Kind: KindToggle, Class: ClassPanelLocked, Default: "1"},
	{Key: "SIM_LEVEL", Kind: KindSelect, Class: ClassPanelLocked, Options: []string{"quiet", "normal", "lively"}, Default: "normal"},
	{Key: "UDP_GAME", Kind: KindToggle, Class: ClassPanelLocked, Default: "1"},
	{Key: "SIM_MAX", Kind: KindInt, Class: ClassPanelLocked, Min: 1, Tombstone: true},
	{Key: "SIM_TZ", Kind: KindText, Class: ClassPanelLocked, Tombstone: true},

	// --- internal records (C, settings only) ---
	{Key: "ADMIN_PASSWORD_HASH", Kind: KindSecret, Class: ClassInternal, Secret: true},
	{Key: "RELAY_CONSOLE", Kind: KindText, Class: ClassInternal},
	{Key: "NOTIFY_CONSOLE", Kind: KindText, Class: ClassInternal},
	{Key: "ACCESS_TOKEN_ROTATED", Kind: KindText, Class: ClassInternal},
	{Key: "ACCESS_TOKEN_BURNED", Kind: KindSecret, Class: ClassInternal, Secret: true},
	{Key: "ACCESS_TOKEN_PANEL_FP", Kind: KindText, Class: ClassInternal},
	{Key: "NOTIFY_LAST_SIG", Kind: KindText, Class: ClassInternal},
	{Key: "NOTIFY_LAST_AT", Kind: KindText, Class: ClassInternal},
	{Key: "NOTIFY_LAST_TEMP", Kind: KindText, Class: ClassInternal},
	{Key: "NOTIFY_PART_SIG", Kind: KindText, Class: ClassInternal},
	{Key: "NOTIFY_PART_DONE", Kind: KindText, Class: ClassInternal},
	{Key: "SETTINGS_VERSION", Kind: KindText, Class: ClassInternal},
}

var fieldByKey = func() map[string]FieldDef {
	m := make(map[string]FieldDef, len(Fields))
	for _, f := range Fields {
		m[f.Key] = f
	}
	return m
}()

// Field returns the table row for a canonical key.
func Field(key string) (FieldDef, bool) {
	f, ok := fieldByKey[key]
	return f, ok
}

// Entry is one ingested raw value with its provenance tag. Layers
// are kept separate forever; nothing downstream re-derives origin
// by comparing values.
type Entry struct {
	Value    string // trimmed
	Spelling string // name as it arrived (canonical or alias)
	Present  bool
}

// Tombstone reports an explicit empty entry: present, value "".
func (e Entry) Tombstone() bool { return e.Present && e.Value == "" }

// Layers carries the four raw input maps exactly as their sources
// produced them. Resolve ingests each one independently.
type Layers struct {
	Panel    map[string]string // exec-time panel environment
	Settings map[string]string // sealed settings layer only
	Profile  map[string]string // launcher profile / file header
	Build    map[string]string // compiled-in defaults blob
}

// Ingest canonicalises one raw layer: alias spellings fold onto
// the canonical key, a present canonical entry (empty tombstone
// included) suppresses every alias, and OFFLINE_MODE keeps its
// any-true semantics (either spelling truthy means offline).
// Unknown names are dropped here and reported by Resolve.
func Ingest(raw map[string]string) map[string]Entry {
	out := make(map[string]Entry, len(raw))
	for key := range fieldByKey {
		names := append([]string{key}, Aliases[key]...)
		if key == "OFFLINE_MODE" {
			// Any-true: a truthy alias outranks a false
			// canonical spelling, by design.
			for _, name := range names {
				if v, ok := raw[name]; ok && Truthy(v) {
					out[key] = Entry{Value: "1", Spelling: name, Present: true}
					break
				}
			}
			if _, done := out[key]; done {
				continue
			}
		}
		for _, name := range names {
			if v, ok := raw[name]; ok {
				out[key] = Entry{Value: strings.TrimSpace(v), Spelling: name, Present: true}
				break
			}
		}
	}
	return out
}

// Truthy mirrors the mother version's envTruthy spellings.
func Truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on", "enabled", "enable":
		return true
	}
	return false
}

func falsy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "false", "no", "off", "disabled", "disable":
		return true
	}
	return false
}

// Notice is a value-free diagnostic: key + stable code. The
// console renders prose from the code; logs may print it as-is.
type Notice struct {
	Key  string
	Code string
}

// Resolved is one key's final value with provenance.
type Resolved struct {
	Value    string
	Source   Layer
	Spelling string // spelling at the winning layer
	Explicit bool   // a layer really carried it (not code default)
	Locked   bool   // panel-sourced class-A value: console read-only
}

// TunnelForm is the derived tunnel shape, computed once here so
// the decision layer (group 03), the connector delivery and the
// console status card can never disagree.
type TunnelForm string

const (
	TunnelOff   TunnelForm = "off"
	TunnelQuick TunnelForm = "quick"
	TunnelFixed TunnelForm = "fixed"
)

// TunnelPlan is configuration derivation only. Whether a fixed
// registration later fails and falls back to quick is runtime
// state owned by the supervisor, not by Config.
type TunnelPlan struct {
	Form     TunnelForm
	HardOff  bool   // OFFLINE_MODE any-true; switch cannot override
	SwitchOn bool   // stored switch (default on, empty = absent)
	Host     string // valid fixed hostname, only when Form=fixed
	Secret   string // fixed credential, only when Form=fixed
	Protocol string // resolved CDN_PROTOCOL
	// ParkedHalf: exactly one credential half is configured. It
	// stays in Config (never deleted, never delivered to the
	// connector, never published) and the tunnel runs quick.
	ParkedHalf string // "", "host", "secret"
}

// Config is the read-only resolved snapshot. A hot save produces
// a new Config with Gen+1; readers swap the pointer, never mutate.
type Config struct {
	Gen     uint64
	Fields  map[string]Resolved
	Tunnel  TunnelPlan
	Notices []Notice
}

// Get returns the resolved value ("" when unset).
func (c *Config) Get(key string) string {
	if c == nil {
		return ""
	}
	return c.Fields[key].Value
}

// Bool reads a toggle key.
func (c *Config) Bool(key string) bool { return Truthy(c.Get(key)) }

// Options carries variant calibration that must not enter the
// shared field table (e.g. UDP_BRUTAL default, SIM_LEVEL floor).
type Options struct {
	VariantDefaults map[string]string
}

// Resolve is the single pure resolution function. Same inputs,
// same Config, no IO. Precedence per class:
//
//	A: panel > settings > profile > build > code
//	B owned:   settings (tombstone incl.) > panel > profile > build > code
//	B unowned: panel > settings > profile > build > code,
//	           except a settings tombstone outranks panel
//	C: settings only
//
// Garbage handling: a panel-layer invalid value blocks lower
// layers and falls back to the code default with a notice (the
// operator must see that the panel variable they set is not in
// effect; a console value must not silently substitute). An
// invalid settings/profile/build value is treated as unset and
// the next layer speaks, also with a notice. FailClosed toggles
// resolve invalid spellings to "0" at any layer.
func Resolve(gen uint64, in Layers, opts Options) *Config {
	layers := []struct {
		layer Layer
		raw   map[string]string
	}{
		{LayerPanel, in.Panel},
		{LayerSettings, in.Settings},
		{LayerProfile, in.Profile},
		{LayerBuild, in.Build},
	}
	ingested := make(map[Layer]map[string]Entry, len(layers))
	var notices []Notice
	for _, l := range layers {
		ingested[l.layer] = Ingest(l.raw)
		notices = append(notices, unknownNotices(l.raw)...)
	}
	owned := map[string]bool{}
	for family, marker := range OwnershipMarkers {
		if e, ok := ingested[LayerSettings][marker]; ok && e.Value == "1" {
			owned[family] = true
		}
	}

	cfg := &Config{Gen: gen, Fields: make(map[string]Resolved, len(Fields))}
	for _, f := range Fields {
		res, ns := resolveField(f, ingested, owned[f.Family], opts)
		cfg.Fields[f.Key] = res
		notices = append(notices, ns...)
	}
	cfg.Tunnel, notices = deriveTunnel(cfg, notices)
	cfg.Notices = dedupeNotices(notices)
	return cfg
}

func resolveField(f FieldDef, ingested map[Layer]map[string]Entry, familyOwned bool, opts Options) (Resolved, []Notice) {
	def := f.Default
	if v, ok := opts.VariantDefaults[f.Key]; ok {
		def = v
	}
	code := Resolved{Value: def, Source: LayerCode, Spelling: f.Key}

	order := []Layer{LayerPanel, LayerSettings, LayerProfile, LayerBuild}
	if f.Class == ClassInternal {
		order = []Layer{LayerSettings}
	} else if f.Class == ClassConsoleOwned && familyOwned {
		order = []Layer{LayerSettings, LayerPanel, LayerProfile, LayerBuild}
	}

	var notices []Notice
	for _, layer := range order {
		e, ok := ingested[layer][f.Key]
		if !ok || !e.Present {
			continue
		}
		if e.Tombstone() {
			// Empty is a decision only where the table says
			// so, and only from settings. TUNNEL_ENABLE=""
			// is absence, never off (2026-12-16 regression:
			// an empty switch blanked the default-on and
			// the tunnel silently died).
			if layer == LayerSettings && f.Tombstone && f.Key != "TUNNEL_ENABLE" {
				if f.Class == ClassConsoleOwned && !familyOwned {
					// Unowned clear still outranks a
					// panel value that would otherwise
					// be read first: honour it now
					// only if panel actually carries
					// the key; the loop reaches
					// settings after panel, so check
					// panel explicitly.
					if pe, pok := ingested[LayerPanel][f.Key]; pok && pe.Value != "" {
						return Resolved{Value: "", Source: LayerSettings, Spelling: e.Spelling, Explicit: true}, notices
					}
				}
				return Resolved{Value: "", Source: LayerSettings, Spelling: e.Spelling, Explicit: true}, notices
			}
			continue
		}
		// Unowned B tombstone must beat panel even though panel
		// is scanned first: check before accepting a panel value.
		if layer == LayerPanel && f.Class == ClassConsoleOwned && !familyOwned && f.Tombstone {
			if se, sok := ingested[LayerSettings][f.Key]; sok && se.Tombstone() {
				return Resolved{Value: "", Source: LayerSettings, Spelling: se.Spelling, Explicit: true}, notices
			}
		}
		v, valid := canonicalise(f, e.Value)
		if !valid {
			notices = append(notices, Notice{Key: f.Key, Code: "invalid_" + layer.String()})
			if f.FailClosed {
				return Resolved{Value: "0", Source: layer, Spelling: e.Spelling, Explicit: true, Locked: layer == LayerPanel && f.Class == ClassPanelLocked}, notices
			}
			if layer == LayerPanel {
				// Panel garbage blocks lower layers.
				return code, notices
			}
			continue
		}
		return Resolved{
			Value:    v,
			Source:   layer,
			Spelling: e.Spelling,
			Explicit: true,
			Locked:   layer == LayerPanel && f.Class == ClassPanelLocked,
		}, notices
	}
	return code, notices
}

// canonicalise validates one non-empty raw value. UUID is the one
// deliberate exception: an invalid configured identity is kept
// verbatim (and noticed by deriveTunnel's sibling check in
// Resolve callers via ValidUUID) because silently replacing an
// identity is worse than showing the operator their own typo.
func canonicalise(f FieldDef, raw string) (string, bool) {
	v := strings.TrimSpace(raw)
	switch f.Kind {
	case KindToggle:
		if Truthy(v) {
			return "1", true
		}
		if falsy(v) {
			return "0", true
		}
		return "", false
	case KindSelect:
		lv := strings.ToLower(v)
		// Boolean spellings fold onto 1/0 selects.
		if Truthy(lv) {
			lv = "1"
		} else if falsy(lv) {
			lv = "0"
		}
		for _, opt := range f.Options {
			if lv == opt {
				return lv, true
			}
		}
		return "", false
	case KindInt:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < f.Min || (f.Max > 0 && n > f.Max) {
			return "", false
		}
		return strconv.FormatInt(n, 10), true
	case KindHost:
		if h := NormaliseHost(v); h != "" {
			return h, true
		}
		if ip := net.ParseIP(strings.Trim(v, "[]")); ip != nil {
			return ip.String(), true
		}
		return "", false
	default: // text, secret
		if strings.IndexByte(v, 0) >= 0 {
			return "", false
		}
		if f.Key == "API_PATH" && (strings.ContainsAny(v, "/ \t") || v == "." || v == "..") {
			return "", false
		}
		return v, true
	}
}

// NormaliseHost returns a usable hostname or "". Port of the
// mother version's normalizeRelayHost: IP literals, localhost,
// wildcards, underscores, all-numeric labels and unicode names
// are rejected; scheme/path/trailing dots are stripped.
func NormaliseHost(raw string) string {
	v := strings.TrimSpace(raw)
	if i := strings.Index(v, "://"); i >= 0 {
		v = strings.TrimSpace(v[i+3:])
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	v = strings.ToLower(strings.TrimRight(v, "."))
	if v == "" || len(v) > 253 || strings.ContainsAny(v, " \t\r\n\\@,;:") {
		return ""
	}
	if net.ParseIP(strings.Trim(v, "[]")) != nil || v == "localhost" {
		return ""
	}
	allNumeric := true
	for _, label := range strings.Split(v, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if c >= '0' && c <= '9' {
				continue
			}
			allNumeric = false
			if (c >= 'a' && c <= 'z') || c == '-' {
				continue
			}
			return ""
		}
	}
	if allNumeric {
		return ""
	}
	return v
}

// QuickSuffix marks a runtime-assigned quick-tunnel hostname. A
// temporary hostname is never configuration.
const QuickSuffix = ".trycloudflare.com"

// IsTempHost reports whether a raw value names a quick hostname
// after normalisation (scheme/case/trailing-dot spellings too).
func IsTempHost(raw string) bool {
	h := NormaliseHost(raw)
	return h != "" && strings.HasSuffix(h, QuickSuffix)
}

// deriveTunnel applies the one tunnel rule exactly once:
// hard-off wins; switch off wins; switch on (default) with a
// complete valid pair is fixed; no pair or a half pair is quick
// with the half parked. NODE_WS=on requests the tunnel when the
// switch itself was never set; an explicit switch always wins.
func deriveTunnel(cfg *Config, notices []Notice) (TunnelPlan, []Notice) {
	plan := TunnelPlan{Protocol: cfg.Get("CDN_PROTOCOL")}
	if plan.Protocol == "" {
		plan.Protocol = "http2"
	}
	plan.HardOff = Truthy(cfg.Get("OFFLINE_MODE"))
	sw := cfg.Fields["TUNNEL_ENABLE"]
	plan.SwitchOn = Truthy(sw.Value)
	if !sw.Explicit && cfg.Get("NODE_WS") == "on" {
		plan.SwitchOn = true
	}
	hostRaw := cfg.Get("PUBLIC_HOST")
	host := NormaliseHost(hostRaw)
	if hostRaw != "" && (host == "" || IsTempHost(hostRaw)) {
		// IP / temp / illegal hostname is not a fixed half.
		notices = append(notices, Notice{Key: "PUBLIC_HOST", Code: "host_not_fixed"})
		host = ""
	}
	secret := cfg.Get("TUNNEL_SECRET")
	switch {
	case plan.HardOff || !plan.SwitchOn:
		plan.Form = TunnelOff
	case host != "" && secret != "":
		plan.Form = TunnelFixed
		plan.Host = host
		plan.Secret = secret
	default:
		plan.Form = TunnelQuick
		if host != "" {
			plan.ParkedHalf = "host"
		} else if secret != "" {
			plan.ParkedHalf = "secret"
		}
		if plan.ParkedHalf != "" {
			notices = append(notices, Notice{Key: "TUNNEL_SECRET", Code: "half_pair_parked_" + plan.ParkedHalf})
		}
	}
	if u := cfg.Get("UUID"); u != "" && !ValidUUID(u) {
		notices = append(notices, Notice{Key: "UUID", Code: "invalid_identity"})
	}
	return plan, notices
}

// ValidUUID reports canonical v4-ish UUID shape (any version,
// hex groups 8-4-4-4-12), matching console save validation.
func ValidUUID(v string) bool {
	parts := strings.Split(strings.TrimSpace(v), "-")
	if len(parts) != 5 {
		return false
	}
	lens := []int{8, 4, 4, 4, 12}
	for i, p := range parts {
		if len(p) != lens[i] {
			return false
		}
		for _, c := range p {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}

func unknownNotices(raw map[string]string) []Notice {
	known := map[string]bool{}
	for key := range fieldByKey {
		known[key] = true
		for _, a := range Aliases[key] {
			known[a] = true
		}
	}
	var out []Notice
	for k := range raw {
		if known[k] {
			continue
		}
		switch {
		case RuntimeKeys[k]:
			out = append(out, Notice{Key: k, Code: "runtime_not_config"})
		case NeverPersistKeys[k] || strings.HasPrefix(k, "KSRT_"):
			out = append(out, Notice{Key: k, Code: "never_persist_ignored"})
		case isLegacy(k):
			out = append(out, Notice{Key: k, Code: "legacy_ignored"})
		case k == "TUNNEL_MODE":
			out = append(out, Notice{Key: k, Code: "tunnel_mode_ignored"})
		default:
			out = append(out, Notice{Key: k, Code: "unknown_ignored"})
		}
	}
	return out
}

func isLegacy(k string) bool {
	for _, l := range LegacyKeys {
		if k == l {
			return true
		}
	}
	return false
}

func dedupeNotices(in []Notice) []Notice {
	seen := map[Notice]bool{}
	out := in[:0]
	for _, n := range in {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].Code < out[j].Code
	})
	return out
}

// ConnectorEnv is the pure delivery map for the connector module.
// This is the ONE place present-but-empty tombstones are minted:
// the connector falls back to its Go-runtime environ snapshot
// when a name is absent, which resurrects a cleared fixed pair,
// so a cleared name must be delivered as present-but-empty.
// A parked half pair is never delivered; only a complete fixed
// pair reaches the connector. TUNNEL_MODE is always tombstoned
// so no snapshot copy can resurrect mode-based decisions.
func ConnectorEnv(cfg *Config) map[string]string {
	out := map[string]string{
		"TUNNEL_MODE":   "",
		"ARGO_AUTH":     "",
		"TUNNEL_TOKEN":  "",
		"ARGO_DOMAIN":   "",
		"ARGO_PROTOCOL": "",
		"DISABLE_ARGO":  "",
	}
	plan := cfg.Tunnel
	if plan.Form == TunnelOff {
		out["TUNNEL_ENABLE"] = "0"
	} else {
		out["TUNNEL_ENABLE"] = "1"
	}
	if plan.HardOff {
		out["OFFLINE_MODE"] = "1"
	} else {
		out["OFFLINE_MODE"] = "0"
	}
	if plan.Form == TunnelFixed {
		out["TUNNEL_SECRET"] = plan.Secret
		out["PUBLIC_HOST"] = plan.Host
	} else {
		out["TUNNEL_SECRET"] = ""
		out["PUBLIC_HOST"] = ""
	}
	out["CDN_PROTOCOL"] = plan.Protocol
	return out
}

// PublishConnectorEnv is the single environ writer for
// configuration. set is the platform envSet (libc setenv); keys
// are written in sorted order for deterministic logs/tests.
// Nothing in this package ever reads environ back.
func PublishConnectorEnv(cfg *Config, set func(key, value string)) {
	env := ConnectorEnv(cfg)
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		set(k, env[k])
	}
}

// Persistable is the last gate before sealing settings: it drops
// never-persist names, KSRT_* switches, legacy keys, runtime
// signals and unknown names. It does NOT judge provenance —
// callers pass the settings layer plus a change-set only, so
// there is nothing foreign left to filter (the mother version's
// filter/heal archaeology is deleted, not ported).
func Persistable(settings map[string]string) (kept map[string]string, dropped []string) {
	kept = make(map[string]string, len(settings))
	for k, v := range settings {
		if NeverPersistKeys[k] || RuntimeKeys[k] || isLegacy(k) ||
			strings.HasPrefix(k, "KSRT_") || k == "TUNNEL_MODE" {
			dropped = append(dropped, k)
			continue
		}
		if _, ok := fieldByKey[k]; !ok {
			dropped = append(dropped, k)
			continue
		}
		kept[k] = v
	}
	sort.Strings(dropped)
	return kept, dropped
}

// ChangedKeys diffs two resolved snapshots for hot-apply
// decisions (drive connector vs rebuild engine vs no-op).
func ChangedKeys(old, new *Config) []string {
	var out []string
	for _, f := range Fields {
		if old.Get(f.Key) != new.Get(f.Key) {
			out = append(out, f.Key)
		}
	}
	sort.Strings(out)
	return out
}
