package configresolve

import (
	"sort"
	"strings"
)

// SettingsVersion is stamped into migrated settings. Migration
// runs once; the stamp makes it idempotent, and Resolve stays
// safe on unmigrated input so a failed migration never blocks
// startup (the caller logs the notice and boots on Resolve).
const SettingsVersion = "2"

// Migrate converts a stock settings layer to the single-source
// shape. It is a pure function of (settings, panel, profile):
// panel/profile are consulted only to recognise stock copies an
// older build sealed into settings by mistake. The result is a
// new map; inputs are never mutated. Running Migrate on its own
// output returns it unchanged (changed=false, no notices).
//
// Stock-form dispositions (scheme group02, perspective 3):
//   - TUNNEL_MODE=off/none/disabled -> TUNNEL_ENABLE=0 plus the
//     relay ownership marker, so the explicit off survives even
//     a panel TUNNEL_ENABLE=1 (mode-off outranked the switch in
//     the mother version; ignoring it would silently re-enable).
//   - TUNNEL_MODE=quick/fixed/on/"" -> deleted; the switch and
//     the credential pair decide. Credentials are never deleted.
//   - Alias spellings fold to canonical; a canonical entry
//     (tombstone included) suppresses its aliases.
//   - Half pair: kept parked in settings, noticed, not deleted.
//   - TUNNEL_ENABLE="" deleted (empty switch = absent = on).
//   - Temp/IP/illegal PUBLIC_HOST deleted (never configuration).
//   - Garbage CDN_PROTOCOL deleted (Resolve defaults http2).
//   - Stock copies: a settings value byte-equal to the panel or
//     profile value, in a family without its ownership marker,
//     is stripped once, so later panel rotation takes effect.
//     With the marker it is a real console value and stays.
//     Internal (C) records are never stripped this way.
//   - Legacy / never-persist / KSRT_* / runtime names stripped.
//   - Ownership markers normalised: only "1" survives.
//   - Empty non-tombstone entries deleted (old whole-form saves
//     pinned blanks; new saves are change-sets only).
//
// Notices carry key names and codes only, never values.
func Migrate(settings, panel, profile map[string]string) (out map[string]string, notices []Notice, changed bool) {
	out = make(map[string]string, len(settings)+1)
	for k, v := range settings {
		out[k] = v
	}
	if strings.TrimSpace(out["SETTINGS_VERSION"]) == SettingsVersion {
		return out, nil, false
	}
	note := func(key, code string) {
		notices = append(notices, Notice{Key: key, Code: code})
	}

	// 1. Dead names out first, so nothing below resurrects them.
	for k := range out {
		switch {
		case isLegacy(k):
			delete(out, k)
			note(k, "legacy_stripped")
		case NeverPersistKeys[k] || RuntimeKeys[k] || strings.HasPrefix(k, "KSRT_"):
			delete(out, k)
			note(k, "never_persist_stripped")
		}
	}

	// 2. TUNNEL_MODE conversion (before alias folding; it has no
	// alias and no field-table row).
	if raw, ok := out["TUNNEL_MODE"]; ok {
		delete(out, "TUNNEL_MODE")
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "off", "none", "disabled":
			out["TUNNEL_ENABLE"] = "0"
			out["RELAY_CONSOLE"] = "1"
			note("TUNNEL_MODE", "mode_off_migrated_to_switch")
		case "":
			note("TUNNEL_MODE", "mode_tombstone_retired")
		default: // quick / fixed / on / garbage
			note("TUNNEL_MODE", "mode_ignored_pair_decides")
		}
	}

	// 3. Alias folding inside settings.
	for canonical, aliases := range Aliases {
		_, hasCanonical := out[canonical]
		for _, alias := range aliases {
			v, ok := out[alias]
			if !ok {
				continue
			}
			delete(out, alias)
			if hasCanonical {
				note(alias, "alias_suppressed_by_canonical")
			} else {
				out[canonical] = v
				hasCanonical = true
				note(alias, "alias_folded")
			}
		}
	}

	// 4. Unknown names: not in the field table, not settings.
	for k := range out {
		if _, ok := fieldByKey[k]; !ok {
			delete(out, k)
			note(k, "unknown_stripped")
		}
	}

	// 5. Markers normalise; ownership is read after this.
	for _, marker := range OwnershipMarkers {
		if v, ok := out[marker]; ok && strings.TrimSpace(v) != "1" {
			delete(out, marker)
			note(marker, "marker_normalised")
		}
	}
	owned := map[string]bool{}
	for family, marker := range OwnershipMarkers {
		owned[family] = strings.TrimSpace(out[marker]) == "1"
	}

	// 6. Stock-copy strip (one-time value archaeology, at the
	// border only; Resolve itself never compares values).
	panelIn := Ingest(panel)
	profileIn := Ingest(profile)
	for k, v := range out {
		f, ok := fieldByKey[k]
		if !ok || f.Class == ClassInternal || strings.TrimSpace(v) == "" {
			continue
		}
		if f.Class == ClassConsoleOwned && owned[f.Family] {
			continue
		}
		for _, src := range []map[string]Entry{panelIn, profileIn} {
			if e, ok := src[k]; ok && e.Value != "" && e.Value == strings.TrimSpace(v) {
				delete(out, k)
				note(k, "stock_copy_stripped")
				break
			}
		}
	}

	// 7. Value-shape cleanup.
	if v, ok := out["TUNNEL_ENABLE"]; ok && strings.TrimSpace(v) == "" {
		delete(out, "TUNNEL_ENABLE")
		note("TUNNEL_ENABLE", "empty_switch_deleted_default_on")
	}
	if v, ok := out["PUBLIC_HOST"]; ok && strings.TrimSpace(v) != "" {
		if NormaliseHost(v) == "" || IsTempHost(v) {
			delete(out, "PUBLIC_HOST")
			note("PUBLIC_HOST", "host_not_fixed_deleted")
		} else {
			out["PUBLIC_HOST"] = NormaliseHost(v)
		}
	}
	if v, ok := out["CDN_PROTOCOL"]; ok && strings.TrimSpace(v) != "" {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "http2", "quic", "auto":
			out["CDN_PROTOCOL"] = strings.ToLower(strings.TrimSpace(v))
		default:
			delete(out, "CDN_PROTOCOL")
			note("CDN_PROTOCOL", "invalid_protocol_deleted")
		}
	}
	for k, v := range out {
		if strings.TrimSpace(v) != "" {
			continue
		}
		if f, ok := fieldByKey[k]; ok && f.Tombstone {
			out[k] = "" // explicit clear, kept
			continue
		}
		delete(out, k)
		note(k, "empty_entry_deleted")
	}

	// 8. Half-pair notice: parked, never deleted, never fatal.
	// Judged on the merged credential view (panel half + settings
	// half is a complete pair, per mother replay backfill).
	merged := Resolve(0, Layers{Panel: panel, Settings: out, Profile: profile}, Options{})
	if merged.Tunnel.ParkedHalf != "" {
		note("TUNNEL_SECRET", "half_pair_parked_"+merged.Tunnel.ParkedHalf)
	}

	out["SETTINGS_VERSION"] = SettingsVersion
	notices = dedupeNotices(notices)
	changed = !sameMap(out, settings)
	return out, notices, changed
}

func sameMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

// SortedKeys is a small helper for deterministic sealing/logs.
func SortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
