package main

// Thin-mode net plugin manager.
//
// In a thin deployment the launcher is a plain game-server skeleton: it
// downloads the engine plugin, loads it, and stops there. Nobody is left
// to run the relay connector the way the classic launcher does, so the
// core does it itself in plugin engine mode:
//
//   - the relay state comes from the same relay.want signal file the
//     admin panel already writes for the classic launcher watcher;
//   - turning the relay on downloads net-{arch}.so from the asset base
//     (sha256 checked against assets.json), maps it from a memfd and
//     calls cf_start against the local multiplexer port;
//   - cf_host is polled and published as PUBLIC_HOST with LINK_FAIL
//     cleared, exactly the contract the classic launcher maintains, so
//     refreshSubscription adopts the host and publishes the node;
//   - a cf_start configuration refusal is read back from
//     cf_state/cf_lasterr and written to LINK_FAIL as its dedicated
//     word (nodomain/notoken/nopair/off), never flattened into the
//     generic "start", and earns no retry until the config changes;
//   - turning it off calls cf_stop and writes LINK_FAIL=off.
//
// Classic deployments never set the plugin mode and are untouched
// by this manager; their launcher owns the same contract there:
// after a connector self-death it must cf_stop (restoring stdio)
// before any later cf_start, and an "on" must not early-return
// on a stale running flag. The module side now also restores
// stdio itself when the connector exits, so a missed cf_stop
// no longer silences the console -- but only the launcher can
// decide to restart a classic connector.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// netPlugin is the loaded connector module, abstracted so the manager
// state machine is testable without a real .so.
type netPlugin interface {
	start(origin string) int
	stop() int
	host() string
	state() string
}

// netPluginLastErr is the optional cf_lasterr half of the
// connector ABI. The dlopen shim does not expose it yet, so
// it is probed by type assertion instead of widening the
// interface every fake/shim must satisfy: cf_state already
// carries the same dedicated refusal word (the module
// latches it in both), and cf_lasterr is read too when a
// shim provides it, so the diagnosis survives either way.
type netPluginLastErr interface {
	lastErr() string
}

// netPluginProbe is the cf_probe half: TCP 7844 reachability
// (1 ok, 0 blocked, 2 unknown). Exported by the module since
// forever, called by nobody until the supervisor wired it.
type netPluginProbe interface {
	probe(timeoutMs int) int
}

// probe7844 runs the module probe when loaded.
func (m *netManager) probe7844() (int, bool) {
	m.applyMu.Lock()
	plugin := m.plugin
	m.applyMu.Unlock()
	if plugin == nil {
		return 2, false
	}
	if pp, ok := plugin.(netPluginProbe); ok {
		return pp.probe(3000), true
	}
	return 2, false
}

// reportDetail forwards cf_lasterr to the supervisor status
// (classified there; raw text never stored or rendered).
func (m *netManager) reportDetail(plugin netPlugin) {
	if m.s == nil || plugin == nil {
		return
	}
	if le, ok := plugin.(netPluginLastErr); ok {
		m.s.setConnectorDetail(le.lastErr())
	}
}

// connectorRefusalWord is the configuration-refusal
// vocabulary the connector module latches into cf_state /
// cf_lasterr when cf_start refuses on configuration
// (resolveTunnelStart in the tunnel module): token without
// domain, domain without token, fixed mode with neither,
// or an explicit off mode. These are operator verdicts, not
// transient failures -- retrying the same start can only
// refuse again until the configuration changes, so they
// must reach LINK_FAIL as their own word (the panel then
// says which half is missing) instead of being flattened
// into the generic "start" the slow-exit retry loop and
// the watchdog ladder keep bouncing. Anything else the
// module reports (free-text lastErr, stopped/idle/noanswer)
// is not a refusal verdict and maps to "".
func connectorRefusalWord(words ...string) string {
	for _, w := range words {
		switch strings.ToLower(strings.TrimSpace(w)) {
		case "nodomain", "notoken", "nopair", "off":
			return strings.ToLower(strings.TrimSpace(w))
		}
	}
	return ""
}

// startFailureReason names a failed cf_start: the module's
// latched refusal word when it refused on configuration,
// else the generic "start" (slow previous exit, singleton
// contention, stop latch -- shapes a bounded retry can
// actually heal). Read immediately after the failed start,
// before any cleanup stop: the refusal latch survives
// cf_stop by design, but a dying connector's exit error
// must not get the chance to overwrite cf_lasterr first.
func startFailureReason(plugin netPlugin) string {
	if plugin == nil {
		return "start"
	}
	words := []string{plugin.state()}
	if le, ok := plugin.(netPluginLastErr); ok {
		words = append(words, le.lastErr())
	}
	if word := connectorRefusalWord(words...); word != "" {
		return word
	}
	return "start"
}

type netManager struct {
	s           *runtimeState
	plugin      netPlugin
	running     bool
	runID       int
	lastWantKey string // relayWantKey of last applied signal
	// needsStop: a start succeeded and no stop has run since.
	// A connector that dies on its own leaves stdio redirected
	// into its capture pipe (fd 1/2, drain goroutine, saved
	// console descriptors) until cf_stop restores it; starting
	// again without that stop redirects the pipe into a second
	// pipe and loses the real console descriptors for good
	// (stdio套娃: fd/drain leak per cycle, console silenced).
	// Every start therefore stops first when needsStop, and
	// watchHost stops the moment it sees the self-death.
	needsStop bool
	// lastPublishedHost is the hostname watchHost last wrote
	// into PUBLIC_HOST, so off/death can clear exactly that
	// residue instead of leaving a dead domain in the environ
	// for a later LINK_FAIL clear to resurrect.
	lastPublishedHost string
	// watchWake interrupts watchHost's poll sleep on
	// off/restart/death so the goroutine exits promptly
	// instead of lingering up to one slow poll.
	watchWake chan struct{}
	// watchDone closes when the current watchHost goroutine
	// exits (shutdown/tests synchronise on it).
	watchDone chan struct{}
	// applyMu serialises relay actions: the initial start runs in its
	// own goroutine (staggered on low-memory panels) while the
	// relay.want watcher can fire concurrently.
	applyMu sync.Mutex
	// intentSeq/intent: every apply bumps the sequence. The
	// module download and cf_start run OUTSIDE applyMu (they
	// can take minutes / wait out a slow connector exit), so
	// an off that lands mid-download must win over the on
	// that started first: the on re-checks its sequence
	// before publishing running, and stops a connector it
	// just started if a newer intent superseded it.
	intentSeq uint64
	intent    string
	// starting: an on/restart is in its unlocked load/start
	// phase; a duplicate on is a no-op, off/restart still
	// proceed (they bump intentSeq).
	starting bool
	// startSeq is the intentSeq owning the in-flight start:
	// a duplicate on adopts it instead of bumping intentSeq
	// past it and killing the start it meant to keep, and a
	// superseded start only clears starting when it still
	// owns it (a queued restart owns it by then).
	startSeq uint64
	// wedged: registered hostname vanished past the
	// disconnect grace, or never registered past the
	// warming grace, while the connector still runs. The
	// watchdog's self-heal "on" must restart a wedged
	// connector, not no-op on running=true forever.
	wedged bool
	// stopped latches on manager shutdown (rt1): a staggered
	// or queued on must not resurrect the connector after
	// the engine stopped.
	stopped bool
	// loadMu serialises the download itself so two racing
	// restarts do not fetch/map the module twice.
	loadMu sync.Mutex
	// startMu serialises the unlocked load+start phase so two
	// restarts cannot cf_start concurrently; off never takes
	// it, so off stays prompt and wins via intentSeq.
	startMu sync.Mutex
	// retrying: one slow-exit retry loop at a time.
	retrying bool
	// retryPendingSeq: a start failure that landed while a
	// retry loop was already alive. The latch used to drop
	// it: the old loop exits on its sequence check and the
	// newer failure never retries. The loop relays to this
	// sequence on exit instead (待重试槽接力).
	retryPendingSeq uint64
	retryPending    bool
	// stopOwed: a superseded start brought the connector up
	// (or owed the previous connector a stop) but a newer
	// run was already starting/running, so stopping then
	// would have killed the new connector. The stop is owed
	// to the next start/off/shutdown, which discharges it
	// exactly once before any fresh cf_start.
	stopOwed bool
	// load fetches and maps the module; swapped in tests.
	load func() (netPlugin, string)
}

func netArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86"
	case "arm64":
		return "arm"
	}
	return ""
}

// parseRelayWant splits "on <gen>" into action and generation.
func parseRelayWant(body string) (action, gen string) {
	fields := strings.Fields(strings.TrimSpace(body))
	if len(fields) == 0 {
		return "", ""
	}
	action = strings.ToLower(fields[0])
	if len(fields) > 1 {
		gen = fields[1]
	}
	return action, gen
}

// relayWantKey is the thin watcher's dedupe key (P2-13):
// content plus mtime, classic-watcher parity. Gen alone
// made a gen-less relay.want (legacy/manual writer, bare
// "on"/"off") invisible forever -- gen "" equalled the
// initial lastGen, so even an on->off flip never applied,
// and a gen-less off written during the low-memory stagger
// did not veto the boot on. Content catches the flip,
// mtime catches a same-action rewrite; an unchanged file
// keeps its key, so a stale file at boot stays stale.
func relayWantKey(path string) (action, key string) {
	// Bounded read of a regular file only: the signal is
	// "on <gen>", a few dozen bytes. An unbounded ReadFile
	// let a bloated/planted relay.want (or a FIFO, which
	// blocks the open) wedge the watcher and balloon the
	// dedupe key; O_NONBLOCK + fstat regular/size check +
	// LimitReader 4KiB refuses those shapes instead. The
	// mtime comes from the same fstat, so the key never
	// mixes one file's content with another's timestamp.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 4096 {
		return "", ""
	}
	body, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(body) > 4096 {
		return "", ""
	}
	action, _ = parseRelayWant(string(body))
	if action == "" {
		return "", ""
	}
	key = strings.TrimSpace(string(body)) + "|" +
		strconv.FormatInt(st.ModTime().UnixNano(), 10)
	return action, key
}

// manifestDigest returns the sha256 recorded for name in an assets.json
// body, or "" when absent/unparseable. Duplicate entries for
// the same name with conflicting digests refuse ("") -- the
// launchers void/conflict-refuse that shape, and silently
// taking the first entry split the segments on a manifest
// the launcher had already rejected. Identical duplicates
// (case aside) are one digest and pass. Empty/blank entries
// are skipped in either position (hunt8 team15 P3-5: empty
// first used to pass, empty last used to refuse).
//
// Entries are judged one by one with exact keys, launcher
// 口径 (hunt9 team15 P3-3/4/6): a malformed unrelated entry
// (numeric name/digest, null, a string) is skipped instead
// of poisoning the whole table into a sticky revocation,
// case-variant keys ("Assets"/"Name"/"SHA256") are unknown
// fields, and a whitespace-padded digest is NOT trimmed
// into validity -- only blank entries are skipped, an
// uppercase digest still folds to lower case.
func manifestDigest(body []byte, name string) string {
	fields, ok := exactJSONFields(body)
	if !ok {
		return ""
	}
	rawAssets, ok := fields["assets"]
	if !ok {
		return ""
	}
	var entries []json.RawMessage
	if json.Unmarshal(rawAssets, &entries) != nil {
		return ""
	}
	found := ""
	for _, rawEntry := range entries {
		entry, ok := exactJSONFields(rawEntry)
		if !ok {
			continue
		}
		entryName, ok := exactJSONString(entry, "name")
		if !ok || entryName != name {
			continue
		}
		rawDigest, ok := exactJSONString(entry, "sha256")
		if !ok || strings.TrimSpace(rawDigest) == "" {
			continue
		}
		digest := strings.ToLower(rawDigest)
		if found != "" && digest != found {
			return ""
		}
		found = digest
	}
	return found
}

// validSHA256Hex reports whether v is a full sha256 hex digest.
func validSHA256Hex(v string) bool {
	if len(v) != 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			continue
		}
		return false
	}
	return true
}

// parseWantDigests parses the load-boundary expectation:
// one digest, or "fresh,prev" on the fresh verified path
// (prev = previous verified module the CDN may still
// serve). Anything else -- empty, malformed, more than two
// -- is refused at the dlopen boundary.
func parseWantDigests(want string) ([]string, bool) {
	parts := strings.Split(want, ",")
	if len(parts) > 2 {
		return nil, false
	}
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		digest := strings.ToLower(strings.TrimSpace(part))
		if !validSHA256Hex(digest) {
			return nil, false
		}
		out = append(out, digest)
	}
	return out, len(out) > 0
}

func (s *runtimeState) assetBase() string {
	// 资源更新开关与启动器同受约束：关了就不拉任何组件。
	if strings.TrimSpace(os.Getenv("DRIFTLINE_UPDATE")) == "0" {
		return ""
	}
	for _, name := range []string{"DRIFTLINE_UPDATE_URL", "ASSET_BASE"} {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return strings.TrimRight(v, "/")
		}
		if v := strings.TrimSpace(s.getEnv(name, "")); v != "" {
			return strings.TrimRight(v, "/")
		}
	}
	return ""
}

func (s *runtimeState) relayWantPath() string {
	dir := s.runtimeDir
	if dir == "" {
		base := s.baseDir
		if base == "" {
			base = s.resolveBaseDir()
		}
		dir = filepath.Join(base, s.getEnv("FILE_PATH", ".local/state"))
	}
	return filepath.Join(dir, relayWantName)
}

// manifestFetchCap bounds assets.json / its signature. Both
// are small documents; the old 64 MiB cap let a hostile or
// broken supply endpoint make a 128 MB panel buffer tens of
// megabytes for a file that is never legitimately near 1 MiB.
const manifestFetchCap = 1 << 20

func fetchBytes(url string, timeout time.Duration) ([]byte, error) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Driftline/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, io.ErrUnexpectedEOF
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, manifestFetchCap+1))
	if err != nil {
		return nil, err
	}
	if len(body) > manifestFetchCap {
		return nil, io.ErrUnexpectedEOF
	}
	return body, nil
}

// --- verified-manifest counter persistence (net segment) ---
//
// verifyManifest checks expiry and signature but, alone,
// remembers nothing: a once-valid older manifest could be
// replayed after a newer one was accepted (rollback), and a
// manifest-service outage refused the module even though a
// previously verified digest was known -- while the launcher
// side happily reuses its cached index indefinitely
// (expiry asymmetry). The record below is written ONLY after
// a signature verifies, so an unauthenticated manifest can
// never poison the counter (the index-cache poisoning shape:
// a huge counter from an unverified source would refuse every
// later legitimate index). Equal counter with different
// manifest bytes is a replay and is refused; the cached
// digest may be reused only when the manifest cannot be
// fetched at all, or the exact bytes verified before have
// since expired -- never when a different manifest arrives
// and fails verification.
type netManifestRecord struct {
	Counter int64  `json:"counter"`
	BodySHA string `json:"body_sha256"`
	Asset   string `json:"asset"`
	Digest  string `json:"digest"`
	// Revoked: the verified manifest at Counter did not
	// vouch for Asset (absent entry or malformed digest).
	// Recorded like any other verified manifest (hunt8
	// team15 P1): without it, replaying the pre-revocation
	// manifest, blocking .sig, or blocking the manifest
	// resurrected the revoked module through the fallback.
	// Digest/PrevDigest are cleared on revocation.
	Revoked bool `json:"revoked,omitempty"`
	// PrevDigest/PrevCounter: the digest verified before
	// Digest (net counterpart of the launcher _prev_engine,
	// hunt8 team15 P3-3). Only honoured on the fresh
	// verified path when the current module cannot be
	// fetched or the bytes served are the prev module
	// (publish-window CDN skew); never on cached/expired
	// fallback, and cleared by any revocation. It lives
	// exactly one hop (hunt9 team15 P2-1): a newer counter
	// re-affirming Digest clears it, so prev cannot outlive
	// the publish window into an indefinite rollback lane,
	// and the fresh path re-checks the launcher floor
	// before honouring it.
	PrevDigest  string `json:"prev_digest,omitempty"`
	PrevCounter int64  `json:"prev_counter,omitempty"`
}

func (s *runtimeState) netManifestRecordPath() string {
	return filepath.Join(filepath.Dir(s.relayWantPath()),
		"net-manifest-record.json")
}

// netManifestLatch is the in-process memory of a verified
// manifest whose record could NOT be persisted (hunt9
// team15 P2-2). If the record cannot be written (disk
// full, read-only state dir, permission drift), the old
// record stays on disk, and without the latch the next
// attempt -- .sig/manifest blockage falling back, or a
// replay once the directory is writable again --
// resurrected a module whose revocation/counter advance
// had already been verified. The latch only ever holds
// signature-verified records, so trusting it in-process
// is the same trust as the disk record;
// loadNetManifestRecord merges the two (latched wins over
// an older/conflicting disk record) and best-effort
// re-persists it, so recovery heals the file and clears
// the latch. A record that persisted fine is never
// latched: the disk is its truth, and a stale latch would
// outlive the state directory it belonged to.
var (
	netManifestLatchMu sync.Mutex
	netManifestLatch   = map[string]netManifestRecord{}
	// netManifestRecordStoreHook, when set, fails the record
	// store: a fault-injection seam for tests (read-only
	// directories do not stop a root test runner). Nil in
	// production.
	netManifestRecordStoreHook func() error
)

func (s *runtimeState) latchNetManifestRecord(rec netManifestRecord) {
	path := s.netManifestRecordPath()
	netManifestLatchMu.Lock()
	defer netManifestLatchMu.Unlock()
	if cur, ok := netManifestLatch[path]; !ok ||
		rec.Counter >= cur.Counter {
		netManifestLatch[path] = rec
	}
}

// clearNetManifestLatch drops a latch the disk has caught
// up with (counter at or past it): persisted state needs
// no in-process shadow.
func (s *runtimeState) clearNetManifestLatch(counter int64) {
	path := s.netManifestRecordPath()
	netManifestLatchMu.Lock()
	defer netManifestLatchMu.Unlock()
	if cur, ok := netManifestLatch[path]; ok &&
		counter >= cur.Counter {
		delete(netManifestLatch, path)
	}
}

func (s *runtimeState) loadNetManifestRecord() (netManifestRecord, bool) {
	disk, diskOK := s.loadNetManifestRecordDisk()
	path := s.netManifestRecordPath()
	netManifestLatchMu.Lock()
	latched, latchOK := netManifestLatch[path]
	netManifestLatchMu.Unlock()
	if latchOK && (!diskOK || latched.Counter > disk.Counter ||
		latched.Counter == disk.Counter &&
			latched.BodySHA != disk.BodySHA) {
		// Disk is behind (or holds conflicting equal-counter
		// bytes): the verified-seen record wins, and a
		// best-effort store heals the file once writable.
		if s.storeNetManifestRecord(latched) == nil {
			s.clearNetManifestLatch(latched.Counter)
		}
		return latched, true
	}
	if diskOK {
		s.clearNetManifestLatch(disk.Counter)
		return disk, true
	}
	return netManifestRecord{}, false
}

func (s *runtimeState) loadNetManifestRecordDisk() (netManifestRecord, bool) {
	raw, err := os.ReadFile(s.netManifestRecordPath())
	if err != nil {
		return netManifestRecord{}, false
	}
	var rec netManifestRecord
	if json.Unmarshal(raw, &rec) != nil || rec.Counter <= 0 ||
		rec.Counter > maxEnvelopeCounter ||
		!validSHA256Hex(rec.BodySHA) {
		return netManifestRecord{}, false
	}
	if rec.Revoked {
		rec.Digest = ""
		rec.PrevDigest = ""
		rec.PrevCounter = 0
		return rec, true
	}
	if !validSHA256Hex(rec.Digest) {
		return netManifestRecord{}, false
	}
	if !validSHA256Hex(rec.PrevDigest) || rec.PrevDigest == rec.Digest ||
		rec.PrevCounter <= 0 || rec.PrevCounter >= rec.Counter {
		rec.PrevDigest = ""
		rec.PrevCounter = 0
	}
	return rec, true
}

// storeNetManifestRecord persists the record atomically and
// reports failure: the record is the rollback/revocation
// floor, and silently losing it reopens the replay window
// on restart (hunt8 team15 P3-2), so callers fail closed.
func (s *runtimeState) storeNetManifestRecord(rec netManifestRecord) error {
	if netManifestRecordStoreHook != nil {
		if err := netManifestRecordStoreHook(); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.netManifestRecordPath())
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "net-manifest-record.tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		_ = os.Remove(name)
		return err
	}
	_ = tmp.Chmod(0600)
	// fsync before rename (and the directory after): the
	// counter record is the rollback floor, and losing it to
	// a power cut reopens the replay window it exists to close.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, s.netManifestRecordPath()); err != nil {
		_ = os.Remove(name)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// manifestEnvelopeCounter reads rollback_counter/expires_at
// from a manifest body (0 when absent/unparseable). Strict
// envelope integers only (see envelopeInt64): a float or
// exponent spelling the py launcher refuses must not yield
// a counter here either.
func manifestEnvelopeCounter(body []byte) (counter, expires int64) {
	fields, ok := exactJSONFields(body)
	if !ok {
		return 0, 0
	}
	// A present-but-malformed field voids both, the old
	// whole-struct Unmarshal口径; an absent field is 0.
	for _, key := range []string{"rollback_counter", "expires_at"} {
		if _, present := fields[key]; present {
			if _, valid := exactEnvelopeInt(fields, key); !valid {
				return 0, 0
			}
		}
	}
	c, _ := exactEnvelopeInt(fields, "rollback_counter")
	e, _ := exactEnvelopeInt(fields, "expires_at")
	return int64(c), int64(e)
}

// checkVerifiedManifest applies the counter gate for a
// manifest whose signature HAS verified, and records it.
// An invalid/absent digest is a verified revocation and is
// recorded as such (returning true = gate passed and
// recorded; the caller still refuses the download). Returns
// false on rollback/replay, on an equal-counter floor
// without a matching index hash, or when the record cannot
// be persisted (fail closed, with an operator warning).
func (s *runtimeState) checkVerifiedManifest(body []byte, counter int64, asset, digest string) bool {
	if counter <= 0 || counter > maxEnvelopeCounter {
		return false
	}
	revoked := !validSHA256Hex(digest)
	if revoked {
		digest = ""
	}
	sum := sha256.Sum256(body)
	rec := netManifestRecord{Counter: counter,
		BodySHA: hex.EncodeToString(sum[:]), Asset: asset,
		Digest: digest, Revoked: revoked}
	prev, hadPrev := s.loadNetManifestRecord()
	if hadPrev {
		if counter < prev.Counter ||
			counter == prev.Counter && rec.BodySHA != prev.BodySHA {
			return false
		}
	}
	// Cross-segment floor: the launcher cache records the
	// counter/index hash it verified for the engine segment
	// of the same manifest. A net-segment manifest older
	// than that floor (or equal counter, different bytes)
	// is a rollback even if this segment never saw it.
	// Equal counter with a missing/bad floor hash refuses
	// too (launcher口径, hunt8 team15 P3-1): without the
	// hash there is no proof these are the floored bytes,
	// and a higher counter heals the residue.
	if floor, floorSHA := s.launcherCounterFloor(); floor > 0 {
		if counter < floor ||
			counter == floor && rec.BodySHA != floorSHA {
			return false
		}
	}
	if !revoked && hadPrev && !prev.Revoked && prev.Asset == asset {
		switch {
		case counter > prev.Counter && prev.Digest != digest:
			rec.PrevDigest = prev.Digest
			rec.PrevCounter = prev.Counter
		case counter == prev.Counter && prev.PrevDigest != "":
			// The same manifest re-verified (equal counter
			// passed the byte-equality gate above): still
			// the same publish window, keep prev. A newer
			// counter re-affirming the same digest falls
			// through and clears it -- prev lives one hop,
			// never across re-affirmations (hunt9 P2-1).
			rec.PrevDigest = prev.PrevDigest
			rec.PrevCounter = prev.PrevCounter
		}
	}
	if err := s.storeNetManifestRecord(rec); err != nil {
		// Latch the unpersisted verified state (hunt9
		// P2-2): fallback and replay gates honour it for
		// the rest of the process instead of reopening on
		// the next attempt, and load heals the file once
		// the directory is writable again.
		s.latchNetManifestRecord(rec)
		operatorWarnf("verified manifest counter %d could not be recorded (%v); refusing the module download rather than reopening the replay window", counter, err)
		return false
	}
	s.clearNetManifestLatch(rec.Counter)
	return true
}

// launcherCounterFloor reads the launcher's verified-index
// record beside the net record. Both real cache shapes are
// honoured: driftline-assets.json with string counter
// (_rollback_counter/_index_sha256, thin py/node) and
// index-cache.json with numeric counter
// (rollback_counter/index_sha256, heying thin). The old
// reader declared an int64 for the string shape, so
// Unmarshal always failed and the floor was silently 0 in
// every repo. Records are written only after the launcher
// verifies, so they are a trustworthy floor; when both
// exist the higher counter wins. Absent/unparseable
// (hash-only era, classic form) is 0. Both candidate
// directories are read (net record dir and the launcher's
// <base>/.local/state, which FILE_PATH can split apart).
// A junk first key never swallows a good second key
// (hunt8 team15 P3-1): each spelling is tried until one
// parses strictly.
func (s *runtimeState) launcherCounterFloor() (int64, string) {
	// Candidate dirs: beside the net record, and the
	// launcher's own state dir (<base>/.local/state) -- the
	// two diverge when FILE_PATH is customised, and the
	// launcher cache only ever lands in the latter.
	dirs := []string{filepath.Dir(s.relayWantPath())}
	base := s.baseDir
	if base == "" {
		base = s.resolveBaseDir()
	}
	if launcherDir := filepath.Join(base, ".local", "state"); launcherDir != dirs[0] {
		dirs = append(dirs, launcherDir)
	}
	best, bestSHA := int64(0), ""
	conflict := false
	for _, dir := range dirs {
		for _, name := range []string{"driftline-assets.json", "index-cache.json"} {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || len(raw) > manifestFetchCap {
				continue
			}
			var cache map[string]json.RawMessage
			if json.Unmarshal(raw, &cache) != nil {
				continue
			}
			counter := int64(0)
			for _, key := range []string{"_rollback_counter", "rollback_counter"} {
				v, ok := cache[key]
				if !ok {
					continue
				}
				var n int64
				if json.Unmarshal(v, &n) == nil {
					// Past the safe-integer domain is poison,
					// not a floor (hunt9 P3-5): no envelope
					// counter can ever reach it, honouring it
					// bricks the segment forever. Skip to the
					// next spelling like any junk key.
					if n > 0 && n <= maxEnvelopeCounter {
						counter = n
						break
					}
					continue
				}
				var str string
				if json.Unmarshal(v, &str) != nil {
					continue
				}
				// Strict decimal digits, the shape the
				// launchers write (str(counter)/String(counter)):
				// signed/padded/junk spellings are poison.
				digits := str != ""
				for i := 0; i < len(str); i++ {
					if str[i] < '0' || str[i] > '9' {
						digits = false
					}
				}
				if digits {
					if parsed, err := strconv.ParseInt(str, 10, 64); err == nil &&
						parsed > 0 && parsed <= maxEnvelopeCounter {
						counter = parsed
						break
					}
				}
			}
			if counter <= 0 || counter < best {
				continue
			}
			sha := ""
			for _, key := range []string{"_index_sha256", "index_sha256"} {
				var str string
				if v, ok := cache[key]; ok && json.Unmarshal(v, &str) == nil {
					str = strings.ToLower(strings.TrimSpace(str))
					if validSHA256Hex(str) {
						sha = str
						break
					}
				}
			}
			switch {
			case counter > best:
				best, bestSHA, conflict = counter, sha, false
			case sha != "" && bestSHA != "" && sha != bestSHA:
				// Same counter, two index hashes: an
				// equal-counter manifest matches neither
				// claim safely; refuse it and let a newer
				// counter heal the split.
				conflict = true
			case bestSHA == "":
				bestSHA = sha
			}
		}
	}
	if conflict {
		return best, strings.Repeat("0", 64)
	}
	return best, bestSHA
}

// netRecordUsableForFallback reports whether a recorded
// (non-revoked) digest may be reused when the manifest or
// its signature cannot be fetched: the record must not sit
// below the cross-segment launcher floor, and at equal
// counter its bytes must be the floored bytes (missing
// floor hash refuses, same口径 as the new-manifest gate).
// Blocking .sig/the manifest can then only freeze updates
// at the newest verified state -- never revive a revoked
// module (Revoked records carry no digest) or one the
// floor has superseded (hunt8 team15 P1/P2).
func (s *runtimeState) netRecordUsableForFallback(rec netManifestRecord) bool {
	if rec.Revoked || !validSHA256Hex(rec.Digest) {
		return false
	}
	if floor, floorSHA := s.launcherCounterFloor(); floor > 0 {
		if rec.Counter < floor ||
			rec.Counter == floor && rec.BodySHA != floorSHA {
			return false
		}
	}
	return true
}

// cachedManifestDigest returns the previously verified digest
// for asset, for the fetch-failure / exact-bytes-expired
// fallback. ok=false when nothing verified was recorded, the
// asset was revoked, or the record is below the floor.
func (s *runtimeState) cachedManifestDigest(asset string) (string, bool) {
	rec, ok := s.loadNetManifestRecord()
	if !ok || rec.Asset != asset || !s.netRecordUsableForFallback(rec) {
		return "", false
	}
	return rec.Digest, true
}

// recordedVerifiedManifest reports whether body is byte-for-
// byte the manifest verified before: reusing its recorded
// digest trusts no new bytes, whatever made verification of
// this copy fail (expiry, or a corrupt/misaligned .sig over
// the same bytes -- hunt9 team15 P3-1: blocking .sig could
// only freeze, but a garbage .sig hard-refused, so CDN
// publish-window skew killed the node instead of freezing
// it). Revoked and below-floor records never fall back, and
// new bytes with a bad signature still hard-refuse: this is
// freeze-at-verified, never trust-the-new.
func (s *runtimeState) recordedVerifiedManifest(body []byte, asset string) (string, bool) {
	rec, ok := s.loadNetManifestRecord()
	if !ok || rec.Asset != asset || !s.netRecordUsableForFallback(rec) {
		return "", false
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != rec.BodySHA {
		return "", false
	}
	return rec.Digest, true
}

// expiredVerifiedManifest is recordedVerifiedManifest for a
// body now past its expiry: the symmetric counterpart of
// the launcher index cache.
func (s *runtimeState) expiredVerifiedManifest(body []byte, asset string) (string, bool) {
	_, expires := manifestEnvelopeCounter(body)
	if expires <= 0 || time.Now().Unix() <= expires {
		return "", false
	}
	return s.recordedVerifiedManifest(body, asset)
}

// openNetPluginStream fetches net-{arch}.so as a stream plus the
// manifest digest to verify while it lands. The module is ~30 MB:
// buffering it whole (the old fetchBytes path) held the blob, the
// memfd image and both Go heaps at once and set the process VmHWM
// ~30 MB above steady state -- on a 128 MB panel that overlap is the
// difference between fitting and OOM. Streaming straight into the
// memfd keeps one copy, the one that has to exist anyway.
func (s *runtimeState) openNetPluginStream() (io.ReadCloser, string, string) {
	stream, want, _, reason := s.openNetPluginStreamPrev()
	return stream, want, reason
}

// openNetPluginStreamPrev is openNetPluginStream plus the
// prev digest the load boundary may also accept. prev is
// non-empty only on the fresh verified path (see
// netManifestRecord.PrevDigest): cached/expired/hash-only
// streams carry no prev, so fallback can never widen to an
// older module than the record the floor/revocation gates
// already cleared.
func (s *runtimeState) openNetPluginStreamPrev() (io.ReadCloser, string, string, string) {
	arch := netArch()
	if arch == "" {
		return nil, "", "", "arch"
	}
	base := s.assetBase()
	if base == "" {
		return nil, "", "", "download"
	}
	name := "net-" + arch + ".so"
	manifestURL := strings.TrimSuffix(base, "/lib") + "/assets.json"
	// Fail closed on the manifest in every era: no manifest,
	// no module download, no dlopen. The old path treated a
	// missing manifest (or a manifest without this asset) as
	// want="" and dlopened whatever the asset base served --
	// signature verification only gated the manifest when it
	// happened to arrive. While releaseKeys is empty the
	// digest is hash-only (declared unsigned era); the digest
	// itself is never optional. A manifest fetch failure is
	// "download" (watchdog retries with backoff); a manifest
	// that arrives but does not vouch for this asset is
	// "refused".
	body, err := fetchBytes(manifestURL, 15*time.Second)
	if err != nil {
		// Manifest service unreachable: fall back to the
		// digest verified on an earlier start, if any and
		// still usable (not revoked, not below the floor).
		// Nothing new is trusted; without a usable record
		// this stays a plain download failure.
		if digest, ok := s.cachedManifestDigest(name); ok {
			stream, want, reason := s.openNetModuleStream(base, name, digest)
			return stream, want, "", reason
		}
		return nil, "", "", "download"
	}
	want := manifestDigest(body, name)
	if len(releaseKeys) > 0 {
		sig, serr := fetchBytes(manifestURL+".sig", 15*time.Second)
		if serr != nil {
			// .sig fetch failure (404 / CDN publish-window
			// skew / timeout) is transient, not a verdict
			// on the manifest: fall back to the digest
			// verified before (launcher-side口径), else
			// "download" so the watchdog retries. It used
			// to hard-refuse and kill the node until a
			// manual toggle despite a verified cache.
			// The fallback gates on revocation/floor, so
			// blocking .sig can only freeze updates --
			// it cannot revive a revoked module.
			if digest, ok := s.cachedManifestDigest(name); ok {
				stream, want, reason := s.openNetModuleStream(base, name, digest)
				return stream, want, "", reason
			}
			if digest, ok := s.expiredVerifiedManifest(body, name); ok {
				stream, want, reason := s.openNetModuleStream(base, name, digest)
				return stream, want, "", reason
			}
			return nil, "", "", "download"
		}
		if !verifyManifest(body, sig) {
			// Exact bytes verified before (expired, or a
			// corrupt/misaligned .sig over them): freeze at
			// the recorded digest. New bytes failing
			// verification still hard-refuse below.
			if digest, ok := s.recordedVerifiedManifest(body, name); ok {
				stream, want, reason := s.openNetModuleStream(base, name, digest)
				return stream, want, "", reason
			}
			return nil, "", "", "refused"
		}
		counter, _ := manifestEnvelopeCounter(body)
		if !s.checkVerifiedManifest(body, counter, name, want) {
			return nil, "", "", "refused"
		}
		if !validSHA256Hex(want) {
			// A verified manifest that does not vouch for
			// this asset is an authoritative revocation,
			// now recorded by checkVerifiedManifest above
			// (hunt8 team15 P1): replay/blockage after
			// this point cannot resurrect the module.
			return nil, "", "", "refused"
		}
		return s.openFreshNetModuleStream(base, name, want)
	} else if !validSHA256Hex(want) {
		// Hash-only era: a manifest without this asset (or
		// with a malformed digest) is most often publish-
		// window CDN skew, so retry on the download
		// backoff instead of hard-refusing forever. Still
		// fail-closed: no digest, no module download. An
		// unauthenticated manifest records no revocation:
		// it must never poison the counter floor.
		return nil, "", "", "download"
	}
	stream, want, reason := s.openNetModuleStream(base, name, want)
	return stream, want, "", reason
}

// openFreshNetModuleStream fetches the module for a digest a
// fresh verified manifest just vouched for, with the prev
// digest as publish-window tolerance: if the module fetch
// fails, one retry expecting the prev module (CDN skew may
// serve it on the next request); if it succeeds, prev rides
// along so the load boundary accepts prev bytes the CDN
// still serves instead of dying on the digest mismatch
// until the next publish (hunt8 team15 P3-3).
func (s *runtimeState) openFreshNetModuleStream(base, name, want string) (io.ReadCloser, string, string, string) {
	prev := ""
	if rec, ok := s.loadNetManifestRecord(); ok &&
		rec.Asset == name && !rec.Revoked && rec.Digest == want {
		prev = rec.PrevDigest
		// Re-check the cross-segment floor before honouring
		// prev (hunt9 P2-1): a floor past the recorded
		// counter (or at it, for different bytes) means a
		// newer manifest has been seen since prev was
		// minted, and prev must not outlive that event. A
		// floor AT the recorded counter with matching bytes
		// is this very manifest co-verified by the launcher
		// and does not kill the one hop.
		if prev != "" {
			if floor, floorSHA := s.launcherCounterFloor(); floor > rec.Counter ||
				floor == rec.Counter && floorSHA != rec.BodySHA {
				prev = ""
			}
		}
	}
	stream, got, reason := s.openNetModuleStream(base, name, want)
	if stream != nil {
		return stream, got, prev, ""
	}
	if prev != "" {
		if stream, _, _ := s.openNetModuleStream(base, name, prev); stream != nil {
			// Dual expectation (hunt9 P3-2): the retry may
			// serve prev bytes or, skew healed, fresh bytes;
			// the load boundary must accept either. Prev is
			// the primary want (the retry was issued for it),
			// fresh rides the alternate slot.
			return stream, prev, want, ""
		}
	}
	return nil, "", "", reason
}

// openNetModuleStream fetches the module body for a digest
// that has already been vouched for.
func (s *runtimeState) openNetModuleStream(base, name, want string) (io.ReadCloser, string, string) {
	client := &http.Client{Timeout: 120 * time.Second}
	req, err := http.NewRequest(http.MethodGet, base+"/"+name, nil)
	if err != nil {
		return nil, "", "download"
	}
	req.Header.Set("User-Agent", "Driftline/1.0")
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			resp.Body.Close()
		}
		return nil, "", "download"
	}
	return resp.Body, want, ""
}

// detachPluginLocked latches the stopped state and detaches
// the cf_stop obligation; caller holds applyMu and must call
// stopDetached after unlocking. cf_stop can block ~5s waiting
// out a slow connector exit: holding applyMu across it froze
// every state transition (off/on/watchdog) behind the stop.
// The latch + host/link clearing stay under the lock, so the
// published state is already "off" while the stop runs.
func (m *netManager) detachPluginLocked() (netPlugin, bool) {
	plugin := m.plugin
	// starting included: off during an in-flight restart must
	// latch cf_stop, else the connector resurrects briefly
	// after off (hunt8 team06 P2-2). seq guard in
	// stopDetachedSeq still protects a newer run.
	need := plugin != nil && (m.needsStop || m.running || m.stopOwed || m.starting)
	m.needsStop = false
	m.running = false
	m.stopOwed = false
	m.wakeWatchLocked()
	return plugin, need
}

// stopDetached discharges a detached cf_stop obligation.
// Callers must not hold applyMu.
func (m *netManager) stopDetached(plugin netPlugin, need bool) {
	m.stopDetachedSeq(plugin, need, ^uint64(0))
}

// stopDetachedSeq is stopDetached scoped to the intent that
// detached the obligation (hunt7 team06 P1-2 / team19 P2-2):
//
//   - A newer run already starting/running (startSeq > seq)
//     owns the plugin: stopping now would kill the wanted
//     connector (the async off work can land after a restart
//     began). The obligation becomes stopOwed instead; the
//     new run's cf_start adopt/restart-in-place supersedes
//     the old connector, and a successful landing clears
//     the owed flag (see runStart), so it cannot churn a
//     later start.
//   - startMu is held by an in-flight runStart (download or
//     cf_start prev-exit wait, up to minutes): queueing on
//     startMu here blocked the relay.want watcher -- and
//     with it rt1 shutdown -- for the whole wait. cf_stop
//     itself is bounded (~1s) and latches an in-flight
//     cf_start in the tunnel module, so call it directly
//     instead of queueing. The aborted start's landing
//     check and the next start/off discharge any residue.
func (m *netManager) stopDetachedSeq(plugin netPlugin, need bool, seq uint64) {
	if !need || plugin == nil {
		return
	}
	m.applyMu.Lock()
	if (m.starting || m.running) && m.startSeq > seq {
		m.stopOwed = true
		m.applyMu.Unlock()
		return
	}
	m.applyMu.Unlock()
	if m.startMu.TryLock() {
		plugin.stop()
		m.startMu.Unlock()
		return
	}
	plugin.stop()
}

func (m *netManager) wakeWatchLocked() {
	if m.watchWake != nil {
		close(m.watchWake)
		m.watchWake = nil
	}
}

// clearPublishedHostLocked removes the hostname this manager
// published from the environ and from core state. A configured
// fixed hostname is the operator's, not residue: it stays in
// the environ for the next start, but core state still stops
// claiming the link is up.
func (m *netManager) clearPublishedHostLocked() {
	host := m.lastPublishedHost
	m.lastPublishedHost = ""
	m.wedged = false
	if host != "" && m.s.configuredRelayValue("PUBLIC_HOST") != host {
		_ = envUnset("PUBLIC_HOST")
	}
	// Temporary-hostname residue from a previous run or a
	// previous connector (this manager never published it,
	// so lastPublishedHost does not know it): left in the
	// environ it reads as registration evidence under the
	// next warming and republishes a dead node. A configured
	// fixed hostname is never temp-suffixed and stays.
	for _, key := range []string{"PUBLIC_HOST", "ARGO_DOMAIN"} {
		if v := environValueOf(key); isTempRelayHost(v) &&
			m.s.configuredRelayValue("PUBLIC_HOST") != v {
			_ = envUnset(key)
			if host == "" {
				host = v
			}
		}
	}
	m.s.mu.Lock()
	m.s.tunnelUp = false
	m.s.linkGen++
	if m.s.argoDomain != "" &&
		(m.s.argoDomain == host || isTempRelayHost(m.s.argoDomain)) {
		m.s.argoDomain = ""
		m.s.tunnelHost = ""
	}
	m.s.mu.Unlock()
}

func (m *netManager) setLinkFail(reason string) {
	if reason == "" {
		_ = envUnset("LINK_FAIL")
	} else {
		_ = envSet("LINK_FAIL", reason)
	}
}

// apply drives one relay action. It mirrors the classic launcher:
// warming while connecting, PUBLIC_HOST + cleared LINK_FAIL on success,
// a reason word on failure so no dead node is published.
//
// Locking: applyMu covers state transitions only. The module
// download (manifest+signature+module, minutes on a bad link)
// and cf_start (which may wait out a slow connector exit) run
// unlocked, guarded by intentSeq: an off/restart that lands
// during either bumps the sequence and wins -- the stale on
// discards its result, stopping a connector it just started
// rather than resurrecting a tunnel the operator turned off.
// The old shape held applyMu across the download, so off was
// delayed by up to the full fetch and then applied after the
// on it was meant to pre-empt.
//
// beginApply is the locked decision half; it returns the long
// work (stop/load/start) as a closure, or nil when the action
// completed synchronously. The relay.want watcher runs begin
// in file order and the work in its own goroutine, so a
// minutes-long download never blocks the watcher from reading
// the off that pre-empts it (or rt1 from shutting down).
// apply() runs both halves synchronously for other callers.
func (m *netManager) apply(action string) {
	if work := m.beginApply(action); work != nil {
		work()
	}
}

// reachStopped reports the core rt1 latch, nil-safe for
// test managers built without a runtime.
func (m *netManager) reachStopped() bool {
	return m.s != nil && m.s.reachStopped()
}

func (m *netManager) beginApply(action string) func() {
	switch action {
	case "on", "off", "restart":
	default:
		// An unknown action must not bump intentSeq: that
		// killed an in-flight start for a typo in the file.
		return nil
	}
	if action != "off" && m.reachStopped() {
		// rt1 latched but this manager's shutdown has not
		// run yet (watcher select double-ready picked the
		// tick, hunt9 team19 P2-2): m.stopped alone would
		// let the on/restart through and resurrect the
		// connector behind the stopped core.
		return nil
	}
	m.applyMu.Lock()
	if action == "on" && !m.stopped {
		if m.running && !m.wedged &&
			(m.s == nil || m.s.linkFailure() == "") {
			// Duplicate on, healthy (running, not wedged,
			// LINK_FAIL clear): a no-op must not bump
			// intentSeq past a retry/start it means
			// to keep.
			m.applyMu.Unlock()
			return nil
		}
		if m.running && !m.wedged {
			// Running but LINK_FAIL non-empty (warming
			// never registered, stopped/off/refused
			// verdict over a live flag): duplicate on
			// is the rescue, not a no-op -- classic
			// request_relay parity (healthy adopt,
			// wedged on truly restarts). Fall through
			// as restart; the off/soft-off gates below
			// still veto an explicit off.
			action = "restart"
		}
		if m.starting && m.intent != "off" {
			// Duplicate on (or on behind a queued
			// restart): adopt the in-flight start.
			// Bumping here was the误杀: the start
			// landed superseded, stopped itself,
			// and nobody restarted it.
			m.applyMu.Unlock()
			return nil
		}
		if m.starting && m.intent == "off" {
			// off->on while the superseded start is
			// still in flight:接替 it -- rewind
			// intent to that start's sequence so it
			// lands as the wanted connector instead
			// of stopping itself under the new on.
			m.intent = "on"
			m.intentSeq = m.startSeq
			m.setLinkFail("warming")
			m.applyMu.Unlock()
			return nil
		}
	}
	m.intentSeq++
	seq := m.intentSeq
	m.intent = action
	if action == "off" {
		m.runID++
		// Stop even when running is already false: a
		// self-dead connector still holds redirected stdio
		// until cf_stop, and off is a valid moment to
		// restore the console. A start still in its
		// unlocked phase is stopped by its own sequence
		// re-check when it lands.
		plugin, needStop := m.detachPluginLocked()
		m.clearPublishedHostLocked()
		m.setLinkFail("off")
		m.applyMu.Unlock()
		// Stop+refresh as work, not in begin: the watcher
		// must stay prompt to read the next intent and
		// rt1's stopCh (hunt7 team19 P2-2). The seq guard
		// in stopDetachedSeq keeps a late off work from
		// killing a newer restart's connector.
		return func() {
			m.stopDetachedSeq(plugin, needStop, seq)
			m.s.refreshSubscription()
		}
	}
	if m.stopped {
		m.applyMu.Unlock()
		return nil
	}
	if m.s.tunnelIntent().offline {
		plugin, needStop := m.detachPluginLocked()
		m.clearPublishedHostLocked()
		m.setLinkFail("off")
		m.applyMu.Unlock()
		return func() { m.stopDetachedSeq(plugin, needStop, seq) }
	}
	if m.s.relayPairCleared() && !m.s.currentForm().wantConnector {
		// The credential pair that was the tunnel's only
		// reason was just cleared in the console. A
		// staggered initial "on" or a stale relay.want
		// must not resurrect it as a quick tunnel.
		plugin, needStop := m.detachPluginLocked()
		m.clearPublishedHostLocked()
		m.setLinkFail("off")
		m.applyMu.Unlock()
		return func() {
			m.stopDetachedSeq(plugin, needStop, seq)
			m.s.refreshSubscription()
		}
	}
	if m.s.connectorSoftOffBlocked() {
		// Soft explicit off (TUNNEL_MODE=off / TUNNEL_ENABLE=0)
		// with a form that wants no connector: refuse on/restart
		// even if a stale relay.want or TUNNEL_ENABLE=1 /
		// TUNNEL_SECRET / PUBLIC_HOST asked for the tunnel. The
		// console panel-only override derives wantConnector=true
		// and passes. A running connector is stopped, not left
		// up under an explicit off.
		wasRunning := m.running
		plugin, needStop := m.detachPluginLocked()
		m.clearPublishedHostLocked()
		m.runID++
		m.setLinkFail("off")
		m.applyMu.Unlock()
		return func() {
			m.stopDetachedSeq(plugin, needStop, seq)
			if wasRunning {
				m.s.refreshSubscription()
			}
		}
	}
	// restart, wedged/LINK_FAIL on, or "on" after a self-death the
	// watcher has not processed yet: stop first even when
	// running is already false -- starting over a
	// still-redirected stdio is the套娃 leak, and the old
	// published hostname is residue until the new run
	// registers its own. The stop runs in the work phase
	// under startMu (cf_stop can be slow; begin must stay
	// prompt for the watcher), state is latched here.
	plugin := m.plugin
	needStop := plugin != nil && (m.needsStop || m.running || m.stopOwed)
	m.needsStop = false
	m.stopOwed = false
	m.running = false
	m.wakeWatchLocked()
	m.clearPublishedHostLocked()
	m.setLinkFail("warming")
	m.starting = true
	m.startSeq = seq
	m.applyMu.Unlock()

	return func() { m.runStart(seq, plugin, needStop) }
}

// runStart is the unlocked load+start phase of an on/restart.
func (m *netManager) runStart(seq uint64, plugin netPlugin, needStop bool) {
	m.startMu.Lock()
	// Superseded before we even began (watcher work can run
	// out of order): do not download or start at all.
	m.applyMu.Lock()
	current := seq == m.intentSeq && !m.stopped && !m.reachStopped()
	// A newer run already starting/running owns the plugin:
	// this superseded work's captured stop obligation must
	// not kill the new connector (乱序 work 误杀). It becomes
	// stopOwed, discharged by the next start/off/shutdown.
	newerRun := m.running || (m.starting && m.startSeq > seq)
	if !current && needStop && newerRun {
		m.stopOwed = true
		needStop = false
	}
	if !current && !newerRun && m.stopOwed {
		// Owed-stop discharge (hunt7 team06 P1-2): restart
		// A landed superseded behind restart B and only
		// recorded stopOwed; B was then superseded by off
		// before beginning, capturing needStop=false. With
		// no newer run owning the plugin, this work is the
		// last chance to stop A's connector -- before, it
		// kept running under final intent=off.
		m.stopOwed = false
		m.needsStop = false
		needStop = true
		if plugin == nil {
			plugin = m.plugin
		}
	}
	if current && m.stopOwed {
		// Discharge an owed stop before this fresh start,
		// even though begin captured needStop=false (the
		// obligation arose after it latched state).
		m.stopOwed = false
		needStop = true
		if plugin == nil {
			plugin = m.plugin
		}
	}
	m.applyMu.Unlock()
	if !current {
		if needStop && plugin != nil {
			plugin.stop()
		}
		m.startMu.Unlock()
		m.finishSupersededStart(seq)
		return
	}
	if needStop && plugin != nil {
		plugin.stop()
	}
	if plugin == nil {
		m.loadMu.Lock()
		m.applyMu.Lock()
		plugin = m.plugin
		m.applyMu.Unlock()
		if plugin == nil {
			loaded, reason := m.load()
			if loaded == nil {
				m.loadMu.Unlock()
				m.startMu.Unlock()
				if reason == "" {
					reason = "load"
				}
				m.finishStartFailure(seq, reason)
				return
			}
			plugin = loaded
			m.applyMu.Lock()
			if m.plugin == nil {
				m.plugin = plugin
			} else {
				plugin = m.plugin
			}
			m.applyMu.Unlock()
		}
		m.loadMu.Unlock()
	}
	// Re-check before cf_start: an off (or rt1) that landed
	// during the download must not see a connector start.
	m.applyMu.Lock()
	current = seq == m.intentSeq && !m.stopped && !m.reachStopped()
	m.applyMu.Unlock()
	if !current {
		m.startMu.Unlock()
		m.finishSupersededStart(seq)
		return
	}
	origin := "http://127.0.0.1:" + itoa(m.s.port)
	startRC := plugin.start(origin)
	// Name the failure before anything else can move the
	// module state: a configuration refusal (nodomain/
	// notoken/nopair/off) is latched in cf_state/cf_lasterr
	// right now and must reach LINK_FAIL as itself, not as
	// the generic "start" (see startFailureReason).
	failReason := ""
	if startRC != 0 {
		failReason = startFailureReason(plugin)
		m.reportDetail(plugin)
	}
	m.startMu.Unlock()

	m.applyMu.Lock()
	if m.startSeq == seq {
		m.starting = false
	}
	if seq != m.intentSeq || m.stopped || m.reachStopped() {
		// Superseded while starting: the newer intent
		// (off, restart, shutdown) owns the state. Stop
		// a connector this stale start just brought up
		// only when no newer run is starting/running --
		// otherwise that stop kills the new connector
		// (or races its cf_start); the obligation is
		// owed to the next start/off/shutdown instead.
		// The stop itself runs outside applyMu.
		stopNow := false
		if startRC == 0 && !m.running {
			if m.starting && m.startSeq > seq {
				m.stopOwed = true
				m.needsStop = true
			} else {
				stopNow = true
				m.needsStop = false
				m.stopOwed = false
			}
		}
		m.applyMu.Unlock()
		if stopNow {
			m.stopDetachedSeq(plugin, true, seq)
		}
		return
	}
	if startRC != 0 {
		m.applyMu.Unlock()
		m.finishStartFailure(seq, failReason)
		return
	}
	m.running = true
	m.needsStop = true
	// A current landing supersedes any owed stop recorded
	// against the previous incarnation (cf_start adopted
	// or restarted it in place); leaving it set would
	// stop+start churn the next restart.
	m.stopOwed = false
	m.wedged = false
	m.runID++
	m.watchWake = make(chan struct{})
	wake := m.watchWake
	m.watchDone = make(chan struct{})
	done := m.watchDone
	runID := m.runID
	m.applyMu.Unlock()
	go func() {
		defer close(done)
		m.watchHost(runID, wake)
	}()
}

// finishSupersededStart clears the starting latch when the
// superseded start still owns it.
func (m *netManager) finishSupersededStart(seq uint64) {
	m.applyMu.Lock()
	if m.startSeq == seq {
		m.starting = false
	}
	m.applyMu.Unlock()
}

// finishStartFailure records a load/start failure if this
// intent is still current, and schedules a bounded retry for
// the slow-exit shape: cf_start refused because the previous
// connector had not finished leaving. LINK_FAIL=start is a
// hard failure the watchdog will not retry, so without this
// one slow exit killed the tunnel until the next manual
// toggle. Retries re-check intentSeq, so an off in the
// meantime cancels them. A configuration refusal word
// (nodomain/notoken/nopair/off, see connectorRefusalWord)
// deliberately earns no retry here: the same start under
// the same configuration refuses again, so the word stands
// in LINK_FAIL for the panel until the operator fixes the
// pair/mode and a fresh on/restart lands.
var netStartRetryDelay = 20 * time.Second

func (m *netManager) finishStartFailure(seq uint64, reason string) {
	m.applyMu.Lock()
	if m.startSeq == seq {
		m.starting = false
	}
	current := seq == m.intentSeq && !m.stopped
	if current {
		m.setLinkFail(reason)
	}
	m.applyMu.Unlock()
	if !current {
		return
	}
	m.s.refreshSubscription()
	if reason != "start" {
		return
	}
	m.scheduleStartRetry(seq)
}

// scheduleStartRetry starts the bounded retry loop, or, when
// one is already alive, records this failure in the pending
// slot for that loop to relay to on exit. Dropping it (the
// old latch) lost the second failure's retry entirely: the
// first loop exits on its sequence check and nothing retries
// the newer start.
func (m *netManager) scheduleStartRetry(seq uint64) {
	m.applyMu.Lock()
	if m.retrying {
		m.retryPendingSeq = seq
		m.retryPending = true
		m.applyMu.Unlock()
		return
	}
	m.retrying = true
	m.applyMu.Unlock()
	go m.runStartRetry(seq)
}

func (m *netManager) runStartRetry(seq uint64) {
	defer func() {
		m.applyMu.Lock()
		m.retrying = false
		if m.retryPending {
			pending := m.retryPendingSeq
			m.retryPending = false
			// Relay only a failure this loop did not
			// already adopt as its own sequence, and
			// only while it is still the live intent.
			if pending != seq && pending == m.intentSeq &&
				!m.stopped && !m.running && m.intent != "off" {
				m.retrying = true
				m.applyMu.Unlock()
				go m.runStartRetry(pending)
				return
			}
		}
		m.applyMu.Unlock()
	}()
	for attempt := 0; attempt < 3; attempt++ {
		time.Sleep(netStartRetryDelay)
		m.applyMu.Lock()
		still := seq == m.intentSeq && !m.stopped && !m.running &&
			m.intent != "off"
		m.applyMu.Unlock()
		if !still {
			return
		}
		m.apply("on")
		m.applyMu.Lock()
		running := m.running
		if running {
			m.retryPending = false
		}
		m.applyMu.Unlock()
		if running {
			return
		}
		// apply bumped intentSeq; adopt the new
		// sequence so the next retry is not
		// cancelled by our own retry -- but only
		// when the current intent is still ours.
		// Adopting an off that landed during the
		// retry start resurrects a tunnel the
		// operator just turned off. The failure this
		// apply just recorded in the pending slot is
		// this loop's own now, not a relay target.
		m.applyMu.Lock()
		if m.intent == "off" || m.stopped {
			m.applyMu.Unlock()
			return
		}
		seq = m.intentSeq
		if m.retryPending && m.retryPendingSeq == seq {
			m.retryPending = false
		}
		m.applyMu.Unlock()
	}
}

// shutdown latches the manager stopped and stops the
// connector: rt1 must not leave a thin tunnel running behind
// a stopped engine, and a staggered on must not resurrect it.
func (m *netManager) shutdown() {
	m.applyMu.Lock()
	m.stopped = true
	m.intentSeq++
	m.intent = "off"
	m.runID++
	plugin, needStop := m.detachPluginLocked()
	m.clearPublishedHostLocked()
	m.setLinkFail("off")
	seq := m.intentSeq
	m.applyMu.Unlock()
	m.stopDetachedSeq(plugin, needStop, seq)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// watchSnapshot reads the manager state watchHost needs under
// applyMu: apply writes running/runID/plugin under that lock, so an
// unlocked poll here races every off/restart. The plugin call itself
// stays outside the lock (see watchHost).
func (m *netManager) watchSnapshot(runID int) (netPlugin, bool) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	return m.plugin, m.running && m.runID == runID
}

// watchHost polls cf_host until the relay registers, publishes
// it the same way the classic launcher does, then keeps watching:
// a connector that dies later must unpublish the node (LINK_FAIL)
// instead of leaving a dead VMess entry forever, and a slow
// registration (>2min) must still publish when it lands. The
// watch ends only when this run is superseded (off/restart) or
// the connector stops.
// Poll cadence for watchHost; vars so tests can shrink them.
var (
	watchPollFast = 2 * time.Second
	watchPollSlow = 10 * time.Second
	// watchDisconnectGrace mirrors the classic launcher
	// watcher: a registered hostname that vanishes while the
	// connector still runs (edge disconnect, reconnecting)
	// gets this long to come back before the node is
	// unpublished, so a few seconds of flap does not churn
	// the subscription -- but a dead name is not advertised
	// forever either (the thin watcher previously only
	// reacted to cf_state=stopped, so a disconnect that
	// never recovered left a dead VMess entry published
	// indefinitely, unlike classic).
	watchDisconnectGrace = 30 * time.Second
	// watchWarmingGrace bounds never-registered warming
	// before watchHost marks the run wedged, so a rescue
	// "on" restarts it instead of no-opping on
	// running=true. Same 10min as the watchdog's
	// connectorWarmingTimeout (and now classic's warming
	// grace): slow edge registration gets the full
	// window, and a host landing late still publishes
	// and clears wedged -- wedged alone kills nothing.
	watchWarmingGrace = connectorWarmingTimeout
)

func (m *netManager) watchHost(runID int, wake <-chan struct{}) {
	publishedHost := ""
	var missingSince time.Time
	unpublished := false
	badHostPolls := 0
	for {
		plugin, current := m.watchSnapshot(runID)
		if !current || plugin == nil {
			return
		}
		if state := plugin.state(); state == "stopped" || state == "idle" {
			// Self-death (or an external cf_stop): stop the
			// module NOW, not at the next start. cf_stop is
			// what restores fd 1/2 and closes the capture
			// pipe; leaving it redirected silences the host
			// console (only whitelisted lines are forwarded)
			// and makes the next start redirect pipe-into-
			// pipe, leaking the saved console descriptors
			// and a drain goroutine per cycle. The published
			// hostname is residue from here on: cf_host
			// keeps returning it after death, so clear it
			// from the environ/core state before refreshing.
			m.reportDetail(plugin)
			m.applyMu.Lock()
			dead := m.running && m.runID == runID
			var plugin netPlugin
			needStop := false
			seq := m.intentSeq
			if dead {
				m.runID++
				plugin, needStop = m.detachPluginLocked()
				m.clearPublishedHostLocked()
				m.setLinkFail("stopped")
			}
			m.applyMu.Unlock()
			if dead {
				m.stopDetachedSeq(plugin, needStop, seq)
				m.s.refreshSubscription()
			}
			return
		}
		// A quick tunnel that reconnects registers a NEW hostname
		// under the same run: republish whenever the host changes,
		// or the subscription keeps pointing at the dead domain.
		// Only a syntactically valid relay hostname is published:
		// a truncated or garbled cf_host must not become a
		// healthy-looking dead node.
		rawHost := plugin.host()
		host := normalizeRelayHost(rawHost)
		if host != "" {
			missingSince = time.Time{}
			badHostPolls = 0
			// Republish on change, when the SAME name
			// returns after a disconnect unpublish, and
			// when LINK_FAIL was externally rewritten
			// (refused/download/...) over the same live
			// name: equality with publishedHost must not
			// skip clearing a suppressing verdict the
			// live connector contradicts. "off" is the
			// operator's verdict and is never cleared here.
			fail := m.s.linkFailure()
			if host != publishedHost || unpublished ||
				(fail != "" && fail != "off") {
				published := false
				m.applyMu.Lock()
				if m.running && m.runID == runID {
					if err := envSet("PUBLIC_HOST", host); err == nil {
						m.lastPublishedHost = host
						m.wedged = false
						m.setLinkFail("")
						publishedHost = host
						unpublished = false
						published = true
					}
					// envSet failure: publishedHost stays
					// unrecorded so the next poll retries
					// instead of believing a publish that
					// never landed.
				}
				m.applyMu.Unlock()
				if !published && publishedHost != host {
					return
				}
				if published {
					m.s.refreshSubscription()
				}
			}
		} else if rawHost != "" && publishedHost == "" {
			// cf_host answers with a malformed name (bad
			// fixed hostname in the environment): warming
			// forever plus watchdog restart churn hides
			// the format error. Surface stopped after a
			// few consecutive polls (one garbled read is
			// not a verdict).
			badHostPolls++
			if badHostPolls >= 3 && !unpublished {
				m.applyMu.Lock()
				if m.running && m.runID == runID {
					// Down flag before the stopped signal:
					// an observer must never see stopped
					// with tunnelUp still true (CI race).
					m.s.mu.Lock()
					m.s.tunnelUp = false
					m.s.linkGen++
					m.s.mu.Unlock()
					m.setLinkFail("stopped")
					m.wedged = true
					unpublished = true
				}
				m.applyMu.Unlock()
				if unpublished {
					m.s.refreshSubscription()
				}
			}
		} else if publishedHost != "" && !unpublished {
			// Registered name vanished, connector still
			// running: grace, then unpublish as stopped
			// (classic watcher parity). The hostname is
			// kept as lastPublishedHost so a same-name
			// reconnect republishes and an eventual off
			// still clears exactly that residue.
			if missingSince.IsZero() {
				missingSince = time.Now()
			} else if time.Since(missingSince) >= watchDisconnectGrace {
				m.applyMu.Lock()
				if m.running && m.runID == runID {
					// Down flag before the stopped signal:
					// an observer must never see stopped
					// with tunnelUp still true (CI race).
					m.s.mu.Lock()
					m.s.tunnelUp = false
					m.s.linkGen++
					m.s.mu.Unlock()
					m.setLinkFail("stopped")
					m.wedged = true
					unpublished = true
				}
				m.applyMu.Unlock()
				if unpublished {
					m.s.refreshSubscription()
				}
			}
		} else if publishedHost == "" && !unpublished {
			// Never registered: cf_host still empty and
			// nothing was ever published this run. This
			// used to fall through forever -- warming
			// with wedged never set, so a rescue "on"
			// no-opped on running=true and nothing
			// could restart the connector short of
			// off/restart. Past the warming grace mark
			// wedged (LINK_FAIL stays warming and the
			// connector keeps trying: a late host
			// still publishes and clears wedged above).
			if missingSince.IsZero() {
				missingSince = time.Now()
			} else if time.Since(missingSince) >= watchWarmingGrace {
				m.applyMu.Lock()
				if m.running && m.runID == runID {
					m.wedged = true
				}
				m.applyMu.Unlock()
			}
		}
		poll := watchPollFast
		if publishedHost != "" && missingSince.IsZero() {
			poll = watchPollSlow
		}
		select {
		case <-wake:
			return
		case <-time.After(poll):
		}
	}
}

// pluginMode reports the thin form: the launcher loaded the engine
// plugin from disk instead of a cached asset pack.
func (s *runtimeState) pluginMode() bool {
	return os.Getenv("DRIFTLINE_ENGINE_MODE") == "plugin" ||
		s.getEnv("DRIFTLINE_ENGINE_MODE", "") == "plugin" ||
		os.Getenv("ENGINE_THIN") == "1" || s.getEnv("ENGINE_THIN", "") == "1"
}

// offlineMode reports the fully offline form: the plain engine .so
// sits beside the launcher, nothing is downloaded and there is no
// second pack to miss.
func (s *runtimeState) offlineMode() bool {
	return os.Getenv("DRIFTLINE_ENGINE_MODE") == "offline" ||
		s.getEnv("DRIFTLINE_ENGINE_MODE", "") == "offline"
}

// netPluginManager is the plugin-mode entry point, started from rt0.
func (s *runtimeState) netPluginManager(stopCh <-chan struct{}) {
	if !s.pluginMode() {
		return
	}
	m := &netManager{s: s}
	r := s.reach()
	r.mu.Lock()
	r.netMgr = m
	r.mu.Unlock()
	m.load = func() (netPlugin, string) {
		body, want, prev, reason := s.openNetPluginStreamPrev()
		if body == nil {
			return nil, reason
		}
		defer body.Close()
		if prev != "" {
			// Load boundary accepts the fresh digest or
			// the prev digest (CDN still serving the
			// previous module), nothing else.
			want += "," + prev
		}
		return loadNetPluginStream(body, want)
	}
	// Initial state follows the same request logic as boot config.
	s.mu.RLock()
	disabled := s.disableArgo
	s.mu.RUnlock()
	_, bootWantKey := relayWantKey(s.relayWantPath())
	if s.connectorInitialStart() {
		_ = disabled
		// Low-memory stagger: the core's boot burst (config, certs,
		// engine init) and the connector's image+heap landing in the
		// same seconds is the startup peak. The direct entries are
		// already listening; letting the core settle (and return its
		// boot pages) before the second runtime loads flattens the
		// overlap. A relay.want change in the window still applies
		// immediately through the watcher; applyMu keeps the two
		// paths from double-starting.
		go func() {
			if lowMemMode {
				select {
				case <-stopCh:
					return
				case <-time.After(12 * time.Second):
				}
			}
			// Re-check the want at fire time, not boot
			// time: an off written during the stagger
			// window (relay.want off, console switch,
			// credential clear) was already applied by
			// the watcher, and this stale initial on
			// must not resurrect the connector behind
			// it. Any apply that already landed wins;
			// the boot decision must also still hold.
			// rt1 may have landed while this goroutine was
			// staggered/unscheduled, before the manager's
			// shutdown ran (hunt9 team19 P2-2): a closed
			// stopCh or set latch vetoes the initial on.
			select {
			case <-stopCh:
				return
			default:
			}
			m.applyMu.Lock()
			already := m.intentSeq > 0 || m.stopped
			m.applyMu.Unlock()
			if already || s.reachStopped() || !s.connectorInitialStart() {
				return
			}
			// Only an off written after boot counts;
			// a stale off file from a previous run
			// does not veto the boot decision. The key
			// (not gen alone, P2-13) is what changes.
			if action, key := relayWantKey(s.relayWantPath()); action == "off" && key != bootWantKey {
				return
			}
			m.apply("on")
		}()
	} else {
		m.setLinkFail("off")
	}
	// relay.want hot switch: the admin panel writes action+generation;
	// only changes after boot are acted on, a stale file does not flip
	// the initial state (same rule as the classic launcher watcher).
	path := s.relayWantPath()
	_, m.lastWantKey = relayWantKey(path)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			// rt1: stop the thin connector with the
			// engine and latch the manager, so no
			// staggered/queued on resurrects it and a
			// later rt0 starts from a clean cf_state.
			m.shutdown()
			return
		case <-ticker.C:
			// Double-ready select may pick the tick after
			// rt1 closed stopCh (hunt9 team19 P2-2):
			// shutdown wins over a queued relay.want.
			select {
			case <-stopCh:
				m.shutdown()
				return
			default:
			}
			action, key := relayWantKey(path)
			if action == "" || key == m.lastWantKey {
				continue
			}
			m.lastWantKey = key
			// Begin in file order (intentSeq assigned
			// here), long work async: a download must
			// not block reading the off that pre-empts
			// it, nor rt1 shutdown.
			if work := m.beginApply(action); work != nil {
				go work()
			}
		}
	}
}
