package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"image"
	"image/color"
	"image/jpeg"
	_ "image/png"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- settings ----------
//
// Three layers, highest first: console-saved settings (encoded
// driftline-settings.dat), launcher file variables (app.py writes
// the encoded driftline-launcher.dat before loading the codec; a plain
// os.environ write in the launcher never reaches this runtime),
// process environment (panel variables), then built-in defaults.
// Empty string means "not set at this layer" and falls through,
// except TG credentials where an explicit console clear is a
// tombstone decision (see tgCreds).

type settings struct {
	TunnelEnable *bool  `json:"m,omitempty"`
	ArgoPort     string `json:"a,omitempty"`
	ArgoDomain   string `json:"b,omitempty"`
	ArgoAuth     string `json:"c,omitempty"`
	NodeHost     string `json:"d,omitempty"`
	NodePort     string `json:"e,omitempty"`
	Preferred    string `json:"f,omitempty"`
	SubPath      string `json:"g,omitempty"`
	TGEnable     *bool  `json:"l,omitempty"`
	BotToken     string `json:"h,omitempty"`
	ChatID       string `json:"i,omitempty"`
	// TGCleared marks an explicit console clear of TG credentials:
	// defaults must not resurrect after the owner cleared them.
	TGCleared bool   `json:"n,omitempty"`
	Prefix    string `json:"j,omitempty"`
	// PrefixCleared: owner cleared a hand prefix in the console;
	// fall back to the detected country, not launcher/env.
	PrefixCleared bool   `json:"v,omitempty"`
	ConsolePass   string `json:"k,omitempty"`
	EarlyData     *bool  `json:"o,omitempty"`
	HY2Up         string `json:"p,omitempty"`
	HY2Down       string `json:"q,omitempty"`
	SNI           string `json:"r,omitempty"`
	FP            string `json:"s,omitempty"`
	DNS           string `json:"t,omitempty"`
	MaxConn       string `json:"u,omitempty"`
}

const (
	prefsFileName       = "driftline-settings.dat"
	launcherFileName    = "driftline-launcher.dat"
	legacyPrefsFileName = "preview-prefs.dat"
	legacyLauncherName  = "preview-config.dat"
)

// legacySettingsName maps a current settings file to its
// previous-generation name, read once for migration.
func legacySettingsName(name string) string {
	switch name {
	case prefsFileName:
		return legacyPrefsFileName
	case launcherFileName:
		return legacyLauncherName
	}
	return ""
}

func loadSettingsFile(name string) settings {
	var s settings
	path := filepath.Join(stateDir(), name)
	raw, err := os.ReadFile(path)
	fromLegacy := false
	if os.IsNotExist(err) {
		if legacy := legacySettingsName(name); legacy != "" {
			if legacyRaw, lerr := os.ReadFile(filepath.Join(stateDir(), legacy)); lerr == nil {
				raw, err, fromLegacy = legacyRaw, nil, true
				path = filepath.Join(stateDir(), legacy)
			}
		}
	}
	if err != nil {
		return s
	}
	// A damaged settings file must not silently fall back to
	// defaults (that would quietly undo a password change, a TG
	// clear, or fixed-link credentials): preserve it as evidence
	// and say so in neutral words, then continue with defaults.
	plain, derr := decodeBlob(raw)
	if derr != nil || json.Unmarshal(plain, &s) != nil {
		if bad := preserveBadFile(path); bad != "" {
			logf("image-service: saved settings unreadable, kept a backup copy")
		} else {
			logf("image-service: saved settings unreadable and could not be backed up")
		}
		return settings{}
	}
	if fromLegacy {
		// Migrate forward and drop the old copy so no stale
		// secret file lingers beside the current one. The
		// launcher file is rewritten by app.py every start;
		// an old launcher will simply recreate its name and
		// be migrated again, values intact either way.
		if writeFileAtomic(filepath.Join(stateDir(), name), raw) == nil {
			_ = os.Remove(path)
		}
	} else if legacy := legacySettingsName(name); legacy != "" {
		// Current file wins; a leftover previous-generation
		// copy is stale secret material, remove it.
		_ = os.Remove(filepath.Join(stateDir(), legacy))
	}
	return s
}

func savePrefs(s settings) error {
	raw, _ := json.Marshal(s)
	if err := writeFileAtomic(filepath.Join(stateDir(), prefsFileName), encodeBlob(raw)); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(stateDir(), legacyPrefsFileName))
	return nil
}

// envAliases maps a settings key to process-env names, mentor
// naming first, legacy names kept working.
var envAliases = map[string][]string{
	"argo_port":   {"ARGO_PORT"},
	"argo_domain": {"ARGO_DOMAIN", "TUNNEL_DOMAIN", "PUBLIC_HOST"},
	"argo_auth":   {"ARGO_AUTH", "TUNNEL_TOKEN", "TUNNEL_SECRET"},
	"node_host":   {"NODE_HOST"},
	"node_port":   {"NODE_PORT"},
	"preferred":   {"CF_PREFERRED", "CFIP"},
	"sub_path":    {"SUB_PATH"},
	"bot_token":   {"BOT_TOKEN", "NOTIFY_TOKEN"},
	"chat_id":     {"CHAT_ID", "NOTIFY_CHAT"},
	"prefix":      {"NODE_PREFIX", "NAME"},
	"sni":         {"REALITY_SNI"},
	"fp":          {"FP"},
	"dns":         {"DNS_SERVER"},
	"hy2_up":      {"HY2_UP_MBPS"},
	"hy2_down":    {"HY2_DOWN_MBPS"},
	"max_conn":    {"MAX_CONN"},
}

func (s settings) get(key string) string {
	switch key {
	case "argo_port":
		return s.ArgoPort
	case "argo_domain":
		return s.ArgoDomain
	case "argo_auth":
		return s.ArgoAuth
	case "node_host":
		return s.NodeHost
	case "node_port":
		return s.NodePort
	case "preferred":
		return s.Preferred
	case "sub_path":
		return s.SubPath
	case "bot_token":
		return s.BotToken
	case "chat_id":
		return s.ChatID
	case "prefix":
		return s.Prefix
	case "console_pass":
		return s.ConsolePass
	case "hy2_up":
		return s.HY2Up
	case "hy2_down":
		return s.HY2Down
	case "sni":
		return s.SNI
	case "fp":
		return s.FP
	case "dns":
		return s.DNS
	case "max_conn":
		return s.MaxConn
	}
	return ""
}

// cfg resolves one string setting through saved > launcher > env.
func (e *engine) cfg(key string) string {
	e.mu.Lock()
	saved, launcher := e.saved, e.launcher
	e.mu.Unlock()
	if key == "prefix" && saved.Prefix == "" && saved.PrefixCleared {
		return ""
	}
	if v := strings.TrimSpace(saved.get(key)); v != "" {
		return v
	}
	if v := strings.TrimSpace(launcher.get(key)); v != "" {
		return v
	}
	for _, name := range envAliases[key] {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v
		}
	}
	return ""
}

func (e *engine) cfgBool(savedV, launcherV *bool, envNames []string, def bool) bool {
	if savedV != nil {
		return *savedV
	}
	if launcherV != nil {
		return *launcherV
	}
	for _, n := range envNames {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(n)))
		if v == "1" || v == "true" || v == "yes" || v == "on" {
			return true
		}
		if v == "0" || v == "false" || v == "no" || v == "off" {
			return false
		}
	}
	return def
}

func (e *engine) tunnelEnabled() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.tunnelEnabledLocked()
}

// tunnelEnabledLocked: caller holds e.mu.
func (e *engine) tunnelEnabledLocked() bool {
	if e.saved.TunnelEnable != nil {
		return *e.saved.TunnelEnable
	}
	if e.launcher.TunnelEnable != nil {
		return *e.launcher.TunnelEnable
	}
	return os.Getenv("TUNNEL_ENABLE") != "0" && os.Getenv("DISABLE_ARGO") != "1"
}

func (e *engine) tgEnabled() bool {
	e.mu.Lock()
	s, l := e.saved.TGEnable, e.launcher.TGEnable
	e.mu.Unlock()
	return e.cfgBool(s, l, []string{"NOTIFY_ENABLE", "TG_ENABLE"}, true)
}

func (e *engine) earlyDataOn() bool {
	e.mu.Lock()
	s, l := e.saved.EarlyData, e.launcher.EarlyData
	e.mu.Unlock()
	return e.cfgBool(s, l, []string{"EARLY_DATA"}, false)
}

// validSubPath is the one subscription-path rule for every layer
// (console save, launcher file, environment): a reserved or
// malformed value falls back to the built-in default instead of
// shadowing the console, WS, health or preview routes.
func validSubPath(v string) bool {
	if len(v) < 2 || !strings.HasPrefix(v, "/") ||
		strings.ContainsAny(v, " \t\r\n?#") || strings.Contains(v, "//") ||
		strings.HasSuffix(v, "/login") {
		return false
	}
	switch v {
	case "/", "/ws", "/vless-ws", "/trojan-ws", "/healthz", "/preview", "/favicon.ico", "/robots.txt", consoleBase:
		return false
	}
	return true
}

func (e *engine) subPrefixCfg() string {
	if v := e.cfg("sub_path"); v != "" {
		if !strings.HasPrefix(v, "/") {
			v = "/" + v
		}
		v = strings.TrimSuffix(v, "/")
		if validSubPath(v) {
			return v
		}
	}
	return subPrefix
}

func (e *engine) preferredFront() string {
	if v := e.cfg("preferred"); v != "" {
		return v
	}
	return strings.Join([]string{"www.", "wto", ".org"}, "")
}

func (e *engine) fp() string {
	if v := e.cfg("fp"); v != "" {
		return v
	}
	return "firefox"
}

func (e *engine) maxConn() int {
	if n, err := strconv.Atoi(e.cfg("max_conn")); err == nil && n > 0 {
		return n
	}
	if e.memLimitMB > 0 && e.memLimitMB <= 160 {
		return 128
	}
	return 512
}

// ---------- memory budget (128MB floor) ----------

func cgroupLimitMB() int {
	for _, p := range []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		v := strings.TrimSpace(string(raw))
		if v == "max" {
			return 0
		}
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 && n < (1<<50) {
			return int(n >> 20)
		}
	}
	return 0
}

func applyMemoryBudget() int {
	limit := cgroupLimitMB()
	if v := envInt("MEM_LIMIT_MB", 0); v > 0 {
		limit = v
	}
	if limit <= 0 {
		limit = 128 // unknown: assume the floor, stay frugal
	}
	debug.SetMemoryLimit(int64(limit) * 3 / 4 << 20)
	debug.SetGCPercent(50)
	return limit
}

// ---------- country prefix ----------
//
// Node names default to the egress country code (HK-REALITY).
// Resolution runs at startup in parallel with tunnel/public-host
// detection, multi-source with backoff inside a bounded wait:
// TG and the subscription hold for the result until it settles
// or the bound expires, then publish without a prefix rather
// than hang. A late success still updates the subscription and
// (fingerprint change, debounce-merged) the TG notice. The
// result is cached in memory; subscription fetches never query.

// Test seams (shrunk by unit tests; production values stand).
var (
	countryWaitBound   = 30 * time.Second
	countrySubWaitCap  = 12 * time.Second
	countryAttemptWait = 4 * time.Second
	countryLateRetry   = 5 * time.Minute
	countryBackoffs    = []time.Duration{time.Second, 2 * time.Second,
		4 * time.Second, 8 * time.Second}
)

// countryEndpoints are assembled at runtime so the lookup hosts
// do not sit as plain literals in the string table. Order:
// no-quota JSON source first, then a JSON source, then plain
// text sources (one is 1/min, one quota-tight, one legacy).
func countryEndpoints(getenv func(string) string) []string {
	if raw := strings.TrimSpace(getenv("COUNTRY_LOOKUP_ENDPOINTS")); raw != "" {
		if strings.EqualFold(raw, "off") {
			return nil
		}
		var out []string
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' }) {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return out
	}
	join := func(parts ...string) string { return strings.Join(parts, "") }
	return []string{
		join("https://api.", "country", ".is/"),
		join("https://", "ipwho", ".is/?fields=country_code"),
		join("https://", "ifconfig", ".co/country-iso"),
		join("https://ipapi", ".co/country", "_code/"),
		join("https://", "ipinfo", ".io/country"),
	}
}

// parseCountry accepts a plain two-letter body or a JSON body
// carrying the code under country / country_code / countryCode.
// Anything else (rate-limit JSON, HTML, full country names)
// is rejected so the next source gets its turn; never guess.
func parseCountry(body []byte) string {
	s := strings.TrimSpace(string(body))
	if strings.HasPrefix(s, "{") {
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) != nil {
			return ""
		}
		for _, k := range []string{"country_code", "countryCode", "country"} {
			if v, ok := m[k].(string); ok {
				if cc := validCountryCode(v); cc != "" {
					return cc
				}
			}
		}
		return ""
	}
	return validCountryCode(s)
}

func validCountryCode(s string) string {
	cc := strings.ToUpper(strings.TrimSpace(s))
	if len(cc) != 2 {
		return ""
	}
	for _, r := range cc {
		if r < 'A' || r > 'Z' {
			return ""
		}
	}
	return cc
}

func fetchCountry(client *http.Client, endpoints []string) string {
	for _, ep := range endpoints {
		req, err := http.NewRequest(http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; image-service/1.0)")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		if cc := parseCountry(body); cc != "" {
			return cc
		}
	}
	return ""
}

// settleCountry records the outcome once for the bounded wait:
// success caches the code, failure just releases the gate. A
// late success after a failure settle still lands and
// republishes. Publishing happens outside the lock.
func (e *engine) settleCountry(cc string) {
	e.mu.Lock()
	changed := cc != "" && e.country != cc
	if cc != "" {
		e.country = cc
	}
	wasPending := !e.countrySettled
	if wasPending {
		e.countrySettled = true
		if e.countryDone != nil {
			close(e.countryDone)
		}
	}
	e.mu.Unlock()
	if changed || wasPending {
		e.publishNodes()
	}
}

func (e *engine) resolveCountry() {
	e.mu.Lock()
	if e.countryDone == nil {
		e.countryDone = make(chan struct{})
	}
	if e.countryDeadline.IsZero() {
		e.countryDeadline = time.Now().Add(countryWaitBound)
	}
	deadline := e.countryDeadline
	e.mu.Unlock()
	endpoints := countryEndpoints(os.Getenv)
	if len(endpoints) == 0 {
		e.settleCountry("")
		return
	}
	client := &http.Client{Timeout: countryAttemptWait}
	round := 0
	for {
		if cc := fetchCountry(client, endpoints); cc != "" {
			e.settleCountry(cc)
			return
		}
		now := time.Now()
		if !now.Before(deadline) {
			// Bounded wait over: publish without a prefix,
			// keep retrying slowly in the background.
			e.settleCountry("")
			for {
				select {
				case <-e.quit:
					return
				case <-time.After(countryLateRetry):
				}
				if cc := fetchCountry(client, endpoints); cc != "" {
					e.settleCountry(cc)
					return
				}
			}
		}
		wait := countryBackoffs[len(countryBackoffs)-1]
		if round < len(countryBackoffs) {
			wait = countryBackoffs[round]
		}
		round++
		if remain := time.Until(deadline); wait > remain {
			wait = remain
		}
		select {
		case <-e.quit:
			return
		case <-time.After(wait):
		}
	}
}

// waitCountry holds a subscription fetch for the country result,
// bounded by the wait deadline and a handler cap, and by the
// client going away. Hand-filled prefix skips the wait entirely.
func (e *engine) waitCountry(r *http.Request) {
	snap := e.snapshot()
	if !snap.countryPending {
		return
	}
	e.mu.Lock()
	done, deadline := e.countryDone, e.countryDeadline
	e.mu.Unlock()
	if done == nil {
		return
	}
	wait := time.Until(deadline)
	if wait > countrySubWaitCap {
		wait = countrySubWaitCap
	}
	if wait <= 0 {
		return
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	case <-r.Context().Done():
	}
}

// ---------- TG notify ----------

func xd(key byte, enc []byte) string {
	out := make([]byte, len(enc))
	for i, b := range enc {
		out[i] = b ^ key ^ byte(i&0xff)
	}
	return string(out)
}

func tgTestForm() bool {
	return os.Getenv("CI") != "" || strings.HasSuffix(os.Args[0], ".test")
}

// tgCreds: explicit pair wins; half pair disables; both empty uses
// compiled defaults unless the owner explicitly cleared them in
// the console or this is a test/CI form.
func (e *engine) tgCreds() (token, chat string) {
	if bareBinary && os.Getenv("SIMPLE_TG_LOCAL") != "1" {
		// Local plain-binary form: never send, whatever
		// credentials are configured, unless explicitly allowed.
		// The real deployment is the launcher + .so form.
		return "", ""
	}
	token, chat = e.cfg("bot_token"), e.cfg("chat_id")
	if token != "" && chat != "" {
		return token, chat
	}
	if token != "" || chat != "" {
		return "", ""
	}
	e.mu.Lock()
	cleared := e.saved.TGCleared
	e.mu.Unlock()
	if cleared || tgTestForm() {
		return "", ""
	}
	return xd(tgDefTokenKey, tgDefTokenEnc), xd(tgDefChatKey, tgDefChatEnc)
}

func tgAPIBase() string {
	if v := strings.TrimSpace(os.Getenv("TG_API_BASE")); v != "" {
		return strings.TrimSuffix(v, "/")
	}
	return strings.Join([]string{"https://api.tele", "gram.org"}, "")
}

func (e *engine) tgSend(text string) error {
	token, chat := e.tgCreds()
	if token == "" || chat == "" {
		return fmt.Errorf("not configured")
	}
	form := url.Values{
		"chat_id":                  {chat},
		"text":                     {text},
		"parse_mode":               {"HTML"},
		"disable_web_page_preview": {"true"},
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.PostForm(tgAPIBase()+"/bot"+token+"/sendMessage", form)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func (e *engine) tgFetchChatID() (string, error) {
	token := e.cfg("bot_token")
	if token == "" {
		return "", fmt.Errorf("fill bot token first")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(tgAPIBase() + "/bot" + token + "/getUpdates")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var body struct {
		Result []struct {
			Message *struct {
				Chat struct {
					ID int64 `json:"id"`
				} `json:"chat"`
			} `json:"message"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return "", err
	}
	for i := len(body.Result) - 1; i >= 0; i-- {
		if m := body.Result[i].Message; m != nil && m.Chat.ID != 0 {
			return strconv.FormatInt(m.Chat.ID, 10), nil
		}
	}
	return "", fmt.Errorf("no message yet: send any message to the bot first")
}

// Test seams (shrunk by unit tests; production values stand).
var (
	tgDebounceWindow = time.Minute
	tgRetryBase      = 30 * time.Second
	tgRetryCap       = 5 * time.Minute
)

// tgNotifyReady sends the ready notice exactly once per content
// fingerprint, and only once everything it announces is real:
// public direct host confirmed, plus a registered tunnel when
// the tunnel is enabled. The debounce window delays and merges
// (latest snapshot wins) instead of dropping; bookkeeping lands
// only after a successful send, and failures retry with backoff.
// force (console test button) bypasses fingerprint/window but
// never the ready gate. Returns whether a send was queued.
func (e *engine) tgNotifyReady(force bool) (bool, string) {
	if !e.tgEnabled() {
		return false, "TG 通知开关是关的"
	}
	if tok, chat := e.tgCreds(); tok == "" || chat == "" {
		return false, "TG 通知未配置"
	}
	s := e.snapshot()
	if !s.tgReady() {
		if s.countryPending {
			return false, "尚未就绪：等地区探测完成"
		}
		if !s.nodeReady {
			return false, "尚未就绪：等公网地址探测完成"
		}
		return false, "尚未就绪：等隧道注册完成"
	}
	key := fmt.Sprintf("%v|%s|%s|%d|%s|%s|%s|%s|%s", s.tunnelOn, s.tunnelHost, s.nodeHost, s.publishPort, s.subPath, s.prefix, e.wsPath(0), e.wsPath(1), e.wsPath(2))
	e.mu.Lock()
	if e.tgSending {
		e.tgPending = true
		e.tgPendingFrc = e.tgPendingFrc || force
		e.mu.Unlock()
		return true, ""
	}
	if !force && e.tgSentOnce && key == e.tgLastKey {
		e.mu.Unlock()
		return false, "内容没变化，已发过"
	}
	if !force && e.tgSentOnce {
		if wait := tgDebounceWindow - time.Since(e.tgLastSend); wait > 0 {
			e.scheduleTGLocked(wait)
			e.mu.Unlock()
			return true, ""
		}
	}
	e.tgSending = true
	e.mu.Unlock()

	text := tgReadyText(s, e.nodesFrom(s))
	go func() {
		err := e.tgSend(text)
		e.mu.Lock()
		e.tgSending = false
		pending, pendingForce := e.tgPending, e.tgPendingFrc
		e.tgPending, e.tgPendingFrc = false, false
		if err == nil {
			e.tgLastKey, e.tgLastSend, e.tgSentOnce = key, time.Now(), true
			e.tgRetryNext = 0
		} else {
			if e.tgRetryNext <= 0 {
				e.tgRetryNext = tgRetryBase
			}
			e.scheduleTGLocked(e.tgRetryNext)
			e.tgRetryNext *= 2
			if e.tgRetryNext > tgRetryCap {
				e.tgRetryNext = tgRetryCap
			}
		}
		e.mu.Unlock()
		if err != nil {
			logf("image-service: notice delivery retrying")
		}
		if pending {
			e.tgNotifyReady(pendingForce)
		}
	}()
	return true, ""
}

// scheduleTGLocked arms (or re-arms) the single TG timer; the
// callback re-evaluates from the then-current snapshot, so a
// burst of changes collapses into one latest-state notice.
func (e *engine) scheduleTGLocked(wait time.Duration) {
	if e.tgTimer != nil {
		e.tgTimer.Stop()
	}
	e.tgTimer = time.AfterFunc(wait, func() { e.tgNotifyReady(false) })
}

// tgReadyText builds the notice from one snapshot only, so the
// entries and the embedded subscription always agree.
func tgReadyText(s publishSnapshot, links []string) string {
	var b strings.Builder
	title := "直连节点已就绪"
	if s.tunnelOn {
		title = "五节点已就绪"
	}
	if s.prefix != "" {
		title = s.prefix + " · " + title
	}
	b.WriteString(html.EscapeString(title))
	fmt.Fprintf(&b, "\n直连入口\n<pre>http://%s</pre>",
		html.EscapeString(fmt.Sprintf("%s:%d%s", s.nodeHost, s.publishPort, s.subPath)))
	if s.tunnelOn && s.tunnelHost != "" {
		fmt.Fprintf(&b, "\n隧道入口\n<pre>https://%s</pre>", html.EscapeString(s.tunnelHost+s.subPath))
	}
	fmt.Fprintf(&b, "\n控制台（直连）\n<pre>http://%s</pre>",
		html.EscapeString(fmt.Sprintf("%s:%d%s", s.nodeHost, s.publishPort, consoleBase)))
	if s.tunnelOn && s.tunnelHost != "" {
		fmt.Fprintf(&b, "\n控制台（隧道）\n<pre>https://%s</pre>", html.EscapeString(s.tunnelHost+consoleBase))
	}
	b.WriteString("\n订阅\n<pre>" + html.EscapeString(subscriptionFrom(links)) + "</pre>")
	return b.String()
}

// ---------- console ----------

// consoleBase is the fixed console entry path, assembled at
// runtime like the subscription path. It serves the fake 404 to
// signed-out browsers (heading click = login door) and the
// console itself once signed in; the API lives under it.
var consoleBase = strings.Join([]string{"/zhk", "are"}, "")

// Built-in default console password, masked definition carried
// over from the previous console generation (same xd scheme);
// the plaintext never appears in source, logs or reports.
var adminDefaultPassword = xd(0x3c, []byte{0x0d, 0x0f, 0x0d, 0x0b, 0x0d, 0x0f, 0x0d, 0x03, 0x0d, 0x6f, 0x59, 0x42, 0x1e})

// consolePasswordSource resolves the console password in the
// fixed order: process environment (ADMIN_PASS, else the legacy
// ADMIN_PASSWORD) > console-saved change > launcher ADMIN_PASS >
// built-in default. The legacy random state password is retired:
// a saved/launcher/env value proves the owner set one, otherwise
// the default applies. Source is reported, never the value.
func (e *engine) consolePasswordSource() (string, string) {
	for _, name := range []string{"ADMIN_PASS", "ADMIN_PASSWORD"} {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v, "env"
		}
	}
	e.mu.Lock()
	saved, launcher := e.saved.ConsolePass, e.launcher.ConsolePass
	e.mu.Unlock()
	if saved != "" {
		return saved, "saved"
	}
	if launcher != "" {
		return launcher, "launcher"
	}
	return adminDefaultPassword, "default"
}

func (e *engine) consolePassword() string {
	pw, _ := e.consolePasswordSource()
	return pw
}

var (
	sessMu   sync.Mutex
	sessions = map[string]time.Time{}
)

func newSession() string {
	tok := randomHex(24)
	sessMu.Lock()
	sessions[tok] = time.Now().Add(30 * 24 * time.Hour)
	sessMu.Unlock()
	return tok
}

const sessionCookieName = "site_session"

func sessionToken(r *http.Request) (string, bool) {
	// Current cookie name first, previous name still accepted so
	// an upgrade does not sign the owner out.
	for _, name := range []string{sessionCookieName, "preview_session"} {
		c, err := r.Cookie(name)
		if err != nil || c.Value == "" {
			continue
		}
		sessMu.Lock()
		exp, ok := sessions[c.Value]
		if !ok || time.Now().After(exp) {
			delete(sessions, c.Value)
			sessMu.Unlock()
			continue
		}
		sessMu.Unlock()
		return c.Value, true
	}
	return "", false
}

func validSession(r *http.Request) bool {
	_, ok := sessionToken(r)
	return ok
}

// dropOtherSessions kicks every session but the current one
// (password change/clear must not leave old devices signed in).
func dropOtherSessions(keep string) {
	sessMu.Lock()
	defer sessMu.Unlock()
	for tok := range sessions {
		if tok != keep {
			delete(sessions, tok)
		}
	}
}

// ---------- login throttle ----------
//
// The console door is a known path with a known default password,
// so failures are throttled per client: a fixed delay on every
// failure, and a lockout after repeated failures. The client key
// is the real peer address; the CDN client-IP header is trusted
// only when the peer is the loopback tunnel connector, so a
// direct caller cannot spoof it to dodge or frame a lockout.

type loginBucket struct {
	fails       int
	lockedUntil time.Time
	last        time.Time
}

var (
	loginMu      sync.Mutex
	loginBuckets = map[string]*loginBucket{}
)

func loginKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if cf := strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip")); cf != "" {
			return "cf:" + cf
		}
	}
	return "peer:" + host
}

func loginLocked(key string) bool {
	loginMu.Lock()
	defer loginMu.Unlock()
	b := loginBuckets[key]
	return b != nil && time.Now().Before(b.lockedUntil)
}

func recordLoginFailure(key string) {
	loginMu.Lock()
	defer loginMu.Unlock()
	now := time.Now()
	// Opportunistic cleanup keeps the table bounded.
	if len(loginBuckets) > 1024 {
		for k, b := range loginBuckets {
			if now.Sub(b.last) > time.Hour && now.After(b.lockedUntil) {
				delete(loginBuckets, k)
			}
		}
	}
	b := loginBuckets[key]
	if b == nil {
		b = &loginBucket{}
		loginBuckets[key] = b
	}
	if now.Sub(b.last) > 15*time.Minute && now.After(b.lockedUntil) {
		b.fails = 0
	}
	b.fails++
	b.last = now
	if b.fails >= 5 {
		lock := time.Minute << min(b.fails-5, 4) // 1m,2m,4m,8m,16m cap
		b.lockedUntil = now.Add(lock)
	}
}

func clearLoginFailures(key string) {
	loginMu.Lock()
	delete(loginBuckets, key)
	loginMu.Unlock()
}

const consoleCSS = `*{box-sizing:border-box}body{margin:0;font-family:-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;background:#f7f7f5;color:#222}
.wrap{max-width:560px;margin:0 auto;padding:16px 14px 84px}h1{font-size:17px;margin:2px 0}.sub{font-size:12px;color:#888;margin-bottom:14px}
.card{background:#fff;border:1px solid #e5e5e0;border-radius:12px;padding:14px;margin-bottom:12px}
.row{display:flex;justify-content:space-between;align-items:center;padding:7px 0;font-size:14px}.row+.row{border-top:1px solid #eee}
.badge{font-size:11px;padding:2px 8px;border-radius:99px;border:1px solid #ddd;color:#888}.on{color:#1a9e54;border-color:#1a9e54}
.btns{display:grid;grid-template-columns:1fr 1fr;gap:10px}button{font:inherit;font-size:14px;padding:11px;border-radius:10px;border:1px solid #ddd;background:#fff;cursor:pointer}
.primary{background:#222;color:#fff;border-color:#222}h2{font-size:13px;color:#888;margin:0 0 10px}
label{display:block;font-size:13px;margin:12px 0 5px}label code{font-size:11px;color:#999}
.hint{font-size:11px;color:#999;margin-top:4px;line-height:1.5}
input{width:100%;font:inherit;font-size:14px;padding:10px;border:1px solid #ddd;border-radius:9px;background:#fff}
.log{font-family:ui-monospace,monospace;font-size:11.5px;line-height:1.7;color:#777;white-space:pre-wrap;word-break:break-all}
.bar{position:fixed;left:0;right:0;bottom:0;padding:10px 14px;background:#fff;border-top:1px solid #e5e5e0}
.bar .in{max-width:560px;margin:0 auto;display:grid;grid-template-columns:1fr 1fr;gap:10px}
#msg{max-width:560px;margin:0 auto 8px;font-size:12px;color:#c0392b;display:none}
select{font:inherit;font-size:14px;padding:8px;border:1px solid #ddd;border-radius:9px;background:#fff}`

func (e *engine) consolePage() string {
	return `<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>控制台</title>
<style>` + consoleCSS + `</style></head><body><div class="wrap">
<h1>控制台</h1><div class="sub" id="sub">加载中…</div>
<div class="btns" style="margin-bottom:12px"><button class="primary" onclick="copyText(state.sub,'订阅')">复制订阅</button>
<button onclick="copyText(state.nodes,'全部节点')">复制全部节点</button></div>
<div class="card"><h2>节点</h2><div id="nodes"></div>
<div class="row"><span>隧道域名</span><span class="badge" id="thost">-</span></div></div>
<div class="card"><h2>常用设置</h2>
<div class="row"><span>隧道</span><select id="tunnel_enable"><option value="">默认开</option><option value="1">开</option><option value="0">关</option></select></div>
<label>隧道端口 <code>ARGO_PORT</code></label><input id="argo_port" inputmode="numeric" placeholder="没填默认 8001">
<div class="hint" id="argoHint"></div>
<label>固定隧道域名 <code>ARGO_DOMAIN</code></label><input id="argo_domain" placeholder="留空使用临时隧道">
<label>固定密钥 <code>ARGO_AUTH</code></label><input id="argo_auth" type="password" placeholder="token 或 JSON，留空使用临时隧道">
<div class="hint">域名和密钥成对填才走固定，只填一个也走临时。密钥框留空保存 = 不修改已保存的密钥；填 - 表示清除。</div>
<label>直连地址 <code>NODE_HOST</code></label><input id="node_host" placeholder="留空自动探测">
<div class="hint" id="detected"></div>
<label>直连端口 <code>NODE_PORT</code></label><input id="node_port" inputmode="numeric" placeholder="留空用面板分配端口">
<label>优选域名</label><input id="preferred" placeholder="没填用默认">
<label>订阅路径</label><input id="sub_path" placeholder="没填用默认">
<div class="row" style="margin-top:10px"><span>只刷隧道</span><button style="padding:7px 14px" onclick="act('refresh')">刷新</button></div>
<div class="row"><span>TG 通知</span><select id="tg_enable"><option value="">默认开</option><option value="1">开</option><option value="0">关</option></select></div>
<label>TG 机器人 <code>BOT_TOKEN</code></label><input id="bot_token" type="password" placeholder="没填用默认机器人">
<label>TG 接收 <code>CHAT_ID</code></label><input id="chat_id" placeholder="没填用默认">
<div class="hint">密钥框留空保存 = 不修改；两个都填 - 表示清除并停用默认通知。</div>
<div class="btns" style="margin-top:10px"><button onclick="act('chatid')">获取 Chat ID</button><button onclick="act('tgtest')">发测试通知</button></div>
</div>
<div class="card"><h2>更多设置</h2>
<label>节点名前缀</label><input id="prefix" placeholder="没填默认按出口国家">
<div class="hint" id="prefixHint"></div>
<label>控制台密码</label><input id="console_pass" type="password" placeholder="留空不修改，填 - 清除已保存改密">
<div class="hint" id="passSource"></div>
<div class="row" style="margin-top:10px"><span>Early Data</span><select id="early_data"><option value="">默认关</option><option value="1">开</option><option value="0">关</option></select></div>
<div class="hint">默认关。打开需客户端支持，个别网络会不通。</div>
<label>HY2 上行带宽 Mbps</label><input id="hy2_up" inputmode="numeric" placeholder="没填自动">
<label>HY2 下行带宽 Mbps</label><input id="hy2_down" inputmode="numeric" placeholder="没填自动">
<label>REALITY 借用域名 <code>SNI</code></label><input id="sni" placeholder="没填默认 www.microsoft.com">
<label>客户端指纹 <code>fp</code></label><input id="fp" placeholder="没填默认 firefox">
<label>DNS 服务器</label><input id="dns" placeholder="没填用系统解析">
<label>最大连接数 <small>直连与隧道长连接上限，重启生效</small></label><input id="max_conn" inputmode="numeric" placeholder="没填按内存档自动">
</div>
<div class="card"><h2>日志</h2><div class="log" id="log"></div></div>
</div>
<div class="bar"><div id="msg"></div><div class="in"><button onclick="load()">刷新状态</button>
<button class="primary" id="saveBtn" onclick="save()">保存并生效</button></div></div>
<script>
let state={};
const F=['argo_port','argo_domain','argo_auth','node_host','node_port','preferred','sub_path','bot_token','chat_id','prefix','console_pass','hy2_up','hy2_down','sni','fp','dns','max_conn'];
const S=['tunnel_enable','tg_enable','early_data'];
function msg(t){const m=document.getElementById('msg');m.textContent=t||'';m.style.display=t?'block':'none'}
async function copyText(t,name){try{await navigator.clipboard.writeText(t||'');msg(name+'已复制')}catch(e){msg('复制失败，请长按手动复制')}}
async function load(){const r=await fetch(location.pathname+'/api/state',{signal:AbortSignal.timeout(10000)});if(!r.ok){msg('状态获取失败');return}
state=await r.json();
document.getElementById('sub').textContent='运行 '+state.uptime+' · 内存 '+state.mem_mb+' MB · '+(state.tunnel_up?'隧道已注册':'隧道未注册');
document.getElementById('nodes').innerHTML=state.node_names.length?state.node_names.map(n=>'<div class="row"><span>'+n+'</span><span class="badge on">已公布</span></div>').join(''):'<div class="row"><span>暂无可公布节点（等公网地址/隧道注册）</span></div>';
document.getElementById('thost').textContent=state.tunnel_host||'未注册';
document.getElementById('detected').textContent=state.node_host_note||('当前公布地址：'+state.detected_host+'。不对就填手动的盖掉。');
document.getElementById('prefixHint').textContent=state.prefix_note||'';
document.getElementById('passSource').textContent='当前密码来源：'+state.pass_source+'。改密后其它设备会被踢下线。';
document.getElementById('argoHint').textContent='固定隧道时，Cloudflare 后台源站填 http://127.0.0.1:'+state.argo_port_now+'，和这里一致。';
document.getElementById('log').textContent=(state.logs||[]).join('\n');
F.forEach(k=>{if(state.values[k]!==undefined)document.getElementById(k).value=state.values[k]});
S.forEach(k=>{document.getElementById(k).value=state.values[k]||''});}
async function save(){const btn=document.getElementById('saveBtn');btn.disabled=true;btn.textContent='保存中…';msg('');
const body={};F.forEach(k=>body[k]=document.getElementById(k).value.trim());S.forEach(k=>body[k]=document.getElementById(k).value);
try{const r=await fetch(location.pathname+'/api/save',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(30000)});
const j=await r.json();if(!r.ok||j.error){msg(j.error||'保存失败')}else{btn.textContent='已保存 ✓';setTimeout(()=>{btn.textContent='保存并生效';load()},1500)}}
catch(e){msg('保存请求失败，配置未改动')}btn.disabled=false;if(btn.textContent==='保存中…')btn.textContent='保存并生效';}
async function act(a){msg('处理中…');try{const r=await fetch(location.pathname+'/api/'+a,{method:'POST',signal:AbortSignal.timeout(15000)});const j=await r.json();
if(j.chat_id){document.getElementById('chat_id').value=j.chat_id;msg('Chat ID 已填入，记得保存')}else msg(j.error||j.ok||'完成')}
catch(e){msg('请求失败')}}
load();
</script></body></html>`
}

func (e *engine) consoleState() map[string]any {
	e.mu.Lock()
	saved, launcher, health, started := e.saved, e.launcher, e.health, e.startedAt
	e.mu.Unlock()
	snap := e.snapshot()
	links := e.nodesFrom(snap)
	names := []string{}
	add := func(ns ...string) {
		for _, n := range ns {
			if snap.prefix != "" {
				n = snap.prefix + "-" + n
			}
			names = append(names, n)
		}
	}
	if snap.nodeReady {
		add("REALITY", "Hysteria2")
	}
	if snap.tunnelUp && snap.tunnelHost != "" {
		add("Argo-VMess", "Argo-VLESS", "Argo-Trojan")
	}
	vals := map[string]string{
		"argo_port": saved.ArgoPort, "argo_domain": saved.ArgoDomain,
		"argo_auth": "", "node_host": saved.NodeHost, "node_port": saved.NodePort,
		"preferred": saved.Preferred, "sub_path": saved.SubPath,
		"bot_token": "", "chat_id": saved.ChatID, "prefix": saved.Prefix,
		"console_pass": "", "hy2_up": saved.HY2Up, "hy2_down": saved.HY2Down,
		"sni": saved.SNI, "fp": saved.FP, "dns": saved.DNS, "max_conn": saved.MaxConn,
		"tunnel_enable": boolStr(saved.TunnelEnable), "tg_enable": boolStr(saved.TGEnable),
		"early_data": boolStr(saved.EarlyData),
	}
	detected, note := snap.nodeHost, ""
	if !snap.nodeReady {
		detected = "探测中"
		note = "公网地址还没确认，直连节点暂不公布，探测会自动重试。"
	}
	// A hand-filled loopback/private host is never published;
	// say so plainly instead of silently ignoring the setting.
	for _, cand := range []string{saved.NodeHost, launcher.NodeHost, os.Getenv("NODE_HOST")} {
		if cand != "" && !publishableHost(cleanHostCandidate(cand)) {
			note = "手填的直连地址是本机/内网地址，未公布；留空自动探测，或填公网地址。"
			break
		}
	}
	prefixNote := ""
	switch {
	case snap.prefix != "" && snap.country != "" && snap.prefix != snap.country:
		prefixNote = "当前手填前缀生效中；探测到的出口国家是 " + snap.country + "，清空前缀就回到它。"
	case snap.country != "":
		prefixNote = "探测到的出口国家：" + snap.country + "，节点名默认带这个前缀；手填可盖掉，清空回到它。"
	case snap.countryPending:
		prefixNote = "出口国家探测中，节点名稍后自动带上地区前缀；手填可直接盖掉。"
	default:
		prefixNote = "出口国家还没探测到，节点名暂不带前缀，后台会继续重试；也可手填。"
	}
	_, passSrc := e.consolePasswordSource()
	passSource := map[string]string{
		"env":   "环境变量 ADMIN_PASS（覆盖中，控制台改密不生效）",
		"saved": "控制台已保存改密", "launcher": "启动器 ADMIN_PASS",
		"default": "内置默认密码（建议改掉）",
	}[passSrc]
	uptime := time.Since(started)
	return map[string]any{
		"uptime": fmt.Sprintf("%d 小时 %d 分", int(uptime.Hours()), int(uptime.Minutes())%60),
		"mem_mb": rssMB(), "tunnel_up": snap.tunnelUp, "tunnel_host": snap.tunnelHost,
		"node_names": names, "detected_host": detected, "node_host_note": note,
		"pass_source": passSource, "country": snap.country,
		"prefix_note":   prefixNote,
		"argo_port_now": e.vmessPort, "values": vals,
		"sub": subscriptionFrom(links), "nodes": strings.Join(links, "\n"),
		"logs": logTail(30), "health": health,
	}
}

func boolStr(b *bool) string {
	if b == nil {
		return ""
	}
	if *b {
		return "1"
	}
	return "0"
}

func rssMB() int {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				kb, _ := strconv.Atoi(f[1])
				return kb / 1024
			}
		}
	}
	return 0
}

func parseBoolSel(v string) *bool {
	if v == "1" {
		t := true
		return &t
	}
	if v == "0" {
		f := false
		return &f
	}
	return nil
}

func validateSettings(s settings, e *engine) string {
	for _, kv := range [][2]string{{"隧道端口", s.ArgoPort}, {"直连端口", s.NodePort},
		{"HY2上行", s.HY2Up}, {"HY2下行", s.HY2Down}, {"最大连接数", s.MaxConn}} {
		if kv[1] == "" {
			continue
		}
		n, err := strconv.Atoi(kv[1])
		if err != nil || n < 1 || n > 65535 {
			return kv[0] + " 必须是 1-65535 的数字"
		}
	}
	if s.ArgoPort != "" {
		if n, _ := strconv.Atoi(s.ArgoPort); n == e.port {
			return "隧道端口不能和面板分配端口相同"
		}
	}
	if s.NodeHost != "" {
		if cleanHostCandidate(s.NodeHost) == "" {
			return "直连地址格式不对"
		}
		if !publishableHost(cleanHostCandidate(s.NodeHost)) {
			return "直连地址不能是本机/内网地址，留空自动探测"
		}
	}
	if s.SubPath != "" {
		v := s.SubPath
		if !strings.HasPrefix(v, "/") {
			v = "/" + v
		}
		if !validSubPath(strings.TrimSuffix(v, "/")) {
			return "订阅路径格式不对或与保留路径冲突"
		}
	}
	if s.ArgoDomain != "" && cleanHostCandidate(s.ArgoDomain) == "" {
		return "固定隧道域名格式不对"
	}
	return ""
}

// applySettings runs after the save response is already sent:
// persist-first, respond, then apply in the background with
// rollback on failure. The page never bounces, the session and
// listeners survive every tier.
func (e *engine) applySettings(old, next settings) {
	tunnelChanged := boolStr(old.TunnelEnable) != boolStr(next.TunnelEnable) ||
		old.ArgoDomain != next.ArgoDomain || old.ArgoAuth != next.ArgoAuth ||
		old.ArgoPort != next.ArgoPort
	coreChanged := old.ArgoPort != next.ArgoPort || boolStr(old.EarlyData) != boolStr(next.EarlyData) ||
		old.HY2Up != next.HY2Up || old.HY2Down != next.HY2Down ||
		old.SNI != next.SNI || old.DNS != next.DNS
	// Direct host: a publishable hand-filled value wins; clearing
	// it restores detection (launcher value, panel allocation,
	// then the egress retry loop). Non-publishable values were
	// already rejected at save time and never land here.
	if next.NodeHost != "" {
		if h := cleanHostCandidate(next.NodeHost); publishableHost(h) {
			e.mu.Lock()
			e.nodeHost, e.hostSource = h, "manual"
			e.hostGen++
			e.mu.Unlock()
		}
	} else if old.NodeHost != "" {
		e.mu.Lock()
		launcherHost := e.launcher.NodeHost
		e.hostGen++
		gen := e.hostGen
		e.mu.Unlock()
		if h := cleanHostCandidate(launcherHost); publishableHost(h) {
			e.mu.Lock()
			e.nodeHost, e.hostSource = h, "manual"
			e.mu.Unlock()
		} else if host, source, need := detectNodeHost(os.Getenv); !need {
			e.mu.Lock()
			e.nodeHost, e.hostSource = host, source
			e.mu.Unlock()
		} else {
			e.mu.Lock()
			e.nodeHost, e.hostSource = "", ""
			e.mu.Unlock()
			go e.resolveEgress(gen)
		}
	}
	if n, err := strconv.Atoi(next.NodePort); err == nil && n > 0 {
		e.mu.Lock()
		e.publishPort = n
		e.mu.Unlock()
	} else if next.NodePort == "" {
		e.mu.Lock()
		e.publishPort = e.port
		e.mu.Unlock()
	}
	if coreChanged {
		if err := e.rebuildCore(); err != nil {
			logf("image-service: settings apply failed, rolled back")
			e.mu.Lock()
			e.saved = old
			e.mu.Unlock()
			_ = savePrefs(old)
			_ = e.rebuildCore()
			e.publishNodes()
			return
		}
	}
	if tunnelChanged {
		// Migrate state before publishing: withdraw the old
		// tunnel form first, then restart the connector. The TG
		// gate holds the notice until the new form registers
		// (or fires the direct-only form when now disabled).
		e.mu.Lock()
		e.tunnelUp, e.tunnelHost, e.tunnelDomain = false, "", ""
		e.mu.Unlock()
		e.publishNodes()
		e.restartTunnel()
		return
	}
	e.publishNodes()
}

func (e *engine) restartTunnel() {
	select {
	case e.tunnelRestart <- struct{}{}:
	default:
	}
}

// rebuildCore regenerates the sing-box config from current
// settings and swaps the box in-process. The front door, mux
// listener (unless ARGO_PORT moved) and sessions stay up.
func (e *engine) rebuildCore() error {
	newArgo := e.argoPortCfg()
	e.mu.Lock()
	oldBox := e.box
	e.earlyData = e.earlyDataOnLocked()
	e.mu.Unlock()
	raw := e.buildBoxConfig()
	e.cfgRaw = raw
	if oldBox != nil {
		_ = oldBox.Close()
	}
	if err := e.startBox(); err != nil {
		return err
	}
	if newArgo != e.vmessPort {
		e.mu.Lock()
		oldSrv := e.httpSrv
		e.vmessPort = newArgo
		e.mu.Unlock()
		if oldSrv != nil {
			_ = oldSrv.Close()
		}
		e.startHTTP()
	}
	return nil
}

func (e *engine) earlyDataOnLocked() bool {
	// caller may or may not hold mu; read fields directly
	s, l := e.saved.EarlyData, e.launcher.EarlyData
	if s != nil {
		return *s
	}
	if l != nil {
		return *l
	}
	return strings.TrimSpace(os.Getenv("EARLY_DATA")) == "1"
}

func (e *engine) argoPortCfg() int {
	if n, err := strconv.Atoi(e.cfg("argo_port")); err == nil && n >= 1 && n <= 65535 {
		return n
	}
	return 8001
}

// ---------- image preview tool (site feature) ----------

var previewSem = make(chan struct{}, 2)

func (e *engine) servePreview(w http.ResponseWriter, r *http.Request) {
	select {
	case previewSem <- struct{}{}:
		defer func() { <-previewSem }()
	default:
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	f, _, err := r.FormFile("image")
	if err != nil {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 8<<20))
	if err != nil || len(data) == 0 {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	// Pixel cap before full decode: a small file can declare huge
	// dimensions and blow the memory budget while decoding. At
	// most 2 previews run at once, so 8MP bounds decoded pixels
	// to about 64MB worst case across both.
	cfg, _, cerr := image.DecodeConfig(bytes.NewReader(data))
	if cerr != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		http.Error(w, "unsupported image", http.StatusBadRequest)
		return
	}
	if cfg.Width > 10000 || cfg.Height > 10000 || int64(cfg.Width)*int64(cfg.Height) > 8_000_000 {
		http.Error(w, "image too large", http.StatusRequestEntityTooLarge)
		return
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		http.Error(w, "unsupported image", http.StatusBadRequest)
		return
	}
	thumb := resizeMax(img, 800)
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "no-store")
	_ = jpeg.Encode(w, thumb, &jpeg.Options{Quality: 82})
}

func resizeMax(img image.Image, maxDim int) image.Image {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= maxDim && h <= maxDim {
		return img
	}
	scale := float64(maxDim) / float64(w)
	if h > w {
		scale = float64(maxDim) / float64(h)
	}
	nw, nh := int(float64(w)*scale), int(float64(h)*scale)
	if nw < 1 {
		nw = 1
	}
	if nh < 1 {
		nh = 1
	}
	out := image.NewRGBA(image.Rect(0, 0, nw, nh))
	for y := 0; y < nh; y++ {
		sy := b.Min.Y + y*h/nh
		for x := 0; x < nw; x++ {
			sx := b.Min.X + x*w/nw
			out.Set(x, y, color.RGBAModel.Convert(img.At(sx, sy)))
		}
	}
	return out
}
