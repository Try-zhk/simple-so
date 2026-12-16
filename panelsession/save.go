package panelsession

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Save pipeline contract (plan §2.1): the response waits only for
// persistence, never for apply.
//
//	POST save -> auth+CSRF -> validate -> persist (atomic, ms)
//	          -> 303 back to the same base (or 200 interstitial
//	             for disruptive changes) -> async apply worker
//
// The old pipeline ran connector signalling + engine rebuild +
// subscription refresh before responding, then patched the
// fallout with write-deadline extension, tunnel-origin deferral
// and interstitial pages. Here apply is async for every origin,
// so a slow rebuild can no longer turn a saved change into a
// tunnel-side 502, and the deferral state machine disappears.
//
// Failure semantics stay honest: persist failure = 500, nothing
// saved, no apply queued. Apply failure = saved but not yet
// effective; it surfaces in Status (for the status card) and is
// retried by the worker, never as the save's HTTP status.

// Change is one validated save: the settings delta plus whether
// applying it may cut the very connection carrying the response
// (closing the tunnel / changing the fixed hostname while the
// panel is reached through it).
type Change struct {
	Delta      map[string]string
	Disruptive bool
}

// ApplyState is what the status card renders: four states only.
type ApplyState int

const (
	ApplyIdle ApplyState = iota
	ApplyRunning
	ApplyDone
	ApplyFailed
)

type ApplyStatus struct {
	State ApplyState
	Err   string // operator-facing, already scrubbed by the applier
	Since time.Time
}

// Pipeline serializes saves and coalesces applies: rapid saves /
// node toggles collapse to the latest intent, executed once.
type Pipeline struct {
	Persist func(delta map[string]string) error // atomic settings write
	Apply   func(delta map[string]string) error // relay signal + rebuild + refresh

	mu      sync.Mutex
	pending map[string]string // merged latest intent awaiting apply
	running bool
	status  ApplyStatus
	wake    chan struct{}
	done    chan struct{}
	once    sync.Once
}

func NewPipeline(persist, apply func(map[string]string) error) *Pipeline {
	p := &Pipeline{
		Persist: persist, Apply: apply,
		wake: make(chan struct{}, 1), done: make(chan struct{}),
	}
	go p.worker()
	return p
}

func (p *Pipeline) Close() { p.once.Do(func() { close(p.done) }) }

// Save persists synchronously, queues apply, and returns the
// HTTP outcome. It never blocks on Apply.
func (p *Pipeline) Save(base string, ch Change) (status int, location string, err error) {
	if err := ValidBase(base); err != nil {
		return http.StatusInternalServerError, "", err
	}
	// Entry stability: the door path is never a saveable field,
	// so a save cannot move the door and 303 into a 404.
	if _, ok := ch.Delta["ADMIN_PATH"]; ok {
		return http.StatusBadRequest, "", errors.New("panelsession: door path is not saveable")
	}
	if err := p.Persist(ch.Delta); err != nil {
		return http.StatusInternalServerError, "", err
	}
	p.enqueue(ch.Delta)
	if ch.Disruptive {
		// Do not redirect: the host that served this page may
		// stop existing. Caller renders the existing
		// interstitial page (pixels unchanged) with 200.
		return http.StatusOK, "", nil
	}
	return http.StatusSeeOther, base + "?saved=1", nil
}

func (p *Pipeline) enqueue(delta map[string]string) {
	p.mu.Lock()
	if p.pending == nil {
		p.pending = make(map[string]string, len(delta))
	}
	for k, v := range delta {
		p.pending[k] = v // latest intent wins per key
	}
	if p.status.State != ApplyRunning {
		p.status = ApplyStatus{State: ApplyRunning, Since: time.Now()}
	}
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *Pipeline) worker() {
	for {
		select {
		case <-p.done:
			return
		case <-p.wake:
		}
		for {
			p.mu.Lock()
			batch := p.pending
			p.pending = nil
			if batch == nil {
				p.mu.Unlock()
				break
			}
			p.running = true
			p.mu.Unlock()

			err := p.Apply(batch)

			p.mu.Lock()
			p.running = false
			if p.pending != nil {
				// Newer intent arrived mid-apply: loop and
				// apply it; status stays Running.
				p.mu.Unlock()
				continue
			}
			if err != nil {
				p.status = ApplyStatus{State: ApplyFailed, Err: err.Error(), Since: time.Now()}
			} else {
				p.status = ApplyStatus{State: ApplyDone, Since: time.Now()}
			}
			p.mu.Unlock()
		}
	}
}

func (p *Pipeline) Status() ApplyStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.status
}

// ValidBase pins the redirect target to the door the operator is
// already on: absolute path, no host, no query/fragment smuggling.
func ValidBase(base string) error {
	if base == "" || !strings.HasPrefix(base, "/") || strings.HasPrefix(base, "//") ||
		strings.ContainsAny(base, "?#\\ \t\r\n") {
		return errors.New("panelsession: invalid base")
	}
	if u, err := url.Parse(base); err != nil || u.Host != "" || u.Scheme != "" {
		return errors.New("panelsession: invalid base")
	}
	return nil
}

// MaxFormBytes keeps the existing 32KiB whole-reject limit.
const MaxFormBytes = 32 << 10

// SaveHandler is the reference HTTP wiring: secret-door
// unauthenticated = plain 404 (no no-store, same shape as a
// missing game page — the caller supplies that body so it stays
// byte-identical to the game 404); authenticated responses are
// no-store. Rendering callbacks keep all page HTML in the
// existing console code.
type SaveHandler struct {
	Sessions     *Sessions
	Pipeline     *Pipeline
	Scope        string // door this handler serves
	Base         string
	Validate     func(form url.Values) (Change, error)
	NotFound     http.HandlerFunc // game-404-identical body
	Interstitial http.HandlerFunc // disruptive-save 200 page
	ErrorPage    func(w http.ResponseWriter, status int, msg string)
}

func (h SaveHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cookie := ""
	if c, err := r.Cookie(cookieName); err == nil {
		cookie = c.Value
	}
	sess, ok := h.Sessions.Verify(cookie, h.Scope)
	if !ok {
		if h.Scope == ScopeSecret {
			h.NotFound(w, r) // zero leakage: no auth hint, no no-store
			return
		}
		h.ErrorPage(w, http.StatusUnauthorized, "login required")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if sess.Renewed != "" {
		w.Header().Add("Set-Cookie", SetCookie(sess.Renewed))
	}
	if r.Method != http.MethodPost {
		h.ErrorPage(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxFormBytes)
	if err := r.ParseForm(); err != nil {
		h.ErrorPage(w, http.StatusRequestEntityTooLarge, "form too large")
		return
	}
	if !h.Sessions.CSRFOK(sess, r.PostForm.Get("csrf")) {
		h.ErrorPage(w, http.StatusForbidden, "form expired")
		return
	}
	ch, err := h.Validate(r.PostForm)
	if err != nil {
		h.ErrorPage(w, http.StatusBadRequest, err.Error())
		return
	}
	status, location, err := h.Pipeline.Save(h.Base, ch)
	if err != nil {
		h.ErrorPage(w, status, "save failed")
		return
	}
	if status == http.StatusOK { // disruptive: stay, don't chase a dying host
		h.Interstitial(w, r)
		return
	}
	w.Header().Set("Location", location)
	w.WriteHeader(status)
}
