// Package panelsession is group08's construction deliverable: a
// stateless HMAC panel session plus a persist-first, apply-async
// save pipeline. It is deliberately page-agnostic: no HTML/CSS
// lives here, so integrating it cannot move a single pixel of the
// settled console page. Only two wire-visible things change:
// the session cookie value format, and the save response no
// longer waiting for engine/connector apply work.
package panelsession

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Scopes mirror the existing two doors. A secret-door session may
// use the ordinary door; the reverse is never allowed.
const (
	ScopeAdmin  = "admin"
	ScopeSecret = "secret"
)

// Session lifetime: cookie Max-Age and the signed expiry are the
// same number (the old code wrote Max-Age=30d while the server
// killed sessions at 24h absolute / 30min idle, and any process
// or engine reload wiped the in-memory table — the "save logs me
// out" feel). Sliding renewal re-issues once less than half the
// lifetime remains. NOTE: 30d vs 7d is a pending owner ruling
// (group08 plan §6.1); it is one constant here.
const (
	SessionLifetime = 30 * 24 * time.Hour
	renewBelow      = SessionLifetime / 2
)

const cookieName = "admin_session" // keep existing name at integration

var b64 = base64.RawURLEncoding

// KeyStore persists the session signing key and the epoch.
// Production wiring stores both as internal keys in the sealed
// settings file (never rendered in the panel); FileKeyStore is
// the standalone equivalent used by tests and as a reference for
// the atomic-write shape.
type KeyStore interface {
	LoadOrCreateKey() ([]byte, error)
	LoadEpoch() (uint64, error)
	StoreEpoch(uint64) error
}

// FileKeyStore keeps key+epoch in one 0600 file, written by
// tmp+rename so a crash mid-write cannot leave a torn key that
// would silently log everyone out (or worse, be guessable).
type FileKeyStore struct{ Path string }

func (f FileKeyStore) read() (key []byte, epoch uint64, err error) {
	raw, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	parts := strings.Split(strings.TrimSpace(string(raw)), ".")
	if len(parts) != 2 {
		return nil, 0, errors.New("panelsession: corrupt key file")
	}
	key, err = b64.DecodeString(parts[0])
	if err != nil || len(key) < 32 {
		return nil, 0, errors.New("panelsession: corrupt key file")
	}
	epoch, err = strconv.ParseUint(parts[1], 10, 64)
	return key, epoch, err
}

func (f FileKeyStore) write(key []byte, epoch uint64) error {
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		return err
	}
	tmp := f.Path + ".tmp"
	body := b64.EncodeToString(key) + "." + strconv.FormatUint(epoch, 10) + "\n"
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.Path)
}

func (f FileKeyStore) LoadOrCreateKey() ([]byte, error) {
	key, epoch, err := f.read()
	if err != nil || key != nil {
		return key, err
	}
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err // entropy failure: refuse, never derive a guessable key
	}
	return key, f.write(key, epoch)
}

func (f FileKeyStore) LoadEpoch() (uint64, error) {
	_, epoch, err := f.read()
	return epoch, err
}

func (f FileKeyStore) StoreEpoch(epoch uint64) error {
	key, _, err := f.read()
	if err != nil {
		return err
	}
	if key == nil {
		if key, err = f.LoadOrCreateKey(); err != nil {
			return err
		}
	}
	return f.write(key, epoch)
}

// Sessions mints and verifies stateless cookies:
//
//	v1.<scope>.<expiryUnix>.<epoch>.<nonce>.<HMAC-SHA256>
//
// Nothing is stored server-side per session, so an engine reload
// or process restart keeps the operator logged in. The only
// revocation is epoch+1 on password change (kills every cookie);
// single-session kick is given up by design (single-operator
// panel, declared in the plan).
type Sessions struct {
	store KeyStore
	now   func() time.Time

	mu    sync.Mutex
	key   []byte
	epoch uint64
}

func NewSessions(store KeyStore) (*Sessions, error) {
	key, err := store.LoadOrCreateKey()
	if err != nil {
		return nil, err
	}
	epoch, err := store.LoadEpoch()
	if err != nil {
		return nil, err
	}
	return &Sessions{store: store, now: time.Now, key: key, epoch: epoch}, nil
}

func (s *Sessions) sign(payload string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte("session|" + payload))
	return b64.EncodeToString(mac.Sum(nil))
}

// Mint issues a cookie value for scope at the current epoch.
func (s *Sessions) Mint(scope string) (string, error) {
	if scope != ScopeAdmin && scope != ScopeSecret {
		return "", fmt.Errorf("panelsession: bad scope %q", scope)
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	s.mu.Lock()
	epoch := s.epoch
	s.mu.Unlock()
	payload := strings.Join([]string{
		"v1", scope,
		strconv.FormatInt(s.now().Add(SessionLifetime).Unix(), 10),
		strconv.FormatUint(epoch, 10),
		b64.EncodeToString(nonce),
	}, ".")
	return payload + "." + s.sign(payload), nil
}

// Session is a verified cookie.
type Session struct {
	Scope   string
	Expiry  time.Time
	Epoch   uint64
	Cookie  string // presented value; CSRF derives from it
	Renewed string // non-empty when sliding renewal re-issued a cookie
}

// Verify checks signature (constant-time), expiry, epoch and
// scope. wantScope is the door being entered.
func (s *Sessions) Verify(cookie, wantScope string) (*Session, bool) {
	parts := strings.Split(cookie, ".")
	if len(parts) != 6 || parts[0] != "v1" {
		return nil, false
	}
	payload := strings.Join(parts[:5], ".")
	if subtle.ConstantTimeCompare([]byte(s.sign(payload)), []byte(parts[5])) != 1 {
		return nil, false
	}
	scope := parts[1]
	if scope != wantScope && scope != ScopeSecret {
		return nil, false // ordinary-door cookie never opens the secret door
	}
	expUnix, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return nil, false
	}
	epoch, err := strconv.ParseUint(parts[3], 10, 64)
	if err != nil {
		return nil, false
	}
	s.mu.Lock()
	curEpoch := s.epoch
	s.mu.Unlock()
	if epoch != curEpoch {
		return nil, false // password changed since mint: kicked
	}
	now := s.now()
	expiry := time.Unix(expUnix, 0)
	if !now.Before(expiry) {
		return nil, false
	}
	sess := &Session{Scope: scope, Expiry: expiry, Epoch: epoch, Cookie: cookie}
	if expiry.Sub(now) < renewBelow {
		if fresh, err := s.Mint(scope); err == nil {
			sess.Renewed = fresh
		}
	}
	return sess, true
}

// CSRF derives the form token from the cookie itself: stable
// across restarts, bound to this cookie, nothing stored.
func (s *Sessions) CSRF(cookie string) string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte("csrf|" + cookie))
	return b64.EncodeToString(mac.Sum(nil))
}

func (s *Sessions) CSRFOK(sess *Session, presented string) bool {
	if sess == nil || presented == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(s.CSRF(sess.Cookie)), []byte(presented)) == 1
}

// BumpEpoch is dropAllSessions' replacement: persist epoch+1
// first, then flip in memory. If persistence fails the old epoch
// stays live and the caller must not report the password change
// as fully applied.
func (s *Sessions) BumpEpoch() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.epoch + 1
	if err := s.store.StoreEpoch(next); err != nil {
		return err
	}
	s.epoch = next
	return nil
}

func (s *Sessions) Epoch() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch
}

// SetCookie renders the header value. Max-Age equals the signed
// lifetime — browser and server agree, unlike the old 30d/24h
// split. HttpOnly+SameSite=Strict+Path=/ unchanged.
func SetCookie(value string) string {
	return cookieName + "=" + value + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" +
		strconv.Itoa(int(SessionLifetime/time.Second))
}

func ClearCookie() string {
	return cookieName + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
}
