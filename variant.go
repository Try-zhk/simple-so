package main

// Per-deployment surface variants. A dedicated random salt is
// persisted with the state (independent of the identity secrets:
// UUID/SubToken never feed public-facing tags any more) and every
// cosmetic surface -- 404 template, room display names, asset
// tags, favicon, outbound UA, log prefix, on-disk file suffixes,
// blob wrapping -- derives its variant from it by domain-separated
// hashing. Same deployment: stable across restarts and identical
// on every path (no differential). Different deployments: no
// shared face to fingerprint.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// variantSalt returns the persisted per-deployment salt, or a
// fixed placeholder for stateless unit-test engines.
func (e *engine) variantSalt() string {
	if e != nil && e.st != nil && e.st.VariantSalt != "" {
		return e.st.VariantSalt
	}
	return "stateless"
}

func (e *engine) variantHash(domain string) [32]byte {
	return sha256.Sum256([]byte(e.variantSalt() + "\x00" + domain))
}

// variantInt returns a stable value in [0,n) for a domain.
func (e *engine) variantInt(domain string, n int) int {
	if n <= 0 {
		return 0
	}
	h := e.variantHash(domain)
	return int(binary.BigEndian.Uint32(h[:4]) % uint32(n))
}

func (e *engine) variantPick(domain string, opts []string) string {
	if len(opts) == 0 {
		return ""
	}
	return opts[e.variantInt(domain, len(opts))]
}

// variantHex returns n hex chars derived from a domain.
func (e *engine) variantHex(domain string, n int) string {
	h := e.variantHash(domain)
	s := hex.EncodeToString(h[:])
	if n > len(s) {
		n = len(s)
	}
	return s[:n]
}

// fileSuffix is the per-deployment suffix for on-disk data files.
func (e *engine) fileSuffix() string { return e.variantHex("files", 6) }

// fileSuffixFor domain-separates the suffix per data file, so
// the state/notes/scores files of one deployment no longer
// share one suffix that links them at a glance. Discovery is
// by directory scan per base, so old shared-suffix files are
// found and migrated on first write.
func (e *engine) fileSuffixFor(base string) string {
	return e.variantHex("files:"+base, 6)
}

// ---------- request face (direct vs tunnel origin) ----------

type faceCtxKey struct{}

// withFace tags a request with which face it arrived on, so asset
// tags can be domain-separated per face: the same deployment's
// direct and tunnel entrances no longer share ETags / ?v= values
// that would let an observer link the two.
func withFace(r *http.Request, origin bool) *http.Request {
	face := "direct"
	if origin {
		face = "origin"
	}
	return r.WithContext(context.WithValue(r.Context(), faceCtxKey{}, face))
}

func faceOf(r *http.Request) string {
	if r != nil {
		if f, ok := r.Context().Value(faceCtxKey{}).(string); ok && f != "" {
			return f
		}
	}
	return "direct"
}

// ---------- outbound user agent ----------

// outboundUA is a plain tool-style agent string, consistent with
// a Go/Python HTTP client's TLS fingerprint (no browser costume),
// with the correct architecture and a per-deployment pick from a
// small pool of plausible client names.
func (e *engine) outboundUA() string {
	name := e.variantPick("ua", []string{
		"webfetch/1.2", "http-client/2.0", "sitefetch/1.0",
		"netcheck/1.1", "fetchlib/0.9", "urlget/1.4",
	})
	arch := runtime.GOARCH
	return name + " (" + arch + "; linux)"
}

// ---------- log prefix variant ----------

var (
	logPrefixMu sync.RWMutex
	logPrefix   = "site"
)

// existingDeploymentSuffix is deploymentSuffix without the mint:
// it only reports a suffix already present on disk. The launcher
// writes its file before loading the codec, so both components
// seed their variants from the same stable value even while the
// library on disk is temporarily a plain placeholder (whose size
// differs from the real build).
func existingDeploymentSuffix() string {
	for _, base := range []string{launcherBase, settingsBase, "misc", "cache"} {
		if _, suffix, found := findVariantFile(base, "dat"); found {
			return suffix
		}
	}
	return ""
}

// setLogVariant picks this deployment's log prefix/wording pool
// entry from the salt. Called once the state is loaded; lines
// logged before that keep the neutral default.
func setLogVariant(salt string) {
	if salt == "" {
		return
	}
	// Pick with the same seed the launcher uses (data directory +
	// deployment suffix) so both components print one prefix; two
	// different prefixes would expose the dual-component shape.
	pool := []string{"site", "web", "home", "portal", "www", "host"}
	h := sha256.Sum256([]byte(fmt.Sprintf("logprefix|%s|%s", stateDir(), existingDeploymentSuffix())))
	p := pool[int(binary.BigEndian.Uint32(h[:4])%uint32(len(pool)))]
	logPrefixMu.Lock()
	logPrefix = p
	logPrefixMu.Unlock()
}

func currentLogPrefix() string {
	logPrefixMu.RLock()
	defer logPrefixMu.RUnlock()
	return logPrefix
}

// ---------- blob wrapping variant ----------

// encodeBlobVariant wraps like encodeBlob but with a
// per-deployment line width and trailing blank lines. Decoding
// ignores all whitespace, so every generation reads every other.
func (e *engine) encodeBlobVariant(plain []byte) []byte {
	return e.encodeBlobVariantFor("", plain)
}

// encodeBlobVariantFor domain-separates the wrap width/padding
// per data file: one deployment's files no longer all wrap at
// the same width. Decoding ignores whitespace either way.
func (e *engine) encodeBlobVariantFor(domain string, plain []byte) []byte {
	widths := []int{52, 60, 64, 72, 76, 80, 88, 96}
	width := widths[e.variantInt("blobwidth:"+domain, len(widths))]
	pad := e.variantInt("blobpad:"+domain, 3)
	return encodeBlobWidth(plain, width, pad)
}

func encodeBlobWidth(plain []byte, width, pad int) []byte {
	if width <= 0 {
		width = 76
	}
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		copy(nonce, []byte{0x51, 0x7a, 0x19, 0xc4, 0x03, 0xe8, 0x6d, 0x2f})
	}
	var seed uint64
	for _, b := range nonce {
		seed = seed<<8 | uint64(b)
	}
	ks := blobKeystreamSeed(seed^0x9E3779B97F4A7C15, len(plain))
	enc := make([]byte, 8+len(plain))
	copy(enc, nonce)
	for i := range plain {
		enc[8+i] = plain[i] ^ ks[i]
	}
	b64 := base64.StdEncoding.EncodeToString(enc)
	var b strings.Builder
	for len(b64) > width {
		b.WriteString(b64[:width] + "\n")
		b64 = b64[width:]
	}
	b.WriteString(b64 + "\n")
	for i := 0; i < pad; i++ {
		b.WriteString("\n")
	}
	return []byte(b.String())
}

// ---------- on-disk variant file discovery ----------

var variantFileRe = regexp.MustCompile(`^([a-z]+)-([0-9a-f]{6})\.([a-z]+)$`)

// findVariantFile scans the state dir for base-<6hex>.ext and
// returns the newest match. This is how a deployment finds its
// own suffixed files before the salt is loaded.
func findVariantFile(base, ext string) (path, suffix string, found bool) {
	entries, err := os.ReadDir(stateDir())
	if err != nil {
		return "", "", false
	}
	type cand struct {
		path, suffix string
		mtime        int64
	}
	var cands []cand
	for _, en := range entries {
		m := variantFileRe.FindStringSubmatch(en.Name())
		if m == nil || m[1] != base || m[3] != ext {
			continue
		}
		info, err := en.Info()
		if err != nil || info.IsDir() {
			continue
		}
		cands = append(cands, cand{
			path:   filepath.Join(stateDir(), en.Name()),
			suffix: m[2],
			mtime:  info.ModTime().UnixNano(),
		})
	}
	if len(cands) == 0 {
		return "", "", false
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mtime > cands[j].mtime })
	return cands[0].path, cands[0].suffix, true
}

func variantFilePath(base, ext, suffix string) string {
	return filepath.Join(stateDir(), base+"-"+suffix+"."+ext)
}

// legacyName assembles a previous-generation brand name at
// runtime so the literal never sits in the binary or launcher.
func legacyName(parts ...string) string { return strings.Join(parts, "") }
