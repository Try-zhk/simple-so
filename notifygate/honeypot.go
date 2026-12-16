package notifygate

import (
	"strconv"
	"strings"
	"time"
)

// Disposition is the truthful outcome of a honeypot hit. The old
// code returned a bool whose debounce branch claimed "rotated" even
// when the first hit had not rotated anything; the card must say
// what actually happened.
type Disposition int

const (
	// DispRotated: subscription token and honeypot both rotated,
	// old token inside its 24h grace.
	DispRotated Disposition = iota
	// DispHoneypotOnly: no subscription token was set, so only the
	// honeypot rotated (minting a token would lock out tokenless
	// clients).
	DispHoneypotOnly
	// DispAlreadyHandled: a hit inside the debounce window; the
	// credentials were already burned moments ago, nothing rotated
	// again this time.
	DispAlreadyHandled
	// DispMintFailed: rotation could not mint fresh credentials.
	DispMintFailed
)

func (d Disposition) String() string {
	switch d {
	case DispRotated:
		return "rotated"
	case DispHoneypotOnly:
		return "honeypot-only"
	case DispAlreadyHandled:
		return "already-handled"
	case DispMintFailed:
		return "mint-failed"
	}
	return "unknown"
}

// EqualFunc compares a presented token with a stored one. Production
// passes the existing constant-time tokenOK; tests pass ==.
type EqualFunc func(got, want string) bool

// SubTokenDecision is the pure outcome of presenting tok.
type SubTokenDecision struct {
	Accepted    bool
	HoneypotHit bool
}

// DecideSubToken decides subscription access and honeypot hits in
// one place, fixing the old short-circuit: when no ACCESS_TOKEN was
// set, the old code returned "accepted" without ever checking the
// honeypot, so a configured honeypot silently never fired.
//
// Order: a token matching the current token or the grace token is
// accepted (this also covers the misconfiguration where the
// honeypot was set equal to a real token: legitimate clients are
// not burned). Otherwise the honeypot is checked regardless of
// whether a subscription token exists. With no token configured and
// no honeypot hit, access stays open exactly as before.
func DecideSubToken(tok, accessToken, prevToken string, prevUntilUnix int64, honeypot string, now time.Time, equal EqualFunc) SubTokenDecision {
	tok = strings.TrimSpace(tok)
	accessToken = strings.TrimSpace(accessToken)
	prevToken = strings.TrimSpace(prevToken)
	honeypot = strings.TrimSpace(honeypot)
	if equal == nil {
		equal = func(a, b string) bool { return a == b }
	}
	if tok != "" {
		if accessToken != "" && equal(tok, accessToken) {
			return SubTokenDecision{Accepted: true}
		}
		if prevToken != "" && prevToken != accessToken &&
			prevUntilUnix > now.Unix() && equal(tok, prevToken) {
			return SubTokenDecision{Accepted: true}
		}
		if honeypot != "" && equal(tok, honeypot) {
			return SubTokenDecision{HoneypotHit: true}
		}
	}
	if accessToken == "" {
		return SubTokenDecision{Accepted: true}
	}
	return SubTokenDecision{}
}

// RotationGrace is how long the previous subscription token stays
// valid after rotation, so imported clients keep working and nobody
// has to re-import.
const RotationGrace = 24 * time.Hour

// RotationKeys is the complete set of settings keys rotation may
// touch. Node UUID, tunnel credentials/domain, subscription path
// and node switches are never in this set: rotation must not reset
// identity. The ownership marker makes rotated values win over a
// stale panel environment variable after restart.
var RotationKeys = map[string]bool{
	"ACCESS_TOKEN":            true,
	"ACCESS_TOKEN_PREV":       true,
	"ACCESS_TOKEN_PREV_UNTIL": true,
	"HONEYPOT_TOKEN":          true,
	"ACCESS_TOKEN_ROTATED":    true,
}

// PlanRotation builds the settings updates for one rotation. It is
// pure apart from the injected minter, so the "only these keys"
// invariant is assertable in tests. The caller persists the updates
// and reports a persist failure on the card instead of pretending
// the new lock is durable (a silent rollback would resurrect the
// exposed token and honeypot after restart).
func PlanRotation(currentAccessToken string, now time.Time, mint func() (string, error)) (map[string]string, Disposition, error) {
	newHoneypot, err := mint()
	if err != nil {
		return nil, DispMintFailed, err
	}
	updates := map[string]string{
		"HONEYPOT_TOKEN":       newHoneypot,
		"ACCESS_TOKEN_ROTATED": "1",
	}
	cur := strings.TrimSpace(currentAccessToken)
	if cur == "" {
		return updates, DispHoneypotOnly, nil
	}
	newToken, err := mint()
	if err != nil {
		return nil, DispMintFailed, err
	}
	updates["ACCESS_TOKEN"] = newToken
	updates["ACCESS_TOKEN_PREV"] = cur
	updates["ACCESS_TOKEN_PREV_UNTIL"] = strconv.FormatInt(now.Add(RotationGrace).Unix(), 10)
	return updates, DispRotated, nil
}

// RotationDue reports whether a hit at now may rotate again, given
// the last rotation time and the debounce window. A hit that is not
// due is DispAlreadyHandled, never a claimed fresh rotation.
func RotationDue(lastRotate, now time.Time, window time.Duration) bool {
	if window <= 0 {
		window = 10 * time.Minute
	}
	return lastRotate.IsZero() || now.Sub(lastRotate) >= window
}

func dispositionLine(d Disposition, persistFailed bool) string {
	var line string
	switch d {
	case DispRotated:
		line = "🔐 已换锁，旧令牌宽限24小时，节点隧道照常，猫抓空啦"
	case DispHoneypotOnly:
		line = "🔐 诱饵令牌已换新，节点隧道照常（未设订阅令牌，未自动轮换）"
	case DispAlreadyHandled:
		line = "🔐 10分钟内已处置过，本次防抖合并，未重复换锁"
	case DispMintFailed:
		line = "⚠️ 换锁失败（铸造新凭据出错），请尽快检查"
	default:
		line = "🔐 已处置，节点隧道照常"
	}
	if persistFailed {
		line += "\n⚠️ 换锁未落盘，重启将回滚到旧值，请检查存储"
	}
	return line
}

// RenderHoneypotCard renders one honeypot alert. suppressed is the
// number of earlier hits folded into this card (stale summary), 0 in
// the normal first-hit case. The card never carries a secret value.
func RenderHoneypotCard(d Disposition, persistFailed bool, suppressed int, id Identity, now time.Time) string {
	s := "🔐 诱饵令牌被使用，已处置\n" + cardHeader(id, now) + "\n" + dispositionLine(d, persistFailed)
	if suppressed > 0 {
		s += "\n期间另命中 " + strconv.Itoa(suppressed) + " 次（已合并）"
	}
	return s
}

// RenderHoneypotSummary renders the end-of-window summary for hits
// that were debounced away from individual alerts.
func RenderHoneypotSummary(suppressed int, persistFailed bool, id Identity, now time.Time) string {
	s := "🔐 诱饵令牌命中汇总\n" + cardHeader(id, now) +
		"\n防抖窗口内又命中 " + strconv.Itoa(suppressed) + " 次，已合并为本条；节点隧道照常"
	if persistFailed {
		s += "\n⚠️ 换锁未落盘，重启将回滚到旧值，请检查存储"
	}
	return s
}
