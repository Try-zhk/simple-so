package notifygate

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Seat 3 (honeypot semantics): the old short-circuit — no
// ACCESS_TOKEN meant the honeypot was never checked — is fixed.
func TestDecideSubTokenHoneypotWithoutAccessToken(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	d := DecideSubToken("decoy", "", "", 0, "decoy", now, nil)
	if d.Accepted || !d.HoneypotHit {
		t.Fatalf("honeypot with no access token: %+v, want hit+reject", d)
	}
	// Tokenless access stays open for everyone else, as before.
	if d := DecideSubToken("anything", "", "", 0, "decoy", now, nil); !d.Accepted || d.HoneypotHit {
		t.Fatalf("tokenless non-honeypot: %+v, want accepted", d)
	}
	if d := DecideSubToken("", "", "", 0, "decoy", now, nil); !d.Accepted {
		t.Fatalf("tokenless empty: %+v, want accepted", d)
	}
}

func TestDecideSubTokenMatrix(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	grace := now.Add(time.Hour).Unix()
	expired := now.Add(-time.Hour).Unix()
	cases := []struct {
		name                string
		tok, access, prev   string
		until               int64
		honeypot            string
		wantAccept, wantHit bool
	}{
		{"current", "cur", "cur", "old", grace, "decoy", true, false},
		{"grace", "old", "cur", "old", grace, "decoy", true, false},
		{"grace expired", "old", "cur", "old", expired, "decoy", false, false},
		{"wrong", "nope", "cur", "old", grace, "decoy", false, false},
		{"honeypot", "decoy", "cur", "old", grace, "decoy", false, true},
		{"honeypot disabled", "decoy", "cur", "", 0, "", false, false},
		{"empty presented", "", "cur", "", 0, "decoy", false, false},
		// Misconfiguration guard: honeypot equal to the real token
		// must not burn legitimate clients.
		{"honeypot equals current", "cur", "cur", "", 0, "cur", true, false},
		{"honeypot equals grace", "old", "cur", "old", grace, "old", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := DecideSubToken(tc.tok, tc.access, tc.prev, tc.until, tc.honeypot, now, nil)
			if d.Accepted != tc.wantAccept || d.HoneypotHit != tc.wantHit {
				t.Fatalf("got %+v, want accept=%v hit=%v", d, tc.wantAccept, tc.wantHit)
			}
		})
	}
}

// Seat 4 (rotation does not reset identity): updates touch only the
// rotation keys; grace is 24h; no token -> honeypot only.
func TestPlanRotationOnlyRotationKeys(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	n := 0
	mint := func() (string, error) {
		n++
		return "minted-" + strconv.Itoa(n), nil
	}
	updates, disp, err := PlanRotation("old-token", now, mint)
	if err != nil || disp != DispRotated {
		t.Fatalf("plan: disp=%v err=%v", disp, err)
	}
	for k := range updates {
		if !RotationKeys[k] {
			t.Fatalf("rotation touches forbidden key %q (identity reset)", k)
		}
	}
	for _, forbidden := range []string{"UUID", "TUNNEL_SECRET", "PUBLIC_HOST", "SUB_PATH"} {
		if _, ok := updates[forbidden]; ok {
			t.Fatalf("rotation must not touch %s", forbidden)
		}
	}
	if updates["ACCESS_TOKEN_PREV"] != "old-token" {
		t.Fatal("previous token not kept for grace")
	}
	until, _ := strconv.ParseInt(updates["ACCESS_TOKEN_PREV_UNTIL"], 10, 64)
	if until != now.Add(24*time.Hour).Unix() {
		t.Fatalf("grace until = %d, want +24h", until)
	}
	if updates["ACCESS_TOKEN"] == "" || updates["ACCESS_TOKEN"] == "old-token" ||
		updates["HONEYPOT_TOKEN"] == "" || updates["ACCESS_TOKEN_ROTATED"] != "1" {
		t.Fatalf("incomplete rotation updates: %v", updates)
	}

	updates, disp, err = PlanRotation("", now, mint)
	if err != nil || disp != DispHoneypotOnly {
		t.Fatalf("tokenless plan: disp=%v err=%v", disp, err)
	}
	if _, ok := updates["ACCESS_TOKEN"]; ok {
		t.Fatal("tokenless rotation must not mint an access token (lockout)")
	}

	boom := func() (string, error) { return "", errors.New("rand failed") }
	if _, disp, err := PlanRotation("old", now, boom); err == nil || disp != DispMintFailed {
		t.Fatalf("mint failure: disp=%v err=%v", disp, err)
	}
}

// Seat 4: debounce truth — a hit inside the window is
// already-handled, and its card does not claim a fresh rotation.
func TestRotationDueAndCardTruth(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	if !RotationDue(time.Time{}, now, 10*time.Minute) {
		t.Fatal("first hit must be due")
	}
	if RotationDue(now, now.Add(time.Minute), 10*time.Minute) {
		t.Fatal("hit inside window must not rotate again")
	}
	if !RotationDue(now, now.Add(10*time.Minute), 10*time.Minute) {
		t.Fatal("hit at window end must be due")
	}

	id := Identity{Name: "小影一号", Host: "203.0.113.7:443"}
	card := RenderHoneypotCard(DispAlreadyHandled, false, 0, id, now)
	if strings.Contains(card, "已换锁，旧令牌宽限") {
		t.Fatalf("debounced card claims fresh rotation:\n%s", card)
	}
	if !strings.Contains(card, "未重复换锁") {
		t.Fatalf("debounced card not truthful:\n%s", card)
	}
	// Persist failure is stated, never silent.
	card = RenderHoneypotCard(DispRotated, true, 0, id, now)
	if !strings.Contains(card, "未落盘") || !strings.Contains(card, "回滚") {
		t.Fatalf("persist failure not on card:\n%s", card)
	}
	// No secret-shaped content and no form/mode on the card.
	if strings.Contains(card, "thin") || strings.Contains(card, "classic") {
		t.Fatal("honeypot card leaks form")
	}
}
