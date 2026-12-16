package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// Plain backend wording gate (user ruling 2026-12-15): the
// console, its logs and variable notes use ordinary service
// words. Self-reporting jargon must not creep back -- checked on
// the rendered secret console, every variable label/note, the
// media card and the decoded encoded console strings.
//
// hunt7 team16 four bypasses closed: (1) log scan covers every
// non-test .go file, not a 4-file list (media.go/state_seal.go
// consoleLogPush lines were invisible); (2) logf call sites are
// scanned too (logf forwards every line into the console ring);
// (3) TG card fourth state (rotateHoneypotOnly), merged-count
// line and the startup telegram card are surfaces; (4) log
// statements are extracted whole (balanced parens), so a banned
// word on a continuation line of a multi-line call is caught.
// Encoded console_text.go variables are enumerated against the
// registered surfaces: a new encoded string that is not
// registered here fails instead of silently escaping.
//
// The banned list is COMMON_SELF_REPORT + CONSOLE_ONLY_WORDS
// from tools/check_thin_launcher.py (single source; the tools
// test reconciles the two lists item by item).
func TestConsolePlainWording(t *testing.T) {
	banned := []string{"狸猫换太子", "复活", "decoy", "cover only",
		"did not load", "机密", "干净引擎", "掩护", "隐藏核心",
		"核心解码", "假成功", "骨架", "实服", "薄形", "双运行时",
		"接管", "多路复用", "伪装", "猫鼠", "站长", "源站不暴露",
		"直连回潮", "隧道隧道", "鼠洞", "蜜罐", "取回台", "门面",
		"混淆", "分流", "回源", "藏得住", "冠军", "入站", "出站",
		"中继", "优选", "暖场", "值班", "大门", "小径", "实质：",
		"🐭", "🐱", "哨兵", "探针", "指纹"}
	s := adminTestState(t)
	surfaces := map[string]string{
		"secret console": s.adminSettingsForm("secret", "/x", "csrf"),
		"ordinary door":  s.adminSettingsForm("game", "/admin", "csrf"),
		"media card":     s.mediaDivisionCard(),
		"console note":   consoleNote,
		"console title":  consoleTitle,
		"tunnel card":    tunnelCardTitle,
		"tunnel door":    tunnelDoorPrefix,
		"notify mark":    notifyMarkPrefix,
		"alert head":     alertHeadLine,
		"alert lock":     alertLockLine,
		"role solo":      roleLabelSolo,
		"role combo":     roleLabelCombo,
		"quick suffix":   quickTunnelSuffix,
		"notify ident":   s.notifyIdentityAt(time.Unix(0, 0)),
		"tg card done":   s.honeypotCardResult(time.Unix(0, 0), rotateDone, 0),
		"tg card merged": s.honeypotCardResult(time.Unix(0, 0), rotateDebounced, 3),
		"tg card failed": s.honeypotCardResult(time.Unix(0, 0), rotateFailed, 0),
		"tg card honeypot-only": s.honeypotCardResult(
			time.Unix(0, 0), rotateHoneypotOnly, 0),
		"tg card honeypot-only merged": s.honeypotCardResult(
			time.Unix(0, 0), rotateHoneypotOnly, 2),
		"tg startup card": strings.Join(
			s.telegramCardParts(""), "\n"),
		"tg startup card long": strings.Join(
			s.telegramCardParts(strings.Repeat("x", 5000)), "\n"),
	}
	for _, scope := range []string{"secret", "game"} {
		for _, f := range adminFields(scope) {
			surfaces["field "+f.key] = f.label + " " + f.note
		}
	}
	// Encoded-string registry guard: every consoleText variable
	// in console_text.go must be a registered surface above.
	registered := map[string]bool{
		"roleLabelSolo": true, "roleLabelCombo": true,
		"quickTunnelSuffix": true, "notifyMarkPrefix": true,
		"alertLockLine": true, "alertHeadLine": true,
		"tunnelDoorPrefix": true, "tunnelCardTitle": true,
		"consoleTitle": true, "consoleNote": true,
	}
	rawText, err := os.ReadFile("console_text.go")
	if err != nil {
		t.Fatalf("read console_text.go: %v", err)
	}
	encoded := regexp.MustCompile(
		`(?m)^\t(\w+)\s*=\s*consoleText\(`).
		FindAllStringSubmatch(string(rawText), -1)
	if len(encoded) == 0 {
		t.Fatal("no encoded console variables found; " +
			"registry guard is blind")
	}
	for _, m := range encoded {
		if !registered[m[1]] {
			t.Errorf("encoded console variable %s is not a "+
				"registered plain-wording surface", m[1])
		}
	}
	// Log lines are literals at their push sites; scan the whole
	// consoleLogPush/logf statement (balanced parens, multi-line
	// included) in every non-test .go file in the package.
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	callRe := regexp.MustCompile(`\b(consoleLogPush|logf)\s*\(`)
	scanned := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		text := string(raw)
		for _, loc := range callRe.FindAllStringIndex(text, -1) {
			depth := 0
			end := len(text)
			for i := loc[1] - 1; i < len(text); i++ {
				switch text[i] {
				case '(':
					depth++
				case ')':
					depth--
					if depth == 0 {
						end = i + 1
					}
				}
				if end != len(text) {
					break
				}
			}
			stmt := text[loc[0]:end]
			// The logf definition forwards a format string it
			// does not own; its own literal is just the level
			// bracket. Call sites carry the wording.
			if strings.HasPrefix(stmt, "logf(") &&
				file == "state.go" &&
				strings.Contains(stmt, "consoleLogPush") {
				continue
			}
			scanned++
			surfaces[file+" log: "+stmt] = stmt
		}
	}
	if scanned == 0 {
		t.Fatal("no consoleLogPush/logf statements scanned; " +
			"log gate is blind")
	}
	for name, text := range surfaces {
		for _, word := range banned {
			if strings.Contains(text, word) {
				t.Errorf("%s still carries %q", name, word)
			}
		}
	}
}
