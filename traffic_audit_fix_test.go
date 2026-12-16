package main

import (
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The backend save path accepts the full uint64 range
// (ParseUint 64); every value it saved must also display on
// the traffic side, saturating at MaxInt64 instead of reading
// as unrecognisable / unfilled.
func TestTrafficManualLineUint64Saturates(t *testing.T) {
	s := trafficTestState(t)
	s.envOverrides = map[string]string{}
	for _, raw := range []string{
		strconv.FormatUint(math.MaxInt64+1, 10),
		strconv.FormatUint(math.MaxUint64, 10),
	} {
		s.envOverrides["TRAFFIC_MANUAL_TOTAL_BYTES"] = raw
		for _, line := range []string{s.trafficManualLine(), s.trafficManualLinePublic()} {
			if strings.Contains(line, "无法识别") || strings.Contains(line, "未填写") {
				t.Errorf("saved value %s not displayed: %q", raw, line)
			}
			if !strings.Contains(line, strconv.FormatInt(math.MaxInt64, 10)+" 字节") {
				t.Errorf("saved value %s not saturated to MaxInt64: %q", raw, line)
			}
		}
	}
	// Spellings ParseUint accepts (and the backend therefore
	// saves) display at their true value.
	for raw, want := range map[string]string{"0002048": "2048 字节"} {
		s.envOverrides["TRAFFIC_MANUAL_TOTAL_BYTES"] = raw
		if line := s.trafficManualLine(); !strings.Contains(line, want) {
			t.Errorf("manual line for %q = %q, want %q", raw, line, want)
		}
	}
	// Still rejected on both sides.
	s.envOverrides["TRAFFIC_MANUAL_TOTAL_BYTES"] = "-5"
	if line := s.trafficManualLine(); !strings.Contains(line, "无法识别") {
		t.Errorf("negative manual line = %q", line)
	}
}

// "Today" is the server's day: both cards name the server
// zone and its UTC offset, following the bucketing clock.
func TestTrafficCardsLabelServerTimezone(t *testing.T) {
	s := trafficTestState(t)
	s.envOverrides = map[string]string{}
	old := trafficNow
	defer func() { trafficNow = old }()
	for _, tc := range []struct {
		zone *time.Location
		want string
	}{
		{time.FixedZone("CST", 8*3600), "服务器时区 CST（UTC+08:00）"},
		{time.FixedZone("XXX", -(5*3600 + 1800)), "服务器时区 XXX（UTC-05:30）"},
		{time.UTC, "UTC+00:00"},
	} {
		trafficNow = func() time.Time {
			return time.Date(2026, 12, 16, 12, 0, 0, 0, tc.zone)
		}
		if card := s.trafficCardHTML(); !strings.Contains(card, "今日按"+tc.want+"分日") &&
			!strings.Contains(card, tc.want) {
			t.Errorf("console card missing zone label %q", tc.want)
		}
		if pub := s.trafficPublicHTML(); !strings.Contains(pub, "今日按") ||
			!strings.Contains(pub, tc.want) {
			t.Errorf("public block missing zone label %q", tc.want)
		}
	}
}

// Counting-scope copy: media body only, what is outside the
// ledger, and the three different connection definitions.
// The public block keeps only the parts that concern it and
// never names the node transports.
func TestTrafficCardsCountingScopeCopy(t *testing.T) {
	s := trafficTestState(t)
	s.envOverrides = map[string]string{}
	card := s.trafficCardHTML()
	for _, want := range []string{
		"只计正文（body）字节",
		"在线状态（presence）",
		"UDP 游戏报文",
		"隧道加密腿",
		"本进程自身对外流量不在账内",
		"连接数定义不同",
		"TCP 按接入计（含未鉴权的）",
		"WS 按接入计（含失败握手的）",
		"UDP 按新对端（peer）计",
	} {
		if !strings.Contains(card, want) {
			t.Errorf("console card missing scope copy %q", want)
		}
	}
	pub := s.trafficPublicHTML()
	if !strings.Contains(pub, "只计正文（body）字节") {
		t.Errorf("public block missing media body scope: %s", pub)
	}
	for _, banned := range []string{
		"节点", "TCP", "UDP", "WS", "隧道", "presence", "peer", "未鉴权", "失败握手",
	} {
		if strings.Contains(pub, banned) {
			t.Errorf("public block leaks %q: %s", banned, pub)
		}
	}
}
