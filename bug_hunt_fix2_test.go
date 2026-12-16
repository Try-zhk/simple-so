package main

// 自查续修回归（2026-12-15）：watchHost 临时域名变更必须重发
// 订阅；合影墓碑不得覆盖同次保存显式选的 TUNNEL_MODE。

import (
	"os"
	"testing"
	"time"
)

func TestWatchHostRepublishesOnHostChange(t *testing.T) {
	clearTunnelIntentEnv(t)
	// apply/watchHost write LINK_FAIL and PUBLIC_HOST into the
	// process env; restore both or later link tests inherit "off".
	for _, k := range []string{"LINK_FAIL", "PUBLIC_HOST"} {
		prev, had := os.LookupEnv(k)
		t.Cleanup(func() {
			if had {
				os.Setenv(k, prev)
			} else {
				os.Unsetenv(k)
			}
		})
	}
	oldFast, oldSlow := watchPollFast, watchPollSlow
	watchPollFast, watchPollSlow = 5*time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { watchPollFast, watchPollSlow = oldFast, oldSlow })
	s := &runtimeState{port: 18081, envOverrides: map[string]string{}}
	fake := &fakeNetPlugin{hostVal: "aaa.trycloudflare.com"}
	m := &netManager{s: s, load: func() (netPlugin, string) { return fake, "" }}
	m.apply("on")
	defer m.apply("off")
	waitHost := func(want string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if os.Getenv("PUBLIC_HOST") == want {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("PUBLIC_HOST=%q, want %q (host change not republished)",
			os.Getenv("PUBLIC_HOST"), want)
	}
	waitHost("aaa.trycloudflare.com")
	// Quick tunnel reconnects under the same run with a new name.
	fake.setHost("bbb.trycloudflare.com")
	waitHost("bbb.trycloudflare.com")
}
