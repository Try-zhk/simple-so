package main

import (
	"testing"
)

// hardLinkFailure 决定"连接器没在跑"的原因里，哪些要连隧道节点一起压掉。
//
// 这个函数存在的理由是订阅里曾经出现过死节点：固定隧道配了域名，连接器却
// 根本没起来，于是客户端拿到一条握手永远到不了的 vmess 记录。

func TestHardLinkFailureCoversTerminalReasons(t *testing.T) {
	// 每一个都意味着本进程内不会再有连接器。
	for _, reason := range []string{
		"refused",  // 宿主拒绝了下载
		"download", // 没下载到
		"load",     // 映射失败
		"start",    // cf_start 返回非零
		"cpu",      // 这台机器执行不了模块里的指令
		"stopped",  // 起来过又死了
		"off",      // 隧道被关/低内存档跳过隧道模块
		"arch",     // 架构不对，模块根本映射不了
		"libc",     // libc 版本不够
		"noexec",   // 挂载 noexec，dlopen 不了
		"manifest", // 清单不为本资产背书
		"nodomain", // 固定模式有令牌没域名，连接器配置拒绝
		"notoken",  // 固定模式有域名没令牌，配置里恰带固定域名
		"nopair",   // 固定模式两样都缺
	} {
		if !hardLinkFailure(reason) {
			t.Errorf("%q 应该压掉隧道节点", reason)
		}
	}
}

func TestHardLinkFailureKeepsWarming(t *testing.T) {
	// warming 是唯一一个"还有希望"的状态：连接器起来了，地址只是还没送到。
	// 下一次刷新拿到域名之后就应该正常公布，所以这里不能压。
	if hardLinkFailure("warming") {
		t.Error("warming 不该压掉隧道节点：地址可能下一秒就到")
	}
	if hardLinkFailure("") {
		t.Error("没有原因时不该压掉")
	}
	if hardLinkFailure("something-unknown") {
		t.Error("未知原因不该压掉：宁可多一个节点也不要误伤")
	}
}

// linkFailure 大小写和空白都要吃掉——这个值来自环境变量，宿主写什么都有可能。
func TestLinkFailureNormalizes(t *testing.T) {
	s := &runtimeState{}
	s.envOverrides = map[string]string{"LINK_FAIL": "  CPU  "}
	if got := s.linkFailure(); got != "cpu" {
		t.Fatalf("linkFailure() = %q, want %q", got, "cpu")
	}
}

// 大小写不同的值必须和同一张表对得上，否则启动器写 "SIGILL" 而这里比 "cpu"
// 就永远压不掉。
func TestLinkFailureRoundTripsThroughHardFailure(t *testing.T) {
	for _, raw := range []string{"cpu", "CPU", " Cpu ", "\tcpu\n"} {
		s := &runtimeState{}
		s.envOverrides = map[string]string{"LINK_FAIL": raw}
		if !hardLinkFailure(s.linkFailure()) {
			t.Errorf("LINK_FAIL=%q 归一化后应该压掉隧道节点", raw)
		}
	}
}

// 配置拒绝词同时是 watchdog 终局词（I4）：配置不改重试必再拒，
// watchdog 不许在梯子上反复重启；手动 press 的救活路在
// manualConnectorRestartReason，不在这里。
func TestHardConnectorFailureCoversConfigRefusals(t *testing.T) {
	for _, reason := range []string{"nodomain", "notoken", "nopair"} {
		if hardConnectorFailure(reason) {
			t.Errorf("%q 不该是 watchdog 终局词（简单逻辑：降级临时重试）", reason)
		}
		if !linkSuppressesRelay(reason, "fixed.example.test") {
			t.Errorf("%q 应该压掉固定域名节点公布", reason)
		}
	}
	for _, reason := range []string{"warming", "stopped", "download", "off", ""} {
		if hardConnectorFailure(reason) {
			t.Errorf("%q 不该是 watchdog 终局词", reason)
		}
	}
}
