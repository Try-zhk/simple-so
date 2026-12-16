package main

// 特殊控制台换装（用户批准样机定版）：GitHub 深色单页。只在密码门内
// 渲染；普通 /admin、未登录 404、游戏面完全不走这里。节点与订阅
// 不显示明文，顶部按钮直接复制（值只藏在隐藏域里供复制，与样机
// 同口径）；输出卡只留隧道域名、最近日志与说明。

import (
	"fmt"
	"html"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// --- 最近日志环形缓冲 -------------------------------------------------
// 只收已脱敏的行：logf 的 redact 结果、operatorWarnf、安全告警事件与
// 控制台动作。入环前再强制 scrub 一遍秘密值（TUNNEL_DEBUG 打开时
// redact 会放行原文，环里绝不许躺秘密）。上限 50 行，内存可忽略。

const consoleLogCap = 50

var consoleLogMu sync.Mutex
var consoleLogLines []string

// consoleLogSeq counts every line ever pushed. It is the only
// reliable "lines since X" cursor for a capped ring: diffing
// snapshot lengths breaks at cap-1 lines, where two pushes grow
// the ring by one slot and a length-based slice silently drops
// the first of the two lines.
var consoleLogSeq uint64

// Values ever seen are remembered (bounded) so a rotated-out
// token still scrubs; the derived UUID and bare tunnel hostname
// are included, not only env spellings and URL forms. No TTL
// cache: a secret set after the cache warmed would leak through
// the stale list, and correctness beats the getEnv overhead.
var consoleLogSecretMu sync.Mutex
var consoleLogRemembered []string

func consoleLogSecrets() []string {
	consoleLogSecretMu.Lock()
	defer consoleLogSecretMu.Unlock()
	var vals []string
	for _, key := range []string{"TUNNEL_SECRET", "NOTIFY_TOKEN", "ACCESS_TOKEN",
		"ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV2", "HONEYPOT_TOKEN", "UUID",
		"ADMIN_PASSWORD", "UDP_MASK_KEY", "WEBHOOK_SECRET", "PUBLIC_HOST",
		"NOTIFY_CHAT"} {
		if v := strings.TrimSpace(app.getEnv(key, "")); len(v) >= 4 {
			vals = append(vals, v)
		}
	}
	// The compiled-in notification defaults are secrets too: a
	// bare default token/chat must scrub even when no variable
	// carries it.
	if chat, token := app.tgCreds(); true {
		for _, v := range []string{chat, token} {
			if len(v) >= 4 {
				vals = append(vals, v)
			}
		}
	}
	app.mu.RLock()
	for _, v := range []string{app.uuid, app.argoDomain, app.tunnelHost} {
		if v = strings.TrimSpace(v); len(v) >= 4 {
			vals = append(vals, v)
		}
	}
	app.mu.RUnlock()
	for _, v := range vals {
		seen := false
		for _, old := range consoleLogRemembered {
			if old == v {
				seen = true
			}
		}
		if !seen {
			consoleLogRemembered = append(consoleLogRemembered, v)
		}
	}
	if len(consoleLogRemembered) > 32 {
		consoleLogRemembered = append([]string{},
			consoleLogRemembered[len(consoleLogRemembered)-32:]...)
	}
	return append([]string{}, consoleLogRemembered...)
}

func consoleLogScrub(text string) string {
	for _, v := range consoleLogSecrets() {
		text = strings.ReplaceAll(text, v, "<token>")
	}
	text = redactURL.ReplaceAllString(text, "<url>")
	text = redactIPv4.ReplaceAllString(text, "x.x.x.x")
	if len(text) > 300 {
		// Truncate on a rune boundary, never mid-UTF-8.
		cut := 300
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		text = text[:cut] + "…"
	}
	return text
}

func consoleLogPush(line string) {
	line = consoleLogScrub(strings.TrimSpace(line))
	if line == "" {
		return
	}
	consoleLogMu.Lock()
	consoleLogSeq++
	consoleLogLines = append(consoleLogLines,
		time.Now().Format("15:04:05")+" "+line)
	if len(consoleLogLines) > consoleLogCap {
		consoleLogLines = append([]string{},
			consoleLogLines[len(consoleLogLines)-consoleLogCap:]...)
	}
	consoleLogMu.Unlock()
}

func consoleLogSnapshot() []string {
	consoleLogMu.Lock()
	defer consoleLogMu.Unlock()
	return append([]string{}, consoleLogLines...)
}

// consoleLogMark returns a cursor for consoleLogSince.
func consoleLogMark() uint64 {
	consoleLogMu.Lock()
	defer consoleLogMu.Unlock()
	return consoleLogSeq
}

// consoleLogSince returns the lines pushed after mark, oldest
// first. If more than consoleLogCap lines were pushed since the
// mark, the evicted ones are gone and only the surviving tail
// is returned.
func consoleLogSince(mark uint64) []string {
	consoleLogMu.Lock()
	defer consoleLogMu.Unlock()
	if consoleLogSeq <= mark {
		return nil
	}
	n := consoleLogSeq - mark
	if n > uint64(len(consoleLogLines)) {
		n = uint64(len(consoleLogLines))
	}
	return append([]string{}, consoleLogLines[uint64(len(consoleLogLines))-n:]...)
}

// --- 页面壳 -----------------------------------------------------------

const consoleCSS = `body{background:#0d1117;color:#e6edf3;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;margin:0;padding-bottom:calc(96px + max(env(safe-area-inset-bottom,0px),0px))}` +
	`.wrap{max-width:680px;margin:20px auto;padding:0 14px 20px}` +
	`h1{font-size:20px;margin:0 0 12px;line-height:1.5}` +
	`.badge{display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;background:#30363d;vertical-align:2px;white-space:nowrap}` +
	`.badge.on{background:#1f6feb}` +
	`.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:14px;margin:12px 0}` +
	`label{display:block;font-size:13px;color:#8b949e;margin:10px 0 4px;line-height:1.6}` +
	`label:first-child{margin-top:0}` +
	`label .key{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;color:#6e7681}` +
	`label .hint{font-size:12px;color:#6e7681}` +
	`input,select{width:100%;box-sizing:border-box;background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:8px;font-size:14px;font-family:inherit;outline:none}` +
	`input:focus,select:focus{border-color:#1f6feb}` +
	`input:disabled,select:disabled{opacity:.55}` +
	`.copyrow{display:flex;gap:8px;margin:0 0 4px}` +
	`.copyrow button{flex:1;margin:0;padding:11px 8px;white-space:nowrap}` +
	`button{background:#1f6feb;color:#fff;border:0;border-radius:6px;padding:9px 16px;font-size:14px;cursor:pointer;margin-right:8px;margin-bottom:8px;box-shadow:0 4px 0 rgba(0,0,0,.45);transition:transform .06s ease,box-shadow .06s ease,filter .06s ease;font-family:inherit}` +
	`button:hover{filter:brightness(1.12)}` +
	`button:active{transform:translateY(4px);box-shadow:inset 0 3px 8px rgba(0,0,0,.55);filter:brightness(.9)}` +
	`button:disabled{opacity:.5;cursor:not-allowed;transform:none;box-shadow:0 4px 0 rgba(0,0,0,.45);filter:none}` +
	`button.stop{background:#da3633}` +
	`button.ghost{background:#30363d}` +
	`.nodes{padding:6px 14px}` +
	`.node-row{display:flex;align-items:center;gap:8px;padding:8px 0;border-top:1px solid #21262d}` +
	`.node-row:first-child{border-top:0}` +
	`.node-name{flex:1;min-width:0;font-size:14px;line-height:1.45}` +
	`.node-name .sub{color:#8b949e;font-size:12px;white-space:nowrap}` +
	`.node-row .badge{flex:none}` +
	`.node-row button{flex:none;margin:0;padding:5px 14px;font-size:13px}` +
	`.node-detail{color:#8b949e;font-size:12px;line-height:1.6;padding:0 0 8px}` +
	`.node-detail button{padding:2px 10px;font-size:12px;margin:0 0 0 6px}` +
	`.secretrow{display:flex;gap:8px;align-items:stretch}` +
	`.secretrow input{flex:1;min-width:0}` +
	`.secretrow button{flex:none;margin:0;padding:8px 12px;font-size:13px;white-space:nowrap}` +
	`pre{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:10px;font-size:12px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-all;max-height:240px;overflow:auto;margin:0;line-height:1.7;color:#c9d1d9}` +
	`.note{font-size:12px;color:#8b949e;line-height:1.6}` +
	`.muted{color:#8b949e;font-size:13px;line-height:1.6}` +
	`.warn{color:#ffd479}.bad{color:#ff9c9c}.good{color:#9fe8b1}` +
	`.rrow{display:flex;gap:8px;flex-wrap:wrap;align-items:center}` +
	`.rrow select{width:auto}.rrow button{margin-bottom:0;padding:6px 14px}` +
	`.savebar{position:fixed;left:0;right:0;bottom:0;z-index:40;background:rgba(13,17,23,.88);-webkit-backdrop-filter:blur(8px);backdrop-filter:blur(8px);border-top:1px solid #30363d;padding:12px 14px calc(12px + max(env(safe-area-inset-bottom,0px),0px))}` +
	`.savebar-inner{max-width:680px;margin:0 auto}` +
	`.savebar-btns{display:flex;gap:8px}` +
	`.savebar-btns button{flex:1;margin:0;padding:11px 8px;white-space:nowrap}` +
	`.savebar-btns .save-main{flex:1.4}` +
	`#msg{display:none;margin:0 0 8px}` +
	`.toast{position:fixed;left:50%;bottom:calc(88px + max(env(safe-area-inset-bottom,0px),0px));transform:translate(-50%,16px);background:#161b22;color:#e6edf3;border:1px solid #30363d;border-radius:8px;padding:10px 18px;font-size:14px;box-shadow:0 8px 24px rgba(0,0,0,.5);opacity:0;pointer-events:none;transition:opacity .22s ease,transform .22s ease;max-width:calc(100vw - 36px);text-align:center;z-index:50}` +
	`.toast.show{opacity:1;transform:translate(-50%,0)}` +
	`@media (prefers-reduced-motion:reduce){*,*::before,*::after{transition-duration:.01ms !important}}`

func consolePage(body string) []byte {
	return []byte("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">" +
		"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">" +
		"<meta name=\"color-scheme\" content=\"dark\">" +
		"<link rel=\"icon\" href=\"data:,\">" +
		"<title>" + html.EscapeString(consoleTitle) + "</title>" +
		"<style>" + consoleCSS + "</style></head>" +
		"<body><div class=\"wrap\">" + body + "</div>" +
		"<div class=\"toast\" id=\"toast\" role=\"status\" aria-live=\"polite\"></div>" +
		consoleJS + "</body></html>")
}

// 复制 / 点开显示 / 自动隐藏 / toast。秘密值点开 15 秒自动藏回，
// 失焦 300ms 藏回，与换装前口径一致。
const consoleJS = `<script>(function(){"use strict";` +
	`var toastTimer=null;function toast(t){var el=document.getElementById('toast');if(!el)return;el.textContent=t;el.classList.add('show');clearTimeout(toastTimer);toastTimer=setTimeout(function(){el.classList.remove('show')},2600)}` +
	`function copyText(text,okMsg){function fallback(){var ta=document.createElement('textarea');ta.value=text;ta.style.position='fixed';ta.style.opacity='0';document.body.appendChild(ta);ta.select();try{if(document.execCommand('copy')){toast(okMsg)}else{toast('复制没成功，长按手动复制吧')}}catch(e){toast('复制没成功，长按手动复制吧')}document.body.removeChild(ta)}if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(text).then(function(){toast(okMsg)},fallback)}else{fallback()}}` +
	`document.querySelectorAll('button[data-copy-from]').forEach(function(btn){btn.addEventListener('click',function(){var src=document.getElementById(btn.getAttribute('data-copy-from'));if(src&&src.value){copyText(src.value,btn.getAttribute('data-copy-msg')||'已复制')}else{toast('暂时没有可复制的内容，稍后刷新再试')}})});` +
	`document.querySelectorAll('.revealbtn').forEach(function(btn){var i=btn.parentElement.querySelector('input.secretval');if(!i)return;btn.onclick=function(){i.type='text';setTimeout(function(){i.type='password'},15000)};i.onblur=function(){setTimeout(function(){i.type='password'},300)}});` +
	`document.querySelectorAll('.copybtn').forEach(function(btn){var i=btn.parentElement.querySelector('input.secretval');if(!i)return;btn.onclick=function(){if(i.value){copyText(i.value,'已复制，别外发')}else{toast('这个秘密还没设置')}}});` +
	`})();</script>`

// 变量显示顺序：常用在前。没列进来的（新变量/合影专属）按
// adminFields 原序跟在后面，一个不丢。
func consoleFieldOrder() []string {
	return []string{
		"TUNNEL_ENABLE", "TUNNEL_SECRET", "PUBLIC_HOST",
		"NODE_HOST", "NODE_PORT",
		"NODE_TCP", "NODE_UDP", "NODE_WS",
		"CHANNEL_MODE", "CHANNEL_PROTOCOL", "SUB_MODE",
		"DIRECT_ENABLE", "DISGUISE", "TUNNEL_MODE", "OFFLINE_MODE",
		"API_PATH", "NODE_PREFIX", "EDGE_HOST", "EDGE_PORT",
		"MEDIA_ENABLE", "MEDIA_PUBLIC_FETCH", "MEDIA_PUBLIC_IMG",
		"MEDIA_MAX_STREAMS",
		"TRAFFIC_MANUAL_TOTAL_BYTES", "TRAFFIC_MANUAL_NOTE",
		"NOTIFY_ON", "NOTIFY_TOKEN", "NOTIFY_CHAT", "NOTIFY_NAME",
		"HONEYPOT_TOKEN",
		"ACCESS_TOKEN", "ACCESS_TOKEN_PREV", "ACCESS_TOKEN_PREV_UNTIL",
		"ACCESS_TOKEN_PREV2", "ACCESS_TOKEN_PREV2_UNTIL",
		"LOW_MEM", "TLS_SNI", "UDP_SNI", "CDN_PROTOCOL",
		"API_PATH_SEED", "TLS_PORT", "UDP_PORT",
		"UDP_BRUTAL", "UDP_UP_MBPS", "UDP_DOWN_MBPS", "UDP_LAX",
		"UDP_MASK", "UDP_MASK_KEY", "CONN_LIMIT", "DNS_FINAL",
		"AS_TAG", "NOTIFY_API", "UUID", "DEBUG_LOG",
		"SEED_MODE", "RESOURCE_TIER", "WEBHOOK_SECRET", "WEBHOOK_FORWARD_URL",
	}
}

func consoleOrderedFields(fields []adminField) []adminField {
	rank := make(map[string]int)
	for i, k := range consoleFieldOrder() {
		rank[k] = i
	}
	out := make([]adminField, 0, len(fields))
	seen := make(map[string]bool)
	for _, k := range consoleFieldOrder() {
		for _, f := range fields {
			if f.key == k && !seen[k] {
				out = append(out, f)
				seen[k] = true
			}
		}
	}
	for _, f := range fields {
		if !seen[f.key] {
			out = append(out, f)
			seen[f.key] = true
		}
	}
	_ = rank
	return out
}

// 枚举值大白话标签；没映射的原样显示。
func consoleOptionLabel(key, opt string) string {
	labels := map[string]map[string]string{
		"NODE_TCP":         {"auto": "开（默认·跟随）", "on": "开（固定）", "off": "停用"},
		"NODE_UDP":         {"auto": "开（默认·跟随）", "on": "开（固定）", "off": "停用"},
		"NODE_WS":          {"auto": "随隧道开关", "on": "开（起隧道）", "off": "停用"},
		"LOW_MEM":          {"": "自动", "1": "开", "0": "关"},
		"DEBUG_LOG":        {"": "关（默认）", "1": "开", "0": "关"},
		"API_PATH_SEED":    {"": "默认固定路径", "0": "默认固定路径", "1": "派生不可猜路径"},
		"CHANNEL_MODE":     {"single": "单通道（默认）", "compat": "三通道全开"},
		"CHANNEL_PROTOCOL": {"auto": "自动（种子选一）", "vless": "VLESS", "vmess": "VMess", "trojan": "Trojan"},
		"SUB_MODE":         {"account": "无订阅端点（默认）", "mixed": "恢复订阅端点"},
		"DISGUISE":         {"game": "游戏站", "webhook": "游戏站 + webhook 接收"},
		"TUNNEL_MODE":      {"": "跟随隧道开关", "quick": "临时域名（开发/兜底）", "fixed": "固定域名（推荐）", "off": "关隧道"},
		"OFFLINE_MODE":     {"": "不设（跟随面板）", "1": "离线（硬关隧道）", "0": "明确不离线"},
		"RESOURCE_TIER":    {"auto": "自动（按 cgroup）", "strict": "128MB 档", "roomy": "关低内存档"},
		"SEED_MODE":        {"1": "种子化（默认）", "0": "固定配置"},
	}
	if m, ok := labels[key]; ok {
		if v, ok := m[opt]; ok {
			return v
		}
	}
	if opt == "" {
		return "自动"
	}
	return opt
}

// 顶部复制行：节点 / 订阅不显示明文，值只进隐藏域。
func (s *runtimeState) consoleCopyRow() string {
	// Node switches refresh the cache synchronously before their
	// redirect (respondReachAction/adminSave), so this cache is
	// never the pre-switch node list. Refreshing here instead
	// would put the AS-tag network lookup on every page render.
	s.mu.RLock()
	sub := s.cachedSub
	s.mu.RUnlock()
	link := s.subscriptionURL()
	var b strings.Builder
	b.WriteString(`<div class="copyrow">`)
	if sub != "" {
		b.WriteString(`<input type="hidden" id="node-sub" value="` +
			html.EscapeString(sub) + `">` +
			`<button type="button" data-copy-from="node-sub" data-copy-msg="节点已复制，粘进客户端就能用">复制节点</button>`)
	} else {
		b.WriteString(`<button type="button" disabled>复制节点（暂无可公布节点）</button>`)
	}
	if link != "" && reachSubEndpoint(s) {
		b.WriteString(`<input type="hidden" id="sub-url" value="` +
			html.EscapeString(link) + `">` +
			`<button type="button" class="ghost" data-copy-from="sub-url" data-copy-msg="订阅已复制，粘进客户端就能用">复制订阅</button>`)
	} else if !reachSubEndpoint(s) {
		b.WriteString(`<button type="button" class="ghost" disabled>复制订阅（无订阅端点）</button>`)
	} else {
		b.WriteString(`<button type="button" class="ghost" disabled>复制订阅（暂无入口）</button>`)
	}
	b.WriteString(`</div>`)
	if sub == "" {
		if note := s.reachEmptySubNote(); note != "" {
			b.WriteString(`<p class="note">` + html.EscapeString(note) + `</p>`)
		} else {
			b.WriteString(`<p class="note">节点生成中，稍后刷新本页。</p>`)
		}
	}
	return b.String()
}

// 输出卡：隧道域名 + 最近日志 + 说明。连通判定走
// tunnelLiveNow（与状态卡/入口/可公布集同一把关，I4）：
// 裸 tunnelUp&&domain 会在硬失败/warming-固定/凭据对不全
// （nodomain/notoken/nopair）时把死域名写成已连通的
// 临时/固定域名。
func (s *runtimeState) consoleOutputCard() string {
	s.mu.RLock()
	domain := s.argoDomain
	s.mu.RUnlock()
	live := s.tunnelLiveNow()
	var b strings.Builder
	b.WriteString(`<div class="card"><label>隧道域名</label><div class="note">`)
	switch {
	case live && isTempRelayHost(domain):
		b.WriteString(html.EscapeString(domain) + `（临时域名，重启会换）`)
	case live:
		b.WriteString(html.EscapeString(domain) + `（固定域名，重启不变）`)
	case domain != "":
		b.WriteString(html.EscapeString(domain) + `（隧道未连通，原因见上方状态）`)
	default:
		b.WriteString(`暂无（隧道未建立或已关闭，原因见上方状态）`)
	}
	b.WriteString(`</div><label>最近日志</label><pre id="logs">`)
	lines := consoleLogSnapshot()
	if len(lines) == 0 {
		b.WriteString(`本进程启动以来暂无警告与控制台事件。`)
	} else {
		b.WriteString(html.EscapeString(strings.Join(lines, "\n")))
	}
	b.WriteString(`</pre><p class="note">` + html.EscapeString(consoleNote) + `</p>`)
	b.WriteString(`</div>`)
	return b.String()
}

// 悬浮保存栏：保存/重启 + 刷新状态。msg 是保存结果回执。
func consoleSaveBar(base, msg string) string {
	var b strings.Builder
	b.WriteString(`<div class="savebar"><div class="savebar-inner">`)
	if msg != "" {
		b.WriteString(`<div id="msg" class="note" role="status" aria-live="polite" style="display:block">` +
			html.EscapeString(msg) + `</div>`)
	} else {
		b.WriteString(`<div id="msg" class="note" role="status" aria-live="polite"></div>`)
	}
	fmt.Fprintf(&b, `<div class="savebar-btns"><button class="save-main" type="submit">保存 / 重启</button>`+
		`<button class="ghost" type="button" onclick="location.href='%s'">刷新状态</button></div>`,
		html.EscapeString(base))
	b.WriteString(`</div></div>`)
	return b.String()
}
