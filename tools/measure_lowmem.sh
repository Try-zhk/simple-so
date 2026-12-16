#!/usr/bin/env bash
# 128 MB 专用档的本地实测：空载 RSS、并发压测峰值、诊断字段。
#
#   ./run_lowmem.sh base            原版（edge-kit 的 cache-x86.bin）
#   ./run_lowmem.sh low            新版核心 + LOW_MEM=1
#   ./run_lowmem.sh full           新版核心 + LOW_MEM=0（对照：非低内存路径）
#
# 三种模式都在同一个 cgroup 限额下跑（systemd-run --user --scope
# -p MemoryMax=128M -p CPUQuota=100%）：不施加限额时核心读不到 cgroup，
# LOW_MEM=1 只缩小缓冲，测的根本不是 128 MB 档。systemd-run 不可用时
# 回退为不限额运行并明确警告——那种结果不代表 128 MB 面板。
#
# 输出：$DIR/run.log，以及 STATUS_CHECK / CGROUP / SUMMARY 三行。
set -euo pipefail

MODE="${1:-low}"
PORT="${PORT:-18081}"
# 默认在源码树里找构建产物；换目录用 ROOT/SRC/PACK 覆盖。
SRC=${SRC:-$(cd "$(dirname "$0")/.." && pwd)}
ROOT=${ROOT:-$SRC/..}
DIR=${DIR:-$ROOT/run/$MODE}
PACK=${PACK:-$SRC/librt-x86.so}
EDGE=https://raw.githubusercontent.com/atryhk/edge-kit/main/pykit/assets/lib
PY=/opt/python/bin/python3

rm -rf "$DIR"
mkdir -p "$DIR"
cp "$SRC/launcher/python/classic/app.py" "$DIR/app.py"

case "$MODE" in
base)
	curl -fsSL -o "$DIR/driftline-assets-1.pack" "$EDGE/cache-x86.bin"
	curl -fsSL -o "$DIR/.c7" "$EDGE/default.c7"
	;;
low|full)
	MASTER=$("$PY" -c 'import secrets;print(secrets.token_hex(32))')
	printf 'CODEC_KEY=%s\nOFFLINE_MODE=true\n' "$MASTER" > "$DIR/.c7"
	"$PY" "$SRC/tools/seal_module.py" --in "$PACK" \
		--out "$DIR/driftline-assets-1.pack" --master-hex "$MASTER" >/dev/null
	;;
*)
	echo "usage: $0 base|low|full" >&2
	exit 2
	;;
esac

cd "$DIR"
# 关掉模块源与元数据：本地包是本次构建的，和 edge-kit 的 assets.json 哈希
# 对不上，adopt() 会把它当损坏文件删掉重下官方包。让 manifest 拉不到，
# 本地文件就直接信任（_verify_asset 返回 None 的既有语义）。
export MODULE_URL="http://127.0.0.1:9/lib"
# A measurement boot must never message the operator with the
# compiled notification defaults.
export NOTIFY_ON="0"
export TG_NOTIFY="0"
export SERVER_PORT="$PORT"
# 固定订阅路径：默认是每部署派生的 16 位 hex（离线算不出），压测要打它。
export API_PATH="${API_PATH:-/zhkarc}"
export WORK_DIR="$DIR"
case "$MODE" in
low) export LOW_MEM=1 ;;
full) export LOW_MEM=0 ;;
base)
	# 原版对照必须和低内存档一样不加载隧道模块，否则比的是两件事。
	unset LOW_MEM || true
	export PYKIT_NO_EGRESS=1
	;;
esac

# --- 在真 128M/1 核 cgroup 里启动 -------------------------------------------
# 先探活：--user scope 需要用户管理器 + cgroup 委派，缺一就回退。探活用的
# 是和正式启动同一组属性，属性不被接受时这里就会失败，不会假装有限额。
LIMIT_MODE=unlimited-fallback
if command -v systemd-run >/dev/null 2>&1 &&
	systemd-run --user --scope -q -p MemoryMax=128M -p CPUQuota=100% true 2>/dev/null; then
	LIMIT_MODE=scope-128M-1cpu
else
	echo "WARNING: systemd-run --user --scope unavailable; running WITHOUT" >&2
	echo "WARNING: the 128M/1CPU cgroup limit -- results do NOT represent" >&2
	echo "WARNING: a 128 MB panel (core will read limit=0, lowmem half-off)." >&2
fi

# bash 包装只做一件事：把自己的 pid 写下来再 exec 成 python（pid 不变）。
# 有 scope 时 $! 是 systemd-run 而不是 python，采 RSS/cgroup 必须认准
# 真正的应用进程，不能拿包装进程的数字充数。
if [ "$LIMIT_MODE" = scope-128M-1cpu ]; then
	systemd-run --user --scope -q -p MemoryMax=128M -p CPUQuota=100% \
		bash -c 'echo $$ > app.pid; exec "$@"' _ "$PY" -u app.py >run.log 2>&1 &
else
	bash -c 'echo $$ > app.pid; exec "$@"' _ "$PY" -u app.py >run.log 2>&1 &
fi
PID=$!
echo "$PID" >pid

APP_PID=""
for _ in $(seq 1 40); do
	if [ -s app.pid ]; then
		APP_PID=$(cat app.pid)
		break
	fi
	sleep 0.1
done
APP_PID=${APP_PID:-$PID}
echo "$APP_PID" >app.pid.resolved

# --- 采样小工具（全部容忍进程已死/文件不存在：OOM 正是要测的结局）-----------
proc_field() { # $1=字段名（如 VmRSS），输出 KB 数或空
	awk -v k="$1:" '$1 == k {print $2}' "/proc/$APP_PID/status" 2>/dev/null || true
}
cg_dir() { # 应用进程所在的 cgroup v2 目录，读不到输出空
	local rel
	rel=$(awk -F: '$1 == "0" {print $3}' "/proc/$APP_PID/cgroup" 2>/dev/null) || rel=""
	if [ -n "$rel" ] && [ -d "/sys/fs/cgroup$rel" ]; then
		echo "/sys/fs/cgroup$rel"
	fi
	return 0
}
cg_read() { # $1=memory.current 等文件名，输出内容或空
	local d
	d=$(cg_dir)
	if [ -n "$d" ] && [ -r "$d/$1" ]; then
		cat "$d/$1" 2>/dev/null || true
	fi
	return 0
}
cg_kb() { # 同 cg_read，但把字节换成 KB；非数字（max/缺失）输出空
	local v
	v=$(cg_read "$1")
	case "$v" in
	'' | *[!0-9]*) ;;
	*) echo $((v / 1024)) ;;
	esac
	return 0
}
cg_oom_kill() {
	cg_read memory.events | awk '$1 == "oom_kill" {print $2}'
	return 0
}

for _ in $(seq 1 40); do
	grep -q "listening on" run.log 2>/dev/null && break
	sleep 0.5
done

PRESENT=$(grep -c "listening on" run.log || true)
if [ "$PRESENT" = "0" ]; then
	echo "SUMMARY mode=$MODE limit=$LIMIT_MODE FAILED to start"
	tail -20 run.log
	kill "$APP_PID" "$PID" 2>/dev/null || true
	exit 1
fi

# 空载采样两个点：5 秒是启动峰值还没还回去的样子；核心在启动后约 15 秒
# 做一次 FreeOSMemory，20 秒的数才是稳态。只报 5 秒会把空载高估一截。
sleep 5
IDLE5=$(proc_field VmRSS)
sleep 15
IDLE20=$(proc_field VmRSS)
CG_IDLE_KB=$(cg_kb memory.current)

# 采样器：0.2 秒一次，只记 RSS 峰值（cgroup 峰值由 memory.peak 记，
# 它从 scope 创建起算，含启动解包那一下，比采样器可靠）。
(
	while [ -d "/proc/$APP_PID" ]; do
		awk '/VmHWM/{print $2}' "/proc/$APP_PID/status" 2>/dev/null >>hwm.txt || true
		sleep 0.2
	done
) &
MON=$!

# 并发压测：24 个 worker，30 秒，健康接口 + 首页 + 404。
seq 1 24 | xargs -P 24 -I{} bash -c '
	end=$((SECONDS+30))
	while [ $SECONDS -lt $end ]; do
		curl -s -o /dev/null --max-time 5 http://127.0.0.1:'"$PORT"'/health
		curl -s -o /dev/null --max-time 5 http://127.0.0.1:'"$PORT"'/
		curl -s -o /dev/null --max-time 5 http://127.0.0.1:'"$PORT"'/missing
	done' || true

sleep 1
kill "$MON" 2>/dev/null || true

# 压测后验活：/health 和订阅路径各打 5 次，记录状态码、数非 200。
# 只看进程还活着不够——连接名额被占满时进程活着但全是 503，
# 订阅路径 404 则说明核心没真正起来（或只剩 decoy）。
case "$API_PATH" in
/*) SUB_PATH=$API_PATH ;;
*) SUB_PATH=/$API_PATH ;;
esac
NON200=0
CODES=""
for path in /health "$SUB_PATH"; do
	for _ in 1 2 3 4 5; do
		code=$(curl -s -o /dev/null --max-time 5 -w '%{http_code}' \
			"http://127.0.0.1:$PORT$path" 2>/dev/null) || code=""
		code=${code:-000}
		CODES="$CODES $path:$code"
		if [ "$code" != "200" ]; then
			NON200=$((NON200 + 1))
		fi
	done
done
echo "STATUS_CHECK codes:$CODES non200=$NON200"

PEAK=""
if [ -s hwm.txt ]; then
	PEAK=$(sort -n hwm.txt | tail -1)
fi
RSS_END=$(proc_field VmRSS)
THREADS=$(proc_field Threads)
LIMIT=$(grep -m1 "^CONN_LIMIT" run.log || true)
CG_CURRENT_KB=$(cg_kb memory.current)
CG_PEAK_KB=$(cg_kb memory.peak)
CG_OOM_KILL=$(cg_oom_kill)
CG_EVENTS=$(cg_read memory.events | tr '\n' ' ')
echo "CGROUP dir=$(cg_dir) current_kb=${CG_CURRENT_KB:-na} peak_kb=${CG_PEAK_KB:-na} oom_kill=${CG_OOM_KILL:-na} events=${CG_EVENTS:-na}"

echo "SUMMARY mode=$MODE limit=$LIMIT_MODE idle5_kb=${IDLE5:-na} idle20_kb=${IDLE20:-na} cg_idle_kb=${CG_IDLE_KB:-na} peak_kb=${PEAK:-na} cg_peak_kb=${CG_PEAK_KB:-na} end_kb=${RSS_END:-na} threads=${THREADS:-na} non200=$NON200 oom_kill=${CG_OOM_KILL:-na} ${LIMIT}"
kill "$APP_PID" "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
