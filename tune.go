package main

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
)

// Container-aware runtime tuning.
//
// A Pterodactyl (Pterodactyl server is a container with a hard memory and CPU quota,
// usually far below what the host advertises. Go reads neither quota by
// default: it sizes itself from the *host's* total RAM and CPU count, so inside
// a 256 MB / 1-core allocation it happily grows a heap sized for a 32 GB
// machine. The observable results are:
//
//   * RSS climbs until the cgroup kills the process (OOM kill, no trace, not
//     even a log line -- which also violates the "logs stay clean" requirement
//     because there is nothing to see at all);
//   * the GC target sits above the limit, so every GC cycle is the losing side
//     of a fight it cannot win;
//   * GOMAXPROCS matches host cores, so N OS threads thrash over one core's
//     worth of quota, and the scheduler spends its budget on preemption.
//
// Reading the quota once at startup and setting GOMEMLIMIT / GOMAXPROCS to it
// fixes all three.
//
// The fraction is not constant. A fixed 0.62 leaves ~79 MB of heap on a 128 MB
// allocation, which sounds fine until the runtime's own non-heap memory is
// counted: goroutine stacks, span metadata, the zstd decoder arena, and the
// per-connection buffers (CONN_LIMIT x 2 x 4 KiB) all sit outside the Go heap
// and outside GOMEMLIMIT. On 256 MB that overhead fit in the remaining 38%; on
// 128 MB the same 38% is 49 MB and the process gets killed while the heap still
// looks healthy.
//
// So small allocations get a smaller fraction and a matching connection
// ceiling: the goal is to survive at 128 MB, not to use every byte of it.

const (
	// Bands, largest limit first. The first match wins.
	//
	//   limit >= 512 MB : 0.80, overhead is a rounding error
	//   limit >= 256 MB : 0.72, the measured optimum
	//   limit >= 192 MB : 0.66
	//   limit >= 176 MB : 0.50, the last band before the 128 MB profile
	//   128-176 MB      : the low-memory profile (lowmem.go), not this table
	//   below 128 MB    : the low-memory profile, smallest tier
	memFractionLarge  = 0.80
	memFractionNormal = 0.72
	memFractionSmall  = 0.66
	memFractionTight  = 0.45
	memFractionFloor  = 0.40

	// A heap limit below this is worse than none: the runtime spends its whole
	// budget in GC and never finishes starting. 20 MiB, not 32: at 32 the
	// sub-107 MB tiers computed a target under the floor and got no limit
	// at all -- the smaller the machine, the less protection it had.
	minHeapTarget = 20 << 20
)

// cgroupRoot is a variable so the parsers can be unit-tested against a fixture
// tree instead of the live one.
var cgroupRoot = "/sys/fs/cgroup"

// procSelfCgroup names the file that says which cgroup this process is
// actually in. A variable for the same reason as cgroupRoot.
var procSelfCgroup = "/proc/self/cgroup"

func readFileTrim(path string) (string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// parseProcSelfCgroup parses /proc/self/cgroup content into the v2 path
// (the "0::/path" line) and the v1 controller paths ("5:memory:/path",
// "4:cpu,cpuacct:/path"). Pure, so the shapes panels actually produce
// can be unit-tested without a container.
func parseProcSelfCgroup(content string) (v2 string, v1 map[string]string) {
	v1 = make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(parts) < 3 {
			continue
		}
		controllers, cpath := parts[1], strings.TrimSpace(parts[2])
		if controllers == "" {
			v2 = cpath
			continue
		}
		for _, c := range strings.Split(controllers, ",") {
			v1[c] = cpath
		}
	}
	return v2, v1
}

// cgroupAncestorDirs lists root+rel, then each parent up to root itself.
// The limit that binds a process is the smallest value on that chain:
// a panel may set memory.max on the container's slice while the mount
// root still reads "max", which is exactly the shape the old root-only
// read missed (limit came back 0, low-memory profile never engaged,
// heap sized for the host, OOM kill with no log).
func cgroupAncestorDirs(root, rel string) []string {
	root = strings.TrimSuffix(root, "/")
	rel = path.Clean("/" + rel)
	var dirs []string
	for {
		if rel == "/" {
			dirs = append(dirs, root)
			break
		}
		dirs = append(dirs, root+rel)
		rel = path.Dir(rel)
	}
	return dirs
}

func cgroupSelfPaths() (string, map[string]string) {
	b, err := os.ReadFile(procSelfCgroup)
	if err != nil {
		return "", nil
	}
	return parseProcSelfCgroup(string(b))
}

// cgroupMemoryLimit returns the memory ceiling in bytes, or 0 when unlimited.
// Handles both cgroup v2 (memory.max) and v1 (memory.limit_in_bytes),
// including the container's own nested path: every ancestor of the
// process's cgroup is read and the smallest finite value wins.
func cgroupMemoryLimit() int64 {
	v2Path, v1Paths := cgroupSelfPaths()
	var best int64
	consider := func(file string) {
		v, ok := readFileTrim(file)
		if !ok || v == "" || v == "max" {
			return
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return
		}
		// v1 reports a huge sentinel when unlimited.
		if n >= 1<<60 {
			return
		}
		if best == 0 || n < best {
			best = n
		}
	}
	for _, dir := range cgroupAncestorDirs(cgroupRoot, v2Path) {
		consider(dir + "/memory.max")
	}
	for _, dir := range cgroupAncestorDirs(cgroupRoot+"/memory", v1Paths["memory"]) {
		consider(dir + "/memory.limit_in_bytes")
	}
	return best
}

// cgroupCPUQuota returns the effective CPU limit in whole cores, or 0.
// v2: "max 100000" or "50000 100000";  v1: cfs_quota_us / cfs_period_us.
// Like the memory limit, every ancestor is read and the smallest
// quota/period ratio wins -- a slice-level cpu.max binds just as hard
// as one on the container itself.
func cgroupCPUQuota() int {
	v2Path, v1Paths := cgroupSelfPaths()
	var best float64
	consider := func(quota, period int64) {
		if quota <= 0 || period <= 0 {
			return
		}
		ratio := float64(quota) / float64(period)
		if best == 0 || ratio < best {
			best = ratio
		}
	}
	for _, dir := range cgroupAncestorDirs(cgroupRoot, v2Path) {
		v, ok := readFileTrim(dir + "/cpu.max")
		if !ok || v == "" {
			continue
		}
		fields := strings.Fields(v)
		if len(fields) != 2 || fields[0] == "max" {
			continue
		}
		quota, err1 := strconv.ParseInt(fields[0], 10, 64)
		period, err2 := strconv.ParseInt(fields[1], 10, 64)
		if err1 == nil && err2 == nil {
			consider(quota, period)
		}
	}
	for _, dir := range cgroupAncestorDirs(cgroupRoot+"/cpu", v1Paths["cpu"]) {
		quotaRaw, ok1 := readFileTrim(dir + "/cpu.cfs_quota_us")
		periodRaw, ok2 := readFileTrim(dir + "/cpu.cfs_period_us")
		if !ok1 || !ok2 {
			continue
		}
		quota, err1 := strconv.ParseInt(quotaRaw, 10, 64)
		period, err2 := strconv.ParseInt(periodRaw, 10, 64)
		if err1 == nil && err2 == nil {
			consider(quota, period)
		}
	}
	if best == 0 {
		return 0
	}
	cores := int(best)
	if float64(cores) < best {
		cores++
	}
	if cores < 1 {
		cores = 1
	}
	return cores
}

// heapFraction picks the share of the container limit that may become Go heap.
//
// The bands are not arbitrary: each one was chosen so that the *non-heap* part
// of the process -- runtime metadata, goroutine stacks, the zstd decoder arena,
// the connection buffers -- still fits in what is left. See the comment on the
// constants above for the arithmetic.
func heapFraction(limit int64) float64 {
	// 128 MB 专用档：堆只拿 0.34，剩下的留给核心镜像、启动器和 QUIC 缓冲。
	// 这一档由 lowMemMode 决定（LOW_MEM=1 或 cgroup <= 160 MB），不看
	// limit 的具体数值，因为面板报的限额可能是 128M 也可能是 134217728+ε。
	if lowMemMode {
		fraction, _, _ := lowMemTier(limit)
		return fraction
	}
	switch {
	case limit >= 512<<20:
		return memFractionLarge
	case limit >= 256<<20:
		return memFractionNormal
	case limit >= 192<<20:
		return memFractionSmall
	case limit >= 176<<20:
		return memFractionTight
	default:
		return memFractionFloor
	}
}

// connCeilingFor sizes the accepted-connection ceiling against the same limit.
//
// Every accepted socket costs a goroutine (2 KiB stack, grows) plus two 4 KiB
// buffers, so the ceiling is really a memory setting wearing a concurrency name.
// 256 was chosen for a 256-512 MB box; on 128 MB that is ~4-6 MB of buffers plus
// the stacks, which is a quarter of what is left after the heap.
func connCeilingFor(limit int64) int {
	if lowMemMode {
		_, _, conns := lowMemTier(limit)
		return conns
	}
	switch {
	case limit <= 0:
		return 256
	case limit >= 512<<20:
		return 512
	case limit >= 256<<20:
		return 256
	case limit >= 192<<20:
		return 192
	case limit >= 176<<20:
		// 176-192 MB 是最后一段“宽裕”的区间，256 太大，128 太小。
		return 96
	default:
		return 48
	}
}

// The values tuneRuntime actually applied, recorded for diagMap.
// "low_mem=true" alone could not distinguish "profile engaged" from
// "profile wanted but cgroup unreadable, so nothing was set" -- which
// was the common failure. Zero mem_limit means no soft limit is set.
var (
	tunedCgroupLimit    int64
	tunedEffectiveLimit int64
	tunedMemLimit       int64
	tunedGOGC           int
	tunedGOMAXPROCS     int
	tunedConnLimit      int
)

// tuneRuntime applies the container's quota to the Go runtime. Explicit
// environment variables always win, so an operator can override either one.
func tuneRuntime() {
	// --- 128 MB profile, decided first ---
	//
	// Everything below reads lowMemMode (buffers, head limits, GC target), so it
	// has to be settled before the first allocation the profile cares about.
	limit := cgroupMemoryLimit()
	lowMemMode = lowMemWanted(limit)
	if lowMemMode {
		maxRequestHead = lowMemHeadLimit()
		maxBodyDrain = lowMemDrainLimit()
		relayHeadLimit = lowMemHeadLimit()
	}

	// The effective limit is what the tuning below is sized against.
	// LOW_MEM=1 exists for panels that expose no cgroup limit at all;
	// the old code then skipped GOMEMLIMIT/GOGC/CONN_LIMIT entirely
	// (each was gated on limit > 0), so the profile shrank the buffers
	// and nothing else. An explicit low-memory request with no readable
	// limit is sized as the 128 MB machine it claims to be.
	effective := limit
	if lowMemMode && effective == 0 {
		effective = 128 << 20
	}
	tunedCgroupLimit = limit
	tunedEffectiveLimit = effective

	// --- memory ---
	// Explicit knobs are read through bootEnvRaw, not
	// os.Getenv (hunt7 team07 P1): the classic launcher
	// setenvs its file-header GOMEMLIMIT/GOGC/GOMAXPROCS/
	// CONN_LIMIT into libc environ before dlopen, which the
	// Go runtime's exec-time snapshot never sees. Judging
	// "explicit" by os.Getenv alone silently overwrote all
	// four header knobs with tier values. A libc-only value
	// also has to be applied by hand below -- the runtime
	// never sized itself by it.
	tunedMemLimit = 0
	if cur := debug.SetMemoryLimit(-1); cur < 1<<62 {
		tunedMemLimit = cur
	}
	memApplied := false
	if raw := bootEnvRaw("GOMEMLIMIT"); raw != "" {
		if v, ok := parseGoMemLimit(raw); ok {
			memApplied = true
			if v < 0 { // off
				debug.SetMemoryLimit(1 << 62)
				tunedMemLimit = 0
			} else {
				debug.SetMemoryLimit(v)
				tunedMemLimit = v
			}
		} else {
			operatorWarnf("GOMEMLIMIT %q is not a size or off; using the tier value", raw)
			if effective == 0 {
				// Roomy, no tier to fall back to: clear
				// whatever the runtime applied from the
				// exec spelling instead of keeping a
				// refused soft limit (hunt9 team07 P3-4).
				debug.SetMemoryLimit(1 << 62)
				tunedMemLimit = 0
			}
		}
	}
	if !memApplied && effective > 0 {
		target := int64(float64(effective) * heapFraction(effective))
		if target > minHeapTarget {
			debug.SetMemoryLimit(target)
			tunedMemLimit = target
		}
	}

	// Deliberately does NOT touch GOGC on a roomy box.
	//
	// Raising it to 200 was measured on this box: peak RSS 126 -> 166 MB and
	// throughput 16.8k -> 15.0k req/s, i.e. worse on both counts. The idea that
	// "GOMEMLIMIT caps RSS so a laxer GC is free" does not survive measurement
	// -- the extra live heap costs cache locality. GOMEMLIMIT alone is what
	// keeps the process inside the container.
	//
	// The other direction is worth it on a small box, though: the default
	// GOGC=100 lets the heap double between cycles, which GOMEMLIMIT then has to
	// fight. A tighter target trades throughput for never touching the limit at
	// all. 128 MB is that case, but 30 overdid it: GC cycles ran ~3x as
	// often as default on the one core that also does TLS and QUIC. 50
	// (a cycle after ~22 MB of growth on a 43.5 MB heap) keeps most of
	// the headroom at roughly half the GC CPU.
	if tunedGOGC == 0 {
		tunedGOGC = 100
	}
	gogcApplied := false
	if raw := bootEnvRaw("GOGC"); raw != "" {
		if v, ok := parseGoGCPercent(raw); ok {
			// Apply, don't just record: a file-header GOGC
			// never reached the runtime (see memory above).
			debug.SetGCPercent(v)
			tunedGOGC = v
			gogcApplied = true
		} else {
			operatorWarnf("GOGC %q is not a positive number or off; using the tier value", raw)
			if !lowMemMode && (effective == 0 || effective >= 96<<20) {
				// Roomy rejected value: the runtime may
				// be running the launcher's rewritten
				// exec spelling (or GOGC=0's GC-every-
				// alloc); land the default explicitly.
				debug.SetGCPercent(100)
				tunedGOGC = 100
			}
		}
	}
	if gogcApplied {
		// explicit value landed; tier does not override
	} else if lowMemMode {
		_, gogc, _ := lowMemTier(effective)
		debug.SetGCPercent(gogc)
		tunedGOGC = gogc
	} else if effective > 0 && effective < 96<<20 {
		debug.SetGCPercent(50)
		tunedGOGC = 50
	}

	// --- connection ceiling ---
	//
	// rt0 reads CONN_LIMIT into app.connSem; when the environment did not set
	// one, adopt the value this function derived. Written as an environment
	// variable so the operator's own setting still wins by simply existing.
	raw := bootEnvRaw("CONN_LIMIT")
	connFromEnv := raw != ""
	if raw == "" {
		// Console-saved CONN_LIMIT: tuneRuntime runs before the
		// settings load, so read the sealed layer directly
		// (same direct read as LOW_MEM). The derived tier value
		// used to be published into the environ first and then
		// shadow the console value forever.
		raw = strings.TrimSpace(bootSettings()["CONN_LIMIT"])
	}
	if raw == "" {
		n := connCeilingFor(effective)
		_ = envSet("CONN_LIMIT", strconv.Itoa(n))
		noteSelfPublishedEnv("CONN_LIMIT", strconv.Itoa(n))
		tunedConnLimit = n
	} else if n, err := strconv.Atoi(raw); err == nil && n > 0 {
		if n > 4096 {
			n = 4096
		}
		// Publish the effective value for rt0's environ read,
		// recorded as self-published so the console field is
		// not panel-locked by our own write. A genuine panel
		// or classic file-header value already in the environ
		// is left untouched and stays panel-managed (the
		// header value lives only in libc environ, which is
		// why this checks connFromEnv, not os.Getenv).
		if !connFromEnv {
			_ = envSet("CONN_LIMIT", strconv.Itoa(n))
			noteSelfPublishedEnv("CONN_LIMIT", strconv.Itoa(n))
		}
		tunedConnLimit = n
	} else {
		// Typo fallback is the tier value, never a flat 256:
		// on a 128 MB box 256 connections is the OOM the tier
		// exists to prevent.
		n := connCeilingFor(effective)
		operatorWarnf("CONN_LIMIT %q is not a positive number; using the tier value %d", raw, n)
		_ = envSet("CONN_LIMIT", strconv.Itoa(n))
		noteSelfPublishedEnv("CONN_LIMIT", strconv.Itoa(n))
		tunedConnLimit = n
	}

	// --- CPU ---
	//
	// The quota is what the container may use; the host's core count is
	// irrelevant to it. Taking the quota directly, with no floor, is what makes
	// startup responsive again: a host given four cores was running the whole
	// init -- three inbounds, key generation, a self-signed certificate -- on
	// the two it had been handed by a floor meant for single-core allocations.
	//
	// An extra P on top of a single-core quota is still worth it: one blocked
	// goroutine (a syscall, a cgo call) would otherwise stall the scheduler,
	// and at a quota of one that is the whole machine.
	//
	// The 128 MB profile caps at exactly two Ps, quota or no quota. The
	// old code only declined to raise 1 to 2, so a panel that hid its
	// CPU quota got one P per host core -- dozens of mcache/GC-worker
	// sets thrashing a 1-core allocation. Two is the floor the paragraph
	// above argues for and the ceiling the memory budget allows; the
	// second P's mcache costs a few MB and buys back the QUIC/TLS
	// latency a single P spent in GC assist.
	procsApplied := false
	if raw := bootEnvRaw("GOMAXPROCS"); raw != "" {
		if v, ok := parseGoMaxProcs(raw); ok {
			// File-header value: the runtime never saw it.
			setMaxProcs(v)
			procsApplied = true
		} else {
			operatorWarnf("GOMAXPROCS %q is not a positive number; using the tier value", raw)
		}
	}
	if !procsApplied {
		var cores int
		if lowMemMode {
			cores = 2
		} else {
			cores = cgroupCPUQuota()
			if cores <= 0 {
				cores = hostProcs()
			}
			if cores < 2 {
				cores = 2
			}
			if cores > hostProcs() {
				cores = hostProcs()
			}
		}
		if cores > 0 {
			setMaxProcs(cores)
		}
	}
	tunedGOMAXPROCS = runtime.GOMAXPROCS(0)

	// Node V8 cap, cgroup-auto tier included (hunt7 team07
	// P2-3): the thin/offline Node launchers only warn on
	// explicit LOW_MEM=1, so the default 128MB shape (cgroup
	// auto) ran the Node host uncapped and unwarned, and a
	// substring check let a 4096 cap pose as capped. The
	// core knows the full lowMemMode decision; warn here
	// with the cap value parsed, not substring-matched.
	// tuneRuntime runs before stealthBoot blanks argv, so
	// cmdline still carries any execArgv cap.
	if lowMemMode {
		exe, _ := os.Executable()
		cmdline, _ := os.ReadFile("/proc/self/cmdline")
		if nodeV8CapWarningNeeded(true, filepath.Base(exe),
			bootEnvRaw("NODE_OPTIONS"),
			strings.ReplaceAll(string(cmdline), "\x00", " ")) {
			operatorWarnf("low-memory profile: Node host has no effective V8 heap cap; restart with NODE_OPTIONS=--max-old-space-size=32 (cap covers the JS heap only)")
		}
	}
}
func hostProcs() int {
	n := 1
	if v, ok := readFileTrim("/proc/cpuinfo"); ok {
		n = strings.Count(v, "processor\t:") + strings.Count(v, "processor :")
		if n < 1 {
			n = 1
		}
	}
	return n
}

func setMaxProcs(n int) { runtime.GOMAXPROCS(n) }

func main() {}
