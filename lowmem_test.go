package main

import (
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"
)

// --- 128 MB 专用档的开关与数值 ------------------------------------------

func TestLowMemWantedByCgroup(t *testing.T) {
	t.Setenv("LOW_MEM", "")
	cases := []struct {
		limit int64
		want  bool
	}{
		{0, false},         // 无限额：不乱猜
		{96 << 20, true},   // 比 128 MB 还小
		{128 << 20, true},  // 常见面板值
		{134217728, true},  // 128M + 一点余量
		{160 << 20, true},  // 上界含在档内
		{161 << 20, false}, // 刚刚越过
		{256 << 20, false}, // 256 MB 走原分段表
		{1 << 30, false},   // 大机器
	}
	for _, c := range cases {
		if got := lowMemWanted(c.limit); got != c.want {
			t.Errorf("lowMemWanted(%d) = %v, want %v", c.limit, got, c.want)
		}
	}
}

func TestLowMemExplicit(t *testing.T) {
	cases := []struct {
		raw     string
		on, set bool
	}{
		{"", false, false},
		{"1", true, true},
		{"true", true, true},
		{"on", true, true},
		{"YES", true, true},
		{"0", false, true},
		{"off", false, true},
		{"false", false, true},
		{"128", true, true},
		{"maybe", false, false},
	}
	for _, c := range cases {
		t.Setenv("LOW_MEM", c.raw)
		on, set := lowMemExplicit()
		if on != c.on || set != c.set {
			t.Errorf("LOW_MEM=%q -> (%v,%v), want (%v,%v)", c.raw, on, set, c.on, c.set)
		}
	}
}

func TestLowMemTier(t *testing.T) {
	if f, g, c := lowMemTier(128 << 20); f != 0.34 || g != 50 || c != 48 {
		t.Fatalf("tier(128MB) = %v/%d/%d, want 0.34/50/48", f, g, c)
	}
	if f, g, c := lowMemTier(112 << 20); f != 0.30 || g != 40 || c != 32 {
		t.Fatalf("tier(112MB) = %v/%d/%d, want 0.30/40/32", f, g, c)
	}
	if f, g, c := lowMemTier(80 << 20); f != 0.28 || g != 30 || c != 24 {
		t.Fatalf("tier(80MB) = %v/%d/%d, want 0.28/30/24", f, g, c)
	}
}

// 缓冲区尺寸必须随 lowMemMode 变，否则 32 KiB 的 relay 块会跟着连接数放大。
func TestLowMemBuffers(t *testing.T) {
	defer func(prev bool) { lowMemMode = prev }(lowMemMode)

	lowMemMode = false
	if got := lowMemChunk(); got != 32<<10 {
		t.Fatalf("lowMemChunk(off) = %d, want 32768", got)
	}
	if got := lowMemHeadLimit(); got != 32<<10 {
		t.Fatalf("lowMemHeadLimit(off) = %d, want 32768", got)
	}
	if got := lowMemDrainLimit(); got != 1<<20 {
		t.Fatalf("lowMemDrainLimit(off) = %d, want 1048576", got)
	}

	lowMemMode = true
	if got := lowMemChunk(); got != 16<<10 {
		t.Fatalf("lowMemChunk(on) = %d, want 16384", got)
	}
	if got := lowMemHeadLimit(); got != 16<<10 {
		t.Fatalf("lowMemHeadLimit(on) = %d, want 16384", got)
	}
	if got := lowMemDrainLimit(); got != 256<<10 {
		t.Fatalf("lowMemDrainLimit(on) = %d, want 262144", got)
	}
}

// tuneRuntime 在 128 MB 下要把三项都定好，并且不覆盖操作员自己设的值。
func TestTuneRuntimeAppliesLowMem(t *testing.T) {
	defer func(prev bool) { lowMemMode = prev }(lowMemMode)
	// 让 cgroup 读到一个固定值：测试用的假目录。
	dir := tempDirRetry(t)
	if err := os.WriteFile(dir+"/memory.max", []byte("134217728\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prevRoot := cgroupRoot
	cgroupRoot = dir
	defer func() { cgroupRoot = prevRoot }()

	t.Setenv("LOW_MEM", "1")
	t.Setenv("GOMEMLIMIT", "1")
	t.Setenv("GOGC", "")
	t.Setenv("GOMAXPROCS", "")
	t.Setenv("CONN_LIMIT", "")

	prevHead, prevDrain, prevRelay := maxRequestHead, maxBodyDrain, relayHeadLimit
	tuneRuntime()
	defer func() {
		maxRequestHead, maxBodyDrain, relayHeadLimit = prevHead, prevDrain, prevRelay
	}()

	if !lowMemMode {
		t.Fatal("lowMemMode not set by LOW_MEM=1")
	}
	if maxRequestHead != 16<<10 || maxBodyDrain != 256<<10 || relayHeadLimit != 16<<10 {
		t.Fatalf("buffers not scaled: head=%d drain=%d relay=%d",
			maxRequestHead, maxBodyDrain, relayHeadLimit)
	}
	if got := os.Getenv("CONN_LIMIT"); got != "48" {
		t.Fatalf("CONN_LIMIT = %q, want 48", got)
	}

	// 操作员显式设置时不被覆盖。
	t.Setenv("CONN_LIMIT", "7")
	tuneRuntime()
	if got := os.Getenv("CONN_LIMIT"); got != "7" {
		t.Fatalf("CONN_LIMIT overridden to %q, want 7", got)
	}
}

// LOW_MEM=1 但读不到 cgroup 限额（面板不暴露、嵌套路径读不到）时，
// 三项核心参数必须按 128 MiB 假定值照常生效。旧代码每项都要求
// limit > 0，于是这个场景下只剩小缓冲，堆/GC/连接全按大机器跑。
func TestTuneRuntimeLowMemWithoutCgroupLimit(t *testing.T) {
	defer func(prev bool) { lowMemMode = prev }(lowMemMode)
	defer func(prev [6]int64) {
		tunedCgroupLimit, tunedEffectiveLimit, tunedMemLimit = prev[0], prev[1], prev[2]
		tunedGOGC, tunedGOMAXPROCS, tunedConnLimit = int(prev[3]), int(prev[4]), int(prev[5])
	}([6]int64{tunedCgroupLimit, tunedEffectiveLimit, tunedMemLimit,
		int64(tunedGOGC), int64(tunedGOMAXPROCS), int64(tunedConnLimit)})

	// 空的假 cgroup 树 + 不存在的 proc 文件：limit 必然读成 0，
	// 不受跑测试这台机器的真实 cgroup 影响。
	dir := tempDirRetry(t)
	prevRoot, prevProc := cgroupRoot, procSelfCgroup
	cgroupRoot, procSelfCgroup = dir, filepath.Join(dir, "no-such-proc-file")
	defer func() { cgroupRoot, procSelfCgroup = prevRoot, prevProc }()

	prevHead, prevDrain, prevRelay := maxRequestHead, maxBodyDrain, relayHeadLimit
	defer func() {
		maxRequestHead, maxBodyDrain, relayHeadLimit = prevHead, prevDrain, prevRelay
	}()
	// debug 设置是进程全局的，测完必须还回去，别污染后面的测试。
	prevMem := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(prevMem)
	prevGOGC := debug.SetGCPercent(100)
	defer debug.SetGCPercent(prevGOGC)
	prevProcs := runtime.GOMAXPROCS(0)
	defer runtime.GOMAXPROCS(prevProcs)

	t.Setenv("LOW_MEM", "1")
	t.Setenv("GOMEMLIMIT", "")
	t.Setenv("GOGC", "")
	t.Setenv("GOMAXPROCS", "")
	t.Setenv("CONN_LIMIT", "")

	tuneRuntime()

	if !lowMemMode {
		t.Fatal("lowMemMode not set by LOW_MEM=1")
	}
	if tunedCgroupLimit != 0 || tunedEffectiveLimit != 128<<20 {
		t.Fatalf("cgroup/effective = %d/%d, want 0/%d",
			tunedCgroupLimit, tunedEffectiveLimit, 128<<20)
	}
	effective := int64(128 << 20)
	wantMem := int64(float64(effective) * 0.34)
	if tunedMemLimit != wantMem {
		t.Fatalf("tunedMemLimit = %d, want %d", tunedMemLimit, wantMem)
	}
	if got := debug.SetMemoryLimit(-1); got != wantMem {
		t.Fatalf("runtime memory limit = %d, want %d", got, wantMem)
	}
	if tunedGOGC != 50 {
		t.Fatalf("tunedGOGC = %d, want 50", tunedGOGC)
	}
	if got := os.Getenv("CONN_LIMIT"); got != "48" || tunedConnLimit != 48 {
		t.Fatalf("CONN_LIMIT = %q (tuned %d), want 48", got, tunedConnLimit)
	}
	if tunedGOMAXPROCS != 2 || runtime.GOMAXPROCS(0) != 2 {
		t.Fatalf("GOMAXPROCS = %d (tuned %d), want 2",
			runtime.GOMAXPROCS(0), tunedGOMAXPROCS)
	}
}

// /proc/self/cgroup 的形状解析：v2 一行、v1 多控制器一行。
func TestParseProcSelfCgroup(t *testing.T) {
	v2, v1 := parseProcSelfCgroup("0::/system.slice/pterodactyl.service\n")
	if v2 != "/system.slice/pterodactyl.service" || len(v1) != 0 {
		t.Fatalf("v2 parse = %q/%v", v2, v1)
	}
	v2, v1 = parseProcSelfCgroup(
		"5:memory:/docker/abc\n4:cpu,cpuacct:/docker/abc\n0::/\n")
	if v2 != "/" || v1["memory"] != "/docker/abc" || v1["cpu"] != "/docker/abc" {
		t.Fatalf("v1 parse = %q/%v", v2, v1)
	}
	v2, v1 = parseProcSelfCgroup("garbage\n\n")
	if v2 != "" || len(v1) != 0 {
		t.Fatalf("garbage parse = %q/%v, want empty", v2, v1)
	}
}

// 祖先链：从进程自己的 cgroup 一路走到挂载根，顺序由近到远。
func TestCgroupAncestorDirs(t *testing.T) {
	got := cgroupAncestorDirs("/sys/fs/cgroup", "/a/b/c")
	want := []string{
		"/sys/fs/cgroup/a/b/c", "/sys/fs/cgroup/a/b",
		"/sys/fs/cgroup/a", "/sys/fs/cgroup",
	}
	if len(got) != len(want) {
		t.Fatalf("ancestors = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ancestors[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	if got := cgroupAncestorDirs("/sys/fs/cgroup", ""); len(got) != 1 ||
		got[0] != "/sys/fs/cgroup" {
		t.Fatalf("empty rel ancestors = %v, want just root", got)
	}
	// ".." 不能爬出挂载根。
	if got := cgroupAncestorDirs("/root", "/a/../../etc"); got[len(got)-1] != "/root" {
		t.Fatalf("dotdot ancestors = %v, want clamped at root", got)
	}
}

// 嵌套 cgroup：根上是 max、切片层有限额时，限额必须被读到。
// 这是旧实现漏掉的形状，也是"有的服务器起不来"的主因之一。
func TestCgroupLimitsNested(t *testing.T) {
	root := tempDirRetry(t)
	leaf := filepath.Join(root, "slice", "container")
	if err := os.MkdirAll(leaf, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "memory.max"), "max\n")
	write(filepath.Join(root, "slice", "memory.max"), "268435456\n")
	write(filepath.Join(leaf, "memory.max"), "134217728\n")
	write(filepath.Join(root, "cpu.max"), "max 100000\n")
	write(filepath.Join(root, "slice", "cpu.max"), "200000 100000\n")
	write(filepath.Join(leaf, "cpu.max"), "50000 100000\n")
	proc := filepath.Join(root, "proc-cgroup")
	write(proc, "0::/slice/container\n")

	prevRoot, prevProc := cgroupRoot, procSelfCgroup
	cgroupRoot, procSelfCgroup = root, proc
	defer func() { cgroupRoot, procSelfCgroup = prevRoot, prevProc }()

	if got := cgroupMemoryLimit(); got != 134217728 {
		t.Fatalf("nested memory limit = %d, want 134217728", got)
	}
	// 0.5 核向上取整为 1；切片层的 2 核不能盖掉容器层的 0.5。
	if got := cgroupCPUQuota(); got != 1 {
		t.Fatalf("nested cpu quota = %d, want 1", got)
	}
}

// v1 形状：memory/cpu 控制器各自的嵌套路径。
func TestCgroupLimitsV1Nested(t *testing.T) {
	root := tempDirRetry(t)
	memLeaf := filepath.Join(root, "memory", "docker", "abc")
	cpuLeaf := filepath.Join(root, "cpu", "docker", "abc")
	for _, d := range []string{memLeaf, cpuLeaf} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "memory", "memory.limit_in_bytes"),
		"9223372036854771712\n")
	write(filepath.Join(memLeaf, "memory.limit_in_bytes"), "134217728\n")
	write(filepath.Join(cpuLeaf, "cpu.cfs_quota_us"), "150000\n")
	write(filepath.Join(cpuLeaf, "cpu.cfs_period_us"), "100000\n")
	proc := filepath.Join(root, "proc-cgroup")
	write(proc, "5:memory:/docker/abc\n4:cpu,cpuacct:/docker/abc\n")

	prevRoot, prevProc := cgroupRoot, procSelfCgroup
	cgroupRoot, procSelfCgroup = root, proc
	defer func() { cgroupRoot, procSelfCgroup = prevRoot, prevProc }()

	if got := cgroupMemoryLimit(); got != 134217728 {
		t.Fatalf("v1 nested memory limit = %d, want 134217728", got)
	}
	if got := cgroupCPUQuota(); got != 2 {
		t.Fatalf("v1 nested cpu quota = %d, want 2", got)
	}
}

// per-IP 上限随全局上限走：全局一半，夹在 [8, 32]。
func TestPerIPConnLimit(t *testing.T) {
	cases := []struct {
		global int // 0 = 无信号量
		want   int
	}{
		{0, 32}, {48, 24}, {24, 12}, {16, 8}, {12, 6}, {256, 32}, {64, 32}, // fix7 C small-tier half
	}
	for _, c := range cases {
		s := &runtimeState{}
		if c.global > 0 {
			s.connSem = make(chan struct{}, c.global)
		}
		if got := s.perIPConnLimit(); got != c.want {
			t.Errorf("perIPConnLimit(global=%d) = %d, want %d",
				c.global, got, c.want)
		}
	}
}
