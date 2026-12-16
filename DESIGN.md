# 为什么不把隧道合并进核心

两张方案都实现过，这里是选型记录。

## 现状：两个模块，各自 dlopen

```
python3 app.py
  ├── dlopen(entry-0001.bin)        核心：sing-box、订阅、Driftline 游戏前端
  └── dlopen(entry-0002.bin)        隧道：cloudflared
```

启动器负责解密、映射、调用 `cf_start`。

### 为什么分开

**崩一个不会带走另一个。** 一台 CPU 跑不了隧道模块时，核心照常起来，订阅里少一个
节点而已。合并的话，同一个 `.so` 里的隧道代码崩了，核心也一起没了。

这条不是理论：确实有一台机器在 `dlopen` 隧道模块时 SIGILL，原因见下面。

### 代价

启动器要负责解密和解压，所以它有 800 多行而不是 40 行。

---

## 备选：单个 .so，隧道走 fork + execve

早期版本（`Python-Nodejs_Z-6mb`）的做法：把 cloudflared 的独立二进制加密进一个
loader，运行时解出来写进 memfd，然后 `execve("/proc/self/fd/N")`。

```
人工上传 librt-x86.so（24 MB）
  → 启动器 40 行，只做 dlopen + service_start
  → loader 内部解密，memfd + execve 跑 cloudflared
```

### 优点

**启动器极简。** 没有下载、没有解密、没有临时文件，`/tmp/.cache` 里干干净净。

**没有 dlopen 的信号问题。** `execve` 走内核的 ELF 加载器，不需要 Go 运行时在
宿主进程里跑 `.init_array`。

### 为什么不采用

**多一个进程。** `ps` 会看到 `python3 app.py` 之外的东西，即使 `comm` 可以改名，
`args` 和 `/proc/<pid>/exe` 仍然指向一个 fd。

**要上传 24 MB。** 现在的设计是上传两个小文件，其余下载。

### 什么时候值得换回去

- 面板只给一个端口，REALITY 拿不到独立端口
- 隧道必须稳定，不能因为 CPU 就整个不可用
- 不介意多一个进程

那时 `memfd + execve` 是最干净的进程内方案：磁盘上没有任何文件，
`/proc/<pid>/exe` 显示 `memfd:tunnel-bin (deleted)`。

---

## 已知的 SIGILL 与其成因

隧道模块在某些机器上一 `dlopen` 就 SIGILL（exit 132），核心模块在同一台机器上正常。

原因不是 Go 的代码生成，是 Go 运行时自带的一段 C：`x_cgo_sigaction` 用 `memset`
清一个结构体，gcc 把它向量化成 `vpxor`，编译期就焊进产物。加载时运行时第一件事
就是装信号处理器，第一条 `vpxor` 直接炸，隧道代码一行都跑不到。

`GODEBUG` 和 `GOAMD64` 都管不到它——两者约束的是 Go 的输出，不是 C 编译器已经
生成的指令。修法是 `CGO_CFLAGS="-march=x86-64 -maes -mno-avx -mno-avx2"`，CI 里
再数一遍该函数的 VEX 指令，非零就失败。

启动器另外在子进程里先试一次映射：子进程 SIGILL 只是一个退出码，主进程记
`LINK_FAIL=cpu` 并跳过隧道，核心照常启动。

---

## 名字的选择

磁盘名与 memfd 名分开选，因为两者被看的场合不同。

| 场合 | 核心 | 隧道 | 理由 |
|---|---|---|---|
| 磁盘（`/tmp/.cache`） | `entry-0001.bin` | `entry-0002.bin` | 缓存条目式名字，`.bin` 不声称格式 |
| memfd（`/proc/<pid>/maps`） | `librt.so.1` | `libnss_files.so.2` | 真库名，映射表里不起眼 |

磁盘名早先也用真 soname，想的是"目录里出现它们不需要解释"。但文件清单
这一关过不了：真 `librt.so.1` 是几十 KB 的 ELF，这份是约 7.5 MB 的非 ELF
数据（隧道那份约 17 MB，真 `libnss_files.so.2` 更小），`file` 与大小都
对不上名字声称的格式——假冒一个具体文件，比名字本身说明性更显眼。
缓存条目名不声称任何格式，几 MB 到十几 MB 的不透明数据在缓存目录里
毫无特别。memfd 名保留真 soname：它只出现在 maps 里，那里没有大小、
没有 `file` 输出，一个被映射后删掉的常见库名正是不起眼的形状；固定名
是设计（Node 版在 soname 与 `_rt.node`/`_nss.node` 之间随机选）。
旧部署磁盘上的假 soname 由启动器 `adopt()` 原地改名复用，不重新下载。

更早叫 `libjpeg.so.8.2.2` / `libpng16.so.16.40.0`，问题是一个跑 Python
脚本的进程不太可能去加载 jpeg 编解码器——名字本身引出一个不该有的疑问，
且同样是假冒具体库文件。

---

# 为什么重启之后服务起不来，以及为什么先这样

## 现状

`app.py` 在被加载五秒后，会被 `retire.go` 改写成 Driftline 游戏服务器本身：
与端口上正在服务的同一套单人纵版射击 + 排行榜 + JSON API + 公开健康检查
（`Server: Driftline/1.0`，`/ws` 游戏 socket，同端口 UDP 静默 telemetry，
分数持久化到 `.local/state/driftline.json`）。Python 启动器退役成 Python 版
游戏服务器，Node 启动器退役成 Node 版；模板里唯一的占位符 `__SITE_JSON__`
渲染为 `{}`，不带种子分数。

覆盖文件本身**不回拨 mtime**：一个刚部署/刚更新的游戏文件本来就该是最近的
时间，这才是自洽的故事。状态文件（`.c1`–`.c5`、`driftline.json`）、状态目录与
`.c7` 则一起抖进同一个"安装窗口"（2–14 天前、各自 ±1 小时抖动、带随机
纳秒尾巴）：整棵树同一个整秒、纳秒为零不是真实目录的样子。模块文件的
mtime 随机取 2–21 天前、同样带小数尾巴，与覆盖文件的部署日叙事重叠。`__pycache__` 一起删掉。
这一步的收益是文件本身只说明"这是一个游戏服务器"，而且它说的和端口上跑的
是同一件事。改不了的是 Birth 与 ctime：`utime` 动不了它们。

代价是重启：面板按一下 Start，跑起来的是 Driftline 游戏，代理不会回来。要恢复只能重新
上传 `app.py`。

## 为什么不做"自恢复"

自恢复的意思是让游戏服务器顺便把代理拉起来。问题在于模块文件现在的形态：

```
磁盘上的 entry-0001.bin  =  salt | nonce | XOR(zstd(ELF))   （v5，无魔数；v4 的 RTM4 前缀仍可读取）
```

那是密封容器，不是可加载的 ELF。`ctypes.CDLL()` 打不开它——真正的 ELF 是启动器在
`stage_module()` 里解出来、写到临时文件、加载后又删掉的。所以游戏服务器若要自恢复，
就得自带解密逻辑：约 60 行、还要 `import zstandard`、文件从 4.9 KB 涨到 8 KB，
里面出现 `unseal` 和 `zstandard` 两个词。那比"重启要手动传一次文件"更不值得。

## 唯一的替代：让 .so 自己解包

把密封放进一个可加载的 ELF 里，由它的 `.init_array` 解密后 `dlopen` 内嵌的 payload。
这样游戏服务器三行 `CDLL` 就能把服务拉起来，启动器也能从 819 行缩到 100 行。

6 MB 分支就是这么做的，它的 `pack.sh` 可以直接参考。

不做的原因只有一个，但是决定性的：

| | 现在 | 改成可加载 ELF |
|---|---|---|
| `file entry-0001.bin` | `data` | `ELF 64-bit LSB shared object` |
| `/proc/<pid>/maps` | `memfd:librt.so.1 (deleted)` | `**/tmp/.cache/entry-0001.bin**` |
| 体积 | 7.5 MB | 22 MB |

`maps` 那一行是重点。真实路径会出现在任何读映射表的地方，而现在那里只有一段
名字——没有路径，没有目录，没有"这个文件在哪"。这一条换"重启不用手动传文件"
不划算。

## 所以

重启之后重新上传 `app.py`。这是已知的、有意的取舍，不是遗漏。

如果哪天这个取舍变了（比如面板的 Start 按得很勤，或者能接受 `maps` 露出路径），
再按上面那条路改。

---

## Loader 设计约束（pack v3 现行版，按代码重核）

> 本节恢复上一版 DESIGN.md 全文的 Loader design bounds。12-10 版改写后该节整段消失，
> 但 `loader.c` 未变，约束仍适用。下面按现行 `pack.sh` / `tools/loader.c` /
> `tools/guard.c` / `tools/secure_arena.c` / `tools/pack3.py` / `tools/rtcrypto.py`
> 逐项重核后写出——旧表有数处与现行代码不符，已按代码改写，不原文照搬（见各节末尾的“与旧版不同”）。

### 编译期策略锁

| 项目 | 现行值 | 依据 |
|---|---|---|
| 压缩 | `zstd -22 --long=21`（2 MiB 窗口） | `tools/pack3.py:42-43, 57-58`（`LEVEL=22`，`WINDOW_LOG=21`）；`pack.sh` 头注释 |
| 解压窗口上限 | `ZSTD_D_WINDOW_LOG_MAX=21` | `tools/loader.c:74`；与 `--long` 锁步，大窗口载荷在解码时以 `windowTooLarge` 拒收（`pack3.py:54-55` 注释） |
| 外层 | AES-256-GCM（mbedtls，一次性 `auth_decrypt`，16 字节 tag 全量校验，失败则明文清零丢弃） | `tools/loader.c:352-390`（`layer_outer`） |
| 中层 | ChaCha20-Poly1305（RFC 8439） | `tools/rtc.c`；`tools/rtcrypto.py:16` 层序 |
| 内层 | ChaCha20 流异或白化 | `tools/loader.c`（`layer_inner`，`rtc_chacha20_xor`，`k0`） |
| 密钥 | 每层 32 字节，共 3 把：`K0/K1/K2 = SHA-256("lrt3|w| / lrt3|i| / lrt3|o|" ‖ salt ‖ master)` | `tools/loader.c`（`build_keys`）；`tools/rtcrypto.py:215-218` |
| Nonce / tag | 每层 nonce 12 字节（`nonce_o` / `nonce_i` / `nonce_w`），tag 16 字节；salt 16 字节；每构建随机 | `tools/loader.c:84-95`（MAT 偏移）；`tools/rtcrypto.py:161-173` |
| 分片 | 4 段，随机切点、乱序、每段 0–7 字节垃圾尾，盘上无魔数、无长度字段 | `tools/pack3.py:213-253`；`tools/loader.c:76`（`SEG_COUNT=4`） |
| 整包上限 | `MAX_BLOB = 64 MiB`，小于 64 字节或超过上限直接拒收 | `tools/loader.c:108, 282` |
| memfd 封条 | `WRITE\|SHRINK\|GROW\|SEAL` | `tools/loader.c:577-585`（`seal_image`）；只对 memfd 生效，见下 |

容器里没有任何东西在构建之间是稳定的：master key、salt、nonce、分片边界、分片顺序、
垃圾尾和两张掩码表每构建都重建，loader 需要的全部参数以掩码字节编进产物
（`pack.sh` 头注释；掩码块 `MAT_LEN=112`，`loader.c:77`）。

与旧版不同两处：①旧表称外层是“streaming”——现行代码是 `mbedtls_gcm_auth_decrypt`
一次性调用，tag 校验通过后才用明文，不是流式；②旧表“密钥：一页锁定页”无法核实——
密钥实际存在栈上的 `ctx_t` 里（`load_once` 的局部变量），`build_keys` 末尾把 `master`
与临时缓冲 `memset` 清零，`load_once` 末尾再清 `k0` / `k1` / `k2` 与掩码块
（`loader.c:624, 763-772`），没有“一页”的说法，这里不写。

### 明文驻留边界

| 阶段 | 边界 | 依据 |
|---|---|---|
| 整包缓冲 | 一次 secure arena 分配，大小 = 整包长度（`blob_len`）；`dlopen` 之后才清零释放 | `loader.c:673, 763-766` |
| 外层明文缓冲 | 一次 arena 分配，大小 = `inner_len`；在 `layer_outer` 内用后即释放（`dlopen` 之前） | `loader.c:362-387` |
| zstd 流缓冲 | 64 KiB 单缓冲（`expand` 的 `outbuf`），随解随写 memfd，用后释放 | `loader.c:450-505` |
| 密钥材料 | 栈上 `ctx_t`，`master` 与临时表在派生后 `memset` 清零；`k0` / `k1` / `k2` 与掩码块在 `load_once` 末尾清零 | `loader.c`（`build_keys` 末尾；`:763-772`） |
| 解密出的核心 | 只写进已加封条的 memfd，由 loader `dlopen`，loader 自己不映射它 | `loader.c:577-585, 724-745` |

与旧版不同：旧表称“流缓冲 2 × 64 KiB”——现行 `expand` 只有一个 64 KiB `outbuf`
（输入直接读整包缓冲 `c.buf`，不另占缓冲），这里按代码写成单缓冲；旧表“工作集 =
整包 + 内层缓冲（`dlopen` 前释放）”基本成立，但整包缓冲实际是在 `dlopen` 之后才释放，
措辞已按代码分开写。

解码管线是压平的状态机（`load_once` 的 `st` 循环），所以“明文在哪”在反汇编里不是一条直线：
外层明文缓冲只在消费它的状态里分配、同一状态里擦除（`layer_outer`）。

### 环境门禁

`tools/guard.c` 在解密任何东西之前跑（`load_once:659` 调 `gd_gate()`）。刻意保守，
但只对调试 / 注入证据否决：

* 否决项（命中即不解包）：`/proc/self/status` 里 `TracerPid != 0`；`/proc/self/maps`
  里出现 frida / gum / linject / lldb / x64dbg / ghidra / r2 标记；
  `LD_PRELOAD` / `LD_AUDIT` / `LD_DEBUG` / `LD_DYLD` 非空（空值不算——Docker、
  systemd、面板常导出空的 `LD_PRELOAD=`，`guard_logic.c: gl_env_knob_active`）；
  `/proc/self/environ` 里出现 frida / gum / strace 标记。否决逻辑在
  `tools/guard_logic.c: gl_gate_veto`，有单测（`tools/guard_logic_test.c`）。
* 只记录、不否决：虚拟化（DMI 产品 / 厂商名、`cpuinfo` 的 hypervisor 位）与小规格
  （`probe_lowspec`：1 vCPU 即算；2 vCPU 且能读到 `cpuinfo` 也算）。生产宿主本身就是 VPS，
  否决这些会把真部署打死；它们只进标志字（`gd_flags()` / `jpeg_std_error()` 可读）。
* 操作阀：`KSRT_GATE=off` 时即使否决位已置也放行，证据仍留在标志字里
  （`guard.c: gd_gate`）——面板导出 `LD_PRELOAD` 之类误伤时用于现场诊断，而不是重建宿主。
* 门禁不通过时 loader 保持休眠：`load_once` 在解密前返回，只置一个“不可用”标志字，
  不创建 memfd、不解密；入口返回 NULL（失败时 decoy 可能接管，见 README §3.1）。

结论（已核对，不再待定）：`GD_PTRACE` 是死位，不补探针。构建组已核实：`PTRACE_TRACEME` 在一个 dlopen 的 `.so` 里调用有副作用，而“是否正被调试”已有 `TracerPid` 覆盖。本节不把它列为已执行的检查；README §3.1 的门禁清单里也不写它。

### 安全属性与限度

* Secure arena 的映射用 `mlock`（失败则退到 `mlock2(MLOCK_ONFAULT)`，只计数不致命）、
  `MADV_DONTDUMP` 与 `MADV_WIPEONFORK`；释放时整段清零再 `munlock` + `munmap`
  （`tools/secure_arena.c`）。
* `RLIMIT_CORE=0` 与 `PR_SET_DUMPABLE=0` 是进程级尽力而为，用裸 syscall 发出
  （不留 `setrlimit` / `prctl` 导入名）；核心侧 `stealthBoot()` 里也做一次
  （`tools/loader.c:197-204`，`stealth_linux.go`）。root、`CAP_SYS_PTRACE`、内核转储、
  swap、休眠与 hypervisor 快照都在边界之外。
* 环境块清理默认开（harden round 1，2026-12-10）：loader 侧 `gd_scrub_env()` 在
  `jpeg_CreateDecompress()` 返回后清，不再等 `KSRT_HARDEN=1`；核心侧同款 `scrubEnv()`
  由 `stealthBoot()` 在快照之后立刻调，所以直接 `dlopen` 核心也有这条性质
  （`stealth_linux.go`）。唯一的关闭开关是 `KSRT_STEALTH=0`（整套隐蔽一起关）。
  `KSRT_HARDEN` 现在只管 argv：`KSRT_HARDEN=1` 才抹 `/proc/self/cmdline` 里的参数，
  默认不开——argv 里没有机密（没有 token 上过命令行），而光杆 `python3`（无参数）
  本身比普通的 `python3 app.py` 更显眼；顺序也改了，先 `RLIMIT_CORE=0`、再抹 argv、
  最后才 `PR_SET_DUMPABLE=0`，否则非 root 进程打不开自己的 `/proc/self/mem`，抹 argv
  会静默落空（实测：旧顺序下 nobody 用户 cmdline 原样不动，新顺序下抹掉且 dumpable
  仍为 0）。
* 每构建的密钥仍能从 loader 里抽出来：这些措施抬高运行时恢复与离线模式匹配的成本，
  不是密钥保管方案（README §5 同款表述）。
* `dlopen` 要求完整核心常驻 memfd；宿主上的 root 能读它。目标是磁盘、进程表、环境里
  没有任何东西说明这是什么进程。
* 封条只是 memfd 的保证；`memfd_create()` 不可用时的回退路径写 `/dev/shm`（不可写则 `/tmp`），
  文件名 `.k<pid>`、权限 0600，`dlopen` 后立即 unlink（`loader.c: open_image` / `map_image`）。
  注意 `/dev/shm` 在默认容器里常是 `noexec`，代码注释写明它无法验证宿主的挂载标志——
  回退路径在这种宿主上可能直接失败，memfd 优先是有原因的。
