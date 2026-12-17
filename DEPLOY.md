# 部署与使用

只上传两个文件就能跑起来。第一次启动会自动下载其余部分，并改名成看起来像随镜像发布的库文件。

---

## 一、需要上传什么

从本仓库的 `launcher/` 里选一组拿两个文件：Python classic 版
`launcher/python/classic/`、Python thin 版 `launcher/python/thin/`、
Node classic 版 `launcher/node/classic/`、Node thin 版 `launcher/node/thin/`。
classic 版资源包留磁盘，重启自愈、离线能起；thin 版后续瘦身；占位期同 classic，加载成功后删掉
本地包文件、只留状态文件，重启时重新下载（下载失败会明说）。
下面以 Python 版为例：

| 文件 | 大小 | 作用 |
|---|---|---|
| `app.py` | 约 57 KB（1645 行、58,330 字节，2026-12-10 实测） | 启动器 |
| `requirements.txt` | 39 B（2 行，2026-12-10 实测） | 两个依赖：`zstandard`、`cryptography` |

放到启动目录（翼龙面板通常是 `/home/container`）。**别的都不用传。**

`requirements.txt` 里的 `cryptography` 不是可选项：密钥文件是 AES-256-GCM 密封的，Python 标准库没有 AES，少了它启动器解不开密钥。

---

## 二、启动命令

```
if [ -f requirements.txt ]; then pip install --disable-pip-version-check -U --prefix .local -r requirements.txt; fi && exec python3 -u app.py
```

> **这条命令是 fail-fast 的，不是“装不上也能起”。**`&&` 之前是整个 `if` 语句：`requirements.txt` 存在、但 `pip install` 失败时，`if` 语句以非零退出，`exec python3 -u app.py` 不执行，容器直接退出，不会留下一个能手动重试的 shell。§6 里“手动装一次”的说法只在 `app.py` 已经跑起来的前提下才成立；pip 失败时容器已经没了，正确做法是修好依赖来源（`requirements.txt` 内容、出站网络、`--prefix .local` 的写入权限）后重启容器，让启动命令重跑一遍。

面板启动命令改不了也不要紧，只要最终执行的是 `python3 app.py` 即可。

监听端口取面板分配的值，依次读 `PORT` / `SERVER_PORT` / `P_SERVER_PORT`，都没有就用 3000。

---

## 三、第一次启动会做什么

约 24 MB 下载，视网络 1～3 分钟：

1. 下载 `default.c7`（147 字节，密封的容器密钥），存成 `.c7`
2. 下载 `cache-<arch>.bin`（约 7.5 MB），改名成 `entry-0001.bin`
3. 下载 `fetch-<arch>.bin`（约 17 MB），改名成 `entry-0002.bin`
4. 两个文件的 mtime 各自随机回拨到 2–21 天前（带真实纳秒尾数，与覆盖文件的部署日叙事重叠）

之后每次启动都用本地副本，不再联网。

启动完成后目录长这样：

```
/home/container/
├── app.py                    启动器
├── requirements.txt
├── entry-0001.bin           密封的核心，file 认不出
├── entry-0002.bin           密封的隧道模块
├── .c7                       密封的密钥
└── .local/state/
    ├── .c1  TLS 证书         密封
    ├── .c2  TLS 私钥         密封
    ├── driftline-cache.db  引擎缓存         已验证引擎缓存（thin 启动器），无凭据
    ├── .c4  实例 UUID        密封
    ├── .c5  reality 密钥对   密封
    └── driftline.json        游戏排行榜（新部署为空，无种子分数）
```

磁盘上没有明文私钥，也没有 `cache-x86.bin` 这类说明性文件名。也没有
access/error 日志文件：控制台只有 Driftline 的启动序列、有界的已知路由访问/交分行和每五分钟一条状态计数，未知路由不记录。

---

## 四、拿订阅

默认的订阅路径是派生出来的（16 位 hex，例如 `/a1b2c3d4e5f60718`），
不是固定的 `/zhkarc`：路径 = HMAC-SHA256（密钥是 `.c5` 里每部署随机生成的
REALITY 私钥，消息 `"sub-path"`）的前 16 个字符，离线算不出来。
拿到它的办法：

- 开了 Telegram 通知时，通知里的“订阅:”就是完整链接；
- 或看运行时状态里的 `api_path` / `sub_path`；
- 节点列表本身（base64）在 `.local/state/session.dat`（默认写一份，有效期 180 秒，
  `EXPORT_FILE` / `EXPORT_TTL` 可改）。

```
http://<服务器IP>:<面板端口>/<派生路径>
```

返回 base64 节点列表，直接导入客户端。

- 隧道关闭时是 2 个节点：`REALITY` 和 `HY2`
- 隧道开启时多一个 `VMESS`
- 节点标题是 `地区-协议`，例如 `US-REALITY`

如果在控制台设置了订阅访问令牌，地址后面要加 `?token=<值>`。秘密不要填进构建输入（产物公开发布）。

默认固定路径 `/zhkarc`（留空即生效）。想要不可猜的派生路径：
`API_PATH_SEED="1"`；或 `API_PATH` 手动填一个（优先于派生）。
固定路径可猜，建议配 `ACCESS_TOKEN`。

Han 的部署（2026-12-10 决定）：已交付启动器里 `API_PATH` 直接填了
`zhkarc`，所以线上订阅就是公开的 `/zhkarc`——这是他的明确决定，不是
默认行为。代码默认仍是派生路径；把 `API_PATH` 改回空即恢复派生路径。
只剩无鉴权那一半仍是问题：`/zhkarc` 本身可猜，只有配了 `ACCESS_TOKEN`
才合理。

---

## 五、隧道

**默认关闭。** 关闭时出站只连你自己的服务器地址，不连任何第三方。

设置写在 `app.py` 开头这一段，改完重新上传即可：

```python
TUNNEL_ENABLE = ""        # "1" = 临时隧道
TUNNEL_SECRET = ""        # 固定隧道的 token
PUBLIC_HOST   = ""        # 固定隧道的域名
OFFLINE_MODE  = ""        # "true" = 强制关闭
```

### 临时隧道

```python
TUNNEL_ENABLE = "1"
```

走 Cloudflare 公共配额，**每次重启域名会变**，客户端要重新导入订阅。频繁重建会返回 429。

### 固定隧道（长期使用建议这个）

先在 Cloudflare Zero Trust → Networks → Tunnels 建一个 Cloudflared 隧道：

- Public Hostname 的 Service 填 `Type: HTTP`，`URL: 127.0.0.1:<主端口>`
- 注意是主端口，不是 vmess 的循环端口

然后：

```python
TUNNEL_SECRET = "eyJhIjoi..."
PUBLIC_HOST   = "你的域名.com"
```

### 优先级

```
OFFLINE_MODE=true      强制关闭（最高）
TUNNEL_ENABLE=1/0      显式开 / 关
TUNNEL_SECRET 非空      开启
PUBLIC_HOST   非空      开启
都没有                  关闭
```

环境变量优先于文件里的常量，所以面板里设同名变量也能覆盖。

### 为什么可以写在文件里

启动约 5 秒后 `app.py` 会被重写成 Driftline 游戏服务器——与运行时端口上
服务的同一套单人纵版射击 + 排行榜（`Server: Driftline/1.0`、`/ws` 游戏
socket、同端口 UDP 静默 telemetry、`/health` 公开 JSON），覆盖文件不回拨
mtime。写进去的 token 在磁盘上只存在那几秒。代价是重启后 `app.py` 已经是
游戏服务器，代理起不来，需要重新上传。

---

## 六、排错

| 现象 | 原因与处理 |
|---|---|
| 日志出现 `cryptography is not installed` | 依赖没装上（见 §2 的 fail-fast 说明）：如果 `app.py` 根本没跑起来，容器已经退出，无法在容器内手动重试——先修好 `requirements.txt` / 出站网络，再重启容器让启动命令重跑；只有 `app.py` 已在运行的前提下，才谈得上手动补装 |
| 日志出现 `container key unavailable` | 密钥下载失败，检查出站网络 |
| 日志出现 `no library source configured` | 模块下载地址为空，检查是否误设了 `MODULE_URL` |
| 订阅里只有 2 个节点 | 正常，隧道默认关闭 |
| 订阅里没有 `vmess://` | 隧道没起来，看 `DEBUG_LOG=1` 时的 `mode=` 值 |
| 重启后服务不在了 | `app.py` 已被替换成 Driftline 游戏服务器（与运行时同一套游戏），重新上传即可 |
| 端口连不上 | 确认面板分配的端口已放行 |

需要详细日志时加环境变量 `DEBUG_LOG=1`。默认只有 Driftline 启动序列 + 有界的已知路由访问/交分行 + 每五分钟一条状态计数，未知路由不记录，其余全部静默。

---

## 七、自己构建

推送到 `main` 会触发构建，或在 Actions 页面手动运行 `Build runtime`。

构建产物发布到 Release `latest`，同时同步到分发仓库，启动器只认分发仓库的地址。

手动构建时表单里的 `enable_argo` 只影响那一批产物：勾选会把 `TUNNEL_ENABLE=1` 同时写进核心和密钥文件，两边都能读到。

---

## 八、机密放在哪：三条链路与文件优先（Han 的决定，2026-12-10）

机密（隧道 token、通知 token、订阅 token、UUID、混淆密码）到机主手里有三条不同的路，防的东西完全不同，不要混成一条：

| 链路 | 机主怎么读 | 挡得住吗 | 说明 |
|---|---|---|---|
| 面板变量 | 面板 UI 直接看，不用进容器 | **挡不住**，也擦不掉 | 面板变量永久留在面板上；进程内擦除（环境块清理）擦的是进程自己的 environ 块，面板上那份还在。唯一的办法是不放（见下）。 |
| 磁盘 `.c5` 等状态文件 | `cat .local/state/.c5` | **只能抬门槛** | 文件是无标记的原始密封 blob（旧版 `enc:v2:` 前缀格式仍可读、首次读取自动迁移），但钥匙是公开常量 `SHA256("runtime-state-seal-v1")`，懂软件的人 40 行解开（已接受的代价，M5）。拉取钥匙原型（见 §九）能把这条路从“翻文件”抬到“活体取证”，防不住活内存。 |
| 活内存 | 宿主机 root + `CAP_SYS_PTRACE` 读 `/proc/PID/mem`、ptrace、core dump | **挡不住** | 机密必须进内存才能用（握手要读私钥、订阅要读 UUID）。`RLIMIT_CORE=0` + `PR_SET_DUMPABLE=0` 只挡容器内身份与 core 落盘；宿主机 root 不受这两项约束。这是上限，不是漏洞——目标是把门槛从 `cat` 文件抬到活体内存取证。 |

### 文件优先政策（政策，不是建议）

44 个开关全部走启动文件；面板里只留 Pterodactyl 自己注入的（`PORT` /
`SERVER_PORT` / `P_SERVER_PORT` 等），不要放下面任何一项：

- `TUNNEL_SECRET`、`TUNNEL_ENABLE`、`PUBLIC_HOST`、`NOTIFY_TOKEN`、`NOTIFY_CHAT`、`ACCESS_TOKEN`、`UUID`、`UDP_MASK` / `UDP_MASK_KEY`、`UDP_BRUTAL`、`API_PATH` / `API_PATH_SEED`、`TLS_SNI` / `UDP_SNI`、`NODE_PREFIX`、`EDGE_HOST`，以及其余 44 个开关里的任何一项。
- **`DEBUG_LOG` 也必须从面板清掉**：面板副本 2026-12-09 还开着 `DEBUG_LOG=1`，会漏日志（子进程 stderr、探针输出）；排错时临时加，用完就删。

理由：面板变量永久留在面板 UI 上给机主看，擦不掉；启动文件几秒后退役
就没了。面板变量名本身也是自白（R8），清掉后这一条只在他还留在面板里
时才算。操作上：填好值的启动文件是 Han 自己机器上的 master 副本，每次
重启直接上传/替换（这就是他的替换逻辑）。

机制上环境变量仍优先于文件常量（§五末尾那句没变），政策只是不用它放
机密：想改值就改启动文件里的常量，重新上传重启。面板变量会覆盖文件值，
所以光改文件不够——面板里同名变量不清掉，文件值不生效。

部署路线（已确认）：直接上传 Python 启动器（已交付的 `app-udp-mask.py`，
上传后叫 `app.py`），每次重启就是直接上传/替换启动文件——这就是替换
逻辑。Node 启动器（`index.js`）平行维护，不走部署；不要按它评估实际部署。
未采用的备选方案：`boot.py` 拉取通用启动器的方案（拿空常量文件，带不了
文件值）已确认不采用，不用再留那条退路；文件优先政策完全成立。

### 不用改代码就能做的那一条

把机密从面板变量里删掉，写进启动文件再上传。删完重启一次，此后机主在面板上就看不到它们了；文件在启动约 5 秒后退役成 Driftline 游戏服务器，磁盘上也不再有明文。

## 九、拉取的密封钥匙（原型，未默认启用）

`.c5` 等状态文件的密封钥匙默认仍是公开常量（见 §八）。原型在 staging 里：启动器在启动时从 Han 自己的服务器取一把 32 字节钥匙（64 位 hex，`_K1` / `_K2` 两段 base64 拼 URL，`boot.py` 同款做法），只放内存，经 `STATE_SEAL_KEY` 交给核心；核心用它密封新写的状态文件，读的时候先试拉取的钥匙、再试公开常量（老文件照常读，下一次写就升级）。`_K1` / `_K2` 为空就是没配，行为与现在完全一样。

它防的是“退役后有人拷走磁盘文件”，不防活体内存、不防读到 URL 的人自己去取、不防 `default.c7` / `MODULE_KEY`（那是 CI 密封的，构建时不知道这把钥匙）。取不到钥匙时启动不中断、走公开常量；但一个已经用拉取钥匙密封的 `.c5` 在取不到钥匙的那次启动里会读不出来、重新生成身份（REALITY 节点与订阅路径全变）。所以启用它之前要先定好钥匙服务器的可用性与轮换办法，不要直接翻默认。

---

## 附录：开关完整说明

> 启动器文件（`app.py` / `index.js`）头部只留裸赋值 + 值域标签（`0/1`、
> `Mbps`、`秒`等），不写机制说明：文件在面板上的存活窗口是上传后到首次
> retire 前，窗口内对主机完全可读，44 个开关的中英文机制说明等于一份自白书。
> 完整说明只放这份文档（本地），不要传到面板上。改值后重启生效；面板里同名
> 环境变量优先，留空为默认。各开关共用同一套真值：`"1"` / `"true"` / `"yes"` / `"on"`。

### 最常用

- **UUID**：节点身份。留空按 IP 派生（删 .c4 强制换新的）；填了就用填的，
  VLESS uuid、HY2 密码、VMess id 都跟着变。
- **UDP_MASK = "1"**：开 salamander 混淆，QUIC 包看起来像随机 UDP。
  **UDP_MASK_KEY**：混淆密码，留空拿 UUID 自动算，订阅里会自己带上。
  **事先声明：混淆与 UDP 游戏回包二选一。** 开混淆时游戏回包自动关闭，
  UDP 端口只收不回，形态上更像代理；默认混淆关（Python 版交付文件
  UDP_MASK 默认 "0"）、游戏回包开。改混淆开关后 HY2 订阅参数变化，
  客户端需重新导入一次。
- **UDP_GAME = "0"**：关 UDP 游戏回包（默认开）。开着时同端口 UDP 的
  Driftline 游戏包（join/ping/heartbeat/房间列表）有真实回包，在线数
  与 HTTP health 一致；关掉则行为与旧版一致。
- **SIM_PLAYERS = "0"**：关 bot 暖场（默认开）。竞技场由 ambient bot
  pilots 暖场避免空房：人数随本地时间昼夜起伏（晚高峰热闹、凌晨
  安静）、冷启动从 0 爬升、真人加入后 bot 逐步让位、排行榜包含
  bot 对局分数（真落盘）。**SIM_LEVEL** = quiet/normal/lively
  （128MB 低内存默认 quiet），**SIM_MAX** 限 bot 上限，**SIM_TZ**
  设昼夜时区。关掉则人数只统计真人，与旧版一致。
- **服务器后台**：`/admin` 只放游戏设置（bot 暖场/强度、UDP 游戏回包）；
  节点与机密变量（中继开关/凭据/固定域名、值班提醒、小规格模式、节点
  变量）集中在核心内置的特设路径，启动器文件里没有该路径。用核心
  内置默认口令登录即可使用，可自愿修改；**ADMIN_PASSWORD** 环境变量可覆盖，
  **ADMIN_PATH** 可改特设路径。中继开关保存即热生效（下载/拆除约几秒），
  小规格与入口名称重启生效。优先级：环境变量 > 后台 > 文件头默认 >
  内置，环境变量接管的字段后台禁用。建议经 https 访问后台。
- **UDP_BRUTAL = "1"**：开 Brutal 拥塞控制（无视丢包硬发），只在客户端也填了
  带宽时才生效；客户端不填就还是 BBR。
  **UDP_UP_MBPS**：手机下载上限（Mbps），Brutal 时才用；开着不填默认 100。
  **UDP_DOWN_MBPS**：手机上传上限（Mbps），Brutal 时才用；开着不填默认 50。
- **TUNNEL_ENABLE = "1"**：临时隧道，每次重启域名都会变。
  **TUNNEL_SECRET**：Cloudflare Zero Trust 里的固定隧道 token。
  **PUBLIC_HOST**：固定隧道的域名，需同时填 TUNNEL_SECRET。
  **OFFLINE_MODE = "true"**：不管别的怎么设，都不开隧道。
- **DEBUG_LOG = "1"**：试加载失败时把子进程 stderr 放出来。

### 隐蔽

- **KSRT_STEALTH = "0"**：关隐蔽（默认开）。
  **KSRT_HARDEN = "1"**：开 argv 清理（默认关）。
- **API_PATH**：订阅路径，留空默认固定路径（见 §四）。
  **API_PATH_SEED**：留空 / `= "0"` → 固定默认路径；`= "1"` → 派生路径
  （不可猜，建议配 ACCESS_TOKEN 或用派生）。
  **ACCESS_TOKEN**：订阅 token，留空不设。
- **TLS_SNI**：REALITY 握手域名，默认 www.iij.ad.jp。
  **UDP_SNI**：HY2 证书域名，默认 www.bing.com。
- **NODE_PREFIX**：节点名前缀，留空默认。
- **NODE_HOST**：手动入口 IP/域名，直连节点与订阅地址公布此地址，
  优先于自动探测（出入口 IP 不同时填入口）；留空自动探测。
  **NODE_PORT**：手动入口端口，NAT/面板映射端口与监听端口不同时填；
  留空用监听端口。两项也可在特设后台填写，保存即生效。

### 稳定

- **UDP_LAX**：默认加 insecure=1（宽松连接）；填 `"0"` 改为只留 pinSHA256 验证。
- **UDP_PORT**：HY2 端口，留空用主端口。
  **TLS_PORT**：REALITY 端口，留空用主端口。
- **CONN_LIMIT**：并发连接上限，默认 256。
- **CPU_COMPAT = "1"**：让 Go 走软件实现，不信 CPUID。默认关着。
- **GOMEMLIMIT / GOMAXPROCS / GOGC**：Go 内存上限 / 线程数 / GC 目标，
  留空按容器配额自动算，一般不用动。
- **FILE_PATH**：状态目录，默认 .local/state（.c4/.c5 都在里面，删文件前先备份）。
  **APP_BASE_DIR**：核心工作目录，留空用启动器所在目录。
  **WORK_DIR**：模块目录，留空自动找。
- **EXPORT_FILE**：订阅写一份到 .local/state/session.dat；留空就是写（默认），填 `"0"` 才不写。
  **EXPORT_TTL**：订阅文件有效期（秒），默认 180。
- **NO_PUBLIC_PORT**：旧拼写，已废弃（核心不再读取）；无直连入口时开中继隧道，面板随隧道进来。

### 其他：很少动

- **CDN_PROTOCOL**：隧道协议，http2（默认）、quic、auto。
  **UPSTREAM_PROXY**：隧道的上游代理，留空直连。
  **TUNNEL_DEBUG = "1"**：隧道日志里不打码 token 和域名（排错用）。
- **EDGE_HOST**：优选 Cloudflare IP，留空自动。
  **EDGE_PORT**：优选端口，默认 443。
- **NOTIFY_TOKEN**：Telegram bot token。**NOTIFY_CHAT**：chat id。
  **NOTIFY_ON = "1"**：开通知。**NOTIFY_API**：Telegram API 地址，留空默认。
  **NOTIFY_NAME**：实例标识名，通知/蜜罐告警标注是哪一只；留空自动。
- **诱饵凭据与自动轮换**：控制台填了 `HONEYPOT_TOKEN` 后，有人拿它拉订阅即判定未授权读取，自动轮换订阅令牌与诱饵本身（旧令牌宽限 24 小时、再轮换时旧宽限顺延到第二槽不作废，节点与隧道不动）并 TG 告警；告警发送失败不会吞掉，下次命中重试。轮换后的令牌优先于面板旧变量；若被轮换锁在外面，在面板把 `ACCESS_TOKEN` 改成一个全新的值重启即可夺回（与现行/宽限令牌都不同才算数，面板旧值不触发）。
- **IP_LOOKUP_ENDPOINTS**：公网 IP 查询地址（逗号分隔），留空默认。
  **AS_TAG**：节点名的地区标签，留空自动识别。

### 容器格式（v5）

模块文件是 `salt(16) | nonce(8) | XOR(zstd(image))`，无魔数；v4（`RTM4` 前缀）
的文件仍可读取。模块文件 mtime 是每次调用时连续随机取的 2–21 天前
（带真实纳秒尾数，不再是统一的固定时间点）；窗口与覆盖文件（部署当天）
和状态文件安装窗口（2–14 天）重叠，是同一个部署叙事。注意 Birth/ctime 无法从用户态移动，
`stat` 仍能看出文件实际生成时间——回拨只防 `ls -la` 那一列。

## 节点开关与面板入口（2026-12-15 裁定）

没有自动直连判定（哨兵已删除）：程序无法可靠判断公网入口是否
可达（自敲 IP:端口可能只是 NAT 回环），所以默认三节点全开、
全公布，不通的节点由用户在控制台逐个关（`NODE_TCP/NODE_UDP/
NODE_WS=auto|on|off`，手动关落盘持久化、重启不擅自恢复）。
公布地址取最佳候选：手动 `NODE_HOST` > 面板分配 > 出口地址
作候选（入出地址不同时可能不通，控制台/TG 会明示，可填
`NODE_HOST` 修正）。面板入口随隧道开关：开中继则面板与节点
共用同一条 Argo 连接器（路径分离），关则面板只走直连；
`NODE_WS=off` + 隧道开 = 面板专用隧道（只放行控制台，不公布
隧道节点）。旧档位 `DIRECT_MODE/PANEL_MODE/NO_PUBLIC_PORT`
已废弃，控制台会提示并在下次保存时清除旧键。

显式关双保险：classic 启动器与核心都认 `OFFLINE_MODE`/
`DISABLE_ARGO`（硬关，压过一切，含 `TUNNEL_MODE=quick/fixed`
与控制台开关）；`TUNNEL_MODE=off`/`none`/`disabled`、
`TUNNEL_ENABLE=0` 为软关，节点启动、watchdog 都起不了连接器，
须先开中继接入/改隧道模式。TG 通知带直连与隧道两套入口
（面板/订阅，代码段点按复制），只列真实可用的入口：隧道未
连通不列隧道入口，无订阅端点/节点未公布不列订阅入口。
**classic 存量部署须重新上传 `app.py`/`index.js` 启动器**，
引擎自动更新替代不了启动器；未更新的旧启动器靠核心写
`relay.want off` 兜底，回滚启动器会重开缺口（核心兜底仍在）。
固定隧道双主机名暂未按主机名隔离（节点名/面板名交叉可达，
密码门与订阅令牌仍在），不宣称隔离有效。
