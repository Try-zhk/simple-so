# Runtime Edge Gateway (C-ABI Multi-Arch Edition)

多协议单端口复用网关。核心调度、流量分发与 Driftline 游戏前端封装在一个 Go 编出来的原生库里，
外层是两个启动器（`app.py` 1973 行、约 75 KB；`index.js` 1652 行、约 67 KB，2026-12-12 实测）：从 `edge-kit` 拉封装好的 `.bin`，流式解开（下载、校验、解封、解压都分块，峰值不随模块大小涨），映射进
**Python** 或 **Node.js** 进程。

服务器上只有启动器和依赖声明两个文件，`.bin` 由启动器自己取；构建产物不在服务器上，
也不在启动器认识的那个仓库里。

---

## 快速使用指南

这一节面向直接使用，默认值已经配好。通常只需要选架构、上传文件、启动；不需要先读后面的设计文档。

### 1. 你不用拿产物

启动器会自己拉。

`app.py` / `index.js` 里只有**一个**外部地址，指向 `atryhk/edge-kit` 的
`pykit/assets/lib/`。第一次启动时下载对应架构的 `cache-<arch>.bin`（约 7 MB），
要隧道再下载 `fetch-<arch>.bin`（约 16 MB），之后复用本地副本。

所以上传的东西只有启动器和依赖文件，见第 3 节。

如果你要自己构建（改参数、换协议），走下面：

**自动构建**：push 到 `main` 触发 Actions，成功后更新 Release `latest`。

**手动构建**：

1. **Actions** → **Build runtime** → **Run workflow**
2. 分支选 `main`；看不到输入框就刷新页面
3. 按第 2 节填参数，点 **Run workflow**
4. 等 **Publish Release** 变绿

产物会出现在 Release 里，但**不要把它们上传到服务器**——它们应该待在
`edge-kit`，由 release job 的 `tools/publish_pack.py` 同步进去，启动器只认识那一个地址。
把产物直接放到服务器上，等于在服务器上留了两个来路不明的 `.bin`。

### 2. 手动构建参数怎么填

| 输入 | 留空 / 默认 | 作用 |
|---|---|---|
| `enable_argo` | 默认关闭（表单默认值 `false`） | Argo 总开关。开启后订阅里会出现 `vmess://`；关闭后只保留 VLESS-REALITY / Hysteria2 直连节点 |
| `argo_domain` | 留空 | 临时 Argo 留空即可；固定隧道填 Cloudflare 上配置的公开域名（不要带 `https://`） |
| `argo_protocol` | `http2` | 一般保持 `http2`；网络特殊时再试 `quic` / `auto` |
| `sub_path` | `/zhkarc` | 订阅路径；留空就是 `/zhkarc` |

> **隧道默认值分三层，别只看一处。**（1）启动器文件顶部的常量全留空就是关（`app.py` / `index.js` 开头注释：“全部留空就是不启用隧道”）；（2）一次手动构建（`workflow_dispatch`）的 `enable_argo` 只影响那一批产物：勾选写 `TUNNEL_ENABLE=1`，取消勾选写 `OFFLINE_MODE=true`，同一值同时写进两处——编译进核心的构建默认值（`BUILD_DEFAULTS_B64`）与密封的 `default.c7`，启动器与核心各读自己那一份才达成一致（`.github/workflows/main.yml:276-293、980-997`）；`push` 构建没有表单输入，两处都不写隧道默认值，所以也是关。（3）运行时进程环境变量优先于上面两层：`OFFLINE_MODE=true` 永远压过开启，`TUNNEL_SECRET` / `PUBLIC_HOST` 非空即开（启动器 `tunnel_requested()`、核心 `tunnelRequested()`，`launcher/python/classic/app.py` 的 `tunnel_requested()`、`core.go:592-609`）。所以“默认开启 / 默认会拉 / 默认关闭”三种说法都是断章取义：三层默认都是关，只有手动构建勾选了那一批、或运行环境显式开了，隧道才会拉。

**最常见的用法**：只勾选 `enable_argo`，其他全部留空，点运行。这样会得到临时 Argo、默认 `/zhkarc` 订阅路径和默认 Telegram 通知。

**固定 Argo**：在控制台「隧道令牌 + 隧道固定域名」成对填写保存（或面板环境变量 `TUNNEL_SECRET` + `PUBLIC_HOST`）。秘密绝不走构建输入：构建产物会公开发布。长期使用建议固定隧道，因为临时隧道重启后域名可能变化。

**关闭 Argo**：取消勾选 `enable_argo`。构建会写入 `OFFLINE_MODE=true`，只下发直连节点。不要写 `DISABLE_ARGO=true`：构建实际写入的是 `OFFLINE_MODE=true`；`DISABLE_ARGO` 只是核心侧的旧别名（`core.go:293`），启动器（`tunnel_requested()`）根本不读它，所以它关不掉启动器那边的隧道下载判断——两边不一致时（例如文件里还留着 `TUNNEL_ENABLE=1`），启动器可能照常下载 17 MB 的隧道模块，核心却不用。

**Telegram**：

* 通知令牌/频道在控制台或面板环境变量（`NOTIFY_TOKEN` / `NOTIFY_CHAT`）里填；留空使用内置默认值。
* 关闭通知：控制台关「启动通知」，或环境变量 `NOTIFY_ON=0`。
* 通知只在 Argo 隧道真正上线且订阅里出现 `vmess://` 后发送一次；进程重启后才会再次发送。
* 通知内容包含直连订阅地址和完整 Base64 节点列表；复制整段 Base64 即可直接导入，节点标题使用地区前缀，例如 `US-VMESS`、`US-REALITY`、`US-HY2`。

> 手动构建只产 artifact、**不发布** `latest`/公开 pack（发布只认 push 构建）；秘密输入已从表单删除，隧道/TG/订阅凭据只在控制台或面板环境变量里设置。

### 3. 部署和启动

上传**两个文件**就够了。产物由启动器自己拉。

仓库里启动器按语言和资源包策略分组，都在 `launcher/`：

```
launcher/
├── python/
│   ├── classic/        ← Python classic 版（留包自愈、离线兜底）：资源包留磁盘，重启自愈、离线能起
│   │   ├── app.py
│   │   └── requirements.txt
│   ├── thin/           ← Python thin 版（瘦身启动器，后续瘦身）
│   │   ├── app.py
│   │   └── requirements.txt
│   └── offline/        ← Python offline 版（彻底离线占位，复制 thin 待改造：无高熵、无复活、纯游戏+本地明文引擎）
│       ├── app.py
│       └── requirements.txt
└── node/
    ├── classic/        ← Node classic 版
    │   ├── index.js
    │   └── package.json
    ├── thin/           ← Node thin 版
    │   ├── index.js
    │   └── package.json
    └── offline/        ← Node offline 版（彻底离线占位，复制 thin 待改造）
        ├── index.js
        └── package.json
```

选一组上传即可，组内文件名都叫 `app.py` / `index.js`。classic 版重启直接复用
本地资源包、离线也能起；thin 版为瘦身启动器，每次重启都要
重新下载，下载失败会明说原因；offline 版为彻底离线占位（当前复制 thin，
待改造成无高熵、无资源更新、无复活、纯游戏启动器+本地明文引擎）。

服务器上只要把对应那一对放到同一个目录：

```
/home/container
├── app.py
└── requirements.txt
```

**Python**：

```bash
mkdir -p lrt && cd lrt
# 从仓库 launcher/python/classic/（或 thin/、offline/）拿 app.py 和 requirements.txt
pip install -r requirements.txt
SERVER_PORT=8080 python3 app.py
```

`requirements.txt` 有两条：`zstandard`（解开密封的模块）、`cryptography`（AES-256-GCM 解密钥文件，Python 标准库没有 AES，缺了它启动器解不开密钥）。两条都在 `launcher/python/classic/requirements.txt` 里列明。

第一次启动时，`app.py` 会从 `edge-kit` 下载约 7 MB 的 `cache-<arch>.bin`，
存成同目录下的文件，之后每次启动直接用它。看到 `Listening at` 就说明拉完了。

**Node.js**：

```bash
mkdir -p lrt && cd lrt
# 从仓库 launcher/node/classic/（或 thin/、offline/）拿 index.js 和 package.json
npm install
SERVER_PORT=8080 node --max-old-space-size=32 index.js
```

`package.json` 和 `index.js` 必须同级：`npm start` 按 `main` 字段找文件，
放错层会报 `Cannot find module index.js`。

`package.json` 声明 `koffi`（加载 C ABI）和 `fzstd`（解压）。

**隧道模块**：默认不拉。只有要求开隧道时才拉（启动器文件里 `TUNNEL_ENABLE=1`、填了 `TUNNEL_SECRET` / `PUBLIC_HOST`、面板环境变量开了，或用的那批构建在手动构建时勾选了 `enable_argo`；三层默认全是关，见第 2 节开头的分层说明）。不想要就在启动命令里加 `PYKIT_NO_EGRESS=1`，启动器连 `fetch-<arch>.bin` 都不下载。

**启动器自己的变量**（不写进 `.so`）：`PORT` / `SERVER_PORT`、`WORK_DIR`（模块存放目录，默认 `/tmp/.cache`——`_cache_root()` 依次试 `/tmp/.cache`、`/var/tmp/.cache`、启动器目录下的 `.cache`，第一个建得出且可写的胜出；显式设 `WORK_DIR` 时优先，路径建不出或不可写时回退启动器所在目录）、`MODULE_URL`（pack 基址覆盖）、`MODULE_KEY`（64 位十六进制容器密钥）、
`MODULE_TOKEN`（私有 pack 的 Bearer token）、`OFFLINE_MODE=true`（关闭隧道，等同 `PYKIT_NO_EGRESS=1`）。

**换了版本怎么办**：删掉 `default.c7`（启动器旁边；`.c7` 同名也认，两个都删干净）与数据目录里的 `entry-0001.bin` / `entry-0002.bin`（数据目录默认是 `/tmp/.cache`，设了 `WORK_DIR` 就按 `WORK_DIR` 来），再重启，启动器会重新拉当前发布的那份（密钥文件缺失时由 `module_key()` / `fetch_settings()` 重新下载）。旧版本留下的 `librt.so.1` / `libnss_files.so.2`、以及从未启动过、还没改名的 `cache-*.bin` / `fetch-*.bin` 副本也一并删掉——正常升级不用手动删，`adopt()` 首次启动会把旧名文件原地改成新名复用、不重新下载；手动换版本时才需要把三个名字都清干净。容器格式是 v5（`salt | nonce | XOR(zstd(image))`，无魔数）；v4（`RTM4` 前缀）的文件仍可读取，不用删。

* 翼龙面板：只上传 `app.py` 和 `requirements.txt`，启动命令见下；面板分配的端口会自动读取。
* 本地测试：`SERVER_PORT=8080` 只是示例，换成你的实际端口。
* 运行时临时改配置直接设环境变量，名字见下面的《环境变量》；旧名字同样有效。

**翼龙面板的启动命令**：

```
if [ -f requirements.txt ]; then pip install --disable-pip-version-check -U --prefix .local -r requirements.txt; fi && exec python3 -u app.py
```

这一行装依赖（`--prefix .local` 装进容器，不需要 root），然后启动。

### 4. 获取订阅并导入客户端

启动后，订阅地址是：

```text
http://<服务器 IP>:<主端口>/<订阅路径>
```

主端口就是启动器监听的端口（默认 `3000`，翼龙面板则是分配端口）。默认订阅路径是 `/zhkarc`，例如：

```text
http://1.2.3.4:8080/zhkarc
```

如果在控制台设置了订阅访问令牌，地址后面还要加：

```text
http://1.2.3.4:8080/zhkarc?token=<你的 token>
```

订阅接口在主端口上，**不要用 Argo 域名访问订阅**；Argo 只代理 vmess 的 WebSocket 端口。
订阅返回的是 base64 节点列表，直接导入支持订阅的客户端即可；Telegram 通知里的 Base64 也可以直接复制导入。

* Argo 开启且隧道上线时，订阅里会有 `vmess://`。
* Argo 关闭或隧道未上线时，只有 VLESS-REALITY 和 Hysteria2 直连节点。
* 节点标题默认是 `地区-协议`，例如 `US-VMESS`、`US-REALITY`、`US-HY2`。
* 默认还会写一份节点文件到 `.local/state/session.dat`，保留 180 秒；这只影响本地文件，不影响 HTTP 订阅。

### 5. 常见问题

**为什么订阅里没有 `vmess://`？**
先确认 `enable_argo` 是开启的，并且隧道已经上线；临时隧道被限流或网络不通时不会下发 vmess。

**Telegram 里的订阅地址打不开？**
订阅走主端口，不要用 Argo 域名；确认 `http://服务器 IP:主端口/订阅路径` 能在公网访问，面板端口已放行。

**为什么 Argo 域名每次都不一样？**
没填隧道令牌时就是临时 Argo。需要固定域名就在控制台成对填令牌与固定域名。

**节点标题里的地区怎么来的？**
默认自动查询服务器 IP 的国家代码，标题写成 `US-VMESS` 这种格式；也可以用 `AS_TAG=US`
或 `AS_TAG=example.com-US` 固定地区，`AS_TAG=0` 只保留协议名。

**Telegram 没收到通知？**
先等隧道上线；默认通知只发送一次。检查控制台的通知令牌/频道与「启动通知」开关。

**Actions 页面没有输入框？**
刷新页面，确认选的是 `main` 分支和最新的 workflow 文件；旧标签页可能还是缓存版本。

**想改参数但不想删除默认值？**
Telegram 两个输入框默认就是空的，留空使用内置默认；直接输入新值即可。其他常用参数同理。

---

## 核心特性

* **跨语言 C-ABI，两个独立模块**
  * 核心（`cache-<arch>.bin`）编译为 `c-shared`，loader 导出五个 `jpeg_*` 名字（`jpeg_CreateDecompress`、`jpeg_destroy_decompress`、`jpeg_mem_src`、`jpeg_std_error`、`jpeg_read_header`，见 `pack.sh:8-9` 与 `tools/exports.map`）；核心内部导出四个 `rt0` / `rt1` / `rt2` / `rt3`（`tools/core_exports.map`；`rt0` 启动、`rt1` 停止、`rt2` 诊断、`rt3` 改写启动脚本），其中 `jpeg_std_error` 只读 loader 自己的标志字，不对应任何 `rt*` 入口；隧道（`fetch-<arch>.bin`）是独立 Go 模块，导出 `cf_start` /
    `cf_stop` / `cf_host` / `cf_probe` / `cf_state`。
  * 两个模块都通吃 **Python 3.7 ～ 3.14+**（内置 `ctypes`）与 **Node.js 16 ～ 22+**（`koffi`）。
  * 模块之间不互相启动：启动器先映射隧道、再映射核心，缺一个另一个照常工作。
* **单端口多协议复用**
  * 主端口同时承载：TCP 上的 Driftline 游戏与订阅接口（HTTP）、VLESS-REALITY（6 字节 `ClientHello` 探测透明分流）、Hysteria2（同端口 UDP；对外故事里同端口 UDP 是游戏的实时通道，join/ping 有真实回包（`UDP_GAME=0` 可关；开 salamander 混淆时自动关））。
  * 隧道转发回来的 WebSocket 升级（`/ws`）在主端口上被识别，转给只监听回环的 vmess 入站；浏览器客户端连的也是这个 `/ws` 游戏 socket（单人射击游戏不依赖它，连不上照样能玩）。
* **Argo 隧道（编译进模块，不下载二进制）**
  * 固定 Token 隧道与免配置临时隧道都支持，**不依赖任何 sing-box 构建标签**。
  * 详见下文《Argo 隧道》与《模块与数据流》。
* **全链路自愈**
  * 隧道模块退出会在 `cf_state()` 里报 `stopped`；引擎启动失败回滚状态，`rt0` 可以重试，
    不会出现「声称成功但没监听」。
  * 订阅只在隧道**真的拿到域名**时才下发 vmess；域名晚到时由启动器补交、核心在下一次刷新采纳。
* **Driftline 游戏前端**
  * 非代理 HTTP 请求回落到内置的 *Driftline* 纵版射击游戏：单人 canvas 游戏（`/`，战斗机打无人机波次与每五波一艘的主力舰，含强化道具、粒子与星空视差；玩法改编自 izag8216 的 pimenta，MIT 许可，署名在页面脚本与关于页）、排行榜（`/leaderboard`）、关于页（`/about`），JSON API（`/api/status`、`/api/rooms`、`/api/leaderboard`、`/api/assets`（资产包清单）、`POST /api/score`），公开健康检查（`/health`、`/healthz`、`/ping` 返回 JSON），以及 `/favicon.ico`、`/robots.txt`。响应头 `Server: Driftline/1.0`，没有 ETag / Last-Modified / Range / Alt-Svc 这类静态站痕迹；未知路由是游戏自己的 404 页，`OPTIONS` 返回 200，其余不支持的方法 405。
  * 分数提交有 6 次/分钟限流、名字转义防 XSS、分数钳制在 0–1,000,000、排行榜保留前 100 名并持久化到 `.local/state/driftline.json`；新部署排行榜是空的，没有种子分数。
  * 启动器退役后磁盘上留下的就是同一套游戏的独立服务器（Python / Node 版），重启后跑起来的仍是 Driftline，覆盖文件不回拨 mtime。
* **持久化身份（随机生成，不可由地址推算）**
  * UUID 首次启动时随机生成（或用面板变量 `UUID` 固定），持久化在运行目录，
    重启后节点配置不变。它不再由服务器 IP/域名派生——旧版派生值同时是
    HY2 密码，知道 IP:端口就能离线算出直连。升级后旧的 IP 派生身份会在
    首次启动时自动轮换成随机值：订阅与节点里的 UUID 随之变化，客户端需
    重新导入订阅；面板变量里显式填的 `UUID` 不受影响。删掉状态文件同样
    会生成新身份，旧订阅随即失效。

---

## 模块与数据流

运行时有**两个互不依赖的模块**，都密封成 `.bin`，由启动器在同一进程里映射：

| 模块 | 文件 | 负责 | 入口 |
|---|---|---|---|
| 核心 | `cache-<arch>.bin` | VLESS-REALITY / Hysteria2 监听、单端口复用、Driftline 游戏前端、订阅、Telegram | `rt0` / `rt1` / `rt2` / `rt3`（loader 外面是五个 `jpeg_*`，其中 `jpeg_std_error` 只读 loader 标志字） |
| 隧道 | `fetch-<arch>.bin` | Cloudflare 连接器（quick / fixed） | `cf_start` / `cf_stop` / `cf_host` / `cf_probe` / `cf_state` |

```
启动器
  ├─ 拉 cache / fetch（并行）
  ├─ 映射 fetch → cf_start("http://127.0.0.1:<主端口>")
  │     └─ 连接器把公网请求转发到主端口
  ├─ 映射 cache → rt0()
  └─ 后台线程轮询 cf_host()，拿到域名后写进环境变量
```

**为什么隧道源站是主端口，而不是 vmess 的监听端口。** vmess+ws 入站只监听回环上的随机端口，
主端口才是对外的那一个。转回来的请求是普通 HTTP，所以核心在多路复用器/前端这一层识别
`Upgrade: websocket` + `/ws`，再把这条连接原样交给 vmess 入站（`serveRelay`）。
少了这一步，连接器会把 `/ws` 交给游戏前端、拿到 404，表现就是「vmess 有节点，连上却不通」。

**模块间唯一的契约是环境变量**，且只有两项：

| 变量 | 含义 |
|---|---|
| `PUBLIC_HOST`（旧名 `ARGO_DOMAIN`） | 隧道公开域名。**只能是域名**；写成 IP 会被核心丢弃 |
| `TUNNEL_SECRET`（旧名 `ARGO_AUTH`） | 固定隧道 token；留空即临时隧道 |

隧道模块启动时自己读 `TUNNEL_SECRET` / `PUBLIC_HOST` / `CDN_PROTOCOL`，不再靠核心转交；
核心只在每次生成订阅时读 `PUBLIC_HOST`。域名晚到时，启动器写环境变量、核心下一次刷新采纳
（`link.go`：`adoptRelayHost`），并且会**替换**旧值而不是只填空位。

---

## 演进记录与设计取舍

这一节记录关键路线，方便以后改代码时少踩坑。

| 阶段 | 做法 | 结果 / 取舍 |
|---|---|---|
| 早期 | 完整 sing-box 注册表 + garble | core 44.3 MB，`sagernet` / `sing-box` / `cloudflared` 等静态特征明显 |
| 最小注册表 | 只注册 vless+reality、hysteria2、vmess+ws、direct、udp/https DNS | core 22.4 MB，三种自测场景和订阅内容都不丢 |
| 构建后清理 | `scrub.py` 清 buildinfo 和厂商标记；自有协议名/标签用 `xd()` | 厂商标记归零；依赖库通用协议串仍保留 |
| 封装 | zstd `-22 --long=21` + ChaCha20-Poly1305 + AES-256-GCM，四段乱序分片（v3） | 最终 x86 约 7 MB、arm 约 6.5 MB；每个构建重建全部密钥、nonce 和分片参数 |
| 运行时 | 内存内三层解码 + zstd 展开，写入 seal 后的 memfd 再 `dlopen` | 不落盘；memfd 用伪装成常见库的名字；失败才回退 tmpfs |
| 节点文件 | 默认 `.local/state/session.dat`，固定 180 秒，到期后订阅请求不重建 | 只有进程重启才重新生成 |
| 地区标签 | 节点标题使用国家/地区代码前缀，如 `US-VMESS` | 自动查询失败保留协议名；手动 `AS_TAG` 覆盖 |
| 模块拆分 | 隧道改为独立模块（`fetch-*.bin`），核心只留直连与复用；链接状态收敛到 `link.go` | 两个模块互不启动；核心不再监管子进程 |
| 链路修正 | 隧道域名单独占一个变量、只接受域名；晚到域名在下一次刷新采纳；主端口转发 `/ws` | 修掉「三节点全不通」与「vmess 连上没流量」两类失败 |
| 启动提速 | 外层容器从 ChaCha20-Poly1305 改为 zstd + 64 KiB XOR 流；启动器重写 | 容器解密从数秒降到几十毫秒（zstd 解压另计）；启动器去掉手写密码学和掩码表 |

经验教训：

* 默认值要符合使用预期：节点文件和 AS 标签默认开启，TTL 默认 180 秒，不要让用户再填变量。
* TTL 要用固定 deadline，不要用文件 mtime；内容更新不能续期，删除后客户端请求不能重建文件。
* `.c7` 会覆盖默认值；排查“为什么文件还在”先看进程环境变量和 `.c7` 里的 `EXPORT_TTL`。
* `GARBLE_LITERALS=1` 能进一步打散字符串，但会把约 7 MB 的成品推到约 20 MB，不适合作为默认。
* 不能直接逐字节替换 `hysteria2` / `reality` 等依赖库字符串，否则会破坏运行时解析。
* memfd seal 只防写不防读；root/宿主机仍能读进程内存，每构建内嵌的 key 只抬高逆向下限，不是密钥保护方案。
* 反调试门禁只对“调试器/注入”证据生效；虚拟化和小机器只记录不拦截，否则真机会被自己打死。
* aarch64 自测偶发卡住先取消重跑；发布前必须等 crypto / pack / e2e 全部 job 绿。
* **地址和域名是两个问题，不能共用一个变量。** 直连节点用服务器地址，隧道节点用隧道域名；
  任一变量被写错一次，三个节点可能同时失效，而且日志看起来一切正常。
* **「填了空位」不是更新。** 晚到的值必须能覆盖旧值，否则一次错误的早期写入会永久挡住后来到达的正确域名。
* **多模块时，谁先读环境变量谁先启动。** 核心启动后会清环境块，隧道模块必须已经读过 token/域名。

---

## Argo 隧道

### 为什么不用 sing-box 的 `cloudflared` 入站

sing-box 从 v1.14 起确实有 `type: "cloudflared"` 入站（需 `-tags with_cloudflared`），但它是
**远端托管隧道**：hostname 与 ingress 由 Cloudflare 边缘下发，连接器的本地配置不参与。

而 `trycloudflare.com` 的临时隧道是**客户端托管**的 —— 源站由 `cloudflared --url` 在本地指定。
那个入站既没有 `--url` 也没有 ingress 字段，于是边缘只拿到一个连接器、没有路由规则：

* 日志停在 `connected to nrt01`，永远不出现 `Registered tunnel connection`；
* 公网访问返回 **503**，但订阅里有节点 —— 就是「有节点却打不开」的真因。

实测对照（同一网络、同一时刻）：

| 客户端 | 结果 |
|---|---|
| 官方 client，`--protocol http2` | `Registered tunnel connection ... protocol=http2`，公网 200 |
| sing-box `cloudflared` 入站 | 4 条连接均 connected，无 registered，公网 503 |

所以本项目的隧道**一律由 Cloudflare 官方客户端承担**，但它不再以子进程运行，也不是下载来的
二进制：`tunnelwrap/` 直接链接 cloudflared 的 Go 库，编译成 `fetch-<arch>.bin`，由启动器映射进
进程。核心库仍然不链接任何隧道代码。

### 两种模式

| 模式 | 触发条件 | 模块怎么起 |
|---|---|---|
| `fixed` | `TUNNEL_SECRET` 非空 | `cf_start()` 里走 `tunnel run`，token 放进 `TUNNEL_TOKEN` 环境变量（不进 argv）；域名取 `PUBLIC_HOST` |
| `quick` | `TUNNEL_SECRET` 为空 | `cf_start()` 里走 `--url <源站>`，模块从客户端输出里解析 `trycloudflare.com` 域名，`cf_host()` 返回 |

* 客户端**不在核心里**。它是独立的密封模块（`fetch-<arch>.bin`），启动器在调用核心的
  `jpeg_CreateDecompress()` **之前**就把它起来。先隧道后核心是刻意的：模块启动时要读 token、
  域名和协议，而核心启动完成后会把环境变量块清零（默认就清，见 §3.1；`KSRT_STEALTH=0` 才不清理）。
* 核心只消费结果：每次生成订阅时读 `PUBLIC_HOST`，非空即认为隧道在线，订阅里据此下发 vmess。
  核心**不下载、不密封、不 `execve`、不监管**任何子进程。
* 不想要隧道就不起这个模块（`OFFLINE_MODE=true` / `PYKIT_NO_EGRESS=1`）：核心看到 `PUBLIC_HOST`
  为空，订阅只带直连节点。
* 域名晚到也没关系：启动器只等几秒，之后由后台线程把 `cf_host()` 的结果写进环境变量，核心在
  下一次刷新时采纳（`adoptRelayHost`）。**只有域名会写进去，服务器 IP 永远不会。**
* `fixed` 且有 `TUNNEL_SECRET` 但没给 `PUBLIC_HOST` 时，`jpeg_mem_src()` 的 `uplink_err`
  会是 `nodomain`，而不是让服务看起来「健康但没有节点」。
* `cf_state()` 的四种返回值：`up`（在线且有域名）、`noanswer`（在跑但还没拿到域名）、
  `stopped`（启动过、客户端已退出）、`idle`（从未启动）。

> **默认协议 http2。** 多数容器/免费 PaaS 屏蔽出站 UDP 7844，`auto` 每次都要先等 QUIC 握手超时
> 才降级，隧道上线明显变慢甚至反复重连。需要时可用 `CDN_PROTOCOL=quic` 覆盖。

### 隐蔽性处理

设计目标：**看文件、看进程表、看日志都不能一眼认出来。** 下面每一项都实测过，数字是同一台机
器上的真实测量值。

#### 0. 体积：只编进去用得到的东西

标准 `include.Context()` 会把 sing-box 全部协议（wireguard、tailscale、tor、ssh、openvpn、
naive、shadowtls、snell、tun、redirect…）的构造器都注册一遍。注册即「可达」，Go 链接器就会把这些
依赖整棵树留在 `.so` 里，哪怕运行时根本不配置它们。

`registry.go` 只注册本服务实际生成的三个入站（vless+reality、hysteria2、vmess+ws 作为 Argo 源站）、
direct 出站，以及配置里用到的两种 DNS 传输（udp / https）。

| 版本 | 体积 |
|---|---|
| 完整注册表 + garble | 41 MB |
| **最小注册表 + garble + scrub** | **22.4 MB（core）** |
| 再套 zstd + AES-GCM loader | **x86 7.3 MB / arm 6.6 MB** |

功能零损失——自测的三种场景（临时隧道、隧道关闭、子进程回收）与订阅内容全部通过。

> 没有用 UPX 之类的加壳压缩。它能把体积再压到个位数 MB，但会留下 `UPX!` 特征、需要运行时解压
> stub，对「被翻文件时不要一眼认出来」这个目标来说是负收益。

#### 1. 二进制静态特征

`garble -tiny` 会打乱包路径、包级标识符和函数名；`tools/scrub.py` 再清掉残留的厂商标记和
`.go.buildinfo` 段（这个段会让 `go version -m` 打印整棵依赖树）。本项目的协议/标签字面量
另外用 `xd()` 异或存放；依赖库的通用协议字符串仍在，不能安全地逐字节替换。

| 检测手段 | 加固前 | 加固后 |
|---|---|---|
| `strings \| grep sagernet` | 26872 | **0** |
| `strings \| grep sing-box` | 11059 | **0** |
| `strings \| grep cloudflared` | 3589 | **0** |
| `strings \| grep argotunnel` | 1 | **0** |
| `go version -m librt.so` | 打印完整依赖树 | `could not read Go buildinfo` |
| 体积（core） | 44.3 MB | **22.4 MB** |

> `strings | grep trycloudflare` 仍有 **1** 处：它是内嵌公共后缀表里 `entrycloudflare` 的子串，
> 任何链接了域名匹配器的构建都有，不是真实信号。

本项目自己的协议类型名和节点标签用 `xd()` 异或存放；sing-box 依赖库仍会带少量通用协议
字符串（`hysteria2`、`vless`、`reality` 等），直接逐字节替换会破坏运行时解析。可选用
`GARBLE_LITERALS=1` 做更彻底的字符串混淆，但最终体积会从约 7 MB 增到约 20 MB。

#### 2. 文件系统

运行目录里不再出现任何描述性文件名：

```
.local/state/.c1   # 证书
.local/state/.c2   # 私钥
.local/state/driftline-cache.db   # 引擎缓存（已验证引擎，thin 启动器）
.local/state/.c4   # 实例身份
.local/state/.c5   # reality 密钥
```

隧道客户端的配置和二进制不再落在这个目录：模块在启动器进程内运行，origin 和 token 由启动器
直接交给它。旧版本留下的 `.c6`（配置）和 `.c9`（密封的客户端）会被忽略，升级后
第一次启动可以删掉。旧版本留下的描述性文件名会在首次访问时自动迁移，不会丢身份。

#### 3. 进程表

```
$ ps -o args= -p <pid>
python3 app.py
```

进程表里只有启动器本身。客户端是同一进程内的一个模块，不起子进程，所以没有第二行可以去
`ps` 里找——也没有 `--url`、`127.0.0.1:<port>`、`--protocol` 这类 argv 痕迹。

* 早期版本把客户端做成子进程（`worker-<hash> --config /dev/shm/.../.c6`）。那条路径已经删除：
  一个内嵌客户端比一个名字可疑的子进程更不引人注意，也少了一整套进程监管。
* `WORKER_NAME`、`TUNNEL_BIN` 不再有任何效果，保留只是为了旧配置不报错。

> **为什么不伪装成内核线程。** 早期版本把 `argv[0]` 设成 `[kworker/u4:2]`，实测是净负收益：
> 内核线程必须满足 `ppid==2`、`argv` 只有一项、`exe` 指向 `[kernel]`，三者对不上就等于当场
> 承认"有人在刻意隐藏"。一个普通的、无聊的用户进程名反而不引人注意。

> **为什么不做「启动后删除二进制」。** 有实现会在进程起来 90 秒后删掉工作目录，让磁盘上看不到
> 几十 MB 的可执行文件。实测确实有效（目录清空、进程继续跑），但 `cp /proc/<pid>/exe` 能把二进制
> 完整捞回来，md5 对得上——所以它只躲得过 `ls`/`strings`，躲不过 `ps`。代价是进程一旦崩溃就
> 必须重新下载才能重启，对本项目这种客户端不划算。

#### 3.1 核心库与隧道客户端

两个产物都是密封过的随机字节，名字不带任何描述性信息：

| | 文件名 | 运行时 |
|---|---|---|
| 核心库 | `cache-x86.bin` / `cache-arm.bin` | 启动器按架构选，进程内解封后 `CDLL` / `koffi.load` 映射 |
| 隧道模块 | `fetch-x86.bin` / `fetch-arm.bin` | 同一套封法；`PYKIT_NO_EGRESS=1` 时完全不拉取 |

**启动器只认识一个外部地址**：`atryhk/edge-kit` 的 `pykit/assets/lib/`。
产物存在那里，由 release job 的 `tools/publish_pack.py` 从构建仓库同步过去：产物与 `default.c7` 推到 `pykit/assets/lib/`，每份文件的 sha256 写进 `pykit/assets/assets.json`。`EDGE_TOKEN` 为空时 Publish 步骤发 `::warning::` 并在 CI summary 醒目写 ❌ pack 未更新、需手动同步，然后成功退出不拖红 Build（release 资产已上传，手动同步 pack 仓是既定 workaround）；绝不静默假装已发布。有 token 时发布失败仍真失败。清单签名口径见 `tools/signing_policy.json`：当前为声明式空钥期（`unsigned-declared`，未签名发布会在 summary 明示）；设 `MANIFEST_SIGNING_KEY` 时须同批把策略改为 `required` 并把公钥填进启动器 `UPDATE_KEYS`，pack 一旦已签、钥再缺失即拒发，绝不静默降级，陈旧 `.sig` 随未签名发布一并删除。
启动器下载时按 `assets.json` 校验 sha256：每次启动最多拉一次 `assets.json`（与模块同一仓库），对刚下载到的包算 sha256 比对；对不上就丢弃、刷新一次元数据再重下一遍，两次都不对就失败，不把可疑的包写进磁盘；密封配置（`.c7`）对不上则当没拿到。元数据拉不到、或里面没有这一项时按旧行为继续（只在 DEBUG 下记录）。能防的是传输损坏、CDN 新旧包混着、下载了一半的文件；防不住发布仓库本身被改——能换包的人也能换 `assets.json`，校验只是第二道关，不是信任根。
启动器永远不会知道构建它的仓库叫什么——名字一旦写进启动器，那东西就是
上传上去、谁都能 `strings` 的。

> 早期版本让启动器直接去构建仓库的 Release 拉。那等于把门面拆掉直接指向本体：
> 一份 `app.py` 就交代了这是什么、从哪来、什么时候构建的。现在不这么做了。

实现要点：

* 启动器按 `platform.machine()` / `process.arch` 选架构（`cache-<arch>.bin` / `fetch-<arch>.bin`）。符号名和文件名都是明文：启动器要保持可读，容器的职责只是让文件不像一个 ELF。
* 两个 `.bin` 外面各有两层封装。`pack3.py` 把 core 先 `zstd --long=21`，再 ChaCha20-Poly1305，再 AES-256-GCM，然后切成四段乱序、各自带垃圾尾巴的数组——这一层在 C 里，启动开销是毫秒级。`seal_module.py` 再把整个 loader 用 `zstd + 一次 64 KiB XOR 流` 封一次。
* 外层容器（v5：`salt | nonce | XOR(zstd(image))`，无魔数；v4 的 `RTM4` 前缀仍可读取）故意不用 AEAD。启动器要在纯 Python / 纯 JS 里打开它，逐字节的 ChaCha20 + Poly1305 在 16 MB 模块上要几秒钟，而每次启动都要付；现在是 2048 次 sha256 加按 64 KiB 切片的大整数异或，几十毫秒。**它是混淆，不是加密**——密钥就在启动器里，重复的密钥流也会泄露相同密文块，下面《安全边界》同样适用。
* 每个构建重建 master key、salt、三个 nonce、分片边界和顺序，全部以掩码字节编进 loader。`tools/pack3.py` 和 `tools/loader.c` 是同一份布局的两端，`tools/verify_pack.py` 在 CI 里独立解码并比对 sha256，解不回去就构建失败。
* memfd 名（启动器侧）：Node 启动器每种两个候选、每次运行随机挑一个（`cache`：`librt.so.1` / `_rt.node`；`fetch`：`libnss_files.so.2` / `_nss.node`）；Python 启动器用固定名（`cache` / `lib` 一律 `librt.so.1`，`fetch` 一律 `libnss_files.so.2`）——固定名本身是设计，不要改。memfd 名只出现在 `/proc/<pid>/maps` 里，那里真库名才是不起眼的形状。loader.c 解开核心时另有一套自己的 memfd 名（四个原生扩展名里按 `pid ^ time` 随机挑一个，`loader.c: open_image`），与启动器侧的命名无关。seal 后 `dlopen("/proc/self/fd/N")`，随后关闭 fd。
* 磁盘名与 memfd 名是两回事：模块落盘叫 `entry-0001.bin`（核心）/ `entry-0002.bin`（隧道），不再用真 soname。真 `librt.so.1` 是几十 KB 的 ELF，这份是约 7.5 MB 的非 ELF 数据（隧道那份约 17 MB），名字声称的格式与大小、内容都对不上，文件清单一眼就穿；`.bin` 不声称任何格式，几 MB 到十几 MB 的不透明缓存在 `/tmp/.cache` 里毫无特别。传输名（`cache-<arch>.bin` / `fetch-<arch>.bin`）与 `assets.json` 摘要不变。旧部署的假 soname 文件由 `adopt()` 原地改名复用、不重新下载；能证明是同一资产的旧名副本会被清掉，证明不了的留着（可能是真库，误删是事故）。
* 模块落盘通道由 `LAUNCH_MODE` 定：`auto`（默认，memfd 优先、失败落文件）/`memfd`（钉死 memfd，不可用就报错不落盘）/`file`（直接落文件）。
* 解码前先过环境门禁：`TracerPid`、`/proc/self/maps` 里的注入模块、`LD_PRELOAD` / `LD_AUDIT` / `LD_DEBUG`、environ 里的注入标记。命中就整段不执行，只返回一句通用错误——观察者看到的只是一个“在本机初始化失败”的库。（`PTRACE_TRACEME` 不在其中：`guard.h` 里虽有 `GD_PTRACE` 位，但现行代码里没有任何探针会置它，是死位，不补探针——见 DESIGN.md 环境门禁一节。）
* 配置读完之后，`TUNNEL_SECRET` / `ACCESS_TOKEN` / `NOTIFY_TOKEN` / `PUBLIC_HOST` / `API_PATH` 的值在 environ 块里原地清零（旧名的同义变量也一起清；默认就清，`KSRT_STEALTH=0` 才不清理）。argv 另算：仅 `KSRT_HARDEN=1` 时才抹，`/proc/self/cmdline` 只剩解释器。

> **安全边界**：`/proc/<pid>/maps` 仍会显示 `memfd:` 类型，root 仍能读 `/proc/<pid>/mem`。这套东西的目标是让“翻目录、扫字符串、看进程表、拖进 IDA 看 imports 和常量”全部落空，不是防有 root 的平台管理员或专业逆向。

#### 4. 日志

**默认输出就是普通服务的启动日志，没有任何一个词和隧道、节点、代理有关：**

```
2026-12-11 19:17:49 driftline listening on http://0.0.0.0:3000 (tcp+udp), capacity 32
2026-12-11 19:22:49 driftline status players_online=0 capacity=32 uptime_s=300 scores=0
```

只有这两类行：一条启动行，之后每五分钟一条状态计数。没有逐请求访问日志，也没有
access/error 日志文件；行里只有端口、容量和 `/api/status` 同款计数，点不出任何路由或凭据。

后台工作进程的生命周期、重连、限流、握手结果**全部不打印**。要排查时设 `DEBUG_LOG=1`，
这些信息才会以 `[DEBUG]` 出现在日志里；再叠加 `TUNNEL_DEBUG=1` 可连客户端原始输出一起看。

即使开启调试，`logf` 仍会过一层 `redact()`：

| 内容 | 替换为 |
|---|---|
| 隧道域名 | 只留前 4 字符 |
| URL | `<url>` |
| IPv4 | `x.x.x.x` |
| `TUNNEL_SECRET` / `PUBLIC_HOST` 原值 | `<token>` / `<host>` |
| `NOTIFY_TOKEN` 原值 | `<token>` |
| 客户端原始 stderr | 默认完全丢弃 |

启动器（`app.py` / `index.js`）默认完全静默；`DEBUG_LOG=1` 时由核心输出调试日志，
启动器不再解析或打印 `jpeg_mem_src()`。

#### 5. 配置文件不落明文

`config.env` 首次读取后立刻用 AES-GCM 密封，改写成中性的 `.c7`，明文版本删除。
旧部署里的 `config.env` 会在第一次启动时自动迁移。

```
$ ls -a
.c7   .local/
$ cat .c7
enc:v1:jeOqTo1lyCLY4QHQIHaO436+sGS7xBU7hbsQcpAiFzwXdDoPOjoqavZYmZiFVfoEHTKAXrN1x
```

密钥是常量派生的，防的是「翻文件的人」——镜像层、支持包、`cat` 一眼看到 token 的场合。
容器内任何进程都能推出同一把钥匙，所以它不是密钥保管方案。

状态文件（`.local/state/.c1`–`.c5`，`driftline-cache.db` 引擎缓存除外）与订阅导出文件用同一套
AES-GCM 密封，但写出的是无标记的裸字节（`nonce | 密文`），不再带旧形的
`enc:v2:` 前缀和 base64——标记等于告诉翻目录的人哪几个文件是密封的、怎么解。
旧形文件照常读取，首次读取时就地重写成裸字节，身份（UUID、REALITY 密钥对）
逐字节不变，不用删状态。损坏的密封文件靠「明文状态全是文本、密封字节不是」
与明文区分：校验不过的非文本字节按损坏处理、原样留着等自愈，不会被当明文
重新密封洗白。`.c7` 暂时保留 `enc:v1:` 标记：它由 CI 生成、被新旧版本的
启动器与核心共同读取，写出方要等已部署的读取方都认裸字节之后才能去标记；
树内读取方已经全部补齐（启动器与核心都认三种形状），门槛在部署侧旧读取方，
单独翻转会破坏回滚（旧启动器拉到新包会读坏配置）。

#### 6. 仍然做不到的（如实说明）

* **网络层没有伪装。** 隧道走 `argotunnel.com:7844` / TLS SNI `trycloudflare.com`，这是协议
  决定的，DPI 一条规则就能识别。本项目的隐蔽性只作用于「文件 / 进程 / 日志」。
* 真要链路隐身，靠的是 **VLESS-REALITY 与 Hysteria2 直连**那两条：REALITY 被动探测下就是
  正常 HTTPS，HY2 可开 salamander 抹包头。隧道被封时它们兜底——分层设计的意义在此，不要指望
  隧道本身隐身。

### 环境变量

变量名刻意起成通用配置的样子：进程环境任何能读 `/proc` 的人都能看到，
名字里带 Argo、CFIP、HY2 等于把用途写在额头上。

旧名字**仍然可用**：`ARGO_AUTH`、`ARGO_DOMAIN`、`SUB_TOKEN`、
`TG_BOT_TOKEN`、`CFIP`、`HY2_OBFS` 等都在别名表里，和对应的新名等价。
已经配好的部署不用改；新部署用下面这一列的名字。

| 变量 | 说明 |
|---|---|
| `TUNNEL_SECRET` | 固定隧道 token；留空则用临时隧道 |
| `PUBLIC_HOST` | 隧道公开域名（固定隧道必填；临时隧道由模块自动写入）。**只能是域名**，写成 IP 会被忽略 |
| `CDN_PROTOCOL` | `http2`（默认）/ `quic` / `auto` |
| `OFFLINE_MODE` | `true` 关闭隧道 |
| `TUNNEL_BIN` | 已废弃：客户端是模块，没有可替换的二进制。设了也不报错 |
| `WORKER_NAME` | 已废弃：不再有工作子进程。设了也不报错 |
| `IP_LOOKUP_ENDPOINTS` | 公网 IP 探测接口，逗号分隔（默认两个） |
| `TUNNEL_DEBUG` | `1` 关闭日志脱敏，输出客户端原始行（仅调试用） |
| `DEBUG_LOG` | `1` 打开后台工作进程的调试日志（默认完全静默） |
| `EDGE_HOST` / `EDGE_PORT` | 订阅里 vmess 节点使用的优选地址与端口 |
| `UDP_MASK` / `UDP_MASK_KEY` / `UDP_SNI` | Hysteria2 伪装参数。**事先声明：禁用 salamander 混淆（`UDP_MASK=1`）与 UDP 游戏回包二选一**——开混淆时游戏回包自动关闭，UDP 端口恢复只收不回；默认混淆关、回包开 |
| `UDP_GAME` | UDP 游戏回包开关，默认开：同端口 UDP 收到 Driftline 游戏包（join/ping/heartbeat/房间列表）回真实游戏响应，在线数与 HTTP health 一致；`UDP_GAME=0` 关闭，行为与旧版一致。开 salamander 混淆时自动关闭（见上） |
| `ADMIN_PASSWORD` / `ADMIN_PATH` | 服务器后台：`/admin` 只放游戏设置（bot 暖场/强度、UDP 游戏回包）；节点与机密变量集中在核心内置的特设路径（启动器文件不出现该路径），中继开关保存即热生效（下载/拆除约几秒），小规格与入口名称重启生效。用核心内置默认口令登录即可使用，可自愿修改，改后加盐哈希存密封 settings；`ADMIN_PASSWORD` 环境变量可覆盖默认口令，`ADMIN_PATH` 可改特设路径。优先级：环境变量 > 后台 settings > 文件头默认 > 内置；环境变量接管的字段后台禁用。建议经 https 访问后台 |
| `SIM_PLAYERS` / `SIM_LEVEL` / `SIM_MAX` / `SIM_TZ` | Ambient pilots（bot 暖场）：竞技场由 bot 飞行员暖场避免空房，在线人数随本地时间昼夜起伏，真人加入后 bot 逐步让位，排行榜包含 bot 对局分数。`SIM_PLAYERS=0` 关闭；`SIM_LEVEL=quiet\|normal\|lively`（128MB 低内存默认 quiet）；`SIM_TZ` 昼夜时区 |
| `UDP_BRUTAL` / `UDP_UP_MBPS` / `UDP_DOWN_MBPS` | Hysteria2 Brutal 拥塞控制：`UDP_BRUTAL=1` 才开（默认关，走标准 BBR）；只在客户端也声明带宽时才生效（NekoBox 里填下载 100 / 上传 50），否则仍是 BBR；不填则默认 100 / 50 上限 |
| `API_PATH` | 订阅路径，默认 `/zhkarc`；填了就用你填的（可带前导 `/`） |
| `API_PATH_SEED` | `true` 时不使用 `/zhkarc`，改为按 REALITY 私钥 HMAC 派生（重启不变、各部署不同、不可由公开地址复算） |
| `ACCESS_TOKEN` | 设置后订阅必须带 `?token=`，否则一律 404 |
| `NOTIFY_CHAT` | Telegram 通知 chat ID；默认 `1461525118`；构建时留空 = 使用内置默认 |
| `NOTIFY_TOKEN` | Telegram bot token；默认由 GitHub Actions 构建注入；构建时留空 = 使用内置默认 |
| `NOTIFY_ON` | `0` / `false` / `off` 关闭通知；默认开启（需同时有 chat ID 和 token） |
| `NOTIFY_NAME` | 实例标识名（别名 `INSTANCE_NAME`）；通知与蜜罐告警标注是哪一只（实例/形态/主机/时间），多台部署时区分；留空依次用节点前缀/主机名 |
| `EXPORT_FILE` | 节点文件；默认开启并写到 `APP_BASE_DIR/.local/state/session.dat`；`0`/`false`/`off` 关闭；也可填自定义路径（相对路径基于 `APP_BASE_DIR`） |
| `EXPORT_TTL` | 节点文件保留秒数，默认 `180`；首次生成后固定到期删除，订阅请求不会重建，重启进程才会重新生成 |
| `AS_TAG` | 节点标题的地区覆盖；默认自动查询 IP 的国家代码（如 `US`）；`0` 关闭，也可填 `US` 或 `example.com-US` 固定地区 |
| `TUNNEL_PROXY` | 出站代理，如 `http://user:pass@host:port`（一次设齐 HTTPS/HTTP/ALL_PROXY）。模块架构下作用于**整个进程**，包括核心的 IP 探测与通知 |
| `CONN_LIMIT` | 并发连接上限，默认 `256`；满载时回 503 而不是无限排队 |
| `SERVER_IP` / `P_SERVER_IP` | 面板分配的公网 IP（优先于 IP 探测） |
| `SERVER_PORT` / `P_SERVER_PORT` | 面板分配的端口 |

Argo 隧道可用且订阅出现 `vmess://` 后，核心会向 `NOTIFY_CHAT` 发送一次直连订阅 URL 和完整 Base64
节点列表（不是解码后的链接，直接复制整段即可导入）；发送失败最多尝试 3 轮（每轮最多 3 次请求），
进程重启后才会再次发送。`NOTIFY_ON=0` 可关闭。GitHub Actions 的构建默认值会写进 `.so`，运行时进程
环境变量和 `.c7` 优先；离线自测默认设置 `NOTIFY_ON=0`。

> 默认订阅路径就是 `/zhkarc`，升级后客户端不需要改。路径字符串在二进制里是异或
> 混淆存放的，`strings librt-x86.so | grep zhkarc` 查不到。
> **默认叠加暴露（务必看）**：默认订阅路径固定、未设 `ACCESS_TOKEN` 时订阅开放、直连订阅走明文 http、后台可用内置默认口令——四项叠加时，知道 IP:端口的人一条 GET 就能拿到全部节点凭据（UUID/HY2 密码、REALITY 公钥与 short-id、混淆密码、VMess id 同包），或用默认口令进后台改配置。公网部署至少做两件：设 `ACCESS_TOKEN`（或 `API_PATH_SEED=1` 换派生路径）、改后台口令；能走 https/隧道入口就不要明文直连订阅。
>
> 不希望 URL 里带固定词的话，设 `API_PATH_SEED=1` 换成派生路径。

#### 节点文件（默认开启）

默认就会生成节点文件，不需要额外配置。核心会把与订阅响应完全相同的 base64 内容写到
`APP_BASE_DIR/.local/state/session.dat`，权限 `0600`：

```bash
EXPORT_FILE=0                       # 关闭节点文件
EXPORT_FILE=/dev/shm/session.dat    # 或指定路径
EXPORT_TTL=180                 # 默认 180 秒后删除
```

节点内容变化时会原子重写，但不会延长 TTL；同一内容不会重复覆盖。首次生成后固定保留
`EXPORT_TTL` 秒，到期删除；删除后订阅请求只返回 HTTP 内容，不会重建文件。`service_stop`
也会清理；后台每 5 秒按固定 deadline 兜底清理，因此重启后遗留的过期文件也会被删掉。
文件模式和 HTTP 订阅可以同时使用，HTTP 订阅不会被关闭。

> 如果超过 `EXPORT_TTL` 文件仍在，先检查 `.c7` 里的 `EXPORT_TTL`（进程环境变量优先）。

节点标题默认使用地区代码前缀，例如 `US-HY2`、`US-REALITY`、`US-VMESS`。查询失败、使用内网/保留
地址或没有国家代码时保持原来的 `HY2` / `REALITY` / `VMESS`。可用 `AS_TAG=0` 关闭查询，或用
`AS_TAG=US`、`AS_TAG=example.com-US` 手动固定地区。

### 排查

`jpeg_mem_src()` 返回 JSON（返回值需 `free()`），供调试或外部调用；启动器不再自动打印：

```json
{"running":true,"port":3000,"api_path":"zhkarc",
 "uplink_mode":"quick","uplink_up":true,"uplink_host":"abcd...",
 "uplink_err":"","uplink_origin_port":18842,
 "export_enabled":true,"export_ttl":180,"export_present":true,"export_age":12,
 "edge_protocol":"http2","edge_configured":false}
```

* `uplink_mode=""` 且 `uplink_err=off` → 隧道被关闭（`OFFLINE_MODE=true`）；
* `uplink_err=warming` / `stopped` / `download` / `refused` / `load` / `start` → 启动器记录的
  失败原因，服务本身仍然健康，只是没有 vmess；`stopped` 表示客户端起来过又退出了，需要重启容器；
* `uplink_up=true` 但订阅没有 vmess → 先确认 `uplink_host` 是域名（不是 IP），再查
  `EDGE_HOST` 是否可达；
* vmess **连上却不通** → 看 `uplink_origin_port`：连接器转发到主端口，主端口必须能把 `/ws`
  交给这个回环端口。旧构建缺这一步，表现正好是「有节点、连上、没流量」。

---

## 翼龙面板（Pterodactyl）

容器有 cgroup 硬限（常见 128–512 MB / 1 核），而 Go 默认按**宿主机**的总内存和核数
给自己定标。在 256 MB 的分配里它会朝 32 GB 机器的尺寸长堆，结果被 OOM kill —— 连一行
日志都没有。

启动时读一次配额并据此定标。**比例不是常数**：`GOMEMLIMIT` 只管 Go 堆，goroutine 栈、
zstd 解码区、每个连接的缓冲区都不在其中。128 MB 上按 0.62 只能留 49 MB 给堆外，
不够；按 0.45 留约 66 MB，够。

| 容器限额 | 堆比例 | 连接上限 |
|---|---|---|
| ≥ 512 MB | 0.80 | 512 |
| ≥ 256 MB | 0.72 | 256 |
| ≥ 192 MB | 0.66 | 192 |
| ≥ 128 MB | 0.45 | 64 |
| < 128 MB | 0.40 | 48 |

低于 128 MB 时 `GOGC` 降到 50：默认的 100 让堆在两次 GC 间翻倍，小内存机器上正好撞
限额。这是唯一一处用吞吐换存活的地方。

| 来源 | 文件 | 动作 |
|---|---|---|
| 内存 v2 / v1 | `memory.max` / `memory.limit_in_bytes` | 按上表设 `SetMemoryLimit` |
| CPU v2 / v1 | `cpu.max` / `cfs_quota_us` | `GOMAXPROCS = ceil(quota/period)`，最少 2 |

显式 `GOMEMLIMIT` / `GOMAXPROCS` / `GOGC` / `CONN_LIMIT` 优先，可覆盖。

实测 256 MB 容器：空载 RSS 55 MB / 20 fd，压测 12000+ req/s 存活无 OOM。
128 MB 未实测，按上表算出的余量约 45 MB。

> 试过同时设 `GOGC=200`（想着"有 GOMEMLIMIT 兜底，放松 GC 省 CPU"），实测**更差**：
> 峰值 RSS 126 → 166 MB，吞吐 16.8k → 15.0k req/s。已删除，只保留 GOMEMLIMIT。

面板给的环境变量直接可用：`SERVER_IP` / `P_SERVER_IP` / `ALLOCATION_IP`、
`SERVER_PORT` / `P_SERVER_PORT` / `PORT` / `ALLOCATION_PORT`。

---

## 编译

```bash
# 完整加固流水线（garble 混淆 + 段清理 + 校验）
go install mvdan.cc/garble@v0.18.0   # 需要 Go >= 1.27
./build.sh                            # -> librt-core-x86.so
CORE=librt-core-x86.so OUT=librt-x86.so ./pack.sh

# 只求能编，不要混淆
GARBLE=0 ./build.sh

# 可选：更彻底的字符串字面量混淆（最终体积约 20 MB，默认关闭）
GARBLE_LITERALS=1 ./build.sh
```

* `with_quic` → hysteria2；`with_utls` → reality 与 vless-vision。
* **不需要 `with_acme`**：证书全部自签，ACME provider 注册表是空的，带上只会白拉 certmagic/libdns。
* **不要加 `with_reality_server`**：sing-box 1.14 起已并入 `with_utls`，带上会直接编译失败。
* 隧道不需要任何标签。
* `pack.sh` 需要 `gcc`、`ld`、`zstd`、`libzstd-dev`、`binutils` 和 `python3`：它压缩 + 三层加密 + 四段分片，再套进保持 C ABI 的 loader；首次调用时在内存里反向解码到 seal 后的 `memfd` 再 `dlopen`。静态链接 zstd 和 mbed TLS，目标机无需安装依赖。

### GitHub Actions 手动构建参数

`workflow_dispatch` 只提供非秘密输入：`enable_argo`、`argo_domain`、
`argo_protocol`、`sub_path`、`hard_literals`。秘密（隧道令牌、TG 令牌、
订阅令牌）绝不做构建输入——产物会随公开 pack 发布；凭据只在控制台或
面板环境变量里设置。手动构建只产 artifact，不发布 `latest`/pack；
发布只认 push 构建。

构建步骤把这些值编码成 `BUILD_DEFAULTS_B64`，`build.sh` 生成 `build_defaults_generated.go`
并编译进 core；最终 `.so` 再经过 zstd + AES-GCM 封装。默认 TG chat ID 和 bot token 已内置，
push 构建和手动构建都会使用同一默认值；要关闭通知用控制台开关或 `NOTIFY_ON=0`。
私密仓库不要公开 workflow 文件。运行时进程环境变量和 `.c7` 仍优先于构建默认值。本地需要
同样效果时：

```bash
BUILD_DEFAULTS_B64="$(printf '%s' '{"NOTIFY_CHAT":"...","NOTIFY_TOKEN":"..."}' | base64 -w0)" ./build.sh
```

---

## 自测

```bash
./tools/selftest.sh                 # 完全离线
```

`selftest.sh` 不启动任何客户端，它验证的是核心与启动器之间那一条契约：给一个 hostname，
订阅就要下发对应的 vmess 节点。场景包括：

1. `PUBLIC_HOST` 是域名 → `uplink_up` 为真，vmess 节点的 `host` 就是那个值；
2. `PUBLIC_HOST` 写成 IP → 被丢弃，订阅里没有 vmess（直接节点不受影响）；
3. `PUBLIC_HOST` 有值但 `OFFLINE_MODE=true` → 订阅里没有 vmess；
4. 有 `TUNNEL_SECRET` 但没有 `PUBLIC_HOST` → `uplink_err=nodomain`。

每个场景结束时都断言进程没有留下任何子进程。

需要真实网络时，用 `fetch-<arch>.bin` 手动跑一遍 quick 隧道，再请求 `/ws` 确认升级被转到
vmess 入站（应为 `101`，不是 `404`）。

> 临时隧道共享 Cloudflare 公共配额（每 IP 有新建数量限制），密集重建会返回 429。
> 长期使用请在 Zero Trust 建具名隧道，Public Hostname 的源站指向启动器给的
> `http://127.0.0.1:<主端口>`（**不是** vmess 的回环端口），把 token 填进 `TUNNEL_SECRET`。

---

## 仓库结构

```text
.
├── core.go                     # Go 核心：监听、复用、订阅、Driftline 前端、C ABI
├── site_*.go                   # Driftline 游戏：页面、状态/排行榜、控制台日志
├── frontend_assets.go          # 唯一二进制资产：生成的 favicon
├── retire.go / retired_*.go    # 启动器退役：改写成独立 Driftline 服务器（Py/Node 模板）
├── link.go                     # 链路状态：PUBLIC_HOST 校验与晚到域名采纳
├── registry.go                 # 最小 sing-box 注册表（只注册用到的协议）
├── build_defaults.go           # 构建期默认值（由 CI 生成注入）
├── env_libc_linux.go           # 用 libc getenv 读晚写的环境变量
├── stealth_linux.go            # 启动时的 argv/env 处理
├── launcher/                   # 上传到服务器的就是这里的其中一组
│   ├── python/classic/            # Python classic 版 app.py + requirements.txt
│   ├── python/thin/            # Python thin 版（瘦身启动器）
│   ├── python/offline/         # Python offline 版（彻底离线占位）
│   ├── node/classic/              # Node classic 版 index.js + package.json
│   ├── node/thin/              # Node thin 版
│   └── node/offline/           # Node offline 版（彻底离线占位）
├── tunnelwrap/                 # 隧道模块（编译为 fetch-<arch>.bin）
│   ├── main.go                 # cloudflared 的 C ABI 包装：quick / fixed / probe / state
│   ├── go.mod                  # 独立模块，自带 cloudflared 依赖与 replace
│   └── probe_test.go           # 可达性探测的单测
├── tools/                      # 构建、密封、校验、自测脚本（pack3 / seal_module / selftest …）
├── build.sh                    # 构建（garble + scrub + 校验）
├── .github/workflows/main.yml  # 双架构构建 + 自测 + 隐蔽性门禁 + Release
└── README.md
```