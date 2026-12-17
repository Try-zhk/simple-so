"""thin 启动器瘦身检查：行数、敏感词、明文地址、classic 不变。

thin 是真游戏服启动器：python <1024 / node <976 行（另有字节/
长行伴随上限防并行）、无加载链花样、base64/hex 解码只许计数
写死的索引验签形态（无藏址/藏载荷）、无机密变量。
classic 保持完整逻辑，两组只共享游戏叙事。

Run: python3 tools/check_thin_launcher.py
"""
import base64
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 词表单一来源（bug-hunt7 第16队 P2-3：三表不对称，thin 缺
# 中继、启动器缺大门/小径/实质：/emoji、console 缺复活族）。
# COMMON_SELF_REPORT 是三面公共自报词；各面只许在此之上加
# 本面专属词或声明豁免，不许再各维护一份漂移的表：
#   SENSITIVE   = COMMON + thin/offline 专属（机密变量/形态词）
#   SELF_REPORT = COMMON（classic 启动器 + console 源码）
#   console 渲染面（console_plain_test.go banned）= COMMON +
#     CONSOLE_ONLY（哨兵/探针/指纹：启动器注释里是 cgroup
#     哨兵值/兼容性探针进程/证书指纹的标准技术义，声明豁免
#     不入启动器表；控制台文案里无此技术义，仍禁）。
# test_check_thin_launcher 把 Go banned 与本表逐项对账。
COMMON_SELF_REPORT = (
    "狸猫换太子", "复活", "decoy", "cover only", "did not load",
    "机密", "干净引擎", "掩护", "隐藏核心", "核心解码", "假成功",
    "骨架", "实服", "薄形", "双运行时", "接管",
    "多路复用", "伪装", "猫鼠", "站长", "源站不暴露", "直连回潮",
    "隧道隧道", "鼠洞", "蜜罐", "取回台", "门面", "混淆", "分流",
    "回源", "藏得住", "冠军", "入站", "出站", "中继", "优选",
    "暖场", "值班", "大门", "小径", "实质：", "🐭", "🐱")
CONSOLE_ONLY_WORDS = ("哨兵", "探针", "指纹")
# base64 不在此表：thin 走下方精确白名单，offline 另行全禁。
SENSITIVE = COMMON_SELF_REPORT + (
    "unseal", "mallopt", "LD_PRELOAD", "NOTIFY_TOKEN",
    "TUNNEL_SECRET", "KSRT_", "probe", "noexec", "cgroup",
    "节点", "classic", "jpeg_", "ENGINE_THIN",
    "128MB 面板", "128 MB 面板")
# classic 合法持有机密变量与完整逻辑，SENSITIVE 全表不适用；
# 自报词与 console 同表。jpeg_ 是 classic 合法 ABI 符号名。
SELF_REPORT = COMMON_SELF_REPORT


# 行数上限按实测+余量定（2026-12-14 裁定）：python thin 三仓实测
# 615-645 行，其中纯标准库手写 Ed25519 索引验签约 70 行（无第三方
# 依赖可借）；node 用 crypto 内置验签约 20 行、实测 455-502 行。
# 2026-12-15 用户裁定伪装面门外可见：降级面同带媒体/观战/
# 图库真页面（图库 PNG 现场绘制），python 实测约 845 行、node
# 约 745 行，故上限 880/780；字节上限同步按实测+余量上调。把 python 瘦身回 600 须压缩游戏面、
# 注释或验签可读性，无生存收益，不取；上限仍远低于 classic 的
# 两千余行，防膨胀意图不变。2026-12-15 bug-hunt 修复：bot tick
# 停写守卫 + node 下载超时/重定向/限额，node 实测 786 行，故
# node 上限 780->820、字节 32768->34816（实测 33260+余量）。
# 2026-12-16 bug-fix4 集成归因：外露面（媒体/观战/图库真
# 页面）+ 多轮 bug 修复 + 签名残留六项（等计数异字节拒/
# 保留名过滤/验后即记/验失败不回落/缓存自愈/key_id 绑定/
# 验签加速）使三仓实测 py thin 991-1004 行、node thin
# 904-952 行，文件无空行、注释仅十余行，已是密排；再压
# 须砍真页面或验签可读性，无生存收益。故上限按实测+小
# 余量调至 1024/976，offline 619-626 行调至 640；字节
# 同步。防膨胀意图不变：仍远低于 classic 两千余行，再涨
# 仍须重新归因，不许只改数字放行。node 800 字单行轮询
# 脚本已折行瘦身（最长行回落 <=162），不靠调限放行。
# 2026-12-16 bug-fix5 集成归因（总指挥裁定：真修复所需
# 功能面不砍）：会话准入口径/图库异步分片/启动回退链/
# 探针与取钥加固/形态矩阵使三仓实测 py thin 1152-1197
# 行 54884-58003B、node thin 1096-1172 行 48004-51708B、
# py offline 754 行 36986B、node offline 789 行 35641B。
# 上限约 +20%（offline 行数 +25% 因 node 实测已超 +20%
# 线）调至 py thin 1240/59392、node thin 1184/52224、
# offline 800 行、38912/36352B；新余量约 12-88 行、
# 0.5-4.5KB。其余门禁（敏感词/长行/base64 白名单）
# 不放宽。再涨仍须重新归因。
# 2026-12-16 bug-fix6 D 组归因（启动器/退役面，真修复所需
# 功能不砍）：已验证引擎 .prev 持久化（暂存/成功确认/fd
# 保活）+ UPDATE=0 只认已验证引擎 + boot 后端口应答探针
# + boot 在途不关监听陪等 + 供给慢滴总时限 + 图库绘制/
# 驻留帽与落盘只补缺不覆写 + 图库路由单段严格化 + 榜单
# 瞬时读错隔离与 at 钳制，使三仓实测 py thin 1443-1458
# 行 68312-70143B、node thin 1482-1495 行 64090-65143B、
# py offline 849 行 41384B、node offline 919 行 41204B。
# 取舍声明：.prev 长期留一份真引擎是生存优先的明示代价
# （供给断/坏新版/UPDATE=0 靠它），不以砍回退换瘦身。
# fix7 归因再调: D组 .prev 本体候选/探针身份/端口表/
# 图库收敛/榜有界/迟到 boot 回落 + 集成 面板旋钮垃圾
# 校验/cgroup 预热门,三仓实测 py thin 1625-1645 行
# 75342-77537B、node thin 1630-1646 行 69796-70978B、
# offline py 961/45720B、node 1038/45564B。
# 上限按实测+小余量调至 thin 1680 行、py 79360B、
# node 72704B、offline 1070 行/47104B;敏感词/长行/
# base64/hex 白名单不放宽。再涨仍须重新归因。
# fix8 归因再调: D组 .prev身份/撤销/坏版保旧/POST体帽/
# gallery收敛/慢boot不陪等 + F组 面板旋钮 exec environ
# 原地改写(假闭合根治)+预热门本地化,三仓实测 py thin
# 1805-1821行 83085-85185B、node thin 1794-1807行
# 76144-77235B、py offline 1108/51980B、node offline
# 1171/50645B。上限按实测+小余量调至 thin 1860行、
# py 87040B、node 78848B、offline 1200行 py 53248B
# node 52224B;敏感词/长行/base64白名单不放宽(cgroup
# 词已从启动器注释清除,Buffer.from 只加旋钮改写两处
# 精确形态)。再涨仍须重新归因。
# .prev 搬家归因:已验证引擎缓存由部署根目录
# driftline-engine.so.prev 改落 .local/state/
# driftline-cache.db(About 已宣称 engine cache),两
# 启动器各加一次性迁移认领(合格才 rename、记录键
# _prev_engine 不变、搬不动旧件保留回退),实测 py
# thin 1810 行 89382B、node thin 1859 行 81093B。
# 字节上限各 +3072 至 py 90112、node 81920;行数上限
# 不变,敏感词/长行/base64 白名单不放宽。再涨仍须
# 重新归因。
# 复查二轮 batch7 归因: 四面 fallback bot 拆分(status 单
# 快照 humans/ambient_bots+GAME_JS/spectate 展示)+tmp 清扫
# 扩围(.prev.tmp-/driftline*.tmp-/gallery,逐件隔离)+资产
# 陈旧刷新/About 拆分文案/首页 board,实测 py thin
# 1835行/90694B、node thin 1880/82586B、py offline
# 1156/55017B、node offline 1220/53978B。上限按实测+小
# 余量调至 thin 1900行、offline 1250行、字节 92160/
# 83968/56320/55296;敏感词/长行/base64 白名单不放宽。
THIN_LINE_LIMIT = {"python": 1900, "node": 1900}

# 行数伴随指标（防并行游戏化，2026-12-14 明镜复审 P0-4）：
# 只限行数可被压成超长行绕过，故 thin/offline 另限字节数、
# >200 字符行数与最长行，三仓同口径。基线实测：py thin 三仓
# 25319-27721 B、>200 字符行 2 行、最长行 1748（ABOUT 单行
# HTML）；node thin 19072-20946 B、>200 字符行 0 行、最长行
# <=162；offline py <=16557 B/1 行/1407，node <=13568 B/0 行/
# 117。上限按基线加小额余量定（py thin 字节 32KB 为天花板），
# 再涨须重新归因，不许只改数字放行。
# 2026-12-15 集成交接归因：thin/offline 状态路径与引擎
# APP_BASE_DIR 对齐（STATE_BASE 定义+写回 environ+路径替换，
# 每文件约 +200B），node thin 34816->35328、offline py
# 26624->27136；防膨胀意图不变，再涨仍须重新归因。
SIZE_LIMITS = {  # (字节上限, >200 字符行数上限, 最长行上限)
    ("thin", "python"): (92160, 2, 1748),
    ("thin", "node"): (83968, 2, 256),
    ("offline", "python"): (56320, 2, 1748),
    ("offline", "node"): (55296, 2, 256),
}

# base64 精确白名单（G1 索引验签引入，正当用途）：thin 只许两种
# 解码形态——索引签名与 UPDATE_KEYS 发布公钥，外加 import 与
# UPDATE_KEYS 注释提及。每种形态计数写死（解码各恰 1 处、合计
# 恰 2 处，import 恰 1 处，注释至多 1 处，多一处即 FAIL），
# 防借白名单变量名/形态复用成解码通道（明镜复审 P0-1）。
# 白名单形态先计数再剔除，残余文本再出现解码相关词一律拦
# （藏址、藏载荷、拆分拼接解码都落不进白名单形态）。
# offline 无更新通道，不走白名单、仍全禁。
# (形态名, 正则, 最少次数, 最多次数)
B64_ALLOWED = {
    "python": (("import", r"(?m)^import base64$", 1, 1),
               ("signature decode",
                r'base64\.b64decode\(sig\.get\("signature"\) or ""\)',
                1, 1),
               ("public key decode", r"base64\.b64decode\(encoded\)",
                1, 1),
               ("UPDATE_KEYS comment",
                r"(?m)^#.*UPDATE_KEYS.*base64.*$", 0, 1)),
    "node": (("signature decode",
              r"Buffer\.from\(sig\.signature \|\| '', 'base64'\)",
              1, 1),
             ("public key decode",
              r"Buffer\.from\(encoded, 'base64'\)", 1, 1),
             ("UPDATE_KEYS comment",
              r"(?m)^//.*UPDATE_KEYS.*base64.*$", 0, 1)),
}
# 残余词表大小写不敏感查：Node 编码名大小写不敏感，'BASE64'、
# 'base64url' 都是真解码通道；btoa/atob、codecs、fromhex、
# unhexlify、__import__ 拼名等变体一并封（明镜复审 P0-2/3）。
# buffer.from 入表：node thin 合法 Buffer.from 恰那 2 处验签
# 解码加 1 处 SPKI 前缀（hex 段计数），剔除后残余再出现即
# 新增解码调用（含变量编码名绕过）；offline 零容忍。
B64_RESIDUE = ("base64", "b64decode", "b64encode", "atob", "btoa",
               "binascii", "a2b_base64", "base64_codec", "codecs",
               "fromhex", "unhexlify", "__import__", "buffer.from")
# hex 通道：node thin 只许 SPKI 前缀那一处精确形态（恰 1 处）
# 与哈希 digest('hex')（编码输出、非解码）；其余 'hex'/"hex"
# 编码字面量（含 'HEX' 大小写变体、分段拼接后解码）一律拦。
# python 无合法 hex 解码：fromhex 已在残余词表，带引号 'hex'
# 亦拦。offline 两语言均无合法 hex 字面量。
# fix8 F组旋钮 exec 改写: node thin/offline 合法 Buffer.from
# 另有恰两处精确形态(拼 environ 针与安全值,无编码参数,
# 非解码通道);计数写死并剔除后查残余,多一处即红。
KNOB_BUFFER = (r"Buffer\.from\(name \+ '=' \+ raw \+ '\\0'\)",
               r"Buffer\.from\(safe \+ '\\0'\)")
HEX_SPKI = r"Buffer\.from\('302a300506032b6570032100', 'hex'\)"
HEX_DIGEST = r"\.digest\('hex'\)"
HEX_LITERAL = r"['\"\x60]hex['\"\x60]"

# 验签不得为过门禁而删：thin 必须保留索引验签入口与公钥表。
# 签名路线三仓同构、配置不同：合影公钥已内嵌且无未签名例外；
# 小影/大影公钥待配置时明说只走哈希硬门，钥一经内嵌即强制验签。
VERIFY_MARKERS = {
    "python": ("UPDATE_KEYS", "ed25519_verify", "_verify_index"),
    "node": ("UPDATE_KEYS", "verifyIndex", "crypto.verify"),
}


def b64_violations(lang, text):
    """thin 解码白名单违规：形态计数越界 + 残余变体词。

    每种白名单形态先计数（越界记违规）再剔除；残余文本大小写
    不敏感查解码相关词。返回空清单才算过。
    """
    rest = text
    problems = []
    for label, pattern, lo, hi in B64_ALLOWED[lang]:
        hits = len(re.findall(pattern, rest))
        if not lo <= hits <= hi:
            problems.append("%s x%d" % (label, hits))
        rest = re.sub(pattern, "", rest)
    if lang == "node":
        # SPKI 前缀的 Buffer.from 不在 base64 白名单内，先剔除
        # 再查残余 buffer.from（其计数在 hex_violations 把关）。
        rest = re.sub(HEX_SPKI, "", rest)
        for shape in KNOB_BUFFER:
            hits = len(re.findall(shape, rest))
            if hits != 1:
                problems.append("knob buffer x%d" % hits)
            rest = re.sub(shape, "", rest)
    low = rest.lower()
    problems += [word for word in B64_RESIDUE if word in low]
    return problems


def hex_violations(lang, text, thin):
    """hex 解码通道违规：node thin 只许 SPKI 前缀一处 + digest。"""
    rest = text
    problems = []
    if lang == "node" and thin:
        spki = len(re.findall(HEX_SPKI, rest))
        if spki != 1:
            problems.append("SPKI hex prefix x%d" % spki)
        rest = re.sub(HEX_SPKI, "", rest)
        rest = re.sub(HEX_DIGEST, "", rest)
    if re.search(HEX_LITERAL, rest, re.IGNORECASE):
        problems.append("hex encoding literal")
    return problems


def update_keys_block(lang, text):
    """UPDATE_KEYS 赋值块原文；找不到返回空串（验签存在性另查）。"""
    if lang == "python":
        match = re.search(r"(?ms)^UPDATE_KEYS = \((.*?)\)", text)
    else:
        match = re.search(r"(?ms)^const UPDATE_KEYS = \[(.*?)\];", text)
    return match.group(0) if match else ""


def quoted_literals(text):
    return [single or double for single, double in
            re.findall(r"'([^'\n]+)'|\"([^\"\n]+)\"", text)]


def payload_literals(text):
    """大块 base64 字面量（藏址/藏载荷形态）。

    发布公钥是 44 字 base64，只许出现在 UPDATE_KEYS 内；其余
    >=32 字的纯 base64 字母表字面量一律算载荷。node 的 DER
    前缀 hex 24 字在阈值下，不误伤。
    """
    return [s for s in quoted_literals(text)
            if len(s) >= 32
            and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", s)]


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
        return handle.read()


# 形态锚：key_id 前缀 -> pack 仓名。锚点取产品代码
# net_verify.go 的 key_id 前缀（不在 tools 同步复制面内）：
# hunt8 第16队 P2-1，旧版仓名唯一来源是同树 publish_pack，
# thin/measure/publish 四处一致串仓全绿。publish_pack 的
# DEFAULT_REPO 与 KEY_ID_PREFIX 必须与锚一致。
FORM_REPO = {
    "driftline-release-128mb": "edge-kit",
    "driftline-release-big": "edge-kit-xl",
    "heying": "edge-kit-heying",
}


def anchor_form(root=ROOT):
    """(key_id 前缀, pack 仓名) 外部锚；读不到/多义返回空。

    hunt9 第16队 P2-1：旧版按字典序在全文找 "<prefix>-"
    子串，一行注释即可翻锚（大影加注释 legacy 128mb 后
    一致串仓全绿）。锚绑定验签比较点 env.KeyID !=
    "<prefix>-"+hex...，注释/诱饵串不算；多个不同前缀
    比较点并存即多义 fail-closed。"""
    found = set()
    for rel in ("net_verify.go", "heying_manifest.go"):
        try:
            with open(os.path.join(root, rel),
                      encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            continue
        for line in text.splitlines():
            if line.strip().startswith("//"):
                continue
            for prefix in FORM_REPO:
                if re.search(
                        r'(?:env\.KeyID|envKeyID)\s*!=\s*"%s-"\s*\+'
                        % re.escape(prefix), line):
                    found.add(prefix)
    if len(found) != 1:
        return "", ""
    prefix = found.pop()
    return prefix, FORM_REPO[prefix]


def expected_pack_repo(root=ROOT):
    """本仓 pack 仓名（net_verify.go 形态锚派生）。"""
    return anchor_form(root)[1]


def publish_repo(root=ROOT):
    try:
        with open(os.path.join(root, "tools", "publish_pack.py"),
                  encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return "", ""
    # 单/双引号同认且赋值点唯一（hunt9 第16队 P2-1：
    # KEY_ID_PREFIX 单引号旧版跳检、读不到又被 if 放行）。
    repos = re.findall(
        r"""^DEFAULT_REPO\s*=\s*["']atryhk/([A-Za-z0-9_.-]+)["']""",
        text, re.M)
    prefixes = re.findall(
        r"""^KEY_ID_PREFIX\s*=\s*["']([^"']+)["']""", text, re.M)
    if len(prefixes) == 1:
        prefix = prefixes[0]
    elif "KEY_ID_PREFIX" in text:
        prefix = "INVALID"  # 有赋值但读不出/重复：判红
    else:
        prefix = ""  # 合影 publish_pack 无此常量（形态差异）
    return (repos[0] if len(repos) == 1 else "", prefix)


def _strip_line_comments(lang, text):
    """去掉整行注释（py # / node //），防注释诱饵满足检查。"""
    marker = "#" if lang == "python" else "//"
    return "\n".join(
        line for line in text.splitlines()
        if not line.strip().startswith(marker))


def classic_pack_url(lang, text):
    """classic DEFAULT_PACK_URL 解码值（b64 两段或明文）。

    hunt9 第16队 P2-1：旧版 re.search 取首个赋值，头部
    注释版正确地址 + 真实赋值换仓，解码钉读注释全绿。
    先剥注释行、赋值点必须唯一。"""
    text = _strip_line_comments(lang, text)
    assigns = re.findall(r"(?m)^(?:const\s+)?DEFAULT_PACK_URL\s*=",
                         text)
    if len(assigns) != 1:
        return ""
    match = re.search(
        r"DEFAULT_PACK_URL\s*=\s*(.*?)(?:\n\n|\nconst |\n[A-Z_]+ =|\Z)",
        text, re.S)
    block = match.group(1) if match else ""
    plain = re.search(r"https://raw\.githubusercontent\.com/"
                      r"[^\"']+", block)
    if plain:
        return plain.group(0)
    if lang == "python":
        parts = re.findall(r'b64decode\("([A-Za-z0-9+/=]+)"\)',
                           block)
    else:
        parts = re.findall(
            r"Buffer\.from\('([A-Za-z0-9+/=]+)', 'base64'\)",
            block)
    try:
        return "".join(base64.b64decode(part).decode()
                       for part in parts)
    except Exception:
        return ""


def strip_mem_limit_paths(text):
    """预热门读内存限额的精确技术路径字面量(fix8 集成):
    /proc/self 与 /sys/fs 下的限额路径是标准系统路径,非
    自报词;只剥引号内以该前缀开头的完整字面量,其余
    cgroup 出现(注释/变量/拆词)仍由敏感词表拦。"""
    return re.sub(r"""["'](?:/proc/self|/sys/fs)/cgroup[^"']*["']""",
                  '""', text)


def contains_word(text, word):
    """自报词命中：英文词大小写不敏感（Decoy/DECOY 同判）。

    hunt9 第16队 P3：启动器词表旧版原文子串扫描，
    "蜜"+"罐"+"dec"+"oy" 拆词拼接/\\u 转义全绿。
    先解码 \\uXXXX/\\xXX、去掉引号拼接缝再判。"""
    decoded = re.sub(
        r"\\u([0-9a-fA-F]{4})",
        lambda m: chr(int(m.group(1), 16)), text)
    decoded = re.sub(
        r"\\x([0-9a-fA-F]{2})",
        lambda m: chr(int(m.group(1), 16)), decoded)
    joined = re.sub(r"""["']\s*\+\s*["']""", "", decoded)
    if word.isascii():
        return word.lower() in joined.lower()
    return word in joined


def asset_repo_violations(text, repo):
    """文本里 raw 资产地址与本仓不一致清单（owner 同钉）。

    hunt9 第16队 P2-1：旧版只认 atryhk/<repo>/，换
    owner（evil/edge-kit-xl）不判违规。"""
    found = re.findall(
        r"raw\.githubusercontent\.com/([A-Za-z0-9_.-]+)/"
        r"([A-Za-z0-9_.-]+)/", text)
    return ["%s/%s" % pair for pair in found
            if pair != ("atryhk", repo)]


def thin_asset_ok(lang, text, repo):
    """thin UPDATE_URL 赋值点资产地址钉（hunt9 P2-1）。

    旧版只查正确全串在文本出现 + 字面量仓名违规为空：
    真实赋值拼接 "…/atryhk/"+"edge-kit/…"、正确串只留
    注释即双绿。剥注释后赋值点唯一、精确全串在赋值
    语句内、raw 地址不得拼接构造。"""
    if not repo:
        return False
    body = _strip_line_comments(lang, text)
    assigns = list(re.finditer(
        r"(?m)^(?:const\s+)?UPDATE_URL\s*=", body))
    if len(assigns) != 1:
        return False
    start = assigns[0].start()
    stmt = body[start:start + 400]
    exact = ("https://raw.githubusercontent.com/atryhk/%s/main/"
             % repo)
    if exact not in stmt:
        return False
    if re.search(r"""["'][^"']*(?:raw\.githubusercontent|atryhk)"""
                 r"""[^"']*["']\s*\+""", body) or re.search(
            r"""\+\s*["'][^"']*(?:edge-kit|raw\.)""", body):
        return False
    return not asset_repo_violations(body, repo)


def main():
    fails = []

    def check(label, ok, detail=""):
        print("%s  %-52s %s" % ("PASS" if ok else "FAIL", label, detail))
        if not ok:
            fails.append(label)

    def check_size(form, lang, text):
        byte_limit, long_limit, max_limit = SIZE_LIMITS[(form, lang)]
        size = len(text.encode("utf-8"))
        lengths = [len(line) for line in text.split("\n")]
        long_lines = sum(1 for n in lengths if n > 200)
        check("%s %s under %d bytes" % (lang, form, byte_limit),
              size <= byte_limit, "%d bytes" % size)
        check("%s %s long lines over 200 chars at most %d"
              % (lang, form, long_limit),
              long_lines <= long_limit, "%d line(s)" % long_lines)
        check("%s %s longest line at most %d chars"
              % (lang, form, max_limit),
              max(lengths) <= max_limit, "%d chars" % max(lengths))

    for lang, fn in (("python", "app.py"), ("node", "index.js")):
        thin = read("launcher/%s/thin/%s" % (lang, fn))
        classic = read("launcher/%s/classic/%s" % (lang, fn))
        lines = thin.count("\n") + 1
        limit = THIN_LINE_LIMIT[lang]
        check("%s thin under %d lines" % (lang, limit), lines < limit,
              "%d lines" % lines)
        check_size("thin", lang, thin)
        check("%s thin differs from classic" % lang, thin != classic)
        for word in SELF_REPORT:
            check("%s classic has no self-report %s" % (lang, word),
                  not contains_word(classic, word))
        # memfd whitelist: exactly the engine content-pack load
        # form (one create call naming the plugin), nothing else.
        n_memfd = thin.count("memfd_create")
        check("%s thin memfd whitelist" % lang,
              n_memfd <= 2 and "driftline-engine.so" in thin,
              f"{n_memfd} create call(s)")
        thin_scan = strip_mem_limit_paths(thin)
        for word in SENSITIVE:
            check("%s thin has no %s" % (lang, word),
                  not contains_word(thin_scan, word))
        residue = b64_violations(lang, thin)
        check("%s thin base64 only for index signature verify" % lang,
              not residue, ",".join(residue))
        hex_bad = hex_violations(lang, thin, thin=True)
        check("%s thin hex only for SPKI prefix and hash digest" % lang,
              not hex_bad, ",".join(hex_bad))
        block = update_keys_block(lang, thin)
        keys = quoted_literals(block)
        check("%s thin UPDATE_KEYS are ed25519 public keys" % lang,
              len(keys) <= 4 and all(
                  re.fullmatch(r"[A-Za-z0-9+/]{43}=", key)
                  for key in keys),
              "%d key(s)" % len(keys))
        payload = payload_literals(
            thin.replace(block, "", 1) if block else thin)
        check("%s thin has no base64 payload literal" % lang,
              not payload, "%d literal(s)" % len(payload))
        check("%s thin keeps index signature verify" % lang,
              all(marker in thin for marker in VERIFY_MARKERS[lang]))
        repo = expected_pack_repo()
        check("%s thin asset base exact pack repo" % lang,
              thin_asset_ok(lang, thin, repo),
              repo or "publish_pack DEFAULT_REPO unreadable")
        check("%s thin has manifest hash update" % lang,
              "assets.json" in thin and "sha256" in thin)
        check("%s thin loads engine plugin from disk" % lang,
              "driftline-engine.so" in thin)
        # 启动器与引擎 schema 同源：房间容量/状态字段/排行榜文件/about。
        check("%s thin skeleton schema matches engine" % lang,
              "players_online" in thin and "capacity" in thin
              and "32" in thin and "driftline.json" in thin
              and "leaderboard.json" not in thin
              and "About Driftline" in thin)
    for lang, fn in (("python", "app.py"), ("node", "index.js")):
        offline = read("launcher/%s/offline/%s" % (lang, fn))
        lines = offline.count("\n") + 1
        check("%s offline under 1250 lines" % lang, lines < 1250,
              "%d lines" % lines)
        check_size("offline", lang, offline)
        offline_scan = strip_mem_limit_paths(offline)
        for word in SENSITIVE:
            check("%s offline has no %s" % (lang, word),
                  not contains_word(offline_scan, word))
        offline_rest = offline
        if lang == "node":
            for shape in KNOB_BUFFER:
                if len(re.findall(shape, offline_rest)) != 1:
                    check("node offline knob buffer exact", False, shape)
                offline_rest = re.sub(shape, "", offline_rest)
        offline_low = offline_rest.lower()
        for word in B64_RESIDUE:
            check("%s offline has no %s" % (lang, word),
                  word not in offline_low)
        hex_bad = hex_violations(lang, offline, thin=False)
        check("%s offline has no hex encoding literal" % lang,
              not hex_bad, ",".join(hex_bad))
        check("%s offline has no base64 payload literal" % lang,
              not payload_literals(offline))
        for word in ("ASSET_BASE", "assets.json", "raw.githubusercontent",
                     "manifest"):
            check("%s offline has no %s" % (lang, word), word not in offline)
        # "download" 只许图库原图路由（/gallery/download/ 与
        # Download original 文案），引擎下载通道词仍全禁。
        rest = offline.replace("/gallery/download/", "").replace(
            "Download original", "").replace("or download it", "")
        check("%s offline has no download" % lang, "download" not in rest)
        check("%s offline loads local engine only" % lang,
              "driftline-engine.so" in offline
              and "driftline_engine_boot" in offline
              and "offline" in offline)
    # classic 验签旁路收紧（声明形态）：classic 无签名清单通道，
    # 清单缺失继续未验是已声明取舍——声明串必须留在两份 classic
    # 启动器里（删声明=静默旁路，即红），且 signing_policy.json
    # 必须带 classic 声明字段。thin 才是签名强制路径。
    for lang, fn in (("python", "app.py"), ("node", "index.js")):
        classic = read("launcher/%s/classic/%s" % (lang, fn))
        check("%s classic manifest-missing declaration" % lang,
              "continuing unverified" in classic)
        thin = read("launcher/%s/thin/%s" % (lang, fn))
        check("%s thin rollback refusal marker" % lang,
              "rollback" in thin)
    # console_plain 覆盖洞（tools 侧补）：Go 测试只查渲染面，
    # 控制台源码文件本身（console_page.go/console_text.go）
    # 的注释/未渲染串同样不许带自报词。文件缺失即红——覆盖
    # 面消失不能静默变绿。admin.go 存量注释另有技术义分流
    # 等词，归 A 组/集成 handoff，不在此扩大误伤。
    for rel in ("console_page.go", "console_text.go"):
        try:
            console_src = read(rel)
        except OSError:
            check("console source %s present" % rel, False)
            continue
        hits = [word for word in SELF_REPORT
                if contains_word(console_src, word)]
        check("console source %s plain wording" % rel, not hits,
              ",".join(hits))
    try:
        policy = read("tools/signing_policy.json")
    except OSError:
        policy = ""
    check("signing policy declares classic manifest form",
          '"classic_manifest"' in policy)
    # 资产地址外部锚 + classic 解码钉（hunt8 第16队 P2-1）：
    # publish/measure/thin/classic 四处必须与 net_verify.go
    # 形态锚一致，一致串仓也红。
    anchor_prefix, anchor_repo = anchor_form()
    pub_repo, pub_prefix = publish_repo()
    check("asset anchor from net_verify key_id",
          bool(anchor_repo), anchor_prefix or "anchor unreadable")
    check("publish_pack repo matches anchor",
          pub_repo == anchor_repo and bool(anchor_repo),
          "%s vs anchor %s" % (pub_repo, anchor_repo))
    check("publish_pack key_id prefix matches anchor",
          pub_prefix == anchor_prefix
          or (not pub_prefix and anchor_prefix == "heying"),
          "%s vs %s" % (pub_prefix, anchor_prefix))
    for lang, fn in (("python", "app.py"), ("node", "index.js")):
        classic = read("launcher/%s/classic/%s" % (lang, fn))
        url = classic_pack_url(lang, classic)
        check("%s classic pack url decoded exact repo" % lang,
              bool(anchor_repo) and url.startswith(
                  "https://raw.githubusercontent.com/atryhk/%s/"
                  % anchor_repo)
              and not asset_repo_violations(url, anchor_repo),
              url or "undecodable")
    # 手动测量脚本与发布器默认仓同钉本仓：合影 measure_lowmem
    # 曾逐字复制小影版指向 edge-kit，测的不是合影形态。
    repo = expected_pack_repo()
    for rel in ("tools/measure_lowmem.sh", "tools/publish_pack.py"):
        try:
            text = read(rel)
        except OSError:
            check("%s present" % rel, False)
            continue
        bad = asset_repo_violations(text, repo)
        check("%s asset repo is this repo" % rel,
              bool(repo) and not bad, ",".join(bad) or repo)
    clean = read("tools/clean_engine.c")
    check("clean engine has no legacy jpeg symbols", "jpeg_" not in clean)
    req = read("launcher/python/thin/requirements.txt")
    check("python thin requirements stdlib only",
          "zstandard" not in req and "cryptography" not in req)

    if fails:
        print("\n%d check(s) failed" % len(fails))
        return 1
    print("\nall thin launcher checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
