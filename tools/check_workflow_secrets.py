#!/usr/bin/env python3
"""构建流水线秘密门禁（YAML 解析 + 白名单，bug-hunt4 第14队）。

旧版是正则扫 main.yml 一份文件：引号键、流式映射、换个同义名、
把输入挪到 launcher.yml、write-all、secrets: inherit 等七路都能
绕过，等于假保证。本版把 .github/workflows/ 下**全部**
.yml/.yaml 都按 YAML 解析，只放行白名单内的形态，其余一律拒绝：

  * 触发器白名单：只许 push/pull_request/workflow_dispatch。
    pull_request_target/workflow_run/issue_comment/schedule 等
    能在秘密上下文跑外部代码或绕过发布门的触发器全拒。
  * dispatch 输入：只许白名单名字+类型（自由文本只许
    argo_domain/sub_path，且运行时由 validate_dispatch_inputs.py
    做凭据形校验）；多一个输入、改类型、给默认值/选项/描述塞
    凭据形值都拒。
  * secrets 引用：只许 EDGE_TOKEN/MANIFEST_SIGNING_KEY 出现在
    release/publish job、GH_TOKEN/GITHUB_TOKEN（含等价的
    github.token / github['token']）出现在 release。点语法、
    索引语法 secrets['X']、裸上下文 toJSON(secrets)/secrets.*
    /动态索引 secrets[expr]、vars 上下文全按同一白名单判，
    裸/动态形态无条件拒。secrets: inherit 与复用 workflow
    （jobs.*.uses）全拒。job 之外（run-name/env/concurrency
    等顶层）出现任何 secret/input/token 引用全拒。
  * inputs 引用：inputs.X、inputs['X']、github.event.inputs.X
    /['X'] 同判白名单；toJSON(inputs) 裸上下文拒。
  * 权限：顶层只许 contents: read（或更严的空）；contents: write
    只许 release/publish job；write-all/read-all 与其他 write
    权限全拒。
  * release/publish job 的 if 必须与白名单条件**逐字等价**
    （归一空白/引号/${{ }} 包裹后精确匹配）：子串命中不算，
    `... == 'push' || true` 这类放宽一律拒。手动构建只留
    artifact，绝不覆盖公开 pack/latest。
  * actions 白名单 + SHA 钉版：只许 actions/* 已列的七个
    action 且 @<40 hex>；第三方/local/docker action 全拒。
    checkout 必须 persist-credentials: false。
  * runs-on 只许 ubuntu-*（或 matrix.os 且矩阵 os 全 ubuntu-*），
    自托管 runner 拒；environment/container/services 拒
    （环境秘密/外部镜像不在白名单）。
  * 发布拓扑（bug-hunt7 第14队）：publish 类 job 只许出现在
    main.yml/launcher.yml（新 workflow 里叫 release 也拿不到
    秘密/写权限）；发布 job 的 needs 闭包必须覆盖全部其他
    job、闭包内必须真跑秘密门/覆盖门/凭据扫描/入仓门与跨
    workflow 检查（launcher 独有门红了 main 照发即堵死）；
    发布前必须跑 release_freshness 且发布步带 fresh 条件、
    pack 步前必须 fresh2 复查（TOCTOU）；push 只认 main
    单分支（main/master 双分支同抢 latest 已删 master）；
    main/launcher 发布互斥组按 workflow 分开（共用一组时
    pending 排队会被对方取消、静默丢发布）；新鲜度路径表
    文本解析必须与 YAML paths 逐项对账（解析漂移即红）。
  * 执行环境钉死（hunt8 第14队）：defaults/shell(非 bash)/
    working-directory/危险 env 键（BASH_ENV/PYTHONPATH/PATH/
    GITHUB_OUTPUT 等）/checkout 换仓换 ref（with 只许
    persist-credentials）/continue-on-error/always() 全拒；
    concurrency 保留组独占（仓级跨 workflow 抢占取消发布）；
    发布步 if 精确白名单且按凭据 env 认发布步（不靠 marker
    猜）；大小写 workflow 变体目录/扩展名枚举判红；job/step
    if 隐式表达式里的 vars/secrets 同判；YAML 重复键/锚点/
    merge key 判红（解析器差分）。
  * 通知凭据成对：step 有效 env（workflow<-job<-step 合并）里
    令牌/频道只填一半即拒——半配按运行时语义停用通知且不与
    内置默认混搭，selftest 只给令牌会让 tg_ready=false 假红；
    成对时 API 必须指 loopback，CI 假凭据绝不真发。

Run: python3 tools/check_workflow_secrets.py
自测: python3 -m unittest tools.test_check_workflow_secrets
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 枚举全部 workflow，不写死两份：新增一份 evil.yml 也必须过门。
REQUIRED_WORKFLOWS = ("main.yml", "launcher.yml")

ALLOWED_TRIGGERS = {"push", "pull_request", "workflow_dispatch"}
ALLOWED_ACTIONS = {
    "actions/cache",
    "actions/checkout",
    "actions/download-artifact",
    "actions/setup-go",
    "actions/setup-node",
    "actions/setup-python",
    "actions/upload-artifact",
}
# dispatch 输入白名单：名字 -> 允许的 type。自由文本（string）只许
# 这两个非秘密项；其余必须是 boolean/choice 这类选不进凭据的形态。
ALLOWED_INPUTS = {
    "enable_argo": {"boolean"},
    "argo_domain": {"string"},
    "argo_protocol": {"choice"},
    "sub_path": {"string"},
    "hard_literals": {"boolean"},
}
# secrets 白名单：名字 -> 允许出现的 job 名集合。
ALLOWED_SECRETS = {
    "EDGE_TOKEN": {"release", "publish"},
    "MANIFEST_SIGNING_KEY": {"release", "publish"},
    # GH_TOKEN/github.token 只许发布类 job：release 上传 latest、
    # publish（合影）查分支头新鲜度+推 pack。普通 job 拿到
    # contents:write 等价令牌即泄漏面。
    "GH_TOKEN": {"release", "publish"},
    "GITHUB_TOKEN": {"release", "publish"},
}
PUBLISH_JOBS = {"release", "publish"}
# publish 类 job 与文件绑定（bug-hunt7 P1-2）：白名单只认 job
# 名时，任意新 workflow 写个 release job 就合法拿秘密+写权限，
# 且与门禁并行触发、红了也拦不住。发布面钉死两份文件。
PUBLISH_JOBS_BY_FILE = {
    "main.yml": {"release", "publish"},
    "launcher.yml": {"release"},
}
# release/publish 的 if 白名单（归一后精确匹配，见 _norm_cond）。
ALLOWED_RELEASE_IFS = {
    "github.event_name == 'push'",
    # 只认 main 单分支：master 已从触发面删除（双分支同抢
    # latest/pack、互斥组与新鲜度按分支隔离可降级覆盖，
    # bug-hunt7 第14队 P2-2；三仓实际只有 main）。
    "github.event_name == 'push' && "
    "github.ref == 'refs/heads/main'",
}
# 引用形态：点语法与索引语法同判；裸上下文/动态索引单独抓。
# GitHub 表达式上下文名与属性名大小写不敏感、点号两侧可有
# 空白（secrets . X / SECRETS.X / Secrets . edge_token 都是
# 真引用，bug-hunt6 第14队实测旧正则全放行）。故上下文名
# (?i:...)、点号 \s*\.\s*，secret 名归一上界、input 名
# 归一小写后再比白名单。
SECRET_DOT = re.compile(
    r"(?<![\w.])(?i:secrets)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)")
SECRET_INDEX = re.compile(
    r"(?<![\w.])(?i:secrets)\s*\[\s*(['\"])"
    r"([A-Za-z_][A-Za-z0-9_]*)\1\s*\]")
INPUT_DOT = re.compile(
    r"(?<![\w.])(?:(?i:github)\s*\.\s*(?i:event)\s*\.\s*)?"
    r"(?i:inputs)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)")
INPUT_INDEX = re.compile(
    r"(?<![\w.])(?:(?i:github)\s*\.\s*(?i:event)\s*\.\s*)?"
    r"(?i:inputs)\s*\[\s*(['\"])([A-Za-z_][A-Za-z0-9_]*)\1\s*\]")
GITHUB_TOKEN = re.compile(
    r"(?<![\w.])(?i:github)(?:\s*\.\s*(?i:token)"
    r"|\s*\[\s*(['\"])(?i:token)\1\s*\])")
# 裸上下文：secrets/inputs/vars 后面不是 .名字 或 ['名字'] 的
# 静态引用（toJSON(secrets)、secrets.*、secrets[expr]、format
# 拼接等）。大小写/点号空白同上归一：SECRETS . * 仍是裸。
# 只扫值不扫键，`secrets: inherit` 的键不误伤，该形态另查。
BARE_CONTEXT = re.compile(
    r"(?<![\w.])(?i:(secrets|inputs|vars))(?![\w])"
    r"(?!\s*\.\s*[A-Za-z_])"
    r"(?!\s*\[\s*['\"][A-Za-z_][A-Za-z0-9_]*['\"]\s*\])")
VARS_REF = re.compile(
    r"(?<![\w.])(?i:vars)(?:\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)"
    r"|\s*\[\s*(['\"])([A-Za-z_][A-Za-z0-9_]*)\2\s*\])")
# 默认值/自由文本里的凭据形：与 check_binary_hygiene 同族，宁误拦。
CREDENTIAL_SHAPES = (
    re.compile(r"[0-9]{8,10}:[A-Za-z0-9_-]{35}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
)


def _strings(node):
    """递归产出 YAML 树里的所有字符串（键和值）。"""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _strings(key)
            yield from _strings(value)
    elif isinstance(node, (list, tuple)):
        for item in node:
            yield from _strings(item)


def _value_strings(node):
    """递归产出 YAML 树里的所有字符串值（不含键）。"""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _value_strings(value)
    elif isinstance(node, (list, tuple)):
        for item in node:
            yield from _value_strings(item)


def _exprs(text):
    """${{ }} 表达式清单，字符串字面量感知切分（hunt7 P1-1）。

    旧版非贪婪正则在 format('{0} }}', secrets.edge_token) 的
    字符串内 }} 处截断，其后小写 secret 名/裸上下文/vars 全
    落在两道扫的缝里。GitHub 表达式字符串是单引号、'' 转义
    一个单引号；切分时跳过字符串内的 }}。未闭合表达式把
    余文全当表达式扫（fail-closed，宁误拦不放行）。
    """
    exprs = []
    i = 0
    while True:
        start = text.find("${{", i)
        if start < 0:
            return exprs
        j = start + 3
        in_string = False
        while j < len(text):
            char = text[j]
            if in_string:
                if char == "'":
                    if text[j + 1:j + 2] == "'":
                        j += 2
                        continue
                    in_string = False
                j += 1
                continue
            if char == "'":
                in_string = True
                j += 1
                continue
            if text.startswith("}}", j):
                break
            j += 1
        exprs.append(text[start + 3:j])
        i = j + 2 if j < len(text) else len(text)


def _refs(text, implicit=False):
    """一段文本里的 (secret 名列表, input 名列表, 裸上下文列表)。

    github.token 记作 GITHUB_TOKEN；vars 引用记作裸上下文
    （配置变量不在白名单，凭据存 vars 同样是泄漏面）。
    implicit=True 用于 job/step if：GitHub 在 if 里允许省略
    ${{ }}，整段都是表达式，vars.MY_SECRET 这类隐式引用与
    显式同判（hunt8 第14队 P3-1，旧版只扫 ${{ }} 内）。
    """
    # 表达式内大小写全查（GitHub secret 名大小写不敏感）；
    # 表达式外只查大写形，避免误伤 run 脚本里 Python 的
    # secrets.token_hex 这类同名模块调用。
    exprs = [text] if implicit else _exprs(text)
    secrets, inputs = [], []

    def add_secret(name):
        # secret 名大小写不敏感：edge_token == EDGE_TOKEN。
        name = name.upper()
        if name not in secrets:
            secrets.append(name)

    def add_input(name):
        name = name.lower()
        if name not in inputs:
            inputs.append(name)

    for expr in exprs:
        for name in SECRET_DOT.findall(expr):
            add_secret(name)
        for _q, name in SECRET_INDEX.findall(expr):
            add_secret(name)
        for name in INPUT_DOT.findall(expr):
            add_input(name)
        for _q, name in INPUT_INDEX.findall(expr):
            add_input(name)
    # 表达式外：只认大写 secret 名形（secrets . EDGE_TOKEN 也
    # 算，防把引用拆出 ${{ }} 拼接），小写形是 Python secrets
    # 模块等普通代码，不误伤。上下文名大小写仍不敏感。
    for name in SECRET_DOT.findall(text):
        if name == name.upper():
            add_secret(name)
    for _q, name in SECRET_INDEX.findall(text):
        if name == name.upper():
            add_secret(name)
    for name in INPUT_DOT.findall(text):
        add_input(name)
    for _q, name in INPUT_INDEX.findall(text):
        add_input(name)
    if GITHUB_TOKEN.search(text):
        secrets.append("GITHUB_TOKEN")
    # 裸上下文/vars 只在 ${{ }} 表达式内才有语义：step 名
    # "No secrets readable"、run 脚本里的普通英文词不误伤。
    bare = []
    for expr in exprs:
        bare += [c.lower() for c in BARE_CONTEXT.findall(expr)]
        # vars.X 静态引用仍拒：BARE_CONTEXT 放行了它，这里补抓。
        if VARS_REF.search(expr):
            bare.append("vars")
    return secrets, inputs, bare


# 通知凭据三件套（主名+旧别名，与 core.go envAliases 同口径）。
NOTIFY_TOKEN_KEYS = ("NOTIFY_TOKEN", "TG_BOT_TOKEN")
NOTIFY_CHAT_KEYS = ("NOTIFY_CHAT", "TG_CHAT_ID")
NOTIFY_API_KEYS = ("NOTIFY_API", "TG_API_BASE")
LOOPBACK_API = re.compile(
    r"^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/.*)?$")


def _env_value(env, keys):
    """env 里 keys 任一非空值（空串=未填，与运行时半配判定一致）。"""
    for key in keys:
        value = env.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def _check_notify_env(name, where, env):
    """一份有效 env 的通知成对检查（空=过）。"""
    token = _env_value(env, NOTIFY_TOKEN_KEYS)
    chat = _env_value(env, NOTIFY_CHAT_KEYS)
    if bool(token) != bool(chat):
        return ["%s: %s 通知凭据半配（%s）：半配停用通知且不与"
                "内置默认混搭，selftest 须令牌+频道成对假值"
                % (name, where, "只填令牌" if token else "只填频道")]
    if token:
        api = _env_value(env, NOTIFY_API_KEYS)
        if not LOOPBACK_API.match(api):
            return ["%s: %s 通知凭据成对但 API 不是 loopback"
                    "（实际 %r）：CI 假凭据绝不真发，须指 "
                    "http://127.0.0.1:<port>" % (name, where, api)]
    return []


def _triggers(doc):
    # PyYAML 把裸键 on 解析成 True。
    trig = doc.get("on", doc.get(True)) if isinstance(doc, dict) else None
    if isinstance(trig, str):
        return {trig: None}
    if isinstance(trig, list):
        return {name: None for name in trig}
    return trig or {}


def _norm_cond(cond):
    """归一 job if：去 ${{ }} 包裹、统一引号与空白。"""
    text = str(cond or "").strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    text = text.replace('"', "'")
    return re.sub(r"\s+", " ", text).strip()


def _compact(cond):
    """表达式紧凑归一：去 ${{ }}、空白、双引号改单引号、小写。"""
    if cond is True:
        return "true"
    if cond is False:
        return "false"
    text = str(cond or "").strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    return re.sub(r"\s+", "", text.replace('"', "'")).lower()


# 执行环境危险 env 键：能换解释器/注入启动脚本/伪造步输出。
DANGEROUS_ENV = {
    "BASH_ENV", "ENV", "ZDOTDIR", "PYTHONPATH", "PYTHONSTARTUP",
    "PYTHONHOME", "PATH", "LD_PRELOAD", "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "GITHUB_OUTPUT",
    "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STEP_SUMMARY",
    "GITHUB_STATE", "RUNNER_TEMP",
}
# concurrency 保留组独占（hunt8 第14队 P2-4）：组是仓级、
# 跨 workflow、大小写不敏感的，任意新 workflow 复制组名+
# cancel-in-progress:true 即可取消 pending/运行中的发布。
# 故 concurrency 只许出现在钉死位置、钉死组名、恒 false。
ALLOWED_WORKFLOW_CONCURRENCY = {
    "main.yml": {"build-${{ github.event_name }}-${{ github.ref }}",
                 "heying-${{ github.event_name }}-${{ github.ref }}"},
    "launcher.yml": {"launcher-${{ github.event_name }}-${{ github.ref }}"},
    "docs.yml": {"docs-${{ github.event_name }}-${{ github.ref }}"},
}


def _check_concurrency(name, where, value, allowed_groups):
    if value is None:
        return []
    if not isinstance(value, dict):
        return ["%s: %s concurrency 简写形 %r 禁止（保留组独占，"
                "只许钉死位置的映射形）" % (name, where, value)]
    fails = []
    if value.get("group") not in allowed_groups:
        fails.append(
            "%s: %s concurrency group %r 不在独占白名单 %s"
            "（保留组被别处占用可抢占取消发布）"
            % (name, where, value.get("group"),
               sorted(allowed_groups)))
    if value.get("cancel-in-progress") is not False:
        fails.append(
            "%s: %s concurrency cancel-in-progress 必须恒 "
            "false，实际 %r" % (name, where,
                                value.get("cancel-in-progress")))
    extra = set(value) - {"group", "cancel-in-progress"}
    if extra:
        fails.append("%s: %s concurrency 多余键 %s"
                     % (name, where, sorted(extra)))
    return fails


# env 执行面键族（hunt9 第14队 P2-6）：黑名单逐个补永远漏
# 下一个（GOFLAGS -exec 换测试执行器、GH_HOST 改发布目标、
# CC/GIT_CONFIG_* 注入工具链）。执行面族前缀/后缀一律拒，
# 现行合法键逐项豁免（新合法键须在此登记）。
ALLOWED_ENV_KEYS = {
    "APP_BASE_DIR", "ARGO_DOMAIN", "AS_TAG", "CFIP",
    "CHANNEL_MODE", "DIRECT_ENABLE", "EDGE_TOKEN", "EXPORT_FILE",
    "GARBLE_LITERALS", "GARBLE_VERSION", "GH_TOKEN", "GOAMD64",
    "GOARM64", "GO_VERSION", "HY2_OBFS", "IN_ARGO_DOMAIN",
    "IN_ARGO_PROTOCOL", "IN_ENABLE_ARGO", "IN_SUB_PATH",
    "KSRT_MODE", "KSRT_STEALTH", "MANIFEST_SIGNING_KEY",
    "NODE_HOST", "NODE_PORT", "NOTIFY_API", "NOTIFY_CHAT",
    "NOTIFY_NAME", "NOTIFY_ON", "NOTIFY_TOKEN", "PLAIN_ENGINE",
    "SEED_MODE", "SERVER_IP", "SERVER_PORT", "SINGBOX_TAGS",
    "SUB_MODE", "SUB_PATH", "SUB_TOKEN", "TAGS", "TG_API_BASE",
    "TG_BOT_TOKEN", "TG_CHAT_ID", "TG_NOTIFY",
}
DANGEROUS_ENV_RE = re.compile(
    r"^(GO|GH_|GIT_|PYTHON|NODE_|LD_|DYLD_|JAVA_|RUBY|PERL|"
    r"DOTNET_|NPM_|YARN_|PIP_|CARGO_|RUST|CMAKE_|MAKE|"
    r"OPENSSL_|SSL_|CURL_|DOCKER_|AWS_|CC$|CXX$|AR$|AS$|LD$|"
    r"GOTOOLCHAIN|KUBECONFIG|BASH_|ZDOTDIR|ENV$)"
    r"|(_OPTIONS|_FLAGS|_PATH|_HOME|_PRELOAD|_LIBRARY_PATH)$")


def _check_env_keys(name, where, env):
    if not isinstance(env, dict):
        return []
    bad = sorted(
        k for k in env
        if str(k).upper() in DANGEROUS_ENV
        or (str(k).upper() not in ALLOWED_ENV_KEYS
            and DANGEROUS_ENV_RE.search(str(k).upper())))
    if bad:
        return ["%s: %s env 危险键 %s 禁止（换解释器/注入启动"
                "脚本/伪造步输出/改工具链与发布目标）"
                % (name, where, bad)]
    return []


# 非 checkout action 的 with 白名单（hunt9 第14队 P2-5）：
# cache path 覆盖 tools/、download path 解到工作区根、
# upload 同名污染、setup-* 由仓内任意文件定工具链，旧版
# 全不查。键与值域逐 action 钉死现行形态。
ACTION_WITH = {
    "actions/cache": {
        "path": {"~/.cache/pip", "~/go/bin/garble",
                 "~/go/pkg/mod", "~/.cache/go-build"},
        "key": None,          # 前缀另查
        "restore-keys": None,
    },
    "actions/download-artifact": {
        "name": {"helpers", "packed-${{ matrix.arch }}"},
        "pattern": {"packed-*", "plain-*"},
        "path": {"artifacts"},
        "merge-multiple": {True, False},
    },
    "actions/upload-artifact": {
        "name": {"helpers", "net", "packed-${{ matrix.arch }}",
                 "plain-${{ matrix.arch }}",
                 "engine-${{ matrix.variant }}-${{ matrix.arch }}"},
        "path": None,         # 逐行另查
        "compression-level": {0},
        "if-no-files-found": {"error"},
        "retention-days": {1},
    },
    "actions/setup-go": {
        "go-version": {"${{ env.GO_VERSION }}"},
        "cache": {True, False},
        "cache-dependency-path": {"go.sum", "tunnelwrap/go.sum"},
    },
    "actions/setup-python": {
        "python-version": {"3.12"},
        "cache": {"pip"},
        "cache-dependency-path": {
            "tools/requirements-ci.txt",
            "launcher/python/classic/requirements.txt"},
    },
    "actions/setup-node": {
        "node-version": {"22"},
    },
}
CACHE_KEY_PREFIXES = ("pip-", "so-v2-", "garble-")


def _check_action_with(name, where, action, with_):
    """一个白名单 action 的 with 键/值域违规（空=过）。"""
    if action == "actions/checkout":
        return []  # checkout 另有专查（persist-credentials）
    spec = ACTION_WITH.get(action)
    if spec is None:
        return []
    if with_ is None:
        with_ = {}
    if not isinstance(with_, dict):
        return ["%s: %s %s with 不是映射" % (name, where, action)]
    fails = []
    extra = set(with_) - set(spec)
    if extra:
        fails.append("%s: %s %s with 多余键 %s 禁止（输入面"
                     "未钉可换文件/工具链面）"
                     % (name, where, action, sorted(extra)))
    for key, allowed in spec.items():
        if key not in with_:
            continue
        value = with_[key]
        if action == "actions/cache" and key == "key":
            if not str(value).startswith(CACHE_KEY_PREFIXES):
                fails.append("%s: %s cache key %r 前缀不在白名单"
                             % (name, where, value))
            continue
        if action == "actions/cache" and key == "restore-keys":
            if not str(value).startswith(CACHE_KEY_PREFIXES):
                fails.append("%s: %s cache restore-keys %r "
                             "前缀不在白名单" % (name, where, value))
            continue
        if action == "actions/upload-artifact" and key == "path":
            for line in str(value).splitlines():
                line = line.strip()
                if line and (line in ("tools", "launcher",
                                      ".github", ".")
                             or line.startswith(
                                 ("/", "..", "tools/", "launcher/",
                                  ".github/"))
                             or "/../" in line or "**" in line):
                    fails.append(
                        "%s: %s upload-artifact path %r 禁止"
                        "（可污染同名 artifact 内容面）"
                        % (name, where, line))
            continue
        if allowed is None:
            continue
        # 多行值（cache path/setup 依赖路径）逐行判白名单。
        values = [v.strip() for v in str(value).splitlines()
                  if v.strip()] if isinstance(value, str) \
            and "\n" in value else [value]
        for item in values:
            if item not in allowed:
                fails.append("%s: %s %s with.%s=%r 不在白名单 %s"
                             % (name, where, action, key, item,
                                sorted(map(repr, allowed))))
    return fails


def _check_credential_env(name, where, env):
    """workflow/job 级凭据 env 禁止（hunt9 第14队 P2-1）。

    凭据挂在 job 级 env 时每步都继承，fresh 之前的普通步
    也能碰秘密，且拓扑按 step env 认发布步完全看不见。
    凭据只许挂在钉死的 step 上。"""
    if not isinstance(env, dict):
        return []
    fails = []
    for key, value in env.items():
        secrets, _inputs, _bare = _refs(str(value))
        if secrets or str(key).upper() in CREDENTIAL_ENV_KEYS:
            fails.append(
                "%s: %s env 键 %s 挂凭据禁止（凭据只许钉死 "
                "step，job/workflow 级每步继承绕过 fresh）"
                % (name, where, key))
    return fails


def _check_refs(name, where, node, job_name):
    """一个子树里的 secret/input/裸上下文引用白名单检查。

    job_name 为 None 表示 job 之外：任何引用都拒。
    """
    fails = []
    for text in _value_strings(node):
        secrets, inputs, bare = _refs(text)
        for ctx in bare:
            fails.append("%s: %s 裸用/动态索引 %s 上下文"
                         "（toJSON(%s) 等），禁止"
                         % (name, where, ctx, ctx))
        for secret in secrets:
            allowed = ALLOWED_SECRETS.get(secret)
            if job_name is None:
                fails.append("%s: %s 在 job 之外引用 secret %s，禁止"
                             % (name, where, secret))
            elif name not in PUBLISH_JOBS_BY_FILE:
                fails.append("%s: 非发布 workflow 引用 secret %s，"
                             "禁止（发布面只许 main.yml/launcher.yml）"
                             % (name, secret))
            elif allowed is None:
                fails.append("%s: job %s 引用未白名单 secret %s"
                             % (name, job_name, secret))
            elif job_name not in allowed:
                fails.append("%s: secret %s 只许出现在 %s，实际在 %s"
                             % (name, secret, sorted(allowed), job_name))
        for iname in inputs:
            if job_name is None:
                fails.append("%s: %s 在 job 之外引用输入 inputs.%s，禁止"
                             % (name, where, iname))
            elif iname not in ALLOWED_INPUTS:
                fails.append("%s: job %s 引用未白名单输入 inputs.%s"
                             % (name, job_name, iname))
    return fails


def _check_implicit_if(name, where, cond, job_name):
    """job/step if 隐式表达式引用检查（vars 仓外开关等）。"""
    if cond is None or not isinstance(cond, str):
        return []
    fails = []
    secrets, inputs, bare = _refs(cond, implicit=True)
    for ctx in bare:
        fails.append("%s: %s if 隐式表达式裸用/vars 上下文 %s，"
                     "禁止（vars 是仓外开关）" % (name, where, ctx))
    for secret in secrets:
        fails.append("%s: %s if 引用 secret %s，禁止"
                     % (name, where, secret))
    for iname in inputs:
        if iname not in ALLOWED_INPUTS:
            fails.append("%s: %s if 引用未白名单输入 inputs.%s"
                         % (name, where, iname))
    return fails


def _check_runs_on(name, job_name, job):
    runs = job.get("runs-on")
    if runs is None:
        return ["%s: job %s 缺 runs-on" % (name, job_name)]
    if isinstance(runs, str) and runs.strip() == "${{ matrix.os }}":
        matrix = ((job.get("strategy") or {}).get("matrix") or {})
        values = []
        if isinstance(matrix, dict):
            values += [str(v) for v in matrix.get("os") or []]
            for entry in matrix.get("include") or []:
                if isinstance(entry, dict) and entry.get("os"):
                    values.append(str(entry["os"]))
        if not values or not all(
                re.fullmatch(r"ubuntu-[0-9.]+(-arm)?", v)
                for v in values):
            return ["%s: job %s matrix.os 不是全 ubuntu-*：%r"
                    % (name, job_name, values)]
        return []
    labels = runs if isinstance(runs, list) else [runs]
    if not all(isinstance(v, str)
               and re.fullmatch(r"ubuntu-[0-9.]+(-arm)?", v.strip())
               for v in labels):
        return ["%s: job %s runs-on %r 不在白名单（只许 ubuntu-*，"
                "自托管拒）" % (name, job_name, runs)]
    return []


# GITHUB_ENV 唯一合法写入步（dispatch 输入转 env，gate 侧）
# 与其可写键白名单（hunt9 第14队 P2-2）。
GITHUB_ENV_STEP = ("main.yml", "Prepare build defaults")
GITHUB_ENV_KEYS = {"OFFLINE_MODE", "TUNNEL_ENABLE", "PUBLIC_HOST",
                   "CDN_PROTOCOL", "API_PATH"}
# 未受信上下文插值进 run（hunt9 第14队 P3-1）：PR 标题/
# 分支名/自由文本输入是外部输入，插值即脚本注入，只许 env
# 传递。boolean 输入与 matrix/env 插值不在此列。
UNTRUSTED_RUN_RE = re.compile(
    r"\$\{\{[^}]*\bgithub\s*\.\s*(?:event|head_ref|ref_name)\b"
    r"|\$\{\{[^}]*\binputs\s*\.\s*(?:argo_domain|sub_path)\b",
    re.I)


def _check_run_surface(name, where, job_name, step, run):
    """run 文本执行面：GITHUB_ENV/PATH 跨步投毒 + 未受信插值。

    hunt9 第14队 P2-2：静态 env 危险键已禁，但 run 里写
    $GITHUB_ENV/$GITHUB_PATH 影响后续步（fresh 步继承
    PYTHONPATH 可伪造 compare 返回、gate 步 python3 解析
    到仓内 stub）。GITHUB_PATH 全禁；GITHUB_ENV 只许钉死
    的 dispatch 步且写入键白名单。"""
    fails = []
    if "GITHUB_PATH" in run:
        fails.append("%s: %s run 写 GITHUB_PATH 禁止（后续步 "
                     "命令解析被投毒）" % (name, where))
    if "GITHUB_ENV" in run:
        if (name, step.get("name")) != GITHUB_ENV_STEP \
                or job_name in PUBLISH_JOBS:
            fails.append(
                "%s: %s run 写 GITHUB_ENV 禁止（只许 main.yml "
                "钉死 dispatch 步，跨步投毒绕 fresh/gate）"
                % (name, where))
        else:
            written = set(re.findall(
                r"""vals\[["']([A-Z_]+)["']\]"""
                r"""|echo\s+["']([A-Z_]+)=""", run))
            written = {a or b for a, b in written}
            # pairs 映射的目标键同样是写入键。
            written |= set(re.findall(
                r"""["']IN_[A-Z_]+["']\s*:\s*["']([A-Z_]+)["']""",
                run))
            bad = written - GITHUB_ENV_KEYS
            if bad or not written:
                fails.append(
                    "%s: %s GITHUB_ENV 写入键 %s 不在白名单 %s"
                    % (name, where, sorted(bad or written),
                       sorted(GITHUB_ENV_KEYS)))
            if "validate_dispatch_inputs.py" not in run:
                fails.append("%s: %s GITHUB_ENV 步缺 dispatch "
                             "输入校验" % (name, where))
    if UNTRUSTED_RUN_RE.search(run):
        fails.append("%s: %s run 插值未受信上下文"
                     "（github.event/head_ref/自由文本 inputs）"
                     "禁止，只许 env 传递" % (name, where))
    return fails


def check_doc(name, doc):
    """一份 workflow 的违规清单（空=过）。"""
    fails = []
    if not isinstance(doc, dict):
        return ["%s: 顶层不是映射" % name]
    trig = _triggers(doc)
    if not trig:
        fails.append("%s: 没有触发器" % name)
    for trigger in trig:
        # schedule 只许 audit.yml（P2 夜间审计，gate_tiers.json）：
        # 该文件无秘密/无发布 job 由本门其余白名单同判；
        # 其余 workflow 带 schedule 仍拒。
        if trigger == "schedule" and name == "audit.yml":
            continue
        if trigger not in ALLOWED_TRIGGERS:
            fails.append("%s: 触发器 %s 不在白名单 %s（秘密上下文"
                         "跑外部代码/绕发布门）"
                         % (name, trigger, sorted(ALLOWED_TRIGGERS)))
    # dispatch 输入白名单。
    dispatch = trig.get("workflow_dispatch") or {}
    inputs = dispatch.get("inputs") or {} if isinstance(dispatch, dict) else {}
    if not isinstance(inputs, dict):
        fails.append("%s: workflow_dispatch.inputs 不是映射" % name)
        inputs = {}
    for iname, spec in inputs.items():
        spec = spec or {}
        if iname not in ALLOWED_INPUTS:
            fails.append("%s: dispatch 输入 %s 不在白名单（秘密只许面板"
                         "环境变量/控制台，绝不编译进公开产物）"
                         % (name, iname))
            continue
        itype = spec.get("type", "string")
        if itype not in ALLOWED_INPUTS[iname]:
            fails.append("%s: dispatch 输入 %s 类型 %s 不在白名单 %s"
                         % (name, iname, itype, sorted(ALLOWED_INPUTS[iname])))
        for field in ("default", "description"):
            value = spec.get(field)
            if isinstance(value, str) and any(
                    shape.search(value) for shape in CREDENTIAL_SHAPES):
                fails.append("%s: dispatch 输入 %s 的 %s 是凭据形"
                             % (name, iname, field))
        for option in spec.get("options") or []:
            if isinstance(option, str) and any(
                    shape.search(option) for shape in CREDENTIAL_SHAPES):
                fails.append("%s: dispatch 输入 %s 的选项是凭据形"
                             % (name, iname))
    # 顶层权限只读且必须显式（hunt9 第14队 P3-2：不写
    # permissions 时令牌权限取决于仓设置默认值，门禁未强制；
    # read-all 含 id-token 等读面，不放行）。
    top_perm = doc.get("permissions")
    if top_perm != {"contents": "read"}:
        fails.append("%s: 顶层 permissions 必须是显式 contents: "
                     "read，实际 %r" % (name, top_perm))
    if "defaults" in doc:
        fails.append("%s: workflow 级 defaults 禁止（shell/"
                     "working-directory 执行环境未钉）" % name)
    fails += _check_concurrency(
        name, "workflow 级", doc.get("concurrency"),
        ALLOWED_WORKFLOW_CONCURRENCY.get(name, set()))
    fails += _check_env_keys(name, "workflow 级", doc.get("env"))
    fails += _check_credential_env(name, "workflow 级",
                                   doc.get("env"))
    # job 之外的引用（run-name/env/defaults/concurrency/on 等）：
    # 顶层只许静态文本，secret/input/token 一律拒。dispatch 输入
    # 定义本身在 on 里，其默认值已在上面查凭据形，这里只查
    # 引用形态，定义键名不是引用。
    for key, value in doc.items():
        if key in ("jobs",):
            continue
        fails += _check_refs(name, "顶层 %s" % key, value, None)
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict) or not jobs:
        fails.append("%s: 没有 jobs" % name)
        return fails
    for job_name, job in jobs.items():
        job = job or {}
        if not isinstance(job, dict):
            fails.append("%s: job %s 不是映射" % (name, job_name))
            continue
        if "uses" in job:
            fails.append("%s: job %s 是复用 workflow（uses），不在白名单"
                         % (name, job_name))
        if job.get("secrets") == "inherit" or isinstance(
                job.get("secrets"), dict):
            fails.append("%s: job %s 传 secrets 给复用 workflow，禁止"
                         % (name, job_name))
        for key in ("environment", "container", "services"):
            if key in job:
                fails.append("%s: job %s 的 %s 不在白名单"
                             % (name, job_name, key))
        if "defaults" in job:
            fails.append("%s: job %s defaults 禁止（执行环境未钉）"
                         % (name, job_name))
        allowed_group = set()
        if job_name in PUBLISH_JOBS_BY_FILE.get(name, set()):
            allowed_group = {"latest-release-" + name[:-4]}
        fails += _check_concurrency(
            name, "job %s" % job_name, job.get("concurrency"),
            allowed_group)
        fails += _check_env_keys(
            name, "job %s" % job_name, job.get("env"))
        fails += _check_credential_env(
            name, "job %s" % job_name, job.get("env"))
        if _compact(job.get("continue-on-error")) not in ("", "false", "0"):
            fails.append("%s: job %s continue-on-error %r 禁止"
                         "（gate 红被吞、needs 照样满足）"
                         % (name, job_name,
                            job.get("continue-on-error")))
        if "always()" in _compact(job.get("if")):
            fails.append("%s: job %s if 含 always() 禁止"
                         "（needs 红了照跑）" % (name, job_name))
        fails += _check_implicit_if(
            name, "job %s" % job_name, job.get("if"), job_name)
        if job_name in PUBLISH_JOBS and "strategy" in job:
            fails.append("%s: 发布 job %s strategy/matrix 禁止"
                         "（多腿重复发布）" % (name, job_name))
        fails += _check_runs_on(name, job_name, job)
        perm = job.get("permissions")
        if perm == "write-all" or perm == "read-all":
            fails.append("%s: job %s permissions: %s 禁止"
                         % (name, job_name, perm))
        elif isinstance(perm, dict):
            for scope, level in perm.items():
                if scope != "contents":
                    fails.append("%s: job %s permissions scope %s "
                                 "不在白名单（只许 contents）"
                                 % (name, job_name, scope))
                elif level not in ("read", "write", "none"):
                    fails.append("%s: job %s permissions %s: %r 不在白名单"
                                 % (name, job_name, scope, level))
                elif level == "write" and not (
                        scope == "contents" and job_name in
                        PUBLISH_JOBS_BY_FILE.get(name, set())):
                    fails.append("%s: job %s 的 %s: write 不在白名单"
                                 % (name, job_name, scope))
        elif perm is not None:
            fails.append("%s: job %s permissions 形态 %r 不在白名单"
                         % (name, job_name, perm))
        if job_name in PUBLISH_JOBS:
            if job_name not in PUBLISH_JOBS_BY_FILE.get(name, set()):
                fails.append(
                    "%s: %s job 不许出现在此文件（发布面钉死 "
                    "main.yml 的 release/publish 与 launcher.yml "
                    "的 release，新 workflow 拿秘密/写权限即拒）"
                    % (name, job_name))
            if _norm_cond(job.get("if")) not in ALLOWED_RELEASE_IFS:
                fails.append(
                    "%s: %s job 的 if 不是白名单发布条件（实际 %r）："
                    "只许 push 到 main/master 精确条件，手动/PR "
                    "构建绝不覆盖公开 pack/latest"
                    % (name, job_name, job.get("if")))
        # secrets / inputs 引用白名单（扫 job 全树值，含索引/
        # 裸上下文/github.token 形态）。
        fails += _check_refs(name, "job %s" % job_name, job, job_name)
        # 通知成对按 step 有效 env 查：workflow<-job<-step 合并。
        # job/workflow 层只给一半时其余 step 继承半配，同样拒——
        # 要放上层就三件套一起放，selftest 假凭据放 step 层最干净。
        job_env = {}
        for layer in (doc.get("env"), job.get("env")):
            if isinstance(layer, dict):
                job_env.update(layer)
        steps = [s for s in (job.get("steps") or [])
                 if isinstance(s, dict)]
        if not steps:
            fails += _check_notify_env(
                name, "job %s" % job_name, job_env)
        seen_notify = set()
        for step in steps:
            env = dict(job_env)
            if isinstance(step.get("env"), dict):
                env.update(step["env"])
            for fail in _check_notify_env(
                    name, "job %s step %r" % (
                        job_name, step.get("name") or "?"), env):
                # 同 job 多 step 继承同一半配只报一次。
                key = fail.split(" step ")[0] + fail.split("：", 1)[-1]
                if key not in seen_notify:
                    seen_notify.add(key)
                    fails.append(fail)
        seen_step_ids = set()
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            where = "job %s step %r" % (
                job_name, step.get("name") or step.get("id") or "?")
            # 重复 step id（hunt9 第14队 P3-3）：outputs 归属
            # 靠 GitHub 语义，第二个 id=fresh 可顶替判定面。
            if step.get("id") is not None:
                if step["id"] in seen_step_ids:
                    fails.append("%s: %s step id %r 重复禁止"
                                 % (name, where, step["id"]))
                seen_step_ids.add(step["id"])
                if step["id"] in ("fresh", "fresh2", "fresh3",
                                  "secrets") and job_name not in \
                        PUBLISH_JOBS_BY_FILE.get(name, set()):
                    fails.append("%s: %s 保留 id %r 只许发布 job"
                                 % (name, where, step["id"]))
            run = step.get("run") or ""
            if isinstance(run, str):
                fails += _check_run_surface(
                    name, where, job_name, step, run)
            if step.get("shell") is not None \
                    and step.get("shell") != "bash":
                fails.append("%s: %s shell %r 禁止（只许默认/"
                             "bash，echo {0} 冒充执行）"
                             % (name, where, step.get("shell")))
            if "working-directory" in step:
                fails.append("%s: %s working-directory 禁止"
                             "（预置 stub 目录换门禁）"
                             % (name, where))
            if _compact(step.get("continue-on-error")) not in \
                    ("", "false", "0"):
                fails.append("%s: %s continue-on-error %r 禁止"
                             % (name, where,
                                step.get("continue-on-error")))
            if "always()" in _compact(step.get("if")):
                fails.append("%s: %s if 含 always() 禁止"
                             % (name, where))
            fails += _check_implicit_if(
                name, where, step.get("if"), job_name)
            fails += _check_env_keys(name, where, step.get("env"))
            uses = str(step.get("uses") or "")
            if uses:
                action, sep, ref = uses.partition("@")
                if action not in ALLOWED_ACTIONS:
                    fails.append("%s: job %s 的 uses %s 不在 action "
                                 "白名单 %s" % (name, job_name, uses,
                                                sorted(ALLOWED_ACTIONS)))
                elif not sep or not re.fullmatch(r"[0-9a-f]{40}", ref):
                    fails.append("%s: job %s 的 uses %s 未 SHA 钉版"
                                 % (name, job_name, uses))
                fails += _check_action_with(
                    name, where, action, step.get("with"))
                if action == "actions/checkout":
                    with_ = step.get("with") or {}
                    extra = set(with_) - {"persist-credentials"}
                    if extra:
                        fails.append(
                            "%s: job %s 的 checkout with 多余键 "
                            "%s 禁止（repository/ref/path 换仓"
                            "换版跑旧门禁）"
                            % (name, job_name, sorted(extra)))
                    if with_.get("persist-credentials") is not False:
                        fails.append(
                            "%s: job %s 的 checkout 缺 "
                            "persist-credentials: false" % (name, job_name))
    return fails


# 发布 needs 闭包内必须真跑的门（跨 workflow 红灯拦发布，
# hunt7 第14队 P2-4/P2-6）：launcher 独有的启动器门在 main
# gate 里同跑一份，launcher workflow 红而 main 照发不可能；
# 反之 launcher 闭包同表。shadow_ledger 不是 check_* 命名，
# 单独按调用行查。
def _p2_gates(root=ROOT):
    """gate_tiers.json 的 P2 审计门集合（单源）。

    P2 只在 audit.yml 夜间跑、不拦发布（check_gate_tiers.py
    强制其不在发布闭包内）；发布闭包要求从同表扣除，
    不再各维护一份。表读不到/坏了返回空集 = 全要求，
    fail-closed。"""
    try:
        with open(os.path.join(root, "tools", "gate_tiers.json"),
                  encoding="utf-8") as fh:
            tiers = json.load(fh)
        return {str(x) for x in tiers.get("P2") or []}
    except (OSError, ValueError, AttributeError):
        return set()


P2_GATES = _p2_gates()
REQUIRED_GATE_CALLS = {
    "check_workflow_secrets.py", "ci_check_coverage.py",
    "check_source_credentials.py", "check_tracked_files.py",
    "check_thin_launcher.py", "check_dependency_pins.py",
    "check_probe_face.py", "check_disk_names.py",
    "check_key_fetch.py", "check_tunnel_default.py",
    "check_tunnel_node.js", "check_node_stdio.js",
    "check_node_probe.js", "check_no_backdate.py",
    "check_comments_zh.py", "check_launcher_key.py",
    "check_workflow_paths.py", "check_console_plain.py",
} - P2_GATES
# gate 步 unittest 模块清单钉（hunt8 第14队 P3-2：掏空
# unittest 步拓扑无感）。
REQUIRED_UNITTEST_MODULES = {
    "test_check_workflow_secrets", "test_validate_dispatch_inputs",
    "test_publish_pack", "test_check_binary_hygiene",
    "test_check_source_credentials", "test_check_dependency_pins",
    "test_ci_check_coverage", "test_release_freshness",
    "test_check_thin_launcher", "test_check_tracked_files",
    "test_check_console_plain",
}
# 发布步 if 精确白名单（归一后）：fresh + 一道复查，可选
# secrets.ready 前缀。子串命中不算（|| true/取反/format
# 拼接恒真全拒，hunt8 第14队 P2-3）。
ALLOWED_PUBLISH_STEP_IFS = {
    "steps.fresh.outputs.fresh == 'true' && "
    "steps.fresh2.outputs.fresh == 'true'",
    "steps.fresh.outputs.fresh == 'true' && "
    "steps.fresh3.outputs.fresh == 'true'",
    "steps.secrets.outputs.ready == 'true' && "
    "steps.fresh.outputs.fresh == 'true' && "
    "steps.fresh2.outputs.fresh == 'true'",
    "steps.secrets.outputs.ready == 'true' && "
    "steps.fresh.outputs.fresh == 'true' && "
    "steps.fresh3.outputs.fresh == 'true'",
}
PUBLISH_MARKER_RE = re.compile(
    r"gh\s+release\s+(?:upload|create|edit|delete)\b"
    r"|gh\s+api\b[^\n]*releases"
    r"|curl\b[^\n]*(?:uploads\.github\.com|/releases\b)"
    r"|publish_pack\.py|publish_heying\.js")
CREDENTIAL_ENV_KEYS = {"GH_TOKEN", "GITHUB_TOKEN", "EDGE_TOKEN",
                       "MANIFEST_SIGNING_KEY"}
PUBLISH_MARKERS = ("gh release upload", "gh release create",
                   "gh release edit", "publish_pack.py",
                   "publish_heying.js")
PACK_MARKERS = ("publish_pack.py", "publish_heying.js")


def _sibling(module):
    try:
        return __import__("tools." + module, fromlist=[module])
    except ImportError:
        return __import__(module)


def _needs_closure(jobs, start):
    seen, stack = set(), [start]
    while stack:
        current = stack.pop()
        job = jobs.get(current) or {}
        needs = job.get("needs") or []
        if isinstance(needs, str):
            needs = [needs]
        for need in needs:
            if need not in seen:
                seen.add(need)
                stack.append(need)
    return seen


def _check_docs_topology(docs):
    """docs.yml 入拓扑（hunt9 第14队 P2-7 + 第20队 P2-4）。

    旧版只钉 main/launcher，docs 扫描步加条件 if 或改
    run: true 全绿，纯文档提交凭据扫描原样复活跳过；
    paths 只认 md/rst/docs，纯 txt/yaml/sh 提交三 workflow
    都不触发。现行口径：docs 无 paths 过滤全量轻门
    （全树扫描秒级），job/步形态钉死。"""
    fails = []
    doc = docs.get("docs.yml")
    if not isinstance(doc, dict):
        return ["docs.yml: 必需 workflow 缺失（纯文档/配置"
                "提交凭据扫描轻门）"]
    trig = _triggers(doc)
    if set(trig) != {"push", "pull_request"}:
        fails.append("docs.yml: 触发器必须是 push+pull_request，"
                     "实际 %r" % sorted(trig))
    push = trig.get("push") or {}
    if not isinstance(push, dict) or push.get("branches") != ["main"] \
            or set(push) - {"branches"}:
        fails.append("docs.yml: push 必须是 branches [main] 且"
                     "无 paths 过滤（纯 txt/yaml/sh 提交也要扫），"
                     "实际 %r" % (push,))
    pr = trig.get("pull_request")
    if pr not in (None, {}):
        fails.append("docs.yml: pull_request 不许带 paths 过滤，"
                     "实际 %r" % (pr,))
    jobs = doc.get("jobs") or {}
    if set(jobs) != {"docs"}:
        fails.append("docs.yml: jobs 必须恰 docs 一个，实际 %r"
                     % sorted(jobs))
        return fails
    job = jobs["docs"] or {}
    if job.get("if") is not None \
            or _compact(job.get("continue-on-error")) not in (
                "", "false", "0") or "env" in job \
            or "permissions" in job:
        fails.append("docs.yml: docs job if/coe/env/permissions "
                     "未钉（轻门可被条件跳过/吞红）")
    steps = [s for s in job.get("steps") or []
             if isinstance(s, dict)]
    runs = [(s.get("run") or "").strip() for s in steps]
    want_runs = ["", "python3 tools/check_source_credentials.py",
                 "python3 tools/check_tracked_files.py"]
    if runs != want_runs:
        fails.append("docs.yml: 步序列必须是 checkout+凭据扫描"
                     "+入仓门，实际 %r" % (runs,))
    for step in steps:
        if step.get("if") is not None \
                or _compact(step.get("continue-on-error")) not in (
                    "", "false", "0") \
                or step.get("shell") not in (None, "bash") \
                or "working-directory" in step or "env" in step:
            fails.append("docs.yml: 步 %r 执行环境未钉"
                         "（条件 if/coe/shell/wd/env）"
                         % (step.get("name"),))
    return fails


def check_topology(docs, root=ROOT, patterns_by_file=None):
    """发布拓扑钉（空=过）：needs 闭包/门禁链/新鲜度步/分支/
    互斥组/路径表对账。删 needs、删新鲜度步、挪走秘密门、
    加回 master、共用互斥组，任一回归即红。hunt8 第14队：
    门禁步条件跳过/吞红/执行环境、发布步子串条件与未标记
    发布步、paths 内容收窄，一并钉死。"""
    fails = []
    fails += _check_docs_topology(docs)
    coverage = _sibling("ci_check_coverage")
    freshness = _sibling("release_freshness")
    required_paths = {
        "main.yml": {"**.go", ".github/workflows/**"},
        "launcher.yml": {"launcher/**", ".github/workflows/**"},
    }
    for name in REQUIRED_WORKFLOWS:
        doc = docs.get(name) or {}
        jobs = doc.get("jobs") or {}
        trig = _triggers(doc)
        push = trig.get("push") or {}
        if not isinstance(push, dict):
            push = {}
        branches = push.get("branches")
        if branches != ["main"]:
            fails.append("%s: push branches 必须是 [main] 单分支，"
                         "实际 %r（双分支同抢 latest）"
                         % (name, branches))
        extra_push = set(push) - {"branches", "paths"}
        if extra_push:
            fails.append("%s: push 多余键 %s 禁止（tags/"
                         "paths-ignore 绕触发面）"
                         % (name, sorted(extra_push)))
        yaml_paths = push.get("paths") or []
        # paths 语法钉（hunt9 第14队 P2-8）：拓扑旧版只查
        # 必需子集，末尾加 '!admin.go' 可让单文件 push 不
        # 触发且新鲜度同判不触发、旧 run 照发。否定只许
        # launcher 排除 check 脚本的现行形态；字符类/花
        # 括号语法全禁（新鲜度实现已补字符类，此处再钉
        # 语法子集防两处 glob 口径漂移）。
        for pattern in yaml_paths:
            text = str(pattern)
            if any(ch in text for ch in "[]{}"):
                fails.append("%s: push.paths %r 含字符类/花括号"
                             "语法禁止" % (name, text))
            if text.startswith("!") and not (
                    name == "launcher.yml" and re.fullmatch(
                        r"!tools/check_[A-Za-z0-9_]+\.py", text)):
                fails.append("%s: push.paths 否定项 %r 禁止"
                             "（只许 launcher 排除 check 脚本）"
                             % (name, text))
        missing_paths = required_paths[name] - set(yaml_paths)
        if missing_paths:
            fails.append("%s: push.paths 缺必需触发面 %s"
                         "（paths 收窄后改动无 workflow 触发、"
                         "latest 静默滞后）"
                         % (name, sorted(missing_paths)))
        # pull_request 只许 launcher 且 paths 与 push 逐项相同；
        # main 加 PR 触发是纵深缺口（hunt8 P3-3）。
        pr = trig.get("pull_request")
        if name == "main.yml" and pr is not None:
            fails.append("%s: pull_request 触发禁止（发布面只认 "
                         "push/dispatch）" % name)
        if isinstance(pr, dict) and pr.get("paths") is not None \
                and list(pr["paths"]) != list(yaml_paths):
            fails.append("%s: pull_request.paths 必须与 "
                         "push.paths 逐项相同" % name)
        # 新鲜度文本解析与 YAML paths 对账（部分丢失即红）。
        if patterns_by_file is not None:
            parsed = patterns_by_file.get(name) or []
        else:
            try:
                parsed = freshness.load_patterns(name, root=root)
            except OSError:
                parsed = []
        if list(parsed) != list(yaml_paths):
            fails.append("%s: release_freshness 路径表解析与 YAML "
                         "push.paths 不一致（解析漂移会让旧 run "
                         "误判 fresh）" % name)
        publish = [j for j in jobs
                   if j in PUBLISH_JOBS_BY_FILE[name]]
        if len(publish) != 1:
            fails.append("%s: 发布 job 必须恰一个，实际 %r"
                         % (name, publish))
            continue
        pub = publish[0]
        closure = _needs_closure(jobs, pub)
        others = set(jobs) - {pub}
        if closure != others:
            fails.append("%s: %s needs 闭包 %s 必须覆盖全部其他 "
                         "job %s（未覆盖 job 红了照发）"
                         % (name, pub, sorted(closure),
                            sorted(others)))
        # 门禁真跑计数：与 coverage 同一执行语义。条件 if 步、
        # coe job、shell/wd/env 换环境步一律不计数且显式报红。
        called = set()
        unittest_modules = set()
        for job_name in closure:
            job = jobs.get(job_name) or {}
            job_gating = coverage._step_gating(job)
            for step in job.get("steps") or []:
                if not isinstance(step, dict):
                    continue
                run = step.get("run") or ""
                gate_like = any(
                    gate in run for gate in REQUIRED_GATE_CALLS) \
                    or "shadow_ledger.py" in run \
                    or "ci_check_coverage.py" in run \
                    or "release_freshness.py" in run
                if gate_like and not (
                        job_gating and coverage._step_gating(step, job)
                        and step.get("shell") in (None, "bash")
                        and "working-directory" not in step
                        and not _check_env_keys(
                            name, "x", step.get("env"))):
                    fails.append(
                        "%s: job %s 门禁步 %r 执行环境未钉"
                        "（条件 if/coe/shell/working-directory/"
                        "危险 env 可跳过或吞红）"
                        % (name, job_name,
                           step.get("name") or step.get("id")
                           or "?"))
                if not (job_gating and coverage._step_gating(step, job)):
                    continue
                called.update(coverage.gating_calls_in_run(run))
                if "python3 -m unittest" in run:
                    unittest_modules.update(
                        m for m in REQUIRED_UNITTEST_MODULES
                        if ("tools." + m) in run)
        missing = REQUIRED_GATE_CALLS - called
        if missing:
            fails.append("%s: 发布闭包内未真跑门禁 %s（跨 "
                         "workflow 红灯拦不住发布）"
                         % (name, sorted(missing)))
        if "shadow_ledger.py" not in P2_GATES \
                and "shadow_ledger.py" not in called:
            fails.append("%s: 发布闭包内未真跑 shadow_ledger.py"
                         "（或被 ||/&& 链吞红）" % name)
        if name == "main.yml" and not any(
                "go test" in (step.get("run") or "")
                for job_name in closure
                for step in (jobs.get(job_name) or {}).get(
                    "steps") or []
                if isinstance(step, dict)
                and coverage._step_gating(step, jobs.get(job_name))):
            fails.append("%s: 发布闭包内无 go test 步"
                         "（job 内容掏空）" % name)
        missing_ut = REQUIRED_UNITTEST_MODULES - unittest_modules
        if missing_ut:
            fails.append("%s: 发布闭包 unittest 模块清单缺 %s"
                         % (name, sorted(missing_ut)))
        job = jobs[pub]
        group = ((job.get("concurrency") or {}).get("group")
                 if isinstance(job.get("concurrency"), dict)
                 else None)
        want_group = "latest-release-" + name[:-4]
        if group != want_group:
            fails.append("%s: %s 互斥组必须是 %s，实际 %r"
                         "（共用组 pending 会被对方取消丢发布；"
                         "带 ref 则双分支并行同抢）"
                         % (name, pub, want_group, group))
        if (job.get("concurrency") or {}).get(
                "cancel-in-progress") is not False:
            fails.append("%s: %s concurrency 必须 "
                         "cancel-in-progress: false" % (name, pub))
        steps = [s for s in job.get("steps") or []
                 if isinstance(s, dict)]
        fresh_at = {}
        for idx, step in enumerate(steps):
            if step.get("id") in ("fresh", "fresh2", "fresh3"):
                run = (step.get("run") or "").strip()
                if run != "python3 tools/release_freshness.py " + name:
                    fails.append("%s: %s 步 run 必须是新鲜度门，"
                                 "实际 %r" % (name, step.get("id"),
                                              run))
                env = step.get("env") or {}
                if set(env) != {"GH_TOKEN"} or _compact(
                        env.get("GH_TOKEN")) not in (
                        "secrets.github_token",
                        "github.token"):
                    fails.append(
                        "%s: %s 步 env 必须是且仅是 GH_TOKEN "
                        "令牌表达式，实际 %r"
                        % (name, step.get("id"), sorted(env)))
                if step.get("if") is not None \
                        or step.get("shell") not in (None, "bash") \
                        or "working-directory" in step:
                    fails.append(
                        "%s: %s 步 if/shell/working-directory "
                        "未钉（可伪造 fresh 输出）"
                        % (name, step.get("id")))
                fresh_at[step["id"]] = idx
            if step.get("id") == "secrets":
                env = step.get("env") or {}
                # secrets 预检步钉死（hunt9 第14队 P2-1）：
                # 旧版只查 env 键子集，run 换 curl 外发 +
                # 写 ready=true 全绿，秘密在 fresh 判定前
                # 被碰、ready 被伪造。env 精确两键精确表达式，
                # run 只许判空 + 写 ready/summary，禁一切
                # 外发/执行命令，且必须在 fresh 之后。
                want_env = {
                    "EDGE_TOKEN": "secrets.edge_token",
                    "MANIFEST_SIGNING_KEY":
                        "secrets.manifest_signing_key"}
                if set(env) != set(want_env) or any(
                        _compact(env.get(k)) != v
                        for k, v in want_env.items()):
                    fails.append("%s: secrets 预检步 env 必须是"
                                 "且仅是 EDGE_TOKEN/"
                                 "MANIFEST_SIGNING_KEY 精确表达式，"
                                 "实际 %r" % (name, sorted(env)))
                run = step.get("run") or ""
                if re.search(r"\b(curl|wget|gh|python3?|node|"
                             r"eval|exec|nc|base64|printenv|env|"
                             r"cat|cp|mv|tee)\b", run) \
                        or "ready=" not in run \
                        or "EDGE_TOKEN" not in run:
                    fails.append("%s: secrets 预检步 run 未钉死"
                                 "（只许判空+写 ready，禁外发/"
                                 "执行命令）" % name)
                if step.get("if") is not None \
                        or step.get("shell") not in (None, "bash") \
                        or "working-directory" in step:
                    fails.append("%s: secrets 预检步 if/shell/"
                                 "working-directory 未钉" % name)
                if "fresh" in fresh_at and idx < fresh_at["fresh"]:
                    fails.append("%s: secrets 预检步在新鲜度步"
                                 "之前（秘密在 fresh 判定前被碰）"
                                 % name)
        if "fresh" not in fresh_at or "fresh2" not in fresh_at:
            fails.append("%s: %s 必须有 fresh+fresh2 两道新鲜度"
                         "步（发布前复查 TOCTOU），实际 %r"
                         % (name, pub, sorted(fresh_at)))
        publish_steps = []
        for idx, step in enumerate(steps):
            run = step.get("run") or ""
            # 引号拆 marker（gh release "upload"）归一后再认。
            flat = run.replace('"', "").replace("'", "")
            env_keys = set(step.get("env") or {})
            marker = bool(PUBLISH_MARKER_RE.search(flat))
            # 凭据步按 env 值认人（hunt9 第14队 P2-1）：
            # env 改名 TOKEN=${{ secrets.EDGE_TOKEN }} 旧版
            # 键名不在集合就不认发布步、无 fresh 条件照跑。
            # 步内任何 secret 引用（env/with/run）都算凭据步，
            # 只许 fresh*/secrets 钉死步与带精确 fresh if
            # 的发布步。
            step_secrets = []
            for text in _value_strings(step):
                found, _i, _b = _refs(text)
                step_secrets += found
            credential = bool(
                (env_keys & CREDENTIAL_ENV_KEYS) or step_secrets) \
                and step.get("id") not in (
                    "fresh", "fresh2", "fresh3", "secrets")
            if not (marker or credential):
                continue
            publish_steps.append(idx)
            cond = _norm_cond(step.get("if"))
            if cond not in ALLOWED_PUBLISH_STEP_IFS:
                fails.append(
                    "%s: 发布步 %r if 不是精确白名单（实际 %r）："
                    "fresh+复查精确组合，子串/|| true/取反不算"
                    % (name, step.get("name"), step.get("if")))
            if step.get("shell") not in (None, "bash") \
                    or "working-directory" in step:
                fails.append("%s: 发布步 %r shell/"
                             "working-directory 未钉"
                             % (name, step.get("name")))
            if "fresh" in fresh_at and idx < fresh_at["fresh"]:
                fails.append("%s: 发布步 %r 在新鲜度步之前"
                             % (name, step.get("name")))
            if len(publish_steps) == 1 and "fresh2" in fresh_at \
                    and fresh_at["fresh2"] > idx:
                fails.append("%s: 首个发布步 %r 在 fresh2 复查"
                             "之前" % (name, step.get("name")))
            if any(m in flat for m in PACK_MARKERS):
                prev_publish = publish_steps[-2] \
                    if len(publish_steps) > 1 else -1
                rechecks = [fid for fid in ("fresh2", "fresh3")
                            if fid in fresh_at
                            and prev_publish < fresh_at[fid] < idx
                            and ("steps.%s.outputs.fresh" % fid)
                            in cond]
                if not rechecks:
                    fails.append("%s: pack 发布步 %r 缺其前复查"
                                 "（fresh2/fresh3）条件（TOCTOU）"
                                 % (name, step.get("name")))
    return fails


def workflow_files(root=ROOT):
    """枚举 .github/workflows 下全部 .yml/.yaml（排序）。"""
    directory = os.path.join(root, ".github", "workflows")
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    return sorted(n for n in names
                  if n.endswith((".yml", ".yaml"))
                  and os.path.isfile(os.path.join(directory, n)))



def workflow_variant_files(root=ROOT):
    """大小写 workflow 变体清单（hunt8 第14队 P2-5）。

    GitHub 文档只写 .github/workflows/*.yml|yaml，未声明
    大小写；实测记录称大写目录/扩展名曾被接受运行。枚举
    口径大小写不敏感，变体一律判红（不许存在），零成本
    消除条件性 P1。"""
    variants = []
    try:
        root_names = os.listdir(root)
    except OSError:
        return variants
    for entry in root_names:
        if entry.lower() == ".github" and entry != ".github":
            variants.append(entry + "/")
    github = os.path.join(root, ".github")
    try:
        entries = os.listdir(github)
    except OSError:
        return variants
    for entry in entries:
        if entry.lower() == "workflows" and entry != "workflows":
            variants.append(".github/" + entry + "/")
    directory = os.path.join(github, "workflows")
    try:
        names = os.listdir(directory)
    except OSError:
        return variants
    for entry in names:
        path = os.path.join(directory, entry)
        if os.path.isdir(path):
            variants.append(".github/workflows/" + entry + "/")
        elif entry.lower().endswith((".yml", ".yaml")) \
                and not entry.endswith((".yml", ".yaml")):
            variants.append(".github/workflows/" + entry)
    return sorted(variants)


def check_yaml_structure(root=ROOT):
    """重复键/锚点/alias/merge key 判红（解析器差分 P3-7）。

    PyYAML 接受嵌套重复键与锚点，GitHub 拒绝整文件或语义
    不同：门禁绿而发布全停、或锚点展开面与门禁所见不同。"""
    import yaml
    fails = []
    for name in workflow_files(root):
        path = os.path.join(root, ".github", "workflows", name)
        try:
            with open(path, encoding="utf-8") as fh:
                node = yaml.compose(fh)
        except Exception as exc:
            fails.append("%s: YAML 解析失败 %s"
                         % (name, type(exc).__name__))
            continue
        stack = [node]
        while stack:
            current = stack.pop()
            if current is None:
                continue
            if getattr(current, "anchor", None):
                fails.append("%s: YAML 锚点/alias 禁止" % name)
                break
            if isinstance(current, yaml.MappingNode):
                keys = [k.value for k, _v in current.value
                        if isinstance(k, yaml.ScalarNode)]
                if len(keys) != len(set(keys)):
                    fails.append("%s: YAML 重复键禁止" % name)
                    break
                if "<<" in keys:
                    fails.append("%s: YAML merge key 禁止" % name)
                    break
                for key, value in current.value:
                    stack += [key, value]
            elif isinstance(current, yaml.SequenceNode):
                stack += list(current.value)
            elif isinstance(current, yaml.AliasNode) \
                    if hasattr(yaml, "AliasNode") else False:
                fails.append("%s: YAML alias 禁止" % name)
                break
    return fails


def load_docs(root=ROOT):
    import yaml
    docs = {}
    for name in workflow_files(root):
        with open(os.path.join(root, ".github", "workflows", name),
                  encoding="utf-8") as fh:
            docs[name] = yaml.safe_load(fh)
    return docs


def main():
    fails = []
    for variant in workflow_variant_files():
        fails.append("%s: 大小写 workflow 变体禁止存在"
                     "（枚举盲区，GitHub 可能照跑）" % variant)
    fails += check_yaml_structure()
    docs = load_docs()
    for required in REQUIRED_WORKFLOWS:
        if required not in docs:
            fails.append("%s: 必需 workflow 缺失" % required)
    for name, doc in docs.items():
        fails += check_doc(name, doc)
    fails += check_topology(docs)
    # main.yml 必须有发布 job 且认 push（check_doc 已查条件，这里查存在）。
    main_jobs = (docs.get("main.yml") or {}).get("jobs") or {}
    if not (PUBLISH_JOBS & set(main_jobs)):
        fails.append("main.yml: 找不到 release/publish job")
    # launcher.yml 必须有 release job：启动器改动不触发 main
    # 全量构建，没有自己的发布 job 启动器就滞后到下次引擎发布
    # （bug-hunt4 第14队合影启动器发布滞后）。
    launcher_jobs = (docs.get("launcher.yml") or {}).get("jobs") or {}
    if "release" not in launcher_jobs:
        fails.append("launcher.yml: 找不到 launcher release job"
                     "（启动器发布滞后）")
    for fail in fails:
        print("FAIL:", fail)
    if fails:
        return 1
    print("PASS: 全部 workflow 触发器/dispatch 输入/secrets（含索引/"
          "裸上下文/github.token)/权限/action 白名单、release if "
          "精确白名单、checkout 不留凭据、通知凭据成对+loopback、"
          "发布拓扑/新鲜度复查/单分支/互斥组")
    return 0


if __name__ == "__main__":
    sys.exit(main())
