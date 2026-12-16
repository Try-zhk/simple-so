#!/usr/bin/env python3
"""dispatch 自由文本输入的运行时校验（bug-hunt4 第14队）。

argo_domain / sub_path 是仅有的两个自由文本 dispatch 输入，会编进
构建默认值随产物公开。名字白名单（check_workflow_secrets.py）挡
不住往自由文本里塞凭据：一个隧道 token 填进 argo_domain 照样进
产物。本脚本在 Prepare build defaults 前校验值形态：域名必须是
真主机名、路径必须是真路径，凭据形（TG/GitHub token、PEM、带
userinfo 的 URL、长 base64 串等）一律拒绝。报错只报字段名，
绝不回显值（值可能正是凭据）。

用法（workflow 里，值走环境变量不走命令行）：
  IN_ARGO_DOMAIN=... IN_SUB_PATH=... \
    python3 tools/validate_dispatch_inputs.py
自测: python3 -m unittest tools.test_validate_dispatch_inputs
"""
import os
import re
import sys

CREDENTIAL_SHAPES = (
    re.compile(r"[0-9]{8,10}:[A-Za-z0-9_-]{35}"),          # TG bot
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),              # GitHub
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),      # PEM
    re.compile(r"AKIA[0-9A-Z]{16}"),                        # AWS
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),            # Slack
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."),  # JWT
    re.compile(r"://[^/\s]*@"),                             # URL userinfo
    re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"),                # 长 base64 串
    re.compile(r"[0-9a-fA-F]{32,}"),                        # 长 hex 串
)
HOSTNAME = re.compile(
    r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$")
SUB_PATH = re.compile(r"/?[A-Za-z0-9._~/-]{1,128}$")


def credential_shaped(value):
    return any(shape.search(value) for shape in CREDENTIAL_SHAPES)


def validate(argo_domain="", sub_path=""):
    """违规字段名清单（空=过）。绝不把值带进返回值。"""
    fails = []
    domain = (argo_domain or "").strip()
    if domain:
        if credential_shaped(domain) or not HOSTNAME.fullmatch(
                domain.lower()):
            fails.append("argo_domain")
    path = (sub_path or "").strip()
    if path:
        if (credential_shaped(path) or not SUB_PATH.fullmatch(path)
                or ".." in path or "//" in path):
            fails.append("sub_path")
    return fails


def main():
    fails = validate(os.environ.get("IN_ARGO_DOMAIN", ""),
                     os.environ.get("IN_SUB_PATH", ""))
    for field in fails:
        print("::error::dispatch 输入 %s 不是合法的非秘密值（域名须为"
              "主机名、路径须为普通路径；凭据只许面板环境变量/控制台，"
              "绝不走 dispatch 输入）" % field, file=sys.stderr)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
