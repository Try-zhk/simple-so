#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成 128 MB 专用版配套的 default.c7（密封配置）。

容器格式和 CI 里发布的那份完全一致：无标记裸 blob
nonce | AESGCM(...)，密钥是 sha256("runtime-config-seal-v1")，AAD
为空。启动器（parse_settings）与核心（unsealEnv）都双读这个形状
和带 enc:v1: 标记的旧形。

为什么不用明文：明文 .c7 等于把容器密钥（它同时是模块的解封密钥）写在
启动器旁边，`cat` 一下就没了；密封的那份只是一段无格式字节。

用法：

    ./seal_settings.py --master-hex <64 hex> --out default.c7 \
        [--key CODEC_KEY] [--set TUNNEL_ENABLE=1] [--set OFFLINE_MODE=true]

    # 或让脚本自己生成一个 master 并打印出来（交付时随机一次即可）
    ./seal_settings.py --random --out default.c7 --set OFFLINE_MODE=true
"""

from __future__ import annotations

import argparse
import hashlib
import os
import secrets
import sys
from typing import List

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception as exc:  # pragma: no cover - 依赖缺失时给出可操作的错误
    raise SystemExit(
        "FATAL: cryptography is required (pip install cryptography): %s" % exc
    )

LABEL = b"runtime-config-seal-v1"


def seal_text(plain: str) -> bytes:
    key = hashlib.sha256(LABEL).digest()
    nonce = os.urandom(12)
    blob = AESGCM(key).encrypt(nonce, plain.encode("utf-8"), None)
    return nonce + blob


def build_body(master_hex: str, pairs: List[str]) -> str:
    lines = ["CODEC_KEY=%s" % master_hex]
    for item in pairs:
        if "=" not in item:
            raise SystemExit("FATAL: --set expects KEY=VALUE, got %r" % item)
        key, value = item.split("=", 1)
        key = key.strip()
        if not key:
            raise SystemExit("FATAL: empty key in --set %r" % item)
        if key == "CODEC_KEY":
            raise SystemExit("FATAL: CODEC_KEY comes from --master-hex")
        lines.append("%s=%s" % (key, value.strip()))
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--master-hex", default="")
    ap.add_argument("--random", action="store_true",
                    help="生成一个新的 32 字节 master 并打印到 stdout")
    ap.add_argument("--out", default="default.c7")
    ap.add_argument("--set", dest="sets", action="append", default=[])
    args = ap.parse_args()

    if args.random:
        master = secrets.token_hex(32)
        print("MASTER=%s" % master, file=sys.stderr)
    else:
        master = args.master_hex.strip()
    if len(master) != 64:
        raise SystemExit("FATAL: master must be 64 hex chars, got %d" % len(master))
    try:
        bytes.fromhex(master)
    except ValueError:
        raise SystemExit("FATAL: master is not hex")

    body = build_body(master, args.sets)
    sealed = seal_text(body)
    with open(args.out, "wb") as handle:
        handle.write(sealed)
    print("wrote %s (%d bytes, markerless)" % (args.out, len(sealed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())