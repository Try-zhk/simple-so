#!/usr/bin/env python3
"""生成发布签名钥：种子只写入你指定的文件（0600），公钥打印到屏幕。

用法：python3 tools/gen_release_key.py ~/release-seed.txt
然后把文件内容粘贴进 GitHub 仓库 secret MANIFEST_SIGNING_KEY，
删掉该文件，把公钥发给团队填进启动器 UPDATE_KEYS，并同批把
tools/signing_policy.json 的 mode 改为 required（设钥与改策略
必须同批，否则钥被误删时仍可能按声明式空钥期未签名发布）。
种子不要进聊天/仓库。

Ed25519 实现自带（与 publish_pack.py 同源纯 Python RFC 8032），
不 import publish_pack：合影的 publish_pack.py 是无签名旧脚本，
import 它曾直接 ImportError（bug-hunt4 第15队）。
"""
import base64, hashlib, os, sys

_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)
def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q)
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x
_ED_BY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_B = (_ed_xrecover(_ED_BY), _ED_BY)
def _ed_add(P, Q):
    x1, y1 = P; x2, y2 = Q
    t = _ED_D * x1 * x2 * y1 * y2 % _ED_Q
    return ((x1*y2+x2*y1)*pow(1+t,_ED_Q-2,_ED_Q)%_ED_Q,
            (y1*y2+x1*x2)*pow(1-t,_ED_Q-2,_ED_Q)%_ED_Q)
def _ed_mul(P, e):
    Q = (0, 1)
    while e > 0:
        if e & 1: Q = _ed_add(Q, P)
        P = _ed_add(P, P); e >>= 1
    return Q
def _ed_encode(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i*8+j] << j for j in range(8)) for i in range(32))
def ed25519_sign(seed, message):
    import hashlib as _h
    digest = _h.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    pub = _ed_encode(_ed_mul(_ED_B, a))
    r = int.from_bytes(_h.sha512(digest[32:] + message).digest(),
                       "little") % _ED_L
    r_enc = _ed_encode(_ed_mul(_ED_B, r))
    k = int.from_bytes(_h.sha512(r_enc + pub + message).digest(),
                       "little") % _ED_L
    s = (r + k * a) % _ED_L
    return pub, r_enc + s.to_bytes(32, "little")

def main():
    if len(sys.argv) != 2:
        print(__doc__); return 2
    seed = os.urandom(32)
    pub, _ = ed25519_sign(seed, b"")
    path = os.path.expanduser(sys.argv[1])
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(base64.b64encode(seed).decode() + "\n")
    print("seed written to %s (0600) - paste into GitHub secret "
          "MANIFEST_SIGNING_KEY, then delete the file" % path)
    print("public key (safe to share): %s" % base64.b64encode(pub).decode())
    print("next: embed the public key in launcher UPDATE_KEYS and flip "
          "tools/signing_policy.json mode to \"required\" in the same "
          "change")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
