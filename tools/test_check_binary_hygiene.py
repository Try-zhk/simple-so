"""check_binary_hygiene 凭据形态自测（含旧式 PEM 头漏检回归）。

Run: python3 -m unittest tools.test_check_binary_hygiene
"""
import hashlib
import unittest
import zlib

from tools.check_binary_hygiene import credential_categories
from tools.scrub import KNOWN_PUBLIC_PEM_SHA256, zero_known_public_pem

_B62 = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def synthetic_github_token(prefix=b"ghp_", body=b"A" * 30):
    """Checksum-valid classic token shape (synthetic, never issued)."""
    n = zlib.crc32(body) & 0xFFFFFFFF
    check = bytearray()
    for _ in range(6):
        check.append(_B62[n % 62])
        n //= 62
    return prefix + body + bytes(check[::-1])


class CredentialShapesTest(unittest.TestCase):
    def test_old_style_pem_with_headers(self):
        pem = (b"-----BEGIN RSA PRIVATE KEY-----\n"
               b"Proc-Type: 4,ENCRYPTED\n"
               b"DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n"
               b"\n" + b"A" * 64 + b"\n" + b"B" * 64 + b"\n"
               b"-----END RSA PRIVATE KEY-----\n")
        self.assertIn("pem-private-key", credential_categories(pem))

    def test_pem_header_alone_is_legit(self):
        # core.go 运行时 PEM 编码自生成钥，头字面量在每个产物里。
        self.assertEqual(
            credential_categories(b"-----BEGIN EC PRIVATE KEY-----"), [])

    def test_ec_and_rsa_pem_still_hit(self):
        # 合成体（非真钥）：门禁无白名单，真 EC/RSA 形态必须命中。
        for kind in (b"EC", b"RSA"):
            pem = (b"-----BEGIN " + kind + b" PRIVATE KEY-----\n"
                   + b"Q" * 64 + b"\n" + b"R" * 64 + b"\n"
                   + b"-----END " + kind + b" PRIVATE KEY-----\n")
            self.assertIn("pem-private-key", credential_categories(pem))

    def test_truncated_pem_two_body_lines_hits(self):
        pem = (b"-----BEGIN PRIVATE KEY-----\n"
               + b"S" * 64 + b"\n" + b"T" * 64 + b"\n")
        self.assertIn("pem-private-key", credential_categories(pem))

    def test_other_shapes(self):
        self.assertIn("aws-access-key",
                      credential_categories(b"AKIA" + b"1" * 16))
        self.assertIn("slack-token",
                      credential_categories(b"xoxb-1234567890ab"))
        self.assertIn("github-pat",
                      credential_categories(b"github_pat_" + b"A" * 40))

    def test_github_checksum_valid_token_hits(self):
        # 真形态（校验位正确）必须命中，含 rodata 拼接把 alnum
        # 串延长到 token 本身 36 字符之后的情况。
        for prefix in (b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"):
            token = synthetic_github_token(prefix)
            self.assertIn("github-token", credential_categories(token))
            self.assertIn("github-token",
                          credential_categories(b"xx" + token + b"Zz9" * 20))

    def test_github_layout_coincidence_passes(self):
        # aarch64 plain-arm.so CI 误报回归：gh[pousr]_ 形状但校验位
        # 不对 = 字符串池拼接巧合，不是 GitHub 签发过的 token。
        self.assertNotIn("github-token",
                         credential_categories(b"ghp_" + b"A" * 36))
        self.assertNotIn(
            "github-token",
            credential_categories(b"...gho_" + b"aB3" * 30 + b"..."))
        self.assertNotIn(
            "github-token",
            credential_categories(b"ghr_" + b"aB3" * 30))

    def test_github_long_and_stateless_forms_hit(self):
        # 长形态（ghr_ refresh）：校验位在串尾。
        body = b"B" * 70
        token = synthetic_github_token(b"ghr_", body)
        self.assertIn("github-token", credential_categories(token))
        # 无状态 ghs_<appid>_<JWT>：无校验位，形态命中。
        stateless = (b"ghs_12345_" + b"e" * 24 + b"." + b"f" * 24
                     + b"." + b"g" * 24)
        self.assertIn("github-token", credential_categories(stateless))


class ScrubKnownPublicPemTest(unittest.TestCase):
    """scrub 只清指纹在册的公开 PEM；未在册的真泄漏原样留给门禁杀。"""

    BLOCK = (b"-----BEGIN EC PRIVATE KEY-----\n"
             + b"Q" * 64 + b"\n" + b"R" * 32 + b"\n"
             b"-----END EC PRIVATE KEY-----")

    def test_listed_block_zeroed(self):
        data = bytearray(b"xx" + self.BLOCK + b"yy")
        known = {hashlib.sha256(self.BLOCK).hexdigest()}
        self.assertEqual(zero_known_public_pem(data, known), 1)
        self.assertEqual(bytes(data),
                         b"xx" + b"\x00" * len(self.BLOCK) + b"yy")
        self.assertEqual(credential_categories(bytes(data)), [])

    def test_unlisted_block_untouched_and_gate_hits(self):
        data = bytearray(b"xx" + self.BLOCK + b"yy")
        self.assertEqual(zero_known_public_pem(data, set()), 0)
        self.assertEqual(bytes(data), b"xx" + self.BLOCK + b"yy")
        self.assertIn("pem-private-key",
                      credential_categories(bytes(data)))

    def test_fingerprint_table_shape(self):
        # 上游 hello 三件套（参数/私钥/证书）；只存指纹，不存材料。
        self.assertEqual(len(KNOWN_PUBLIC_PEM_SHA256), 3)
        for digest in KNOWN_PUBLIC_PEM_SHA256:
            self.assertRegex(digest, r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
