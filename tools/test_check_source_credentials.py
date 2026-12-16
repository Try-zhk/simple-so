"""check_source_credentials 自测：形状命中/公钥白名单/豁免精确性。

假值全部拼接构造，文件本身不含真形状（扫描器整文件豁免，
但仍不留可抄的凭据形字面量）。

Run: python3 -m unittest tools.test_check_source_credentials
"""
import unittest

from tools.check_source_credentials import scan_text

B64_44 = "A" * 43 + "="


class SourceCredentialsTest(unittest.TestCase):
    def test_seed_assignment_rejected(self):
        hits = scan_text("x.py", 'seed = "%s"\n' % B64_44)
        self.assertIn("seed-literal", [c for c, _n in hits])

    def test_b64_44_outside_allowlist_rejected(self):
        hits = scan_text("x.py", 'k = "%s"\n' % B64_44)
        self.assertEqual(
            [c for c, _n in hits],
            ["b64-44-outside-pubkey-allowlist"])

    def test_pubkey_allowlist_blocks_pass(self):
        self.assertEqual(scan_text(
            "launcher/python/thin/app.py",
            'UPDATE_KEYS = (\n    "%s",\n)\n' % B64_44), [])
        self.assertEqual(scan_text(
            "launcher/node/thin/index.js",
            "const UPDATE_KEYS = [\n  '%s',\n];\n" % B64_44), [])
        self.assertEqual(scan_text(
            "heying_manifest.go",
            'var manifestPubKeys = []string{\n\t"%s",\n}\n' % B64_44),
            [])

    def test_token_shapes_rejected(self):
        tg = "123456789:" + "B" * 35
        self.assertIn("tg-bot-token",
                      [c for c, _n in scan_text("x.go", tg)])
        gh = "ghp_" + "C" * 36
        self.assertIn("github-token",
                      [c for c, _n in scan_text("x.md", gh)])

    def test_exemption_is_exact_path_and_category(self):
        tg = "123456789:" + "B" * 35
        # 声明豁免只免 classic 启动器的 TG 类别。
        self.assertEqual(
            scan_text("launcher/python/classic/app.py", tg), [])
        self.assertTrue(scan_text("launcher/python/thin/app.py", tg))
        gh = "ghp_" + "C" * 36
        self.assertTrue(scan_text(
            "launcher/python/classic/app.py", gh))

    def test_secret_env_literal_rejected_expression_passes(self):
        self.assertIn("secret-env-literal", [c for c, _n in scan_text(
            ".github/workflows/main.yml",
            "  MANIFEST_" + "SIGNING_KEY: abcdefghijklmnop1234\n")])
        self.assertEqual(scan_text(
            ".github/workflows/main.yml",
            "  MANIFEST_SIGNING_KEY: "
            "${{ secrets.MANIFEST_SIGNING_KEY }}\n"), [])

    def test_pem_header_only_passes_body_rejected(self):
        header = "-----BEGIN " + "PRIVATE KEY-----\n"
        self.assertEqual(scan_text("core.go", header), [])
        body = header + "D" * 64 + "\n"
        self.assertIn("pem-private-key",
                      [c for c, _n in scan_text("x.pem", body)])

    def test_pubkey_block_bound_to_path(self):
        # 同名块套壳不豁免：只有绑定路径内的块算公钥白名单。
        self.assertTrue(scan_text(
            "evil.py", 'UPDATE_KEYS = ("%s",)\n' % B64_44))
        self.assertTrue(scan_text(
            "launcher/python/classic/app.py",
            'UPDATE_KEYS = ("%s",)\n' % B64_44))
        # Go releaseKeys 块（G1 通电面）只认 net_verify.go。
        self.assertEqual(scan_text(
            "net_verify.go",
            'var releaseKeys = []string{\n\t"%s",\n}\n' % B64_44),
            [])
        self.assertTrue(scan_text(
            "core.go",
            'var releaseKeys = []string{"%s"}\n' % B64_44))

    def test_export_flow_and_quoted_secret_literal(self):
        for text in ("export EDGE_" + "TOKEN=abcdefghijklmnop1234\n",
                     "env: {EDGE_" + "TOKEN: abcdefghijklmnop1234}\n",
                     '"EDGE_' + 'TOKEN": "abcdefghijklmnop1234"\n',
                     "FOO=1 MANIFEST_" + "SIGNING_KEY=abcdefghijklmnop12\n"):
            self.assertIn("secret-env-literal",
                          [c for c, _n in scan_text("x.yml", text)],
                          text)
        self.assertEqual(scan_text(
            "x.yml", "EDGE_TOKEN: ${{ secrets.EDGE_TOKEN }}\n"), [])

    def test_base64url_seed_shape(self):
        url = "A" * 42 + "-="  # 43 字 urlsafe + 填充
        self.assertIn("b64-44-outside-pubkey-allowlist",
                      [c for c, _n in scan_text(
                          "x.py", 'k = "%s"\n' % url)])
        unpadded = "A" * 42 + "_"  # 43 字无填充
        self.assertIn("seed-literal",
                      [c for c, _n in scan_text(
                          "x.py", 'seed = "%s"\n' % unpadded)])

    def test_unscanned_classification(self):
        from tools.check_source_credentials import classify
        self.assertEqual(classify("x.so", 10),
                         "unscanned:binary-suffix")
        self.assertEqual(classify("x.zip", 10),
                         "unscanned:binary-suffix")
        self.assertTrue(classify("big.go", 5 * 1024 * 1024)
                        .startswith("unscanned:oversize"))
        self.assertEqual(classify("go.sum", 10), "hash-note")
        self.assertEqual(classify("core.go", 10), "scan")


if __name__ == "__main__":
    unittest.main()


class Hunt7SyntaxFamilyTest(unittest.TestCase):
    HEX64 = "a" * 64

    def test_seed_syntax_family(self):
        for rel, text in (
                ("x.yml", 'signing_key: "%s"\n' % self.HEX64),
                ("x.go", 'seed := "%s"\n' % self.HEX64),
                ("x.go", 'const seed string = "%s"\n' % self.HEX64),
                ("x.py", 'seed: str = "%s"\n' % self.HEX64),
                ("x.py", 'seed = ("%s")\n' % self.HEX64),
                ("x.py", 'seed = b"%s"\n' % self.HEX64)):
            self.assertIn("seed-literal",
                          [c for c, _n in scan_text(rel, text)],
                          text)

    def test_secret_env_syntax_family(self):
        for text in ('os.environ["EDGE' + '_TOKEN"] = '
                     '"abcdefghijklmnop1234"\n',
                     "EDGE" + "_TOKEN: >-\n"
                     "  abcdefghijklmnop1234\n",
                     "EDGE" + "_TOKEN: |\n"
                     "  abcdefghijklmnop1234\n"):
            self.assertIn("secret-env-literal",
                          [c for c, _n in scan_text("x.yml", text)],
                          text)

    def test_indented_pem_and_bare_shapes(self):
        pem = ("    -----BEGIN " + "PRIVATE KEY-----\n"
               "    " + "D" * 64 + "\n")
        self.assertIn("pem-private-key",
                      [c for c, _n in scan_text("x.md", pem)])
        self.assertIn(
            "b64-44-outside-pubkey-allowlist",
            [c for c, _n in scan_text("x.md",
                                      "value %s end\n" % B64_44)])
        self.assertIn("doc-hex64",
                      [c for c, _n in scan_text(
                          "x.md", 'x = "%s"\n' % self.HEX64)])
        self.assertIn("generic-secret-literal",
                      [c for c, _n in scan_text(
                          "x.py", 'password = "%s"\n' % self.HEX64)])
        self.assertIn("generic-secret-literal",
                      [c for c, _n in scan_text(
                          "x.py", 'TOKEN = "%s"\n' % ("A" * 40))])

    def test_hash_exemption_exact_paths_only(self):
        from tools.check_source_credentials import (
            classify, scan_hash_text)
        self.assertEqual(classify("go.sum", 10), "hash-note")
        self.assertEqual(
            classify("launcher/node/thin/package-lock.json", 10),
            "hash-note")
        for rel in ("docs/package-lock.json", "evilgo.sum",
                    "a/b/go.sum", "tools/package-lock.json"):
            self.assertEqual(classify(rel, 10), "scan", rel)
        # 哈希文件仍扫非哈希类形状。
        gh = "ghp_" + "C" * 36
        self.assertIn("github-token", [c for c, _n in scan_hash_text(
            "launcher/node/thin/package-lock.json",
            '{"resolved": "https://x/?t=%s"}\n' % gh)])
        self.assertEqual(scan_hash_text(
            "go.sum", "example.com/mod v1 h1:%s\n" % B64_44), [])

    def test_self_files_scanned(self):
        # 旧 SELF_FILES 整文件豁免已删：五份门禁文件照扫，
        # 粘入真形状必须红；现行内容本身干净。
        import os
        root = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        tg = "123456789:" + "B" * 35
        for rel in ("tools/check_source_credentials.py",
                    "tools/test_check_source_credentials.py",
                    "tools/check_workflow_secrets.py",
                    "tools/check_binary_hygiene.py",
                    "tools/validate_dispatch_inputs.py"):
            with open(os.path.join(root, rel),
                      encoding="utf-8") as fh:
                text = fh.read()
            self.assertEqual(scan_text(rel, text), [], rel)
            self.assertIn("tg-bot-token",
                          [c for c, _n in scan_text(
                              rel, text + "\n" + tg + "\n")], rel)


class Hunt8ShapesTest(unittest.TestCase):
    def cats(self, rel, text):
        return [c for c, _n in scan_text(rel, text)]

    def test_runtime_secret_unquoted(self):
        long_val = "Ab3" * 20
        for text in ("TUNNEL_" + "SECRET: " + long_val + "\n",
                     "ACCESS_" + "TOKEN=" + "a1" * 16 + "\n",
                     "UDP_MASK_" + "KEY: " + "0123456789abcdef\n",
                     "edge_" + "token=" + long_val + "\n",
                     "EDGE_" + "TOKEN=abc12345.def67890.ghi12345\n",
                     "https://x/?access_" + "token=" + long_val,
                     "ENV TUNNEL_" + "SECRET " + long_val + "\n",
                     "- name: EDGE_" + "TOKEN\n  value: "
                     + long_val + "\n",
                     "EDGE_" + "TOKEN: &a " + long_val + "\n"):
            self.assertIn("secret-env-literal",
                          self.cats("x.yml", text), text)

    def test_bare_values(self):
        hex64 = "ab" * 32
        self.assertIn("doc-hex64", self.cats("x.md", hex64 + "\n"))
        self.assertIn("seed-literal",
                      self.cats("x.env", "SEED=" + hex64 + "\n"))
        self.assertIn("b64-44-outside-pubkey-allowlist",
                      self.cats("x.env", "FOO=" + B64_44 + "\n"))
        url43 = "Ab3" + "xY9-_" * 8
        self.assertIn("doc-b64url-43",
                      self.cats("x.md", url43 + "\n"))
        self.assertIn("doc-b64-88",
                      self.cats("x.md", "A" * 86 + "==\n"))
        self.assertIn("doc-hex64",
                      self.cats("x.sh", 'X="' + hex64 + '"\n'))
        self.assertIn("doc-hex64",
                      self.cats("x.rst", '"' + hex64 + '"\n'))

    def test_uuid_and_backtick_and_pem_variants(self):
        uuid = "123e4567-e89b-12d3-a456-426614174000"
        self.assertIn("uuid-literal",
                      self.cats("x.yml", "UUID: " + uuid + "\n"))
        self.assertIn("seed-literal", self.cats(
            "x.go", "seed := `" + "ab" * 32 + "`\n"))
        header = "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\n"
        self.assertIn("pem-private-key",
                      self.cats("x.txt", header + "D" * 32 + "\n"))

    def test_exemption_narrowing(self):
        from tools.check_source_credentials import scan_hash_text
        # 哈希文件里种子赋值照扫。
        self.assertTrue(scan_hash_text(
            "go.sum", 'seed = "' + "ab" * 32 + '"\n'))
        # 公钥块第二块/超条数不豁免。
        two = ('UPDATE_KEYS = ("%s",)\nUPDATE_KEYS = ("%s",)\n'
               % (B64_44, B64_44))
        self.assertTrue(scan_text(
            "launcher/python/thin/app.py", two))
        many = 'UPDATE_KEYS = (%s)\n' % ", ".join(
            ['"%s"' % B64_44] * 5)
        self.assertTrue(scan_text(
            "launcher/python/thin/app.py", many))
        # 自测文件短令牌照扫（豁免已删）。
        self.assertIn("secret-env-literal", self.cats(
            "tools/test_check_source_credentials.py",
            "EDGE_" + "TOKEN=abcdefghijklmnop1234\n"))


class Hunt9CredentialsTest(unittest.TestCase):
    """hunt9 第20队 P2-1/2/3：别名名/带符号短口令/裸凭据包。"""

    def cats(self, rel, text):
        return {cat for cat, _n in scan_text(rel, text)}

    def test_alias_names(self):
        long_value = "A1" * 21
        for name in ("SUB_TOKEN", "ARGO_AUTH", "TUNNEL_TOKEN",
                     "HY2_OBFS_PWD", "SUB_PATH_RANDOM",
                     "HONEYPOT_TOKEN", "ACCESS_TOKEN_PREV"):
            self.assertIn("secret-env-literal", self.cats(
                "README.md", "%s: %s\n" % (name, long_value)),
                name)
        self.assertIn("uuid-literal", self.cats(
            "README.md",
            "UID: 123e4567-e89b-42d3-a456-426614174001\n"))
        # WS_GUID 是 WebSocket 常量，不是身份凭据。
        self.assertNotIn("uuid-literal", self.cats(
            "retired_node.go",
            "const WS_GUID = "
            "'258EAFA5-E914-47DA-95CA-C5AB0DC85B11';\n"))

    def test_alias_table_reconciles_with_core(self):
        # 扫描名表与 envresolve.go envAliases 秘密项对账，防漂移。
        import os
        import re
        from tools.check_source_credentials import (
            SECRET_ENV_NAMES)
        root = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        with open(os.path.join(root, "envresolve.go"),
                  encoding="utf-8") as fh:
            core = fh.read()
        block = re.search(r"var envAliases = map\[string\]"
                          r"\[\]string\{(.*?)\n\}", core, re.S)
        self.assertIsNotNone(block)
        secret_canonical = {"TUNNEL_SECRET", "ACCESS_TOKEN",
                            "API_PATH_SEED", "NOTIFY_TOKEN",
                            "UDP_MASK_KEY"}
        for canonical, aliases in re.findall(
                r'"([A-Z_]+)":\s*\{([^}]*)\}', block.group(1)):
            if canonical in secret_canonical:
                self.assertIn(canonical, SECRET_ENV_NAMES)
                for alias in re.findall(r'"([A-Z_]+)"', aliases):
                    self.assertIn(alias, SECRET_ENV_NAMES, alias)

    def test_symbol_and_short_passwords(self):
        for text in ("ADMIN_" + "PASSWORD: P@ssw0rd!2026xyz"
                     "ABCDE12345\n",
                     "ADMIN_" + "PASSWORD: Abcd1234efgh\n",
                     'ADMIN_' + 'PASSWORD: "P@ss' + 'w0rd!2026"\n',
                     "ACCESS_TOKEN: Ab3Ab3Ab3Ab3Ab3Ab3\n",
                     "HY2_PASSWORD: Ab3Ab3Ab3Ab3Ab3Ab3\n"):
            self.assertIn("secret-env-literal",
                          self.cats("README.md", text), text)
        self.assertIn("secret-env-literal", self.cats(
            "x.go", 'UDP_MASK_KEY = "0123456789abcdef"\n'))
        # 占位符不误伤。
        self.assertNotIn("secret-env-literal", self.cats(
            "README.md", "ADMIN_PASSWORD: your-password-here\n"))

    def test_bare_credential_packs(self):
        cases = [
            ("node-share-link",
             "vless://123e4567-e89b-42d3-a456-426614174001"
             "@host:443#x\n"),
            ("node-share-link",
             "hysteria2://somepassword123@host:443\n"),
            ("node-share-link", "vmess://" + "QUJD" * 10 + "\n"),
            ("doc-bare-uuid",
             "id 123e4567-e89b-42d3-a456-426614174001 end\n"),
            ("tg-bot-token",
             "https://api.telegram.org/bot123456789:"
             + "A" * 35 + "/sendMessage\n"),
            ("auth-header",
             "Authorization: Bearer " + "C3" * 21 + "\n"),
            ("auth-header",
             "Cookie: session=" + "D4" * 21 + "\n"),
            ("url-userinfo",
             "https://admin:realpassword99@host/\n"),
            ("url-token-query",
             "https://host/x?token=" + "E5" * 20 + "\n"),
        ]
        for cat, text in cases:
            self.assertIn(cat, self.cats("README.md", text), text)

    def test_carrier_forms_and_affixes(self):
        long_value = "F6" * 21
        for text in ("MY_EDGE_TOKEN=" + long_value + "\n",
                     "EDGE_TOKEN_2=" + long_value + "\n",
                     '$env:EDGE_' + 'TOKEN="' + long_value + '"\n',
                     "setx EDGE_TOKEN " + long_value + "\n",
                     "<EDGE_TOKEN>" + long_value
                     + "</EDGE_TOKEN>\n",
                     '{"EDGE\\u005fTOKEN": "' + long_value
                     + '"}\n'):
            self.assertIn("secret-env-literal",
                          self.cats("notes.txt", text), text)
