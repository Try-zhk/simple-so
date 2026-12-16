"""validate_dispatch_inputs 自测：自由文本塞凭据必须拒且不回显。

Run: python3 -m unittest tools.test_validate_dispatch_inputs
"""
import unittest

from tools.validate_dispatch_inputs import validate


class ValidateDispatchInputsTest(unittest.TestCase):
    def test_legit_values(self):
        self.assertEqual(validate("", ""), [])
        self.assertEqual(validate("relay.example.com", "/sub/path-1"), [])
        self.assertEqual(validate("a-b.cdn.example.org", "feed"), [])

    def test_credential_in_domain(self):
        for value in ("ghp_" + "A" * 36,
                      "123456789:" + "A" * 35,
                      "https://user:pass@example.com",
                      "-----BEGIN PRIVATE KEY-----"):
            self.assertEqual(validate(value, ""), ["argo_domain"], value)

    def test_credential_in_path(self):
        for value in ("/" + "a" * 64, "x?token=1", "../etc", "/a//b",
                      "AKIA" + "1" * 16):
            self.assertEqual(validate("", value), ["sub_path"], value)

    def test_no_value_echo(self):
        secret = "ghp_" + "B" * 36
        self.assertNotIn(secret, repr(validate(secret, secret)))


if __name__ == "__main__":
    unittest.main()
