"""check_dependency_pins 变异钉：thin/offline 钉版、devDeps、
install 脚本、重复钉版（bug-hunt6 第14队）。

Run: python3 -m unittest tools.test_check_dependency_pins
"""
import unittest

from tools.check_dependency_pins import parse_requirements


class ParseRequirementsTest(unittest.TestCase):
    def test_exact_pin_and_comment_only(self):
        pins, bad = parse_requirements("# stdlib only\n")
        self.assertEqual((pins, bad), ({}, []))
        pins, bad = parse_requirements("zstandard==0.23.0\n")
        self.assertEqual(pins, {"zstandard": "0.23.0"})
        self.assertEqual(bad, [])

    def test_range_url_and_include_rejected(self):
        for text in ("zstandard>=0.23\n", "zstandard~=0.23.0\n",
                     "-r other.txt\n", "-e git+https://x/y\n",
                     "pkg @ https://example.invalid/pkg.whl\n"):
            _pins, bad = parse_requirements(text)
            self.assertTrue(bad, text)

    def test_duplicate_pin_rejected(self):
        _pins, bad = parse_requirements(
            "zstandard==0.23.0\nzstandard==0.24.0\n")
        self.assertTrue(bad)


if __name__ == "__main__":
    unittest.main()
