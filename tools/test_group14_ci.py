"""Group14 CI tools: gate tiers, release receipt, variant parity."""
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_gate_tiers as tiers  # noqa: E402
import check_variant_parity as parity  # noqa: E402
import release_receipt as receipt  # noqa: E402


class ReceiptTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        for name in receipt.MAIN + ("engine-x86.so",):
            with open(os.path.join(self.dir, name), "wb") as fh:
                fh.write(name.encode())

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_build_verify_roundtrip_and_pack_hang_visible(self):
        r = receipt.build(self.dir, "abc", "42", "false")
        self.assertIs(r["pack_synced"], False)
        self.assertEqual(r["missing_main"], [])
        errors, warnings = receipt.verify(r, self.dir)
        self.assertEqual(errors, [])
        self.assertTrue(any("pack NOT synced" in w for w in warnings))

    def test_tamper_and_missing_main_fail_form_only_warns(self):
        r = receipt.build(self.dir, "abc", "42", "true")
        with open(os.path.join(self.dir, "cache-x86.bin"), "wb") as fh:
            fh.write(b"tampered")
        os.remove(os.path.join(self.dir, "engine-x86.so"))
        errors, warnings = receipt.verify(r, self.dir)
        self.assertTrue(any("sha256 mismatch" in e for e in errors))
        self.assertTrue(any("engine-x86.so" in w for w in warnings))
        errors_strict, _ = receipt.verify(r, self.dir, strict=True)
        self.assertTrue(any("engine-x86.so" in e
                            for e in errors_strict))


class ParityTest(unittest.TestCase):
    def _tree(self, files):
        root = tempfile.mkdtemp()
        for rel, body in files.items():
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(body)
        self.addCleanup(shutil.rmtree, root)
        return root

    def test_non_variant_drift_fails_allowed_diff_passes(self):
        allow = [{"pattern": "profile*.go", "reason": "calibration"}]
        a = self._tree({"main.go": b"x", "profile.go": b"128"})
        b = self._tree({"main.go": b"y", "profile.go": b"512"})
        errors, diffs = parity.compare([a, b], allow)
        self.assertEqual(diffs, ["profile.go"])
        self.assertTrue(any("main.go" in e for e in errors))
        c = self._tree({"main.go": b"x", "profile.go": b"512"})
        errors, _ = parity.compare([a, c], allow)
        self.assertEqual(errors, [])

    def test_blanket_allowlist_rejected(self):
        self.assertTrue(parity.allowlist_errors(
            [{"pattern": "*.go", "reason": "all"}]))
        self.assertTrue(parity.allowlist_errors(
            [{"pattern": "profile*.go", "reason": ""}]))


class TiersTest(unittest.TestCase):
    def test_unclassified_check_fails(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        os.makedirs(os.path.join(root, "tools"))
        with open(os.path.join(root, "tools", "gate_tiers.json"),
                  "w") as fh:
            json.dump({"P0": [], "P1": [], "P2": [], "exempt": {}}, fh)
        open(os.path.join(root, "tools", "check_new.py"), "w").close()
        errors = tiers.check(root)
        self.assertTrue(any("check_new.py" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
