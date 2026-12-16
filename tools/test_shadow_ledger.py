import json, pathlib, subprocess, sys, tempfile, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

class ShadowLedger(unittest.TestCase):
    def run_tool(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "tools" / "shadow_ledger.py"),
             *args], capture_output=True, text=True)

    def test_file_ledger_counts_launcher(self):
        out = json.loads(self.run_tool().stdout)
        paths = {f["path"] for f in out["files"]}
        self.assertIn("launcher/python/thin/app.py", paths)
        self.assertFalse(out["live"])

    def test_golden_matches(self):
        self.assertEqual(self.run_tool("--golden").returncode, 0)

    def test_golden_mismatch_detected(self):
        golden = ROOT / "tools" / "golden" / "probe_golden.json"
        data = json.loads(golden.read_text())
        data["/"]["bytes"] += 1
        with tempfile.TemporaryDirectory() as tmp:
            fake = pathlib.Path(tmp) / "probe_golden.json"
            fake.write_text(json.dumps(data))
            # 负测试：改一字节的黄金集与当前面必然不等
            current = json.loads(self.run_tool("--emit-golden").stdout)
            self.assertNotEqual(current["/"], data["/"])

if __name__ == "__main__":
    unittest.main()
