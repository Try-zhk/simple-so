"""check_tracked_files 变异钉：未跟踪/引用未入仓即红
（bug-hunt7 第16队 P2-4）。

Run: python3 -m unittest tools.test_check_tracked_files
"""
import os
import tempfile
import unittest

from tools.check_tracked_files import check, referenced_paths


class TrackedFilesTest(unittest.TestCase):
    def test_clean_tree_passes(self):
        self.assertEqual(check(tracked=["tools/check_x.py"],
                               untracked=[],
                               refs={"tools/check_x.py"},
                               manifest=["tools/check_x.py"],
                               on_disk={"tools/check_x.py"},
                               ignored=[]), [])

    def test_untracked_fails(self):
        fails = check(tracked=[], untracked=["new_tool.py"],
                      refs=set(), manifest=[], on_disk=set(),
                      ignored=[])
        self.assertTrue(any("未入清单" in f for f in fails), fails)

    def test_referenced_but_untracked_fails(self):
        fails = check(tracked=["tools/check_x.py"], untracked=[],
                      refs={"tools/check_x.py",
                            "tools/check_y.py"},
                      manifest=["tools/check_x.py"],
                      on_disk={"tools/check_x.py"}, ignored=[])
        self.assertTrue(any("check_y" in f for f in fails), fails)

    def test_referenced_paths_from_workflows(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.path.join(tmp, ".github", "workflows")
            os.makedirs(directory)
            with open(os.path.join(directory, "main.yml"),
                      "w") as fh:
                fh.write("jobs:\n  gate:\n    steps:\n"
                         "      - run: python3 "
                         "tools/check_x.py\n"
                         "      - run: node "
                         "launcher/node/thin/index.js\n"
                         "      - paths: ['tools/check_*.py']\n")
            self.assertEqual(
                referenced_paths(tmp),
                {"tools/check_x.py",
                 "launcher/node/thin/index.js"})


if __name__ == "__main__":
    unittest.main()


class Hunt8ManifestTest(unittest.TestCase):
    def test_manifest_missing_disk_fails(self):
        # 快照漏带测试钉：CI 未跟踪恒空，清单项磁盘缺失即红。
        fails = check(tracked=["tools/check_x.py"], untracked=[],
                      refs=set(),
                      manifest=["tools/check_x.py",
                                "tools/test_pin.py"],
                      on_disk={"tools/check_x.py"}, ignored=[])
        self.assertTrue(any("磁盘缺失" in f for f in fails), fails)

    def test_unlisted_visible_fails_and_untracked_listed_passes(self):
        self.assertTrue(check(
            tracked=[], untracked=["new.py"], refs=set(),
            manifest=[], on_disk=set(), ignored=[]))
        self.assertEqual(check(
            tracked=[], untracked=["new.py"], refs=set(),
            manifest=["new.py"], on_disk={"new.py"},
            ignored=[]), [])

    def test_ref_forms(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.path.join(tmp, ".github", "workflows")
            os.makedirs(directory)
            with open(os.path.join(directory, "main.yml"),
                      "w") as fh:
                fh.write(
                    "jobs:\n  gate:\n    steps:\n"
                    "      - run: python3 ./tools/check_x.py\n"
                    "      - run: python3 -m unittest "
                    "tools.test_check_x\n"
                    "      - uses: ./.github/workflows/reuse.yml\n"
                    "      - run: cat docs/abi-v1.md\n"
                    "      - run: python3 "
                    "${{ github.workspace }}/tools/check_y.py\n")
            self.assertEqual(
                referenced_paths(tmp),
                {"tools/check_x.py", "tools/test_check_x.py",
                 ".github/workflows/reuse.yml", "docs/abi-v1.md",
                 "tools/check_y.py"})

    def test_ignored_product_file_fails(self):
        fails = check(tracked=[], untracked=[], refs=set(),
                      manifest=[], on_disk=set(),
                      ignored=["tools/assets.json",
                               "tools/__pycache__/x.pyc"])
        self.assertTrue(any("gitignore" in f for f in fails), fails)


class Hunt9TrackedTest(unittest.TestCase):
    """hunt9 第16队 P2-3：共删/ignored 根目录/白名单子串/REF。"""

    def test_ignored_root_and_substring_whitelist(self):
        from tools.check_tracked_files import ignored_product_files
        bad = ignored_product_files([
            "new_product.go", "go.mod", "evil.sh",
            "tools/node_modules/evil.py",
            "tools/x.local/evil.py",
            "tools/__pycache__evil.py",
            "tools/assets/gallery_evil.py",
            "tools/evil.png", "tools/evil.bin",
            "work/x.go"])
        self.assertEqual(len(bad), 10, bad)
        self.assertEqual(ignored_product_files([
            "tools/__pycache__/x.cpython-312.pyc",
            "launcher/python/thin/assets/gallery/a.png",
            "launcher/python/thin/.local/state/driftline.json",
            "driftline-settings.dat"]), [])

    def test_ref_forms_expanded(self):
        import os
        import tempfile
        from tools.check_tracked_files import referenced_paths
        with tempfile.TemporaryDirectory() as tmp:
            wf = os.path.join(tmp, ".github", "workflows")
            os.makedirs(wf)
            with open(os.path.join(wf, "main.yml"), "w") as fh:
                fh.write(
                    "jobs:\n  a:\n    steps:\n"
                    "      - run: python3 -m tools.publish_pack\n"
                    "      - uses: ./.github/actions/setup\n"
                    "      - run: cat tools/config.toml\n")
            refs = referenced_paths(tmp)
        self.assertIn("tools/publish_pack.py", refs)
        self.assertIn(".github/actions/setup/action.yml", refs)
        self.assertIn("tools/config.toml", refs)

    def test_manifest_count_anchor_and_shrink_refusal(self):
        import os
        import tempfile
        from tools.check_tracked_files import (
            check, update_manifest)
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "tools"))
            for name in ("a.txt", "b.txt"):
                with open(os.path.join(tmp, name), "w") as fh:
                    fh.write("x")
            with open(os.path.join(
                    tmp, "tools", "tracked_manifest.txt"),
                    "w") as fh:
                fh.write("# count: 3\n"
                         "a.txt\nb.txt\n"
                         "tools/tracked_manifest.txt\n")
            # 共删 b.txt + 清单行，count 未改即红。
            with open(os.path.join(
                    tmp, "tools", "tracked_manifest.txt"),
                    "w") as fh:
                fh.write("# count: 3\n"
                         "a.txt\ntools/tracked_manifest.txt\n")
            fails = check(root=tmp, tracked=["a.txt"],
                          untracked=[], refs=set(),
                          on_disk={"a.txt",
                                   "tools/tracked_manifest.txt"},
                          ignored=[])
            self.assertTrue(any("count" in f for f in fails),
                            fails)
