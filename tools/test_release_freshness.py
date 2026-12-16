"""release_freshness 判定钉：旧 run 不降级、文档提交不误杀。

Run: python3 -m unittest tools.test_release_freshness
"""
import unittest

from tools.release_freshness import decide

PATTERNS = ["**.go", "tools/publish_pack.py", "!tools/check_x.py",
            "tools/check_*.py"]


class DecideTest(unittest.TestCase):
    def test_head_is_fresh(self):
        self.assertTrue(decide("abc", "abc", "identical", [],
                               PATTERNS)[0])

    def test_superseded_by_code_change(self):
        fresh, _ = decide("abc", "def", "ahead", ["core.go"],
                          PATTERNS)
        self.assertFalse(fresh)

    def test_docs_only_head_move_still_fresh(self):
        fresh, _ = decide("abc", "def", "ahead", ["README.md"],
                          PATTERNS)
        self.assertTrue(fresh)

    def test_diverged_and_truncated_fail_closed(self):
        self.assertFalse(decide("abc", "def", "diverged", [],
                                PATTERNS)[0])
        self.assertFalse(decide("abc", "def", "behind", [],
                                PATTERNS)[0])
        self.assertFalse(decide("abc", "def", "ahead",
                                ["f%d.md" % i for i in range(300)],
                                PATTERNS)[0])
        self.assertFalse(decide("", "def", "ahead", [],
                                PATTERNS)[0])


if __name__ == "__main__":
    unittest.main()


class Hunt7FreshnessTest(unittest.TestCase):
    def test_rename_previous_filename_blocks(self):
        from tools.release_freshness import changed_files
        compare = {"files": [{"filename": "core.txt",
                              "previous_filename": "core.go",
                              "status": "renamed"}]}
        files = changed_files(compare)
        self.assertIn("core.go", files)
        self.assertFalse(decide("a", "b", "ahead", files,
                                PATTERNS)[0])

    def test_empty_filename_fail_closed(self):
        self.assertFalse(decide("a", "b", "ahead", [""],
                                PATTERNS)[0])
        self.assertFalse(decide("a", "b", "ahead",
                                ["README.md", ""], PATTERNS)[0])

    def test_load_patterns_variants(self):
        import os
        import tempfile
        from tools.release_freshness import load_patterns
        body = """name: x
on:
  push:
    branches: [main]
    paths:
      - '**.go'
      - "tools/publish_pack.py"  # tail comment
      - go.mod
        # comment line
      - '!tools/check_x.py'
  workflow_dispatch:
jobs: {}
"""
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.path.join(tmp, ".github", "workflows")
            os.makedirs(directory)
            with open(os.path.join(directory, "main.yml"), "w") as fh:
                fh.write(body)
            self.assertEqual(
                load_patterns("main.yml", root=tmp),
                ["**.go", "tools/publish_pack.py", "go.mod",
                 "!tools/check_x.py"])
            with open(os.path.join(directory, "main.yml"), "w") as fh:
                fh.write("on:\n  push:\n    paths: ['**.go', "
                         '"go.mod"]\njobs: {}\n')
            self.assertEqual(load_patterns("main.yml", root=tmp),
                             ["**.go", "go.mod"])


class Hunt8FreshnessTest(unittest.TestCase):
    def test_empty_patterns_fail_closed(self):
        self.assertFalse(decide("a", "b", "ahead",
                                ["README.md"], [])[0])

    def test_glob_semantics(self):
        from tools.release_freshness import _matches
        self.assertTrue(_matches(["config+.json"], "configg.json"))
        self.assertFalse(_matches(["tools/*.py"], "tools/sub/x.py"))
        self.assertTrue(_matches(["tools/*.py"], "tools/x.py"))
        self.assertTrue(_matches(["**.go"], "a/b.go"))
        self.assertTrue(_matches(["**.go"], "b.go"))


class Hunt9FreshnessTest(unittest.TestCase):
    def test_character_class_and_braces_match(self):
        # hunt9 第14队 P2-8：字符类在 GitHub 真触发，新鲜度
        # 旧版转义成字面判不触发，旧 run 降级发布。
        from tools.release_freshness import _matches
        self.assertTrue(_matches(["config[0-9].json"],
                                 "config1.json"))
        self.assertFalse(_matches(["config[0-9].json"],
                                  "configx.json"))
        self.assertTrue(_matches(["config[!0-9].json"],
                                 "configx.json"))
        self.assertTrue(_matches(["*.{go,mod}"], "go.mod"))
        self.assertFalse(decide(
            "a", "b", "ahead", ["config1.json"],
            ["config[0-9].json"])[0])

    def test_rename_double_names_not_truncation(self):
        files = []
        for i in range(150):
            files += ["new%d.md" % i, "old%d.md" % i]
        self.assertTrue(decide("a", "b", "ahead", files,
                               ["**.go"], raw_count=150)[0])
        self.assertFalse(decide("a", "b", "ahead", files,
                                ["**.go"], raw_count=300)[0])
