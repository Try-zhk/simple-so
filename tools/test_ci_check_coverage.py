"""ci_check_coverage 变异钉：注释/echo/heredoc 冒充调用不算数
（bug-hunt6 第16队）。

Run: python3 -m unittest tools.test_ci_check_coverage
"""
import unittest

from tools.ci_check_coverage import called_in_run


class CalledInRunTest(unittest.TestCase):
    def test_real_call_counts(self):
        self.assertEqual(
            called_in_run("python3 tools/check_assets.py\n"),
            {"check_assets.py"})
        self.assertEqual(
            called_in_run("node tools/check_node_probe.js && true"),
            {"check_node_probe.js"})
        self.assertEqual(
            called_in_run("python3 tools/check_assets.py # note"),
            {"check_assets.py"})

    def test_comment_echo_heredoc_do_not_count(self):
        for run in ("# python3 tools/check_assets.py\n",
                    "echo 'python3 tools/check_assets.py'\n",
                    'echo "python3 tools/check_assets.py"\n',
                    "python3 - <<'PY'\n"
                    "print('python3 tools/check_assets.py')\nPY\n",
                    "grep -q check_assets.py tools/x.py\n"):
            self.assertEqual(called_in_run(run), set(), run)


if __name__ == "__main__":
    unittest.main()


class Hunt7ExecutionSemanticsTest(unittest.TestCase):
    def test_non_blocking_forms_do_not_count(self):
        for run in ("python3 tools/check_assets.py || true\n",
                    "python3 tools/check_assets.py || echo skip\n",
                    "! python3 tools/check_assets.py\n",
                    "python3 tools/check_assets.py &\n",
                    "python3 tools/check_assets.py | tee log\n",
                    "if python3 tools/check_assets.py; then "
                    "echo ok; fi\n",
                    "echo python3 tools/check_assets.py\n",
                    "exit 0\npython3 tools/check_assets.py\n",
                    "exit 0; python3 tools/check_assets.py\n",
                    "if false; then\n"
                    "python3 tools/check_assets.py\nfi\n",
                    "if false; then python3 "
                    "tools/check_assets.py; fi\n",
                    "set +e\npython3 tools/check_assets.py\n",
                    "false || python3 tools/check_assets.py\n"):
            self.assertEqual(called_in_run(run), set(), run)

    def test_real_variant_forms_count(self):
        for run in ("python3 ./tools/check_assets.py\n",
                    "python3 -u tools/check_assets.py\n",
                    "cd tools && python3 check_assets.py\n",
                    "python3 tools/check_assets.py && true\n",
                    "for f in a b; do\n"
                    "python3 tools/check_assets.py \"$f\"\ndone\n"):
            self.assertEqual(called_in_run(run),
                             {"check_assets.py"}, run)

    def test_orphan_and_disabled_jobs_do_not_count(self):
        import os
        import tempfile
        from tools.ci_check_coverage import called_scripts
        body = """name: x
on: [push]
jobs:
  gate:
    runs-on: ubuntu-24.04
    steps:
      - run: python3 tools/check_assets.py
  orphan:
    runs-on: ubuntu-24.04
    steps:
      - run: python3 tools/check_orphan.py
  disabled:
    if: false
    runs-on: ubuntu-24.04
    steps:
      - run: python3 tools/check_disabled.py
  release:
    needs: [gate, disabled]
    runs-on: ubuntu-24.04
    steps:
      - if: false
        run: python3 tools/check_stepoff.py
      - continue-on-error: true
        run: python3 tools/check_coe.py
"""
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.path.join(tmp, ".github", "workflows")
            os.makedirs(directory)
            with open(os.path.join(directory, "main.yml"), "w") as fh:
                fh.write(body)
            self.assertEqual(called_scripts(tmp),
                             {"check_assets.py"})


class Hunt8ExecutionSemanticsTest(unittest.TestCase):
    def test_chained_and_continuation_swallow(self):
        for run in ("python3 tools/check_x.py && true || true\n",
                    "python3 tools/check_x.py && echo ok || echo f\n",
                    "python3 tools/check_x.py \\\n  || true\n",
                    "python3 tools/check_x.py && true\necho after\n",
                    "exec true\npython3 tools/check_x.py\n",
                    "eval 'set +e'\npython3 tools/check_x.py\n",
                    "set +o errexit\npython3 tools/check_x.py\n",
                    "python3() { return 0; }\n"
                    "python3 tools/check_x.py\n",
                    "trap 'exit 0' ERR\npython3 tools/check_x.py\n",
                    "f() { python3 tools/check_x.py; }\n",
                    "f() {\npython3 tools/check_x.py\n}\n",
                    "while false; do\npython3 tools/check_x.py\ndone\n",
                    "if ! true; then\npython3 tools/check_x.py\nfi\n",
                    "if true; then exit 0; fi\n"
                    "python3 tools/check_x.py\n",
                    "python3 tools/shadow_ledger.py || true\n"):
            self.assertEqual(called_in_run(run), set(), run)

    def test_gating_and_disabled_variants(self):
        from tools.ci_check_coverage import _step_disabled, _step_gating
        for cond in ("${{  false  }}", "False", "0", "${{ !true }}"):
            self.assertTrue(_step_disabled({"if": cond}), cond)
        self.assertTrue(_step_disabled(
            {"continue-on-error": "${{ true }}"}))
        # 条件 if 步不计数（push 路径可能跳过）。
        self.assertFalse(_step_gating(
            {"if": "github.event_name == 'pull_request'"}))
        self.assertFalse(_step_gating({"if": "vars.RUN_GATES == 'true'"}))
        self.assertTrue(_step_gating({}))
        self.assertTrue(_step_gating({"if": "true"}))

    def test_publish_always_closure_not_counted(self):
        import os
        import tempfile
        from tools.ci_check_coverage import called_scripts
        body = ("name: x\non: [push]\njobs:\n  gate:\n"
                "    runs-on: ubuntu-24.04\n    steps:\n"
                "      - run: python3 tools/check_assets.py\n"
                "  release:\n    needs: [gate]\n"
                "    if: always()\n    runs-on: ubuntu-24.04\n"
                "    steps:\n      - run: echo publish\n")
        with tempfile.TemporaryDirectory() as tmp:
            directory = os.path.join(tmp, ".github", "workflows")
            os.makedirs(directory)
            with open(os.path.join(directory, "main.yml"), "w") as fh:
                fh.write(body)
            self.assertEqual(called_scripts(tmp), set())


class Hunt9ExecutionSemanticsTest(unittest.TestCase):
    """hunt9 第14队 P2-3/P2-4：条件体计数与 shell 状态残留。"""

    def test_conditional_bodies_do_not_count(self):
        for run in (
                "if [ \"$GITHUB_EVENT_NAME\" = pull_request ]; then\n"
                "python3 tools/check_x.py\nfi\n",
                "if [ -f x ]; then python3 tools/check_x.py; fi\n",
                "for i in; do\npython3 tools/check_x.py\ndone\n",
                "for f in $files; do\npython3 tools/check_x.py\ndone\n",
                "while read x; do\npython3 tools/check_x.py\n"
                "done < /dev/null\n",
                "case $x in\na) python3 tools/check_x.py ;;\nesac\n",
                "false && python3 tools/check_x.py; echo ok\n",
                "test -f /nonexistent && python3 tools/check_x.py\n"
                "echo ok\n",
                "if [ -f x ]; then\n  exit 0\nfi\n"
                "python3 tools/check_x.py\n"):
            self.assertEqual(called_in_run(run), set(), run)
        # 恒真体/字面非空 for 列表/链式真调用仍计数。
        for run in ("if true; then\npython3 tools/check_x.py\nfi\n",
                    "for f in a b; do\npython3 tools/check_x.py\n"
                    "done\n",
                    "cd tools && python3 check_x.py\n",
                    "python3 tools/check_a.py && "
                    "python3 tools/check_x.py\n"):
            self.assertIn("check_x.py", called_in_run(run), run)

    def test_shell_state_mutations_poison(self):
        for prefix in ("set +ex", "set +euo pipefail",
                       "builtin set +e", ". tools/evil.sh",
                       "source tools/evil.sh",
                       "export PATH=\"$PWD/stubbin:$PATH\"",
                       "export PYTHONPATH=$PWD/stub",
                       "cd stubdir", "pushd stubdir",
                       "hash -p /bin/true python3",
                       "python3() ( return 0 )",
                       "trap 'exit 0' 0", "trap 'exit 0' err",
                       "trap 'exit 0' exit"):
            run = prefix + "\npython3 tools/check_x.py\n"
            self.assertEqual(called_in_run(run), set(), run)
        # set -euo pipefail 是开 errexit，不毒化。
        self.assertIn("check_x.py", called_in_run(
            "set -euo pipefail\npython3 tools/check_x.py\n"))

    def test_matrix_exclude_removes_leg(self):
        from tools.ci_check_coverage import _step_gating
        job = {"strategy": {"matrix": {
            "variant": ["full", "lite"],
            "exclude": [{"variant": "full"}]}}}
        self.assertFalse(_step_gating(
            {"if": "matrix.variant == 'full'"}, job))
        self.assertTrue(_step_gating(
            {"if": "matrix.variant == 'lite'"}, job))
