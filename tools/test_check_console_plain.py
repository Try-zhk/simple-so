"""check_console_plain 变异钉（hunt8 第16队 P2-3）。

Run: python3 -m unittest tools.test_check_console_plain
"""
import unittest

from tools.check_console_plain import (
    registration_violations, scan_go_text)

# 禁词拼接构造，测试文件本身不留字面量。
WORD = "蜜" + "罐"


class ConsolePlainTest(unittest.TestCase):
    def test_indirect_variable_and_helper(self):
        self.assertTrue(scan_go_text(
            "x.go", 'msg := "%s已关闭"\nconsoleLogPush(msg)\n' % WORD))
        self.assertTrue(scan_go_text(
            "x.go", 'func note() string { return "%s" }\n' % WORD))

    def test_concat_and_escape_and_paren(self):
        self.assertTrue(scan_go_text(
            "x.go", 'consoleLogPush("蜜" + "罐已关闭")\n'))
        self.assertTrue(scan_go_text(
            "x.go", 'consoleLogPush("\\u871c\\u7f50")\n'))
        self.assertTrue(scan_go_text(
            "x.go", 'consoleLogPush("ok) " + "%s")\n' % WORD))

    def test_branch_literal_and_case_variant(self):
        self.assertTrue(scan_go_text(
            "x.go", 'if warming { s = "%s" }\n' % WORD))
        self.assertTrue(scan_go_text(
            "x.go", 's := "Decoy"\n'))

    def test_comment_and_clean_literal_pass(self):
        self.assertEqual(scan_go_text(
            "x.go", '// %s\ns := "服务正常"\n' % WORD), [])

    def test_registration_forms(self):
        registered = {"known"}
        for text in ('var foo = consoleText("x")\n',
                     'foo string = consoleText("x")\n',
                     'func f() { foo := consoleText("x") }\n',
                     '\tfoo = consoleText("x")\n'):
            self.assertTrue(
                registration_violations(text, registered), text)
        self.assertEqual(registration_violations(
            'var known = consoleText("x")\n', registered), [])
        self.assertTrue(registration_violations(
            'consoleLogPush(consoleText("x"))\n', registered))


if __name__ == "__main__":
    unittest.main()


class Hunt9ConsolePlainTest(unittest.TestCase):
    """hunt9 第16队 P2-2：别名/遮蔽/八进制/rune/括号/raw。"""

    def test_escape_and_construction_forms(self):
        for text in ('s := "\\350\\234\\234\\347\\275\\220"\n',
                     "s := string([]rune{'蜜','罐'})\n",
                     's := string([]byte{0xe8,0x9c,0x9c,'
                     '0xe7,0xbd,0x90})\n',
                     's := ("蜜") + "罐"\n',
                     's := `蜜` + "罐"\n',
                     's := fmt.Sprintf("%s%s", "蜜", "罐")\n',
                     'a := "蜜"\ns := a + "罐已关闭"\n'):
            self.assertTrue(scan_go_text("x.go", text), text)

    def test_alias_and_shadow_rejected(self):
        registered = {"consoleTitle"}
        for text in ('var ct = consoleText\n'
                     'var x = ct("y")\n',
                     'func f() {\n'
                     '\tconsoleTitle := consoleText("y")\n'
                     '\t_ = consoleTitle\n}\n',
                     'func f() {\n'
                     '\tvar consoleTitle = consoleText("y")\n'
                     '\t_ = consoleTitle\n}\n',
                     'var consoleTitle = consoleText("a")\n'
                     'var consoleTitle2 = consoleText("b")\n'
                     '\tconsoleTitle = consoleText("c")\n'):
            self.assertTrue(
                registration_violations(text, registered), text)
        self.assertEqual(registration_violations(
            'var (\n\tconsoleTitle = consoleText("x")\n)\n',
            registered), [])

    def test_subdir_scanned(self):
        import os
        import tempfile
        from tools.check_console_plain import check
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "console_plain_test.go"),
                      "w") as fh:
                fh.write('registered := map[string]bool{}\n')
            with open(os.path.join(tmp, "ok.go"), "w") as fh:
                fh.write('package x\nvar s = "正常"\n')
            os.makedirs(os.path.join(tmp, "sub"))
            with open(os.path.join(tmp, "sub", "sub.go"), "w") as fh:
                fh.write('package sub\nvar s = "%s"\n' % WORD)
            self.assertTrue(check(tmp))
