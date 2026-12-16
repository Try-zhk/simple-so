#!/usr/bin/env python3
"""console_plain 旁路补门（hunt8 第16队 P2-3，tools 侧）。

Go 侧 console_plain_test.go 扫渲染面 + log 语句文本，残留
同根旁路：间接变量/helper 返回禁词、字符串拼接拆词、
\\u 转义、语句提取被串内括号截断、consoleText 编码变量
换声明形式不登记、条件分支文案不在默认渲染面。

本门换口径：扫全部非测试 .go 的**字符串字面量值**（解码
转义、拼接相邻字面量），禁词表与 Go 侧同源
（check_thin_launcher COMMON + CONSOLE_ONLY）。字面量在
定义处即被抓，间接变量/helper/分支文案无处藏；注释不扫
（不渲染、不进二进制，存量技术义注释不误伤）。
consoleText( 全部出现点逐一登记对账：任何声明形式
（var 块/顶格 var/类型标注/函数内 :=）的变量名必须在
console_plain_test.go 的 registered 表里，未登记形态
（裸调用/嵌套）直接红。

Run: python3 tools/check_console_plain.py
自测: python3 -m unittest tools.test_check_console_plain
"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _banned():
    try:
        from tools.check_thin_launcher import (
            COMMON_SELF_REPORT, CONSOLE_ONLY_WORDS)
    except ImportError:
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        from check_thin_launcher import (
            COMMON_SELF_REPORT, CONSOLE_ONLY_WORDS)
    return COMMON_SELF_REPORT + CONSOLE_ONLY_WORDS


BANNED = _banned()


def _decode_go_string(body):
    """解码 Go 解释型字符串体（\\u/\\x/八进制/常见转义）。

    hunt9 第16队 P2-2：\\350\\234\\234\\347\\275\\220 是
    Go 合法八进制字节转义（=蜜罐），旧解码器漏一类标准
    转义整门绿。八进制按字节串 UTF-8 解码。"""
    body = re.sub(
        r"(?:\\[0-7]{3})+",
        lambda m: bytes(
            int(x, 8) for x in re.findall(r"\\([0-7]{3})",
                                          m.group(0))
        ).decode("utf-8", "replace"),
        body)
    def sub(match):
        esc = match.group(1)
        if esc.startswith("u"):
            return chr(int(esc[1:], 16))
        if esc.startswith("U"):
            return chr(int(esc[1:], 16))
        if esc.startswith("x"):
            return chr(int(esc[1:], 16))
        return {"n": "\n", "t": "\t", "r": "\r", "\\": "\\",
                '"': '"', "'": "'", "`": "`", "a": "\a",
                "b": "\b", "f": "\f", "v": "\v"}.get(esc, esc)
    return re.sub(r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}"
                  r"|x[0-9a-fA-F]{2}|.)", sub, body)


def go_string_literals(text):
    """[(解码值, 起始偏移)]：解释型/原始字符串与 rune 字面量。

    hunt9 第16队 P2-2：rune 字面量旧版主动跳过，
    string([]rune{'蜜','罐'}) 整门绿；rune 同入扫。
    注释跳过。"""
    return [(value, pos) for value, pos, _end
            in _literals_with_end(text)]


def _literals_with_end(text):
    literals = []
    i, n = 0, len(text)
    while i < n:
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end + 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        elif text[i] == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    break
                j += 1
            literals.append((_decode_go_string(text[i + 1:j]),
                             i, min(j + 1, n)))
            i = j + 1
        elif text[i] == "`":
            end = text.find("`", i + 1)
            if end < 0:
                break
            literals.append((text[i + 1:end], i, end + 1))
            i = end + 1
        elif text[i] == "'":
            j = i + 1
            while j < n and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            if j < n:
                literals.append(
                    (_decode_go_string(text[i + 1:j]), i, j + 1))
            i = j + 1
        else:
            i += 1
    return literals


def _contains_banned(value):
    low = value.lower()
    return [word for word in BANNED
            if word in value or word.lower() in low]


def scan_go_text(name, text):
    """一份 .go 源码的字面量禁词违规（拼接拆词同判）。

    hunt9 第16队 P2-2 残留：括号/raw 串拼接、[]rune/
    []byte 构造、Sprintf/Join 参数拆词、变量拆词
    （a:="蜜"; a+"罐"）旧版全绿。链判定容忍括号/raw/
    逗号分隔（数组与参数表），另做跨字面量首尾拼词
    检查兜变量拆词。"""
    fails = []
    literals = _literals_with_end(text)
    for value, _pos, _end in literals:
        for word in _contains_banned(value):
            fails.append("%s: 字符串字面量含禁词 %s" % (name, word))
    # 相邻字面量链：之间只有空白/+/逗号/括号/方括号花括号
    # 连接的拼起来再扫（"蜜"+"罐"、("蜜")+"罐"、raw 串、
    # []rune{'蜜','罐'}、Sprintf("%s%s","蜜","罐")）。
    chain = ""
    for idx, (value, pos, _end) in enumerate(literals):
        if idx == 0:
            chain = value
            continue
        between = text[literals[idx - 1][2]:pos]
        if re.fullmatch(r"[\s+,()\[\]{}]*", between) and \
                any(ch in between for ch in "+,"):
            chain += value
        else:
            for word in _contains_banned(chain):
                if not any(word in f for f in fails):
                    fails.append("%s: 拼接字面量含禁词 %s"
                                 % (name, word))
            chain = value
    for word in _contains_banned(chain):
        if not any(word in f for f in fails):
            fails.append("%s: 拼接字面量含禁词 %s" % (name, word))
    # []byte{0xe8,0x9c,...} / []rune{0x871c,...} 数值构造：
    # 解码字节/码点串再扫（无字面量可扫的形态）。
    for match in re.finditer(
            r"\[\](byte|rune)\{([0-9a-fA-Fx,\s]+)\}", text):
        nums = [int(tok, 0) for tok in
                re.findall(r"0[xX][0-9a-fA-F]+|\d+",
                           match.group(2))]
        try:
            if match.group(1) == "byte":
                decoded = bytes(nums).decode("utf-8", "replace")
            else:
                decoded = "".join(chr(n) for n in nums)
        except (ValueError, OverflowError):
            continue
        for word in _contains_banned(decoded):
            if not any(word in f for f in fails):
                fails.append("%s: 数值构造含禁词 %s" % (name, word))
    # 跨字面量拼词：禁词可由一字面量尾部 + 后一字面量
    # 头部拼成（变量拆词 a:="蜜"; a+"罐…"）。只认恰好
    # 拼满整词的非空真前后缀，降低误伤。
    values = [v for v, _p, _e in literals]
    for word in BANNED:
        if any(word in f for f in fails):
            continue
        for cut in range(1, len(word)):
            head, tail = word[:cut], word[cut:]
            # 一侧须是精确碎片字面量（a:="蜜"），另一侧是
            # 短字面量以余部开头/结尾；散文里「…隧道」+
            # 「隧道…」不误伤（reach.go 存量）。
            if (any(v == head for v in values) and any(
                    v.startswith(tail)
                    and len(v) <= len(word) + 6 for v in values)) \
                    or (any(v == tail for v in values) and any(
                        v.endswith(head)
                        and len(v) <= len(word) + 6
                        for v in values)):
                # 两半须来自不同字面量且各自不是整词本身。
                if not any(word in v for v in values):
                    fails.append("%s: 拆词字面量可拼禁词 %s"
                                 % (name, word))
                break
    return fails


ASSIGN_RE = re.compile(
    r"(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*"
    r"(?:[A-Za-z_][A-Za-z0-9_.]*\s*)?(?::=|=)\s*consoleText\s*\(")


def registration_violations(text, registered):
    """consoleText 出现点登记对账（任意声明形式）。

    hunt9 第16队 P2-2：别名 var ct = consoleText 后 ct(...)
    调用不可见；同名遮蔽 consoleTitle := consoleText(...)
    名字在表里即放行、渲染的是包级原变量。别名（非调用
    出现）、:= 声明、缩进 var 声明、同名重复赋值一律红；
    只许包级 var 块/顶格 var 的 plain = 赋值且名字登记。"""
    fails = []
    # 别名/传参/返回：consoleText 后不跟 ( 且非 func 定义。
    for match in re.finditer(r"\bconsoleText\b(?!\s*\()", text):
        before = text[max(0, match.start() - 40):match.start()]
        if re.search(r"func\s+$", before):
            continue
        fails.append("consoleText 别名/非调用出现禁止"
                     "（别名调用渲染面不可见）")
    assigned = {}
    counts = {}
    for match in ASSIGN_RE.finditer(text):
        assigned[match.end()] = match.group(1)
        counts[match.group(1)] = counts.get(match.group(1), 0) + 1
        # 声明形态：:= 是函数内新变量（遮蔽），缩进 var 是
        # 函数内声明；包级形态只有顶格 var 或 var 块内
        # plain =（缩进但无 var 关键字）。
        line_start = text.rfind("\n", 0, match.start()) + 1
        prefix = text[line_start:match.start()]
        decl = match.group(0)
        if ":=" in decl:
            fails.append("consoleText 变量 %s 用 := 声明禁止"
                         "（函数内遮蔽包级登记变量）"
                         % match.group(1))
        elif decl.startswith("var") and prefix:
            fails.append("consoleText 变量 %s 缩进 var 声明"
                         "禁止（函数内遮蔽）" % match.group(1))
    for name, count in counts.items():
        if count > 1:
            fails.append("consoleText 变量 %s 重复赋值 %d 次"
                         "禁止（遮蔽/顶替登记变量）" % (name, count))
    for match in re.finditer(r"consoleText\s*\(", text):
        before = text[max(0, match.start() - 40):match.start()]
        if re.search(r"func\s+$", before):
            continue  # 定义处
        name = assigned.get(match.end())
        if name is None:
            fails.append("consoleText( 未登记形态出现"
                         "（非赋值调用，渲染面不可见）")
        elif name not in registered:
            fails.append("consoleText 变量 %s 未在 "
                         "console_plain_test.go registered 登记"
                         % name)
    return fails


def registered_names(root=ROOT):
    path = os.path.join(root, "console_plain_test.go")
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return None
    match = re.search(r"registered\s*:=\s*map\[string\]bool\{(.*?)\}",
                      text, re.S)
    if not match:
        return None
    return set(re.findall(r'"([A-Za-z0-9_]+)"\s*:\s*true',
                          match.group(1)))


def check(root=ROOT):
    fails = []
    # 递归子目录（hunt9 第16队 P2-2）：旧版只 glob 根目录，
    # sub/sub.go 直写禁词整门绿，新包一加即漏。
    files = [f for f in sorted(glob.glob(
        os.path.join(root, "**", "*.go"), recursive=True))
        if not f.endswith("_test.go")
        and ".git" not in f.split(os.sep)]
    if not files:
        return ["无非测试 .go 文件，console_plain 补门盲"]
    for path in files:
        with open(path, encoding="utf-8") as fh:
            fails += scan_go_text(
                os.path.relpath(path, root), fh.read())
    registered = registered_names(root)
    if registered is None:
        fails.append("console_plain_test.go registered 表读不到")
    else:
        for path in files:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            if "consoleText" in text:
                fails += ["%s: %s" % (os.path.relpath(path, root), f)
                          for f in registration_violations(
                              text, registered)]
    return fails


def main():
    fails = check()
    for fail in fails:
        print("FAIL:", fail)
    if fails:
        return 1
    print("PASS: console 字面量面无禁词（间接/拼接/转义/分支"
          "同判），consoleText 登记齐全")
    return 0


if __name__ == "__main__":
    sys.exit(main())
