"""Find comment lines that are still in English.

The launchers were written with English comments and a Chinese-speaking operator
reads them. This lists every comment or docstring line that has words but no CJK
characters, so what is left can be translated rather than guessed at.

Python files are read with tokenize + ast, not line shapes: only COMMENT
tokens and real docstrings (the first string statement of a module, class or
function) count. A triple-quoted string assigned to a variable -- the embedded
Driftline HTML page, a probe script's source -- is data the program serves or
runs, not prose for the operator, and translating it would change behaviour.

Run: python3 tools/check_comments_zh.py
"""
import ast
import io
import os
import re
import sys
import tokenize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 工具指令不算注释：它们必须保持原样，改了就不生效。
SKIP = re.compile(
    r'^\s*(#!|# -\*-|//\s*eslint-|//\s*istanbul|//\s*@ts-|'
    r'//\s*nolint|//\s*noqa)')
CJK = re.compile(r'[\u4e00-\u9fff]')
WORD = re.compile(r'[A-Za-z]{3,}')


def has_cjk(text):
    return bool(CJK.search(text))


def scan_python(path):
    out = []
    with io.open(path, encoding='utf-8') as handle:
        source = handle.read()
    lines = source.splitlines()
    # 注释只认 tokenize 认定的 COMMENT（含行尾注释）：字符串里出现的
    # # 或英文文案是数据，不是注释。
    for tok in tokenize.generate_tokens(io.StringIO(source).readline):
        if tok.type != tokenize.COMMENT or SKIP.match(tok.string):
            continue
        body = tok.string.lstrip('#').strip()
        if WORD.search(body) and not has_cjk(body):
            out.append((tok.start[0], lines[tok.start[0] - 1].strip()))
    # docstring 只认 ast 认定的模块/类/函数首字符串；赋值给变量的
    # 三引号字符串（如 PAGE = """<!doctype ...）是页面数据，不是文档。
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, (ast.Module, ast.FunctionDef,
                                 ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if not node.body or not isinstance(node.body[0], ast.Expr):
            continue
        value = node.body[0].value
        if not (isinstance(value, ast.Constant)
                and isinstance(value.value, str)):
            continue
        for offset, text in enumerate(value.value.splitlines()):
            stripped = text.strip()
            if WORD.search(stripped) and not has_cjk(stripped):
                out.append((value.lineno + offset, stripped))
    out.sort()
    return out


def scan_js(path):
    out = []
    in_block = False
    for n, line in enumerate(io.open(path, encoding='utf-8'), 1):
        stripped = line.strip()
        # 工具指令必须原样保留，不算注释。
        if SKIP.match(line):
            continue
        if in_block:
            if '*/' in stripped:
                in_block = False
                continue
            body = stripped.lstrip('*').strip()
            if WORD.search(body) and not has_cjk(body):
                out.append((n, stripped))
            continue
        if stripped.startswith('/*'):
            if '*/' in stripped[2:]:
                body = stripped[2:stripped.index('*/')]
                if WORD.search(body) and not has_cjk(body):
                    out.append((n, stripped))
                continue
            in_block = True
            body = stripped[2:].strip()
            if WORD.search(body) and not has_cjk(body):
                out.append((n, stripped))
            continue
        if stripped.startswith('//'):
            body = stripped.lstrip('/').strip()
            if WORD.search(body) and not has_cjk(body):
                out.append((n, stripped))
    return out


def main():
    total = 0
    for name, fn in (('launcher/python/classic/app.py', scan_python), ('launcher/python/thin/app.py', scan_python),
                     ('launcher/python/offline/app.py', scan_python),
                     ('launcher/node/classic/index.js', scan_js), ('launcher/node/thin/index.js', scan_js),
                     ('launcher/node/offline/index.js', scan_js)):
        path = os.path.join(ROOT, name)
        found = fn(path)
        total += len(found)
        print('%s: %d English comment line(s)' % (name, len(found)))
        for n, line in found:
            print('  %4d  %s' % (n, line[:96]))
    print('\n%d total' % total)
    return 0 if total == 0 else 1


sys.exit(main())
