#!/usr/bin/env python3
"""Downgrade-guard truth table, exercised against the real
functions extracted from app.py (importing app.py would start
the service, so the pure helpers are lifted out by AST)."""
import ast
import os
import sys

SRC = os.path.join(os.path.dirname(__file__), "..", "app.py")
WANT = {"_parse_version", "_should_replace"}


def load():
    tree = ast.parse(open(SRC).read())
    keep, version = [], None
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in WANT:
            keep.append(node)
        if isinstance(node, ast.Assign) and getattr(
                node.targets[0], "id", "") == "_BUILD_VERSION":
            version = ast.literal_eval(node.value)
    assert version and len(keep) == len(WANT), "guard helpers not found"
    ns = {"_BUILD_VERSION": version}
    exec(compile(ast.Module(body=keep, type_ignores=[]), SRC, "exec"), ns)
    return version, ns["_parse_version"], ns["_should_replace"]


def main():
    local, parse, should = load()
    cases = [
        # (manifest_version, have_usable_local, expected)
        (local + 1, True, True),          # strictly newer replaces
        (str(local + 1), True, True),     # digit string form
        (local, True, False),             # equal never replaces
        (local - 1, True, False),         # older never downgrades
        ("20261218-cat-round1", True, False),  # legacy format: no
        (None, True, False),              # missing: no
        ("", True, False),
        (True, True, False),              # bool is not a version
        (-5, True, False),
        (local - 1, False, True),         # no usable local: fetch
        (None, False, True),              # bootstrap always fetches
        (local + 1, False, True),
    ]
    for mv, usable, want in cases:
        got = should(mv, usable)
        assert got is want, (mv, usable, got, want)
    assert parse(local) == local and parse(str(local)) == local
    assert parse("  %d " % local) == local
    assert parse("20261218x") is None and parse(1.5) is None
    print("update guard ok (local build %d, %d cases)" % (local, len(cases)))


if __name__ == "__main__":
    sys.exit(main())
