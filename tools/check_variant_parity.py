#!/usr/bin/env python3
"""Non-variant files must be byte-identical across variants (group14).

One source, three variants (small/big/merged): differences may live
only in profile/variant hooks and launcher template parameters,
listed with reasons in tools/variant_allowlist.json. Everything else
drifting between repos is how a fix lands in one mouse and not the
others. This gate runs at sync time over the variant trees:

  python3 tools/check_variant_parity.py TREE_A TREE_B [TREE_C...]

Single-repo CI cannot see the other repos (no cross-repo checkout),
so CI runs only the allowlist sanity mode, which also rejects blanket
patterns that would quietly exempt the whole tree:

  python3 tools/check_variant_parity.py --check-allowlist
"""
import fnmatch
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "__pycache__", "node_modules"}
BLANKET = {"*", "**", "**/*", "*.go", "*.py", "*.js", "*.yml",
           "*.yaml", "*.json", "*.md", "tools/*", "tools/**"}


def load_allowlist(root=ROOT):
    with open(os.path.join(root, "tools", "variant_allowlist.json"),
              encoding="utf-8") as fh:
        return json.load(fh).get("allow") or []


def allowlist_errors(allow):
    errors = []
    for entry in allow:
        pattern = str(entry.get("pattern") or "")
        if not pattern:
            errors.append("allowlist entry without pattern")
        elif pattern in BLANKET or pattern.count("*") > 2:
            errors.append("blanket allowlist pattern %r would exempt "
                          "the tree; name the variant surface" % pattern)
        if not str(entry.get("reason") or "").strip():
            errors.append("allowlist pattern %r without a reason"
                          % pattern)
    return errors


def allowed(rel, allow):
    return any(fnmatch.fnmatch(rel, e["pattern"]) for e in allow)


def tree_files(root):
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            out[os.path.relpath(path, root)] = path
    return out


def compare(roots, allow):
    """(errors, variant_diffs) across 2+ trees."""
    trees = [tree_files(r) for r in roots]
    errors, diffs = [], []
    all_rel = sorted(set().union(*[set(t) for t in trees]))
    for rel in all_rel:
        present = [t.get(rel) for t in trees]
        if allowed(rel, allow):
            blobs = [open(p, "rb").read() if p else None
                     for p in present]
            if len(set(blobs)) > 1:
                diffs.append(rel)
            continue
        if any(p is None for p in present):
            errors.append("%s missing in %s (non-variant file must "
                          "exist in every variant)"
                          % (rel, ", ".join(
                              roots[i] for i, p in enumerate(present)
                              if p is None)))
            continue
        blobs = [open(p, "rb").read() for p in present]
        if len(set(blobs)) > 1:
            errors.append("%s differs across variants but is not in "
                          "variant_allowlist.json" % rel)
    return errors, diffs


def main(argv):
    allow = load_allowlist()
    errors = allowlist_errors(allow)
    if "--check-allowlist" in argv:
        for err in errors:
            print("FAIL: %s" % err)
        if errors:
            return 1
        print("PASS: variant allowlist sane (%d patterns, all with "
              "reasons)" % len(allow))
        return 0
    roots = [a for a in argv if not a.startswith("-")]
    if len(roots) < 2:
        print("usage: check_variant_parity.py TREE_A TREE_B [...] | "
              "--check-allowlist")
        return 2
    cmp_errors, diffs = compare(roots, allow)
    errors += cmp_errors
    for rel in diffs:
        print("VARIANT-DIFF (allowed): %s" % rel)
    for err in errors:
        print("FAIL: %s" % err)
    if errors:
        return 1
    print("PASS: non-variant files byte-identical across %d trees "
          "(%d allowed variant diffs)" % (len(roots), len(diffs)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
