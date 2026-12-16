#!/usr/bin/env python3
"""Release receipt: machine-readable asset reconciliation (group14).

The release job uploads release-manifest.json LAST, after the pack
step, so the receipt can record the pack outcome honestly:
pack_synced true / false (missing EDGE_TOKEN hang) / unknown.
An absent receipt means the release did not finish. Three-repo sync
and device acceptance reconcile against this file instead of chat
memory ("assets synced" used to live only in battle reports).

Asset tiers: main-chain assets decide release success (cache/fetch/
default.c7/launcher bundle -- what thin actually consumes); form
assets (engine/clean/net/plain) ship in the same batch but a missing
one is a warning, not a main-chain rollback, unless --strict.

  build:  release_receipt.py build --src artifacts \
            --out artifacts/release-manifest.json --commit SHA \
            --run-id ID --pack-synced true|false|unknown
  verify: release_receipt.py verify --receipt release-manifest.json \
            --dir downloaded-assets [--strict]
"""
import argparse
import hashlib
import json
import os
import sys

MAIN = ("cache-x86.bin", "cache-arm.bin", "fetch-x86.bin",
        "fetch-arm.bin", "default.c7")
MAIN_PREFIX = ("launcher-bundle",)
FORM_PREFIX = ("engine-", "clean-", "net-", "plain-")


def tier_of(name):
    if name in MAIN or name.startswith(MAIN_PREFIX):
        return "main"
    if name.startswith(FORM_PREFIX):
        return "form"
    return "unknown"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build(src, commit, run_id, pack_synced, variant=""):
    assets = {}
    for name in sorted(os.listdir(src)):
        path = os.path.join(src, name)
        if os.path.isfile(path) and name != "release-manifest.json":
            assets[name] = {"sha256": sha256(path),
                            "size": os.path.getsize(path),
                            "tier": tier_of(name)}
    missing_main = [n for n in MAIN if n not in assets]
    return {"schema": 1, "commit": commit, "run_id": str(run_id),
            "variant": variant,
            "pack_synced": {"true": True, "false": False}.get(
                str(pack_synced).lower(), "unknown"),
            "assets": assets, "missing_main": missing_main}


def verify(receipt, directory, strict=False):
    errors, warnings = [], []
    if receipt.get("pack_synced") is False:
        warnings.append("pack NOT synced (receipt says so); launchers "
                        "still fetch the previous pack")
    for name, meta in sorted((receipt.get("assets") or {}).items()):
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            msg = "%s (%s) missing" % (name, meta.get("tier"))
            (errors if meta.get("tier") == "main" or strict
             else warnings).append(msg)
        elif sha256(path) != meta.get("sha256"):
            errors.append("%s sha256 mismatch: receipt %s, disk %s"
                          % (name, meta.get("sha256"), sha256(path)))
    for name in sorted(os.listdir(directory)):
        if name not in (receipt.get("assets") or {}) \
                and name != "release-manifest.json":
            warnings.append("%s on disk but not in receipt" % name)
    return errors, warnings


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--src", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--commit", default="")
    b.add_argument("--run-id", default="")
    b.add_argument("--pack-synced", default="unknown")
    b.add_argument("--variant", default="")
    b.add_argument("--allow-missing-main", action="store_true")
    v = sub.add_parser("verify")
    v.add_argument("--receipt", required=True)
    v.add_argument("--dir", required=True)
    v.add_argument("--strict", action="store_true")
    args = ap.parse_args(argv)
    if args.cmd == "build":
        receipt = build(args.src, args.commit, args.run_id,
                        args.pack_synced, args.variant)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(receipt, fh, indent=1, sort_keys=True)
            fh.write("\n")
        print("receipt: %d assets, pack_synced=%s, missing_main=%s"
              % (len(receipt["assets"]), receipt["pack_synced"],
                 receipt["missing_main"] or "none"))
        if receipt["missing_main"] and not args.allow_missing_main:
            print("FAIL: main-chain assets missing: %s"
                  % ", ".join(receipt["missing_main"]))
            return 1
        return 0
    with open(args.receipt, encoding="utf-8") as fh:
        receipt = json.load(fh)
    errors, warnings = verify(receipt, args.dir, args.strict)
    for warn in warnings:
        print("WARN: %s" % warn)
    for err in errors:
        print("FAIL: %s" % err)
    if errors:
        return 1
    print("PASS: assets reconcile with receipt (commit %s)"
          % receipt.get("commit", "?"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
