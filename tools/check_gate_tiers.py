#!/usr/bin/env python3
"""Gate-tier enforcement (group14): P0/P1 block release, P2 audits.

tools/gate_tiers.json classifies every check script exactly once:
  P0 survival/security, P1 hygiene -- must be really called inside a
     publish needs-closure (same execution semantics as
     ci_check_coverage: `|| true`, dead code, conditional steps and
     orphan jobs do not count);
  P2 audit -- must be called by .github/workflows/audit.yml (nightly)
     and must NOT sit in a publish closure, or the tier is a lie and
     an audit finding silently blocks a survival fix again;
  exempt -- with a written reason.

A new check script that nobody classified fails here, same tripwire
spirit as ci_check_coverage.

Run: python3 tools/check_gate_tiers.py [--root DIR]
"""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ci_check_coverage as cov  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_tiers(root):
    with open(os.path.join(root, "tools", "gate_tiers.json"),
              encoding="utf-8") as fh:
        return json.load(fh)


def audit_calls(root):
    """Scripts really called by audit.yml (no publish closure there)."""
    import yaml
    path = os.path.join(root, ".github", "workflows", "audit.yml")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh) or {}
    called = set()
    for job in (doc.get("jobs") or {}).values():
        if not isinstance(job, dict) or cov._step_disabled(job):
            continue
        for step in job.get("steps") or []:
            if isinstance(step, dict) and not cov._step_disabled(step):
                called.update(cov.gating_calls_in_run(step.get("run")))
    return called


def check(root=ROOT):
    errors = []
    tiers = load_tiers(root)
    classified = {}
    for tier in ("P0", "P1", "P2"):
        for name in tiers.get(tier) or []:
            if name in classified:
                errors.append("%s classified twice (%s, %s)"
                              % (name, classified[name], tier))
            classified[name] = tier
    for name, reason in (tiers.get("exempt") or {}).items():
        if name in classified:
            errors.append("%s both tiered and exempt" % name)
        if not str(reason).strip():
            errors.append("%s exempt without a reason" % name)
        classified[name] = "exempt"
    on_disk = {os.path.basename(p) for p in
               glob.glob(os.path.join(root, "tools", "check_*"))
               if os.path.isfile(p) and not p.endswith(".pyc")}
    on_disk.add("shadow_ledger.py")
    for name in sorted(on_disk - set(classified)):
        errors.append("%s is not classified in gate_tiers.json" % name)
    for name in sorted(set(classified) - on_disk):
        errors.append("%s classified but not on disk" % name)
    if errors:
        return errors
    publish = cov.called_scripts(root)
    for tier in ("P0", "P1"):
        for name in tiers[tier]:
            if name not in publish:
                errors.append("%s (%s) is not called in any publish "
                              "needs-closure" % (name, tier))
    audit = audit_calls(root)
    if audit is None:
        errors.append(".github/workflows/audit.yml missing; P2 tier "
                      "has nowhere to run")
    else:
        for name in tiers["P2"]:
            if name not in audit:
                errors.append("%s (P2) is not called by audit.yml" % name)
            if name in publish:
                errors.append("%s is P2 but still blocks release via a "
                              "publish closure; move it to audit.yml only"
                              % name)
    return errors


def main(argv):
    root = ROOT
    if "--root" in argv:
        root = argv[argv.index("--root") + 1]
    errors = check(root)
    for err in errors:
        print("FAIL: %s" % err)
    if errors:
        return 1
    print("PASS: gate tiers classified, P0/P1 block release, "
          "P2 audits nightly")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
