#!/usr/bin/env python3
"""Sync the codec builds to the public shelf repository.

Clones the shelf, copies the two builds + manifest under
imgkit/assets/lib/ (isolated from the other kit's subtree,
which is never touched), commits and pushes. The token comes
from EDGE_TOKEN and reaches git through a credential helper
reading the environment: never in a URL, config or log line.
Missing token: exit 2 (the workflow turns that into a warning
plus manual-sync notice, not a red build).
"""
import os
import shutil
import subprocess
import sys
import tempfile

SHELF = "atryhk/edge-kit"
SUBDIR = os.path.join("imgkit", "assets", "lib")
FILES = ("libjpeg-x86_64.so", "libjpeg-aarch64.so", "manifest.json")


def run(cmd, cwd=None, env=None):
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "shelf"
    token = os.environ.get("EDGE_TOKEN", "")
    if not token:
        print("EDGE_TOKEN not configured; shelf NOT updated", file=sys.stderr)
        return 2
    for name in FILES:
        if not os.path.isfile(os.path.join(src, name)):
            print("missing build output:", name, file=sys.stderr)
            return 1
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    helper = ("!f() { echo username=x-access-token; "
              "echo password=$EDGE_TOKEN; }; f")
    with tempfile.TemporaryDirectory() as tmp:
        repo = os.path.join(tmp, "shelf")
        run(["git", "-c", "credential.helper=" + helper, "clone",
             "--depth", "1", "https://github.com/" + SHELF + ".git", repo],
            env=env)
        dest = os.path.join(repo, SUBDIR)
        os.makedirs(dest, exist_ok=True)
        for name in FILES:
            shutil.copyfile(os.path.join(src, name), os.path.join(dest, name))
        run(["git", "add", "--", SUBDIR], cwd=repo, env=env)
        if subprocess.run(["git", "diff", "--cached", "--quiet"],
                          cwd=repo, env=env).returncode == 0:
            print("shelf already current")
            return 0
        run(["git", "-c", "user.name=imgkit-ci",
             "-c", "user.email=ci@localhost",
             "commit", "-m", "imgkit: codec resource update"],
            cwd=repo, env=env)
        run(["git", "-c", "credential.helper=" + helper,
             "push", "origin", "HEAD:main"], cwd=repo, env=env)
    print("shelf updated:", SHELF, SUBDIR)
    return 0


if __name__ == "__main__":
    sys.exit(main())
