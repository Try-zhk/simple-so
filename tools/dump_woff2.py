"""Dump the favicon the Go code generates, so Pillow can judge it.

手动运行，不进 CI。

Builds the icon through the same Go package the server uses, then writes
it to a file. tools/check_woff2.py parses that file with Pillow. (Legacy
filename: Driftline ships no font.)

Run: python3 tools/dump_woff2.py build/favicon.ico
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "build", "favicon.ico")

prog = r'''
package main

import (
	"os"
)

func main() {
	if err := os.WriteFile(os.Args[1], faviconICO, 0o644); err != nil {
		os.Exit(1)
	}
}
'''

# A tiny program cannot call into the package (package main is not importable),
# so the icon is produced by a test that writes it out instead.
test = r'''
package main

import (
	"os"
	"testing"
)

func TestDumpFavicon(t *testing.T) {
	path := os.Getenv("FAVICON_OUT")
	if path == "" {
		t.Skip("FAVICON_OUT not set")
	}
	if err := os.WriteFile(path, faviconICO, 0o644); err != nil {
		t.Fatal(err)
	}
}
'''

dump_test = os.path.join(ROOT, "zz_dump_favicon_test.go")
with open(dump_test, "w", encoding="utf-8") as fh:
    fh.write(test)

os.makedirs(os.path.dirname(OUT), exist_ok=True)
env = dict(os.environ)
env["FAVICON_OUT"] = OUT
env["CGO_ENABLED"] = "1"
try:
    r = subprocess.run(
        ["go", "test", "-tags", "with_quic with_utls", "-count=1",
         "-run", "TestDumpFavicon", "."],
        cwd=ROOT, env=env, capture_output=True, text=True)
    print(r.stdout.strip())
    if r.returncode != 0:
        print(r.stderr.strip())
        sys.exit(r.returncode)
finally:
    os.remove(dump_test)

print("wrote", OUT, os.path.getsize(OUT), "bytes")
