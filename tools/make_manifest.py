#!/usr/bin/env python3
"""Write imgkit manifest.json for the two codec builds."""
import hashlib, json, os, sys

def entry(path, name):
    data = open(path, "rb").read()
    return {"file": name, "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}

def main():
    x86, arm, out, version = sys.argv[1:5]
    manifest = {"version": int(version) if version.isdigit() else version,
                "files": {
        "x86_64": entry(x86, "libjpeg-x86_64.so"),
        "aarch64": entry(arm, "libjpeg-aarch64.so"),
    }}
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
        fh.write("\n")
    print("manifest written:", out)

if __name__ == "__main__":
    main()
