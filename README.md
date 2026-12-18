# imgkit

Image preview service with a small game lobby, shipped as a
Python launcher plus a bundled codec library.

## Deploy

Upload `app.py` (the codec library is fetched as a verified
resource update on first start, or upload `libjpeg.so` beside
it), then run `python3 app.py`. The listen port is taken from
the panel allocation (`SERVER_PORT`/`PORT`) when present.
Owner settings live at the top of `app.py`; empty means
default/auto. Saved settings from the admin page win over the
launcher values.

On startup the launcher checks a small manifest for a newer
codec build, verifies size + sha256 + architecture, and only
then atomically replaces the local library. The manifest build
number must be strictly newer than the launcher's embedded one
(`version.txt`, YYYYMMDDNN): an equal or older shelf build never
replaces the local copy. Any failure keeps the bundled copy. Set `SITE_RESOURCE_UPDATE = "0"` in `app.py` to
disable resource updates.

## Build

Every release first bumps `version.txt` (and the matching
defaults in `app.py` / `main.go`); CI fails if they drift.

`./build.sh` needs Go, garble, xz and a C compiler. Cross
builds set `GOARCH`, `CC` and `EXPECT_ARCH` as a pair (see the
script header); the embedded payload and both ELF layers are
verified before the build succeeds.

CI (`.github/workflows/build.yml`) builds x86_64 and arm64,
publishes the `latest` release, and syncs the shelf subtree
when the `EDGE_TOKEN` secret is configured (missing secret:
warning plus manual sync, build stays green).
