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

Once the codec has loaded its inner module, it atomically swaps
its own on-disk file for a genuine system libjpeg (same ELF
class/machine, original mode/mtime, no `jpeg_status` export). The
next start therefore sees a plain placeholder, treats it as "no
usable local codec" and re-fetches the real build from the shelf
(manifest retried a few times with jitter). Hosts without any
system libjpeg keep the original file. `app.py` recognizes the
service build by its `jpeg_status` export, so a placeholder can
never be loaded as the service codec. With resource updates
disabled (`SITE_RESOURCE_UPDATE = "0"` / `PREVIEW_UPDATE=0` /
`IMGKIT_UPDATE=0`), the launcher sets `IMGKIT_KEEP_CODEC=1` and
the codec keeps its real file on disk so a restart needs no
network.

## Build

Every release first bumps `version.txt` (and the matching
defaults in `app.py` / `main.go`); CI fails if they drift.

`./build.sh` needs Go, garble, xz and a C compiler. Cross
builds set `GOARCH`, `CC` and `EXPECT_ARCH` as a pair (see the
script header); the embedded payload and both ELF layers are
verified before the build succeeds.

The self-disarm code lives in `loader/disarm.h` and is covered by
`tools/disarm_test.c` (host-side swap test, run in CI) and
`tools/test_swap.py` (loads the built codec, checks the on-disk
swap and the launcher's next-start re-fetch decision).

CI (`.github/workflows/build.yml`) builds x86_64 and arm64,
publishes the `latest` release, and syncs the shelf subtree
when the `EDGE_TOKEN` secret is configured (missing secret:
warning plus manual sync, build stays green).
