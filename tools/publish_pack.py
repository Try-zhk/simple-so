#!/usr/bin/env python3
"""Publish the sealed and thin artifacts to the pack repository.

This is the step that used to be done by hand: download each file from the
release, `git clone` the pack repo, copy them in, update the digests, commit,
push. Four commands and two chances to forget one.

What it does instead:

  1. clones the pack repository into a temporary directory;
  2. copies the files in -- engines under content-addressed names
     (engine-<arch>-<sha256[:12]>.so, immutable, never overwritten;
     the legacy engine-<arch>.so alias is kept for old launchers);
  3. commits and pushes the asset files FIRST, retaining the
     previous engine generation so a cached old manifest still
     resolves;
  4. only then rewrites assets.json (logical name + file + size +
     sha256 per entry; the signature, when configured, covers the
     new fields too) and commits/pushes it LAST. A failure between
     the two pushes leaves the old manifest pointing at retained
     files -- safe to re-run. Launchers fetch the manifest with
     Cache-Control: no-cache; content-addressed engines may be
     cached forever, so any CDN skew combination stays consistent.

The commit is skipped when the digests already match. A release that produced an
identical build -- a workflow re-run, a revert of a revert -- should not create a
commit in the pack repository that changes nothing but the timestamp.

Authentication is a token in EDGE_TOKEN. In CI the workflow pre-checks
it: missing means ::warning:: + ❌ summary (pack NOT updated, manual sync
required) and a green step, since the release assets are already up and
manual sync is the established workaround; a token that is present but
fails to publish still fails the run. Run directly without a token this
script still refuses (exit 2) rather than fake a successful publish.
The token needs write access to the pack
repository only, which is the reason the two are separate repositories in the
first place: the build project does not get to push to itself, and this runs in
the build project's CI with a token scoped to one repository. The token is
handed to git through a credential helper that reads it from the environment:
it never appears in a URL, in .git/config, or in an error message.

Signing policy (tools/signing_policy.json, bug-hunt4 team 14/15): the
manifest is signed whenever MANIFEST_SIGNING_KEY is set. Without a key it
publishes unsigned ONLY while the policy file explicitly declares
"unsigned-declared" (the pre-G1 empty-key period) AND the pack repository
has never carried a signed manifest. A missing/unreadable policy, a
"required" policy, REQUIRE_SIGNING=1, or a previously signed pack with
the key now missing (deleted secret) all refuse to publish -- a signed
channel must never silently downgrade. Setting the key for real means
flipping the policy to "required" in the same change.

Counter/key discipline (bug-hunt4 follow-up): rollback_counter is
strictly monotonic and unique -- max(previous pack counter + 1,
run-id*100+attempt in CI, epoch*100+content-hash suffix locally) --
never bare epoch seconds (two publishes in one second, or a re-run
attempt, used to mint equal counters for different bytes). The
signing public key must reconcile with the UPDATE_KEYS allowlist
embedded in BOTH thin launchers (wrong-repo/wrong key refuses
before anything is pushed), and key_id is derived from the public
key fingerprint, not free env text. A corrupt signing-state or
previous manifest in the pack refuses the publish (fail-closed):
monotonicity/downgrade cannot be proven from a broken record.

    python3 tools/publish_pack.py --src artifacts
    python3 tools/publish_pack.py --src artifacts --dry-run
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FILES = (
    ("cache-x86.bin", "loader", False),
    ("cache-arm.bin", "loader", False),
    ("fetch-x86.bin", "module", True),
    ("fetch-arm.bin", "module", True),
    # The container key, sealed. It ships beside the artifacts so a deployment
    # only has to upload the launcher: the key arrives with the modules it
    # opens, and a `cat` on it shows a base64 blob.
    ("default.c7", "config", False),
    # Thin deployments: the engine plugin (plain loader .so, loaded
    # from disk), the clean engine it swaps itself for, and the net
    # connector the core maps from a memfd. assets.json carries a
    # sha256 for every entry, thin launchers verify before loading.
    ("engine-x86.so", "engine", False),
    ("engine-arm.so", "engine", False),
    ("clean-x86.so", "engine", True),
    ("clean-arm.so", "engine", True),
    ("net-x86.so", "module", True),
    ("net-arm.so", "module", True),
    # Offline deployments: the plain engine .so, loaded from disk
    # beside the offline launcher. No update channel reads it; it
    # is published so an operator can fetch the matching build.
    ("plain-x86.so", "engine", True),
    ("plain-arm.so", "engine", True),
)

DEFAULT_REPO = "atryhk/edge-kit"
DEFAULT_BRANCH = "main"
# Where the files live inside the pack repository.
LIB_DIR = "pykit/assets/lib"
MANIFEST = "pykit/assets/assets.json"
# pack 内的签名状态标记（已签渠道降级拒绝的依据）。
SIGNING_STATE = "pykit/assets/signing-state.json"
# key_id 前缀（每仓不同）；完整 key_id 由公钥指纹派生，见
# derived_key_id。env RELEASE_KEY_ID 若设置必须与派生值相等。
KEY_ID_PREFIX = "driftline-release-128mb"
# 保留名：清单资产名绝不许与清单/签名/缓存/计数文件同名，
# 也不许是路径形态。启动器按名查表，保留名资产会污染缓存表
# （如 _rollback_counter）或覆盖清单本体。
RESERVED_ASSET_NAMES = {
    "assets.json", "assets.json.sig", "signing-state.json",
    "index-cache.json", "driftline-assets.json",
    "_rollback_counter", "rollback_counter", "manifest.json",
    "payload.bin", "default.c7.tmp",
}
ASSET_NAME_RE = None  # 见 validate_asset_names（避免顶层 import re）
# The URL a launcher builds: it never learns where the bytes came from.
RAW_BASE = "https://raw.githubusercontent.com/{repo}/{branch}/" + LIB_DIR


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def redact(text: str) -> str:
    """凭据脱敏：异常/日志里绝不出现 EDGE_TOKEN 或带凭据的 URL。"""
    import re
    token = os.environ.get("EDGE_TOKEN", "").strip()
    if token:
        text = text.replace(token, "***")
    return re.sub(r"(https://)[^/@\s]+@", r"\1***@", text)


def run(args: list[str], cwd: Path | None = None, quiet: bool = True) -> str:
    proc = subprocess.run(
        args, cwd=cwd, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = redact((proc.stderr or proc.stdout).strip())
        raise RuntimeError("%s failed: %s"
                           % (redact(" ".join(args)), detail))
    return proc.stdout if quiet else proc.stdout + proc.stderr


# 凭据助手只引用环境变量名：令牌值不进 URL、不进 .git/config、
# 不进进程命令行（ps 可见面）。
CREDENTIAL_HELPER = ("!f() { echo username=x-access-token; "
                     "echo \"password=$EDGE_TOKEN\"; }; f")


def clone(repo: str, branch: str, token: str, dest: Path) -> None:
    import re
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise SystemExit("invalid pack repository name")
    url = "https://github.com/%s.git" % repo
    run(["git", "-c", "credential.helper=", "-c",
         "credential.helper=" + CREDENTIAL_HELPER,
         "clone", "--depth", "1", "--branch", branch, url, str(dest)])
    # push 同样走环境变量凭据助手（config 里只有助手脚本，无令牌值）。
    run(["git", "config", "credential.helper", CREDENTIAL_HELPER],
        cwd=dest)


def validate_asset_names(names) -> None:
    """资产名保留名/路径形态/重复过滤（发布侧先拒，启动器再防）。"""
    import re
    seen = set()
    for name in names:
        if name in RESERVED_ASSET_NAMES or name in seen \
                or not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9._-]*", name or "") \
                or ".." in name:
            raise SystemExit("reserved or malformed asset name: %r"
                             % (name,))
        seen.add(name)


def content_addressed_name(name: str, digest: str) -> str:
    """引擎物理文件名内容寻址；其余资产保持逻辑名。

    启动器按同一规则从清单 sha256 派生文件名（不信任清单
    file 字段给路径），两边公式必须一致，测试钉住。
    """
    if name in ("engine-x86.so", "engine-arm.so") and len(digest) == 64:
        return name[:-3] + "-" + digest[:12] + ".so"
    return name


def build_manifest(src: Path, repo: str, branch: str) -> dict:
    validate_asset_names([name for name, _k, _o in FILES])
    base = RAW_BASE.format(repo=repo, branch=branch)
    assets = []
    for name, kind, optional in FILES:
        path = src / name
        if not path.is_file():
            raise SystemExit("missing %s in %s" % (name, src))
        digest = sha256_of(path)
        fname = content_addressed_name(name, digest)
        validate_asset_names([fname])
        assets.append({
            "name": name,
            "file": fname,
            "url": base + "/" + fname,
            "sha256": digest,
            "size": path.stat().st_size,
            "kind": kind,
            "optional": optional,
        })
    return {"assets": assets}


def previous_assets(work: Path) -> list:
    """pack 现有清单的资产表（保留上一代引擎的依据）。

    清单损坏已由 previous_counter/previously_signed 先行
    fail-closed；这里只取形状合格的条目。
    """
    data = _read_pack_json(work, MANIFEST)
    if not data or not isinstance(data.get("assets"), list):
        return []
    return [a for a in data["assets"] if isinstance(a, dict)]


def engine_files_to_keep(prev_assets: list, cur_assets: list) -> set:
    """保留当前 + 上一代内容寻址引擎文件，其余代际可清理。

    上一代来自旧清单：有 file 字段用它，旧格式按 sha256
    派生。旧清单缓存（CDN）指向的上一代文件必须还在。
    """
    keep = set()
    for a in list(prev_assets) + list(cur_assets):
        name, digest = a.get("name"), a.get("sha256")
        if name in ("engine-x86.so", "engine-arm.so") \
                and isinstance(digest, str) and len(digest) == 64:
            keep.add(content_addressed_name(name, digest.lower()))
    return keep


def stage_assets(work: Path, src: Path, manifest: dict,
                 prev_assets: list) -> None:
    """第一段：只落资产文件（清单不动），随后先行推送。

    引擎落内容寻址名 + 逻辑名别名（旧启动器按逻辑名下载，
    过渡期保留；新启动器只用内容寻址名，404 才回退别名）。
    清理两代以前的内容寻址引擎，失败只警告不拦发布。
    """
    import re
    lib = work / LIB_DIR
    lib.mkdir(parents=True, exist_ok=True)
    for a in manifest["assets"]:
        shutil.copy2(src / a["name"], lib / a["file"])
        if a["file"] != a["name"]:
            shutil.copy2(src / a["name"], lib / a["name"])
    keep = engine_files_to_keep(prev_assets, manifest["assets"])
    for p in lib.iterdir():
        if re.fullmatch(r"engine-(x86|arm)-[0-9a-f]{12}\.so", p.name) \
                and p.name not in keep:
            try:
                p.unlink()
            except OSError as exc:
                print("::warning::could not prune old engine %s (%s)"
                      % (p.name, exc), file=sys.stderr)


def stage_manifest(work: Path, manifest_raw: bytes,
                   manifest_sig, envelope: dict) -> None:
    """第二段（最后）：清单 + .sig + signing-state 一起落。

    资产已推送就位后才发清单：新清单指向的文件必然存在，
    旧清单指向的上一代文件被保留，任意缓存组合自洽。
    """
    target = work / MANIFEST
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(manifest_raw)
    sig_target = work / (MANIFEST + ".sig")
    if manifest_sig is not None:
        sig_target.write_bytes(manifest_sig)
    elif sig_target.exists():
        # 陈旧 .sig 必须删：留着会让启动器拿旧签名验新清单，
        # 轻则拒收新包、重则掩盖未签名降级。
        sig_target.unlink()
    # signing-state 每次发布都写（含未签名声明期）：计数与
    # key_id 绑定记录在 pack 内，状态损坏下次发布 fail-closed。
    (work / SIGNING_STATE).write_text(json.dumps(
        {"signed": manifest_sig is not None,
         "key_id": envelope.get("key_id"),
         "rollback_counter": envelope.get("rollback_counter"),
         "manifest_sha256": hashlib.sha256(
             manifest_raw).hexdigest()},
        indent=2) + "\n", encoding="utf-8")


def commit_push(work: Path, branch: str, message: str) -> bool:
    """有变更才提交推送；返回是否推送。只暂存 pack 资产目录。"""
    status = run(["git", "status", "--porcelain"], cwd=work)
    if not status.strip():
        return False
    run(["git", "config", "user.name", "runtime-ci"], cwd=work)
    run(["git", "config", "user.email",
         "runtime-ci@users.noreply.github.com"], cwd=work)
    run(["git", "add", "-A", "--", "pykit/assets"], cwd=work)
    run(["git", "commit", "-m", message], cwd=work)
    run(["git", "push", "origin", branch], cwd=work)
    return True


# ---- ed25519 签名（纯 Python，RFC 8032；只在 CI 发布步用）----
# 私钥只进 CI secret MANIFEST_SIGNING_KEY（base64 32 字节种子，
# 每仓独立钥）；公钥内嵌启动器 UPDATE_KEYS。无钥时明说未签，
# 不冒充已签发布。
_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)
def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q)
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x
_ED_BY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_B = (_ed_xrecover(_ED_BY), _ED_BY)
def _ed_add(P, Q):
    x1, y1 = P; x2, y2 = Q
    t = _ED_D * x1 * x2 * y1 * y2 % _ED_Q
    return ((x1*y2+x2*y1)*pow(1+t,_ED_Q-2,_ED_Q)%_ED_Q,
            (y1*y2+x1*x2)*pow(1-t,_ED_Q-2,_ED_Q)%_ED_Q)
def _ed_mul(P, e):
    Q = (0, 1)
    while e > 0:
        if e & 1: Q = _ed_add(Q, P)
        P = _ed_add(P, P); e >>= 1
    return Q
def _ed_encode(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i*8+j] << j for j in range(8)) for i in range(32))
def _ed_secret(seed):
    import hashlib as _h
    digest = _h.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return digest, a
def ed25519_pubkey(seed):
    _digest, a = _ed_secret(seed)
    return _ed_encode(_ed_mul(_ED_B, a))
def ed25519_sign(seed, message, pub=None):
    import hashlib as _h
    digest, a = _ed_secret(seed)
    if pub is None:
        pub = _ed_encode(_ed_mul(_ED_B, a))
    r = int.from_bytes(_h.sha512(digest[32:] + message).digest(),
                       "little") % _ED_L
    r_enc = _ed_encode(_ed_mul(_ED_B, r))
    k = int.from_bytes(_h.sha512(r_enc + pub + message).digest(),
                       "little") % _ED_L
    s = (r + k * a) % _ED_L
    return pub, r_enc + s.to_bytes(32, "little")
def signing_policy() -> str:
    """tools/signing_policy.json 的 mode；缺失/损坏返回 ""（拒发）。"""
    path = Path(__file__).resolve().parent / "signing_policy.json"
    try:
        mode = json.loads(path.read_text(encoding="utf-8")).get("mode", "")
    except (OSError, ValueError, AttributeError):
        return ""
    return mode if mode in ("required", "unsigned-declared") else ""


def _read_pack_json(work: Path, rel: str):
    """读 pack 内 JSON 记录；不存在返回 None，损坏拒发。

    signing-state/旧清单损坏时单调计数与降级判定都无从证明，
    必须 fail-closed，绝不当作"从未签过/计数为零"继续发。
    """
    path = work / rel
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(
            "pack record %s is corrupt (%s); refusing to publish "
            "(fail-closed: fix or deliberately retire it first)"
            % (rel, type(exc).__name__))
    if not isinstance(data, dict):
        raise SystemExit(
            "pack record %s is not an object; refusing to publish "
            "(fail-closed)" % rel)
    return data


def previously_signed(work: Path) -> bool:
    """pack 现有清单是否已签（有 .sig 或 signing-state 记已签）。

    已签渠道在钥被误删后必须拒发未签名包，而不是悄悄降级；
    空钥期从未签过则不受影响。状态文件损坏直接拒发。
    """
    state = _read_pack_json(work, SIGNING_STATE)
    if state is not None:
        if not isinstance(state.get("signed"), bool):
            raise SystemExit(
                "pack signing-state has no boolean 'signed'; "
                "refusing to publish (fail-closed)")
        if state["signed"]:
            return True
    return (work / (MANIFEST + ".sig")).is_file()


def previous_counter(work: Path) -> int:
    """pack 现有清单/状态里的最大回滚计数（单调下限）。

    未签名信封也带计数，同样算下限；记录损坏拒发（见
    _read_pack_json），计数非整数拒发。
    """
    floor = 0
    for rel in (MANIFEST, SIGNING_STATE):
        data = _read_pack_json(work, rel)
        if data is None:
            continue
        if rel == SIGNING_STATE and not isinstance(
                data.get("signed"), bool):
            raise SystemExit(
                "pack signing-state has no boolean 'signed'; "
                "refusing to publish (fail-closed)")
        counter = data.get("rollback_counter", 0)
        if isinstance(counter, bool) or not isinstance(counter, int) \
                or counter < 0:
            raise SystemExit(
                "pack record %s has a malformed rollback_counter; "
                "refusing to publish (fail-closed)" % rel)
        floor = max(floor, counter)
    return floor


def launcher_update_keys(root: Path | None = None) -> list[set]:
    """两个 thin 启动器内嵌的 UPDATE_KEYS 公钥集合（py, node）。

    错钥对账的依据：签名公钥必须同时在两份启动器的白名单里，
    否则发出去的清单启动器验不过（或更糟，验的是别仓的钥）。
    文件读不到/解析不出返回空集，调用方按对账失败拒发。
    """
    import re
    root = root or Path(__file__).resolve().parent.parent
    sets = []
    for rel, pattern in (
            ("launcher/python/thin/app.py",
             r"(?ms)^UPDATE_KEYS = \((.*?)\)"),
            ("launcher/node/thin/index.js",
             r"(?ms)^const UPDATE_KEYS = \[(.*?)\];")):
        try:
            text = (root / rel).read_text(encoding="utf-8")
        except OSError:
            sets.append(set())
            continue
        match = re.search(pattern, text)
        block = match.group(1) if match else ""
        sets.append(set(re.findall(
            r"['\"]([A-Za-z0-9+/]{43}=)['\"]", block)))
    return sets


def go_pubkey_sets(root: Path | None = None) -> list[set]:
    """Go 引擎侧公钥表（releaseKeys / manifestPubKeys）集合。

    G1 通电门（bug-hunt6 第15队）：启动器 UPDATE_KEYS 填了
    钥、Go 侧 releaseKeys 漏填时，引擎清单验签仍是哈希-only，
    两条渠道口径不一致。发布器对账：Go 表非空必须含签名
    公钥；为空是已声明的空钥期（hash-only 明说），不拦但
    在 sign_manifest 里打印声明。文件不存在（合影旧脚本
    形态/临时副本）返回空集合同口径。
    """
    import re
    root = root or Path(__file__).resolve().parent.parent
    sets = []
    for rel, pattern in (
            ("net_verify.go",
             r"(?ms)^var releaseKeys = \[\]string\{(.*?)\}"),
            ("heying_manifest.go",
             r"(?ms)^var manifestPubKeys = \[\]string\{(.*?)\}")):
        try:
            text = (root / rel).read_text(encoding="utf-8")
        except OSError:
            sets.append(set())
            continue
        match = re.search(pattern, text)
        block = match.group(1) if match else ""
        sets.append(set(re.findall(
            r"['\"]([A-Za-z0-9+/]{43}=)['\"]", block)))
    return sets


def derived_key_id(pub: bytes) -> str:
    """key_id 绑定公钥：前缀 + 公钥 sha256 指纹前 12 hex。

    启动器只比对 manifest/sig 两处 key_id 相等，真正的绑定在
    发布侧：key_id 不再是可任意填的 env 文本，换钥必换 id，
    signing-state 里记的 id 与实际签名钥永远对得上。
    """
    return "%s-%s" % (KEY_ID_PREFIX,
                      hashlib.sha256(pub).hexdigest()[:12])


def next_counter(floor: int, assets_digest: str) -> int:
    """单调唯一回滚计数。

    候选值：CI 用 GITHUB_RUN_ID*100+attempt（run id 全局递增、
    re-run attempt 递增，同 run 两次发布计数必不同）；本地用
    epoch 秒*100+内容哈希后缀（同秒异内容计数不同）。最终值
    取 max(pack 现有计数+1, 候选)：时钟回拨/本地发过 epoch
    大计数后 CI 候选变小也绝不回滚。并发发布由 git push
    non-fast-forward 串行化，落败方重跑时下限已抬高。
    """
    import time
    def _env_int(name):
        try:
            return int(os.environ.get(name, "") or 0)
        except ValueError:
            return 0
    run_id = _env_int("GITHUB_RUN_ID")
    attempt = _env_int("GITHUB_RUN_ATTEMPT")
    if run_id > 0:
        candidate = run_id * 100 + min(max(attempt, 1), 99)
    else:
        suffix = int(assets_digest[:8], 16) % 100
        candidate = int(time.time()) * 100 + suffix
    return max(floor + 1, candidate)


def sign_manifest(manifest, floor: int = 0):
    """给清单加信封字段并签名；返回 (manifest_bytes, sig_bytes|None)。

    floor 是 pack 现有计数下限（dry-run 为 0）。有钥时先对账
    启动器 UPDATE_KEYS 白名单，错钥/空名单拒发。
    """
    import base64, time
    key = os.environ.get("MANIFEST_SIGNING_KEY", "").strip()
    manifest = dict(manifest)
    assets_digest = hashlib.sha256(json.dumps(
        manifest.get("assets", []), sort_keys=True).encode()).hexdigest()
    manifest.update({"version": 1,
                     "rollback_counter": next_counter(floor,
                                                      assets_digest),
                     "expires_at": int(time.time()) + 180 * 86400})
    if not key:
        manifest["key_id"] = KEY_ID_PREFIX + "-unsigned-declared"
        raw = (json.dumps(manifest, indent=2) + "\n").encode()
        # 无钥发布只许声明式空钥期：策略文件显式 unsigned-declared
        # 且 REQUIRE_SIGNING 未开。策略缺失/损坏/required 一律拒发
        # （fail-closed），不再静默 fail-open。已签 pack 的降级拒绝
        # 在 main() 里查 pack 现状后执行（见 previously_signed）。
        if os.environ.get("REQUIRE_SIGNING") == "1":
            raise SystemExit("REQUIRE_SIGNING=1 but MANIFEST_SIGNING_KEY "
                             "is not set; refusing to publish unsigned")
        if signing_policy() != "unsigned-declared":
            raise SystemExit(
                "MANIFEST_SIGNING_KEY is not set and "
                "tools/signing_policy.json does not declare "
                "unsigned-declared; refusing to publish unsigned "
                "(fail-closed)")
        print("::warning::MANIFEST_SIGNING_KEY not set; publishing "
              "UNSIGNED index under the declared empty-key policy "
              "(launchers with UPDATE_KEYS configured will refuse it)",
              file=sys.stderr)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as fh:
                fh.write("### ⚠️ 未签名发布（声明式空钥期）\n\n"
                         "MANIFEST_SIGNING_KEY 未配置，本次 pack 清单"
                         "未签名。设钥时须同批把 "
                         "tools/signing_policy.json 改为 required。\n")
        return raw, None
    try:
        seed = base64.b64decode(key, validate=True)
    except ValueError:
        raise SystemExit("MANIFEST_SIGNING_KEY is not valid base64")
    if len(seed) != 32:
        raise SystemExit("MANIFEST_SIGNING_KEY must be base64 32-byte seed")
    # 先只派生公钥对账，再签：错钥（别仓钥/粘错/公钥当种子）
    # 绝不产出启动器验不过的已签清单。
    pub = ed25519_pubkey(seed)
    pub_b64 = base64.b64encode(pub).decode()
    allowlists = launcher_update_keys()
    go_sets = go_pubkey_sets()
    if any(allowed and pub_b64 not in allowed
           for allowed in go_sets):
        raise SystemExit(
            "signing public key is not in the Go engine pubkey "
            "allowlist (releaseKeys/manifestPubKeys); refusing "
            "to publish (G1 key embedding must fill launcher "
            "UPDATE_KEYS and Go releaseKeys in the same change)")
    if not any(go_sets):
        print("::warning::Go releaseKeys/manifestPubKeys empty "
              "(declared hash-only era for the engine manifest "
              "channel); launcher UPDATE_KEYS still enforced",
              file=sys.stderr)
    if not all(pub_b64 in allowed for allowed in allowlists):
        raise SystemExit(
            "signing public key is not in both thin launchers' "
            "UPDATE_KEYS allowlist; refusing to publish a manifest "
            "launchers would reject (wrong key, or G1 key embedding "
            "not done yet: embed the pubkey in UPDATE_KEYS and flip "
            "signing_policy.json to required in the same change)")
    key_id = derived_key_id(pub)
    env_key_id = os.environ.get("RELEASE_KEY_ID", "").strip()
    if env_key_id and env_key_id != key_id:
        raise SystemExit(
            "RELEASE_KEY_ID does not match the key_id derived from "
            "the signing public key; refusing (key_id is bound to "
            "the key, not free text)")
    manifest["key_id"] = key_id
    raw = (json.dumps(manifest, indent=2) + "\n").encode()
    _pub, signature = ed25519_sign(seed, raw, pub)
    print("signed index with release key %s (pubkey %s)"
          % (key_id, pub_b64))
    sig = {"alg": "ed25519", "key_id": key_id,
           "signature": base64.b64encode(signature).decode()}
    return raw, (json.dumps(sig, indent=2) + "\n").encode()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="artifacts",
                    help="directory holding the four sealed files")
    ap.add_argument("--repo", default=DEFAULT_REPO)
    ap.add_argument("--branch", default=DEFAULT_BRANCH)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    src = Path(args.src).resolve()
    token = os.environ.get("EDGE_TOKEN", "").strip()
    if not token and not args.dry_run:
        # Exit 2, not 0, when run directly: never fake a successful
        # publish. CI never reaches here without a token -- the
        # workflow pre-check warning-skips with a ❌ summary declaring
        # manual sync required. --dry-run still succeeds without a
        # token: it only builds the manifest and never pushes.
        print("EDGE_TOKEN is not set; refusing to publish the pack "
              "(exit 2: missing credential, not a successful no-op)",
              file=sys.stderr)
        return 2

    manifest = build_manifest(src, args.repo, args.branch)
    for a in manifest["assets"]:
        print("  %-16s %s" % (a["name"], a["sha256"][:16]))

    if args.dry_run:
        manifest_raw, _sig = sign_manifest(manifest)
        print(manifest_raw.decode())
        return 0

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "pack"
        clone(args.repo, args.branch, token, work)

        # 先读 pack 现状（损坏 fail-closed）再签名：计数下限与
        # 已签降级判定都来自 pack 本体，不来自本地猜测。
        floor = previous_counter(work)
        was_signed = previously_signed(work)
        manifest_raw, manifest_sig = sign_manifest(manifest, floor)
        if manifest_sig is None and was_signed:
            raise SystemExit(
                "pack repository already carries a SIGNED manifest "
                "but MANIFEST_SIGNING_KEY is not set; refusing to "
                "downgrade a signed channel to unsigned (restore the "
                "secret, or deliberately retire signing first)")

        envelope = json.loads(manifest_raw)
        sha12 = os.environ.get("GITHUB_SHA", "a new build")[:12]
        # 两段发布，清单最后：先推资产（内容寻址引擎+别名，
        # 保留上一代），再推清单/.sig/state。两段之间失败时
        # 旧清单仍指向保留文件，重跑即可，不产生坏窗口。
        stage_assets(work, src, manifest, previous_assets(work))
        pushed_assets = commit_push(
            work, args.branch,
            "Publish pack assets for %s (manifest follows)" % sha12)
        stage_manifest(work, manifest_raw, manifest_sig, envelope)
        message = "Update pack to %s\n\nDigests refreshed from the build that just published:\n%s" % (
            sha12,
            "\n".join("  %-16s %s" % (a["name"], a["sha256"][:16])
                      for a in manifest["assets"]))
        pushed_manifest = commit_push(work, args.branch, message)
        if not pushed_assets and not pushed_manifest:
            print("pack repository already up to date")
            return 0
        print("pushed to %s@%s" % (args.repo, args.branch))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
