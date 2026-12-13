#!/usr/bin/env python3
"""Check or publish the audit wordlist release the Windows build pins.

The Windows build of ADscan does not embed the ~94M-line audit wordlist. It
downloads ``adscan_core.audit_wordlist_asset.AUDIT_WORDLIST`` from a release of
the public repository on first use and accepts it only if it matches the pinned
SHA-256. Two things follow, and this script enforces both:

* ``check``: the Windows release must never go out before the wordlist release
  it pins, or every first-use download is a 404. The public windows-build.yml
  runs this before it builds and again before it publishes. It reads the
  release through the GitHub API and compares the asset's name, size and
  SHA-256 digest with the pin.
* ``publish``: the only way a wordlist release is created. It verifies the
  local file against BOTH pinned digests and BOTH sizes (it decompresses the
  .xz in a stream to check the plain corpus), refuses anything else, and
  creates the release with ``gh``. ``verify-file`` runs the same check alone.

* ``pin-from-build``: at the release cut, takes the corpus the release's
  Linux image bakes (read out of the built candidate image, never downloaded),
  compresses it deterministically, and rewrites the pin to
  ``audit-wordlist-<engine version>`` when the corpus changed. An unchanged
  corpus is a no-op, so users do not download it again for nothing.

Why it is cut from the image and not rebuilt in CI: the corpus's main
component, the hashmob "large" list, is downloadable only with an account
token and is replaced upstream every week, so the exact bytes cannot be rebuilt
from upstream later. The image is the reference, and Windows cracks with the
same list as the Linux image of the same version.

The Kaonashi14M delta (``KAONASHI_DELTA``) rides in the same release as a second
asset and is embedded in the Windows bundle; ``pin-delta`` pins it, ``check`` and
``publish`` cover both assets.

Stdlib only (plus the ``gh`` CLI for ``publish``), so it runs unchanged on a
GitHub runner, in the public repository and on a developer machine.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import lzma
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPO = "ADScanPro/adscan"
_CHUNK = 8 * 1024 * 1024


def load_asset(name: str = "AUDIT_WORDLIST"):
    """A pinned asset, loaded by file path (no package import side effects)."""
    path = REPO_ROOT / "adscan_core" / "audit_wordlist_asset.py"
    spec = importlib.util.spec_from_file_location("_adscan_audit_wordlist_asset", path)
    if spec is None or spec.loader is None:  # pragma: no cover - defensive
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return getattr(module, name)


def load_delta():
    """The pinned Kaonashi14M delta (a second asset of the same release)."""
    return load_asset("KAONASHI_DELTA")


def local_cache_path(asset) -> Path:
    """Where the snapshot was cut on the machine that pinned it."""
    return (
        Path.home()
        / ".cache"
        / "adscan"
        / "build-mirror"
        / f"audit-wordlist-{asset.corpus_source}"
        / asset.asset_name
    )


def publish_command(asset) -> str:
    """The one line that publishes the pinned file from the local cache."""
    return f"python3 scripts/audit_wordlist_release.py publish {local_cache_path(asset)}"


# --------------------------------------------------------------------------
# check: the published release matches the pin
# --------------------------------------------------------------------------


def _api_release(repo: str, tag: str) -> Optional[dict]:
    """The release for ``tag`` via the REST API, or ``None`` when it does not exist."""
    url = f"https://api.github.com/repos/{repo}/releases/tags/{tag}"
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def release_problems(release: Optional[dict], asset) -> list[str]:
    """Why ``release`` does not satisfy the pin; empty when it does."""
    if release is None:
        return [f"release {asset.release_tag} does not exist"]
    matching = [a for a in release.get("assets", []) if a.get("name") == asset.asset_name]
    if not matching:
        names = ", ".join(a.get("name", "?") for a in release.get("assets", [])) or "none"
        return [f"release {asset.release_tag} has no asset {asset.asset_name} (assets: {names})"]
    published = matching[0]
    problems = []
    if published.get("size") != asset.xz_size:
        problems.append(f"size {published.get('size')} != pinned {asset.xz_size}")
    digest = published.get("digest")
    if not digest:
        problems.append("the API reports no digest for the asset, so it cannot be checked")
    elif digest != f"sha256:{asset.xz_sha256}":
        problems.append(f"digest {digest} != pinned sha256:{asset.xz_sha256}")
    return problems


def cmd_check(repo: str) -> int:
    asset = load_asset()
    try:
        release = _api_release(repo, asset.release_tag)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"Could not read release {asset.release_tag} of {repo}: {exc}", file=sys.stderr)
        return 2
    delta = load_delta()
    problems = release_problems(release, asset) + (
        [] if release is None else release_problems(release, delta)
    )
    if not problems:
        print(
            f"Audit wordlist release {asset.release_tag} matches the pin "
            f"({asset.asset_name}, {asset.xz_size} bytes, sha256:{asset.xz_sha256}; "
            f"{delta.asset_name}, {delta.xz_size} bytes, sha256:{delta.xz_sha256})."
        )
        return 0
    print(
        f"The audit wordlist the Windows build pins is not published correctly in {repo}:",
        file=sys.stderr,
    )
    for problem in problems:
        print(f"  - {problem}", file=sys.stderr)
    print(
        "A Windows release must not go out before it, or every first-use download fails. "
        "Publish it first, from the machine that holds the pinned file:",
        file=sys.stderr,
    )
    print(f"  {publish_command(asset)}", file=sys.stderr)
    return 1


# --------------------------------------------------------------------------
# verify-file / publish
# --------------------------------------------------------------------------


def file_problems(path: Path, asset) -> list[str]:
    """Why the local ``path`` is not the pinned asset; empty when it is."""
    if not path.is_file():
        return [f"{path} does not exist"]
    problems = []
    size = path.stat().st_size
    if size != asset.xz_size:
        problems.append(f"compressed size {size} != pinned {asset.xz_size}")
        return problems  # no point decompressing the wrong file
    xz_digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(_CHUNK), b""):
            xz_digest.update(block)
    if xz_digest.hexdigest() != asset.xz_sha256:
        problems.append(f"compressed sha256 {xz_digest.hexdigest()} != pinned {asset.xz_sha256}")
        return problems
    plain_digest = hashlib.sha256()
    plain_size = 0
    try:
        with lzma.open(path, "rb") as stream:
            for block in iter(lambda: stream.read(_CHUNK), b""):
                plain_digest.update(block)
                plain_size += len(block)
    except lzma.LZMAError as exc:
        return [f"not a valid xz stream: {exc}"]
    if plain_size != asset.plain_size:
        problems.append(f"decompressed size {plain_size} != pinned {asset.plain_size}")
    if plain_digest.hexdigest() != asset.plain_sha256:
        problems.append(
            f"decompressed sha256 {plain_digest.hexdigest()} != pinned {asset.plain_sha256}"
        )
    return problems


def cmd_verify_file(path: Path) -> int:
    delta = load_delta()
    asset = delta if path.name == delta.asset_name else load_asset()
    problems = file_problems(path, asset)
    if problems:
        print(f"{path} is not the pinned audit wordlist:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print(f"{path} matches the pin (both digests and both sizes).")
    return 0


def _render_notes(asset) -> str:
    path = REPO_ROOT / "scripts" / "windows_release_notes.py"
    spec = importlib.util.spec_from_file_location("_windows_release_notes", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module.render_wordlist_release(asset)


def cmd_publish(path: Optional[Path], repo: str, dry_run: bool, delta_path: Optional[Path] = None) -> int:
    asset = load_asset()
    delta = load_delta()
    path = path or local_cache_path(asset)
    delta_path = delta_path or local_cache_path(delta)
    account_problem = gh_account_problem(active_gh_account())
    if account_problem:
        print(f"error: {account_problem}", file=sys.stderr)
        if not dry_run:
            return 1
    try:
        existing = _api_release(repo, asset.release_tag)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"Could not read release {asset.release_tag} of {repo}: {exc}", file=sys.stderr)
        return 2
    if existing is not None:
        base_problems = release_problems(existing, asset)
        if base_problems:
            print(
                f"Release {asset.release_tag} exists but does not match the pin; fix it by hand, "
                "never overwrite a published asset silently:",
                file=sys.stderr,
            )
            for problem in base_problems:
                print(f"  - {problem}", file=sys.stderr)
            return 1
        delta_problems = release_problems(existing, delta)
        if not delta_problems:
            print(f"Release {asset.release_tag} already exists and matches the pin. Nothing to do.")
            return 0
        if any(a.get("name") == delta.asset_name for a in existing.get("assets", [])):
            print(f"{delta.asset_name} is published but does not match the pin; fix it by hand:", file=sys.stderr)
            for problem in delta_problems:
                print(f"  - {problem}", file=sys.stderr)
            return 1
        # The base is published and correct; only the delta is missing. Add it.
        if cmd_verify_file(delta_path) != 0:
            print("Refusing to publish an unpinned file.", file=sys.stderr)
            return 1
        command = ["gh", "release", "upload", asset.release_tag, str(delta_path), "--repo", repo]
        print("$ " + " ".join(command))
        if dry_run:
            print("Dry run: nothing published.")
            return 0
        completed = subprocess.run(command, check=False)
        return completed.returncode if completed.returncode != 0 else cmd_check(repo)
    if path.name != asset.asset_name:
        print(f"The file must be named {asset.asset_name} to publish it.", file=sys.stderr)
        return 1
    if delta_path.name != delta.asset_name:
        print(f"The delta must be named {delta.asset_name} to publish it.", file=sys.stderr)
        return 1
    if cmd_verify_file(path) != 0 or cmd_verify_file(delta_path) != 0:
        print("Refusing to publish an unpinned file.", file=sys.stderr)
        return 1
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as notes:
        notes.write(_render_notes(asset))
        notes_path = notes.name
    command = [
        "gh", "release", "create", asset.release_tag, str(path), str(delta_path),
        "--repo", repo,
        "--title", f"Audit wordlist {asset.release_tag.rsplit('-', 1)[-1]}",
        "--notes-file", notes_path,
        "--latest=false",
    ]
    print("$ " + " ".join(command))
    if dry_run:
        print("Dry run: nothing published.")
        return 0
    completed = subprocess.run(command, check=False)
    if completed.returncode != 0:
        return completed.returncode
    return cmd_check(repo)


# --------------------------------------------------------------------------
# account guard (mirrors scripts/cut_public_release.sh)
# --------------------------------------------------------------------------

REQUIRED_GH_ACCOUNT = "ADScanPro"


def active_gh_account() -> str:
    completed = subprocess.run(
        ["gh", "api", "user", "--jq", ".login"], capture_output=True, text=True, check=False
    )
    return completed.stdout.strip() if completed.returncode == 0 else "?"


def gh_account_problem(account: str) -> Optional[str]:
    if account == REQUIRED_GH_ACCOUNT:
        return None
    return (
        f"active gh account is '{account}', expected '{REQUIRED_GH_ACCOUNT}'. "
        f"Run: gh auth switch --hostname github.com --user {REQUIRED_GH_ACCOUNT}"
    )


# --------------------------------------------------------------------------
# pin-from-build: the corpus the release's Linux image bakes becomes the pin
# --------------------------------------------------------------------------

#: Where the runtime image keeps the audit corpus (Dockerfile.runtime).
IMAGE_CORPUS_PATH = "/opt/adscan/wordlists/combined_audit_base.txt"
ASSET_MODULE = REPO_ROOT / "adscan_core" / "audit_wordlist_asset.py"
#: Fixed xz settings: single stream, CRC64, preset 9, compressed in ONE thread
#: by Python's lzma, so the same corpus always gives the same bytes (multi-threaded
#: xz splits blocks by thread count and is not byte-stable).
XZ_PRESET = 9


@dataclass(frozen=True)
class CorpusFacts:
    plain_sha256: str
    plain_size: int
    lines: int


def corpus_facts(path: Path) -> CorpusFacts:
    digest = hashlib.sha256()
    size = 0
    lines = 0
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(block)
            size += len(block)
            lines += block.count(b"\n")
    return CorpusFacts(digest.hexdigest(), size, lines)


def compress_deterministic(src: Path, dst: Path) -> tuple[str, int]:
    """xz-compress ``src`` into ``dst`` with the fixed settings; return (sha256, size)."""
    tmp = dst.with_name(dst.name + ".partial")
    compressor = lzma.LZMACompressor(format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=XZ_PRESET)
    digest = hashlib.sha256()
    size = 0
    with src.open("rb") as fin, tmp.open("wb") as fout:
        def _emit(chunk: bytes) -> None:
            nonlocal size
            if chunk:
                fout.write(chunk)
                digest.update(chunk)
                size += len(chunk)

        for block in iter(lambda: fin.read(_CHUNK), b""):
            _emit(compressor.compress(block))
        _emit(compressor.flush())
    os.replace(tmp, dst)
    return digest.hexdigest(), size


def engine_version() -> str:
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
    if not match:
        raise RuntimeError("cannot read [project].version from pyproject.toml")
    return match.group(1)


def extract_corpus_from_image(image: str, dest: Path) -> None:
    """Copy the corpus the image bakes into ``dest`` (docker create + cp, no run)."""
    created = subprocess.run(
        ["docker", "create", image, "true"], capture_output=True, text=True, check=False
    )
    if created.returncode != 0:
        raise RuntimeError(f"docker create {image} failed: {created.stderr.strip()}")
    container = created.stdout.strip()
    try:
        copied = subprocess.run(
            ["docker", "cp", f"{container}:{IMAGE_CORPUS_PATH}", str(dest)],
            capture_output=True, text=True, check=False,
        )
        if copied.returncode != 0:
            raise RuntimeError(
                f"{image} carries no {IMAGE_CORPUS_PATH}: {copied.stderr.strip()}"
            )
    finally:
        subprocess.run(["docker", "rm", container], capture_output=True, check=False)


def render_asset_block(*, version: str, facts: CorpusFacts, xz_sha256: str, xz_size: int) -> str:
    tag = f"audit-wordlist-{version}"
    name = f"combined_audit_base-{version}.txt.xz"
    return (
        "AUDIT_WORDLIST = AuditWordlistAsset(\n"
        f'    release_tag="{tag}",\n'
        f'    asset_name="{name}",\n'
        "    url=(\n"
        '        "https://github.com/ADScanPro/adscan/releases/download/"\n'
        f'        "{tag}/{name}"\n'
        "    ),\n"
        f'    xz_sha256="{xz_sha256}",\n'
        f"    xz_size={xz_size:_},\n"
        '    plain_name="combined_audit_base.txt",\n'
        f'    plain_sha256="{facts.plain_sha256}",\n'
        f"    plain_size={facts.plain_size:_},\n"
        f"    lines={facts.lines:_},\n"
        f'    corpus_source="{version}",\n'
        ")"
    )


def rewrite_pin(module_text: str, block: str) -> str:
    pattern = re.compile(r"^AUDIT_WORDLIST = AuditWordlistAsset\(\n.*?^\)", re.S | re.M)
    if len(pattern.findall(module_text)) != 1:
        raise RuntimeError("cannot find exactly one AUDIT_WORDLIST block to rewrite")
    return pattern.sub(lambda _m: block, module_text, count=1)


def _asset_module_is_clean() -> bool:
    completed = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "status", "--porcelain", "--", str(ASSET_MODULE)],
        capture_output=True, text=True, check=False,
    )
    return completed.returncode == 0 and not completed.stdout.strip()


def pin_from_corpus(
    corpus: Path, version: str, *, cache_root: Path, dry_run: bool = False
) -> int:
    """Pin ``corpus`` for ``version``. 0 = unchanged or pinned; 1 = refused."""
    asset = load_asset()
    facts = corpus_facts(corpus)
    if facts.plain_sha256 == asset.plain_sha256 and facts.plain_size == asset.plain_size:
        print(
            f"The audit corpus is unchanged (sha256 {facts.plain_sha256[:16]}..., "
            f"pinned as {asset.release_tag}). Nothing to do; users keep their copy."
        )
        return 0
    tag = f"audit-wordlist-{version}"
    if asset.release_tag == tag:
        print(
            f"The pin already names {tag} but with a different corpus "
            f"(pinned {asset.plain_sha256[:16]}..., image {facts.plain_sha256[:16]}...). "
            "Refusing to repin the same tag; find out why the corpus changed within one version.",
            file=sys.stderr,
        )
        return 1
    try:
        published = _api_release(DEFAULT_REPO, tag)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"Could not check whether {tag} is already published: {exc}", file=sys.stderr)
        return 2
    if published is not None:
        print(
            f"{tag} is already published in {DEFAULT_REPO} but the pin does not name it. "
            "Refusing to pin over a published release; reconcile it by hand.",
            file=sys.stderr,
        )
        return 1
    dest_dir = cache_root / f"audit-wordlist-{version}"
    dest = dest_dir / f"combined_audit_base-{version}.txt.xz"
    print(f"The corpus changed: {facts.lines:,} entries, sha256 {facts.plain_sha256}.")
    if dry_run:
        print(f"Dry run: would compress to {dest} and pin {tag}.")
        return 0
    dest_dir.mkdir(parents=True, exist_ok=True)
    print(f"Compressing deterministically to {dest} (single-threaded, preset {XZ_PRESET}).")
    xz_sha256, xz_size = compress_deterministic(corpus, dest)
    block = render_asset_block(version=version, facts=facts, xz_sha256=xz_sha256, xz_size=xz_size)
    ASSET_MODULE.write_text(rewrite_pin(ASSET_MODULE.read_text(encoding="utf-8"), block), encoding="utf-8")
    print(f"Pinned {tag} (xz sha256 {xz_sha256}, {xz_size} bytes) in adscan_core/{ASSET_MODULE.name}.")
    print("Next: commit the pin, then run: python3 scripts/audit_wordlist_release.py publish")
    return 0


def render_delta_block(*, tag: str, version: str, facts: CorpusFacts, xz_sha256: str, xz_size: int) -> str:
    name = f"kaonashi14m_delta-{tag.rsplit('-', 1)[-1]}.txt.xz"
    return (
        "KAONASHI_DELTA = AuditWordlistAsset(\n"
        f'    release_tag="{tag}",\n'
        f'    asset_name="{name}",\n'
        "    url=(\n"
        '        "https://github.com/ADScanPro/adscan/releases/download/"\n'
        f'        "{tag}/{name}"\n'
        "    ),\n"
        f'    xz_sha256="{xz_sha256}",\n'
        f"    xz_size={xz_size:_},\n"
        '    plain_name="kaonashi14m_delta.txt",\n'
        f'    plain_sha256="{facts.plain_sha256}",\n'
        f"    plain_size={facts.plain_size:_},\n"
        f"    lines={facts.lines:_},\n"
        f'    corpus_source="{version}",\n'
        ")"
    )


def rewrite_delta_pin(module_text: str, block: str) -> str:
    pattern = re.compile(r"^KAONASHI_DELTA = AuditWordlistAsset\(\n.*?^\)", re.S | re.M)
    if len(pattern.findall(module_text)) != 1:
        raise RuntimeError("cannot find exactly one KAONASHI_DELTA block to rewrite")
    return pattern.sub(lambda _m: block, module_text, count=1)


def cmd_pin_delta(delta_file: Path, dry_run: bool) -> int:
    """Pin ``kaonashi14m_delta.txt`` (built by scripts/build_kaonashi14m_delta.sh).

    It belongs to the SAME release as the audit base (it is defined against that
    base), so it takes the base pin's tag and version.
    """
    if not dry_run and not _asset_module_is_clean():
        print(
            f"{ASSET_MODULE.relative_to(REPO_ROOT)} has uncommitted changes; commit or revert them first.",
            file=sys.stderr,
        )
        return 1
    base = load_asset()
    current = load_delta()
    facts = corpus_facts(delta_file)
    if facts.plain_sha256 == current.plain_sha256 and facts.plain_size == current.plain_size:
        print("The Kaonashi delta is unchanged. Nothing to do.")
        return 0
    if current.release_tag == base.release_tag and current.release_tag != "" and _published(base):
        print(
            f"{base.release_tag} is already published with a different delta; a changed delta "
            "needs the new base's tag (run pin-from-build for the new corpus first).",
            file=sys.stderr,
        )
        return 1
    dest_dir = Path.home() / ".cache" / "adscan" / "build-mirror" / f"audit-wordlist-{base.corpus_source}"
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = f"kaonashi14m_delta-{base.release_tag.rsplit('-', 1)[-1]}.txt.xz"
    print(f"The delta changed: {facts.lines:,} entries, sha256 {facts.plain_sha256}.")
    if dry_run:
        print(f"Dry run: would compress to {dest_dir / name} and pin it under {base.release_tag}.")
        return 0
    xz_sha256, xz_size = compress_deterministic(delta_file, dest_dir / name)
    block = render_delta_block(
        tag=base.release_tag, version=base.corpus_source, facts=facts, xz_sha256=xz_sha256, xz_size=xz_size
    )
    ASSET_MODULE.write_text(rewrite_delta_pin(ASSET_MODULE.read_text(encoding="utf-8"), block), encoding="utf-8")
    print(f"Pinned {name} (xz sha256 {xz_sha256}, {xz_size} bytes). Next: commit, then publish.")
    return 0


def _published(asset) -> bool:
    try:
        return _api_release(DEFAULT_REPO, asset.release_tag) is not None
    except (urllib.error.URLError, OSError, ValueError):
        return True  # cannot tell: be conservative and refuse to repin


def cmd_pin_from_build(image: Optional[str], corpus: Optional[Path], version: Optional[str], dry_run: bool) -> int:
    if not dry_run and not _asset_module_is_clean():
        print(
            f"{ASSET_MODULE.relative_to(REPO_ROOT)} has uncommitted changes; commit or revert them first.",
            file=sys.stderr,
        )
        return 1
    version = version or engine_version()
    cache_root = Path.home() / ".cache" / "adscan" / "build-mirror"
    if corpus is not None:
        return pin_from_corpus(corpus, version, cache_root=cache_root, dry_run=dry_run)
    cache_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache_root, prefix=".corpus-") as scratch:
        extracted = Path(scratch) / "combined_audit_base.txt"
        try:
            extract_corpus_from_image(image, extracted)
        except RuntimeError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        return pin_from_corpus(extracted, version, cache_root=cache_root, dry_run=dry_run)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=DEFAULT_REPO)
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("check", help="the published release matches the pin")
    verify = sub.add_parser("verify-file", help="a local .xz matches the pin")
    verify.add_argument("path", type=Path)
    publish = sub.add_parser("publish", help="verify a local .xz and publish it")
    publish.add_argument(
        "path", type=Path, nargs="?", help="the .xz (default: where pin-from-build wrote it)"
    )
    publish.add_argument("--delta", type=Path, help="the Kaonashi delta .xz (default: next to the base)")
    publish.add_argument("--dry-run", action="store_true")
    pin_delta = sub.add_parser("pin-delta", help="pin the Kaonashi14M delta built next to the base")
    pin_delta.add_argument("file", type=Path, help="kaonashi14m_delta.txt")
    pin_delta.add_argument("--dry-run", action="store_true")
    pin = sub.add_parser("pin-from-build", help="pin the corpus the release image bakes")
    source = pin.add_mutually_exclusive_group(required=True)
    source.add_argument("--image", help="the built candidate image, e.g. adscan/adscan-pro:X.Y.Z-candidate")
    source.add_argument("--corpus", type=Path, help="a combined_audit_base.txt already extracted")
    pin.add_argument("--version", help="engine version (default: pyproject.toml)")
    pin.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.mode == "check":
        return cmd_check(args.repo)
    if args.mode == "verify-file":
        return cmd_verify_file(args.path)
    if args.mode == "pin-delta":
        return cmd_pin_delta(args.file, args.dry_run)
    if args.mode == "pin-from-build":
        return cmd_pin_from_build(args.image, args.corpus, args.version, args.dry_run)
    return cmd_publish(args.path, args.repo, args.dry_run, args.delta)


if __name__ == "__main__":
    sys.exit(main())
