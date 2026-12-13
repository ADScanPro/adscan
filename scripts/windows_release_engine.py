#!/usr/bin/env python3
"""Hand the compiled share secret engine from the private build to the public Windows release.

The Windows release is built and attested in the PUBLIC repository
(``.github/workflows/windows-build.yml``, authored in
``scripts/public_workflows/``), because a build provenance attestation is only
verifiable by the public when it comes from the public repository. The share
secret engine (``adscan_secret_engine``) is compiled from source that exists
only in the private repository. So, when a release is published:

1. the public workflow asks the private ``windows-release-engine.yml`` to build
   the engine wheel for that tag;
2. the private job reads the tag's ``SYNC_MANIFEST.json`` (written by
   ``scripts/sync_public_repo.sh``) to find the PRIVATE commit the release was
   synced from (``resolve-commit``), builds the wheel at exactly that commit,
   smoke-tests it against the Python reference and writes ``engine-build.json``
   beside it (``report-installed`` then ``handoff``);
3. the public build checks the handed-over wheel (``verify-handoff``), builds the
   bundle with ``-SecretEngineWheelhouse ... -Release`` and checks the bundle
   carries the same engine (``report-installed`` with the bundle's Python, then
   ``verify-bundle``).

Every check fails closed with a message that says what is wrong. Standard
library only: it runs with the build Python and with the bundle's embedded one.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Optional

#: The manifest schema the sync writes (``public_mirror_guards.MANIFEST_SCHEMA``).
MANIFEST_SCHEMA = "adscan.public_mirror_manifest/1"
#: The document the private job writes beside the wheel.
HANDOFF_SCHEMA = "adscan.windows_engine_handoff/1"
HANDOFF_NAME = "engine-build.json"
SUMS_NAME = "SHA256SUMS"
WHEEL_PATTERN = re.compile(r"^adscan_secret_engine-[0-9A-Za-z.+_-]+-cp312-abi3-win_amd64\.whl$")
TAG_PATTERN = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+(?:[.-][0-9A-Za-z.]+)?)$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
ENGINE_PACKAGE = "adscan_secret_engine"


class HandoffError(Exception):
    """A check failed; the message is what the operator reads."""


def version_of_tag(tag: str) -> str:
    """``v15.1.0`` -> ``15.1.0``; anything that is not a release tag is refused."""
    match = TAG_PATTERN.fullmatch(tag or "")
    if not match:
        raise HandoffError(f"not a release tag: {tag!r} (expected v<major>.<minor>.<patch>)")
    return match.group(1)


def resolve_commit(manifest: dict[str, Any]) -> str:
    """The private commit a public sync was made from, or a refusal."""
    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise HandoffError(f"SYNC_MANIFEST.json schema is {manifest.get('schema')!r}, expected {MANIFEST_SCHEMA!r}")
    source = manifest.get("source")
    if not isinstance(source, dict):
        raise HandoffError("SYNC_MANIFEST.json has no source block")
    if source.get("kind") != "commit":
        raise HandoffError(f"the release was synced from {source.get('kind')!r}, not a commit; it cannot be rebuilt")
    if source.get("mode") != "publish":
        raise HandoffError(f"SYNC_MANIFEST.json mode is {source.get('mode')!r}, not a public sync")
    commit = str(source.get("commit") or "").lower()
    if not COMMIT_PATTERN.fullmatch(commit):
        raise HandoffError(f"SYNC_MANIFEST.json names no full commit id: {source.get('commit')!r}")
    return commit


def pyproject_version(pyproject: Path) -> str:
    for line in pyproject.read_text(encoding="utf-8").splitlines():
        match = re.match(r'^version\s*=\s*"([^"]+)"', line)
        if match:
            return match.group(1)
    raise HandoffError(f"no version in {pyproject}")


def check_version(pyproject: Path, tag: str) -> str:
    want = version_of_tag(tag)
    have = pyproject_version(pyproject)
    if have != want:
        raise HandoffError(f"{pyproject} says {have}, the tag says {want}; refusing to build a mismatched release")
    return have


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def pinned_wheel(wheelhouse: Path) -> tuple[Path, str]:
    """The one engine wheel in ``wheelhouse``, checked against its SHA256SUMS."""
    wheels = sorted(p for p in wheelhouse.glob("*.whl"))
    if len(wheels) != 1:
        raise HandoffError(f"expected exactly one wheel in {wheelhouse}, found {len(wheels)}")
    wheel = wheels[0]
    if not WHEEL_PATTERN.fullmatch(wheel.name):
        raise HandoffError(f"{wheel.name} is not a win_amd64 abi3 {ENGINE_PACKAGE} wheel")
    sums = wheelhouse / SUMS_NAME
    if not sums.is_file():
        raise HandoffError(f"no {SUMS_NAME} in {wheelhouse}")
    first = sums.read_text(encoding="ascii").splitlines()[:1]
    parts = first[0].split() if first else []
    if len(parts) != 2 or parts[1] != wheel.name:
        raise HandoffError(f"{SUMS_NAME} does not pin {wheel.name}")
    actual = sha256_of(wheel)
    if actual != parts[0].lower():
        raise HandoffError(f"{wheel.name} does not match its pin ({actual})")
    return wheel, actual


def installed_engine_report() -> dict[str, str]:
    """What the running interpreter's engine says about itself."""
    import importlib  # noqa: PLC0415

    engine = importlib.import_module(ENGINE_PACKAGE)
    return {
        "engine_version": str(engine.__version__),
        "ruleset_version": str(engine.BUNDLED_RULESET_VERSION),
    }


def build_handoff(*, wheelhouse: Path, tag: str, commit: str, report: dict[str, Any]) -> dict[str, Any]:
    version_of_tag(tag)
    if not COMMIT_PATTERN.fullmatch(commit):
        raise HandoffError(f"not a full commit id: {commit!r}")
    wheel, digest = pinned_wheel(wheelhouse)
    for key in ("engine_version", "ruleset_version"):
        if not report.get(key):
            raise HandoffError(f"the engine report has no {key}")
    return {
        "schema": HANDOFF_SCHEMA,
        "tag": tag,
        "private_commit": commit,
        "wheel": wheel.name,
        "sha256": digest,
        "engine_version": str(report["engine_version"]),
        "ruleset_version": str(report["ruleset_version"]),
    }


def verify_handoff(*, wheelhouse: Path, handoff: dict[str, Any], tag: str) -> dict[str, Any]:
    if handoff.get("schema") != HANDOFF_SCHEMA:
        raise HandoffError(f"{HANDOFF_NAME} schema is {handoff.get('schema')!r}, expected {HANDOFF_SCHEMA!r}")
    if handoff.get("tag") != tag:
        raise HandoffError(f"the engine was built for {handoff.get('tag')!r}, this release is {tag!r}")
    wheel, digest = pinned_wheel(wheelhouse)
    if handoff.get("wheel") != wheel.name or handoff.get("sha256") != digest:
        raise HandoffError(f"{HANDOFF_NAME} names {handoff.get('wheel')!r}, not the wheel handed over")
    return handoff


def bundled_engine_files(onedir: Path) -> list[str]:
    """Compiled engine modules the folder build carries (PyInstaller puts them under _internal)."""
    return sorted(
        path.relative_to(onedir).as_posix()
        for path in onedir.rglob("*.pyd")
        if ENGINE_PACKAGE in path.relative_to(onedir).parts
    )


def verify_bundle(*, handoff: dict[str, Any], report: dict[str, Any], onedir: Path) -> list[str]:
    for key in ("engine_version", "ruleset_version"):
        if str(report.get(key)) != str(handoff.get(key)):
            raise HandoffError(
                f"the bundle's engine reports {key} {report.get(key)!r}, the handed-over wheel is {handoff.get(key)!r}"
            )
    files = bundled_engine_files(onedir)
    if not files:
        raise HandoffError(f"the folder build {onedir} carries no compiled {ENGINE_PACKAGE} module")
    return files


def _load_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HandoffError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise HandoffError(f"{path} is not a JSON object")
    return data


def _write_json(path: Path, data: dict[str, Any]) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("resolve-commit", help="print the private commit a release tag was synced from")
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--tag", required=True)

    p = sub.add_parser("check-version", help="pyproject.toml must carry the tag's version")
    p.add_argument("--pyproject", type=Path, default=Path("pyproject.toml"))
    p.add_argument("--tag", required=True)

    p = sub.add_parser("report-installed", help="run with the interpreter under test")
    p.add_argument("--out", type=Path, required=True)

    p = sub.add_parser("handoff", help="write engine-build.json beside the wheel")
    p.add_argument("--wheelhouse", type=Path, required=True)
    p.add_argument("--tag", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--engine-report", type=Path, required=True)

    p = sub.add_parser("verify-handoff", help="check the wheel the private build handed over")
    p.add_argument("--wheelhouse", type=Path, required=True)
    p.add_argument("--tag", required=True)

    p = sub.add_parser("verify-bundle", help="the bundle carries the handed-over engine")
    p.add_argument("--wheelhouse", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--onedir", type=Path, required=True)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "resolve-commit":
            version_of_tag(args.tag)
            print(resolve_commit(_load_json(args.manifest)))
        elif args.cmd == "check-version":
            print(check_version(args.pyproject, args.tag))
        elif args.cmd == "report-installed":
            report = installed_engine_report()
            _write_json(args.out, report)
            print(json.dumps(report, sort_keys=True))
        elif args.cmd == "handoff":
            handoff = build_handoff(
                wheelhouse=args.wheelhouse,
                tag=args.tag,
                commit=args.commit.lower(),
                report=_load_json(args.engine_report),
            )
            _write_json(args.wheelhouse / HANDOFF_NAME, handoff)
            print(json.dumps(handoff, sort_keys=True))
        elif args.cmd == "verify-handoff":
            handoff = verify_handoff(
                wheelhouse=args.wheelhouse,
                handoff=_load_json(args.wheelhouse / HANDOFF_NAME),
                tag=args.tag,
            )
            print(f"engine {handoff['engine_version']} (ruleset {handoff['ruleset_version']}) "
                  f"built from {handoff['private_commit'][:12]} for {handoff['tag']}: {handoff['wheel']}")
        elif args.cmd == "verify-bundle":
            files = verify_bundle(
                handoff=_load_json(args.wheelhouse / HANDOFF_NAME),
                report=_load_json(args.report),
                onedir=args.onedir,
            )
            print("bundle carries the engine: " + ", ".join(files))
    except HandoffError as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
