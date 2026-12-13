#!/usr/bin/env python3
"""Render the Windows section of a release's notes, from the build itself.

Used by the public ``windows-build.yml`` workflow. It appends, below the
curated CHANGELOG section, what a person downloading the Windows build needs to
decide whether to trust it:

* which file to download (the folder zip, or the single executable);
* why it is the size it is, measured from the folder build, component by
  component, so the numbers can never drift from the binary they describe;
* the SHA-256 of every asset and how to verify the build provenance
  attestation with ``gh attestation verify``;
* where the audit password list lives (a separate, SHA-256-pinned asset) and
  how to prepare an offline host.

A second mode renders the notes of the audit wordlist's own release.

Stdlib only: it runs on the GitHub Windows runner with the build Python, before
any dependency is installed, and imports nothing from the engine except the
dependency-free ``adscan_core.audit_wordlist_asset`` (by file path, so no
package import side effects).

The text is client-facing (it is the public release page) and follows the
``adscan-writing`` rules. Edit it there, never in the workflow YAML.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "ADScanPro/adscan"

#: The command an operator runs to fetch the audit list ahead of time, and to
#: import a copy downloaded elsewhere. Kept in step with the engine's CLI.
FETCH_COMMAND = "adscan wordlists install"
IMPORT_COMMAND = "adscan wordlists install --from .\\{asset_name}"


def import_command(asset) -> str:
    """The import command for ``asset``, with the real file name filled in."""
    return IMPORT_COMMAND.format(asset_name=asset.asset_name)


def _load_asset_module():
    path = REPO_ROOT / "adscan_core" / "audit_wordlist_asset.py"
    spec = importlib.util.spec_from_file_location("_adscan_audit_wordlist_asset", path)
    if spec is None or spec.loader is None:  # pragma: no cover - defensive
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------------
# Measurement
# --------------------------------------------------------------------------

#: (label, why it is there, path prefixes relative to the folder build's
#: _internal dir). Order is the order of the table. Anything matching no prefix
#: is the Python runtime and its libraries, so the rows always sum to the total.
COMPONENTS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "PDF report engine",
        "Chromium headless shell and its Playwright driver, so reports render with no browser installed",
        ("tools/ms-playwright/", "playwright/"),
    ),
    (
        "hashcat",
        "GPU password recovery",
        ("tools/hashcat/",),
    ),
    (
        "John the Ripper",
        "CPU password recovery for hosts with no GPU runtime",
        ("tools/john/",),
    ),
    (
        "rclone",
        "share content review",
        ("tools/rclone/",),
    ),
    (
        "kerbrute and PKINITtools",
        "Kerberos user discovery and certificate authentication",
        ("tools/kerbrute/", "tools/PKINITtools/"),
    ),
    (
        "rockyou password list",
        "offline cracking floor, compressed",
        ("wordlists/",),
    ),
)
PYTHON_LABEL = "Python runtime and libraries"
PYTHON_WHY = "the interpreter, the ADscan engine and its dependencies"


@dataclass(frozen=True)
class ComponentSize:
    label: str
    why: str
    size: int


def _iter_files(root: Path) -> Iterable[tuple[str, int]]:
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            full = Path(dirpath) / name
            try:
                size = full.stat().st_size
            except OSError:
                continue
            yield full.relative_to(root).as_posix(), size


def measure_components(onedir: Path) -> tuple[list[ComponentSize], int]:
    """Size on disk of each component of a folder build, and the total."""
    totals = {label: 0 for label, _why, _prefixes in COMPONENTS}
    python_total = 0
    grand_total = 0
    for rel, size in _iter_files(onedir):
        grand_total += size
        # PyInstaller >= 6 puts everything but the launcher under _internal/.
        inner = rel[len("_internal/"):] if rel.startswith("_internal/") else rel
        for label, _why, prefixes in COMPONENTS:
            if inner.startswith(prefixes):
                totals[label] += size
                break
        else:
            python_total += size
    rows = [
        ComponentSize(label, why, totals[label])
        for label, why, _prefixes in COMPONENTS
        if totals[label] > 0
    ]
    rows.append(ComponentSize(PYTHON_LABEL, PYTHON_WHY, python_total))
    return rows, grand_total


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(8 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def megabytes(size: int) -> str:
    return f"{size / 1_000_000:,.0f} MB"


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class AssetFile:
    name: str
    size: int
    sha256: str


def describe(path: Path) -> AssetFile:
    return AssetFile(path.name, path.stat().st_size, sha256_of(path))


def render_windows_section(
    *,
    version: str,
    zip_file: Optional[AssetFile],
    exe_file: Optional[AssetFile],
    components: list[ComponentSize],
    onedir_total: int,
    asset,
) -> str:
    """The Windows download section, as Markdown."""
    lines: list[str] = ["## Windows download", ""]
    files = [f for f in (zip_file, exe_file) if f is not None]
    if zip_file is not None:
        lines.append(
            f"Download `{zip_file.name}`, extract it and run `adscan\\adscan.exe`. "
            "Nothing is unpacked when it starts, so it opens faster than the single "
            "file, and antivirus software checks each file on its own instead of "
            "one large archive."
        )
        lines.append("")
    if exe_file is not None:
        lines.append(
            f"`{exe_file.name}` is the same build as one file. It unpacks itself "
            "into your temporary folder every time it starts."
        )
        lines.append("")
    if files:
        lines += ["| File | Size | SHA-256 |", "| --- | --- | --- |"]
        lines += [f"| `{f.name}` | {megabytes(f.size)} | `{f.sha256}` |" for f in files]
        lines.append("")

    lines += [
        "### Why it is this size",
        "",
        "ADscan has to run on a host with nothing installed and no internet "
        "access, so every program it calls ships inside. Measured on disk from "
        f"this build, {megabytes(onedir_total)} in total.",
        "",
        "| Component | Size on disk | Why it is there |",
        "| --- | --- | --- |",
    ]
    lines += [f"| {c.label} | {megabytes(c.size)} | {c.why} |" for c in components]
    lines.append("")

    lines += [
        "### Audit password list (separate download)",
        "",
        f"The real-world audit list ({asset.lines:,} entries, the same list the "
        f"Linux image of ADscan {asset.corpus_source} ships) is not inside the "
        "Windows build. ADscan downloads it the first time an audit crack needs it "
        "and accepts it only if its SHA-256 matches the value pinned in this build.",
        "",
        f"For a host with no internet access, download "
        f"[`{asset.asset_name}`]({asset.url}) ({megabytes(asset.xz_size)}) on a "
        f"connected machine, copy it across and run `{import_command(asset)}`. Or run "
        f"`{FETCH_COMMAND}` before the host goes offline. With `ADSCAN_OFFLINE=1` set, ADscan "
        "never downloads it. Cracking then uses rockyou and the report states the "
        "reduced coverage.",
        "",
        "Windows cracks with the same list as the Linux image of the same version. "
        "When a new version of ADscan ships a newer list, ADscan replaces the old one "
        f"and downloads the new one once ({megabytes(asset.xz_size)}).",
        "",
        f"SHA-256 of `{asset.asset_name}`",
        "",
        "```",
        asset.xz_sha256,
        "```",
        "",
    ]

    lines += [
        "### Verify the download",
        "",
        "Each file carries a build provenance attestation from this repository's "
        "public workflow. It proves which commit and which workflow run produced "
        "the file. With the GitHub CLI installed, run",
        "",
        "```",
    ]
    for f in files or [AssetFile("adscan.exe", 0, "")]:
        lines.append(f"gh attestation verify {f.name} --repo {REPOSITORY}")
    lines += [
        "```",
        "",
        "To compare the SHA-256 with the table above, in PowerShell",
        "",
        "```",
    ]
    for f in files or [AssetFile("adscan.exe", 0, "")]:
        lines.append(f"Get-FileHash .\\{f.name} -Algorithm SHA256")
    lines += [
        "```",
        "",
        "The executable is not Authenticode-signed yet. Until it is, the "
        "attestation is how to confirm a copy came from this repository.",
        "",
    ]
    del version  # rendered by the caller's title; kept for a stable signature
    return "\n".join(lines)


def render_wordlist_release(asset) -> str:
    """Notes for the audit wordlist's own release (tag ``asset.release_tag``)."""
    return "\n".join(
        [
            f"The audit password list the Windows build of ADscan downloads on first "
            f"use. It holds {asset.lines:,} entries in frequency order, the same "
            f"list the Linux image of ADscan {asset.corpus_source} ships, compressed "
            "with xz.",
            "",
            "ADscan fetches it on its own and checks it. Download it by hand only to "
            f"prepare a host with no internet access, then run `{import_command(asset)}` "
            "there. A later ADscan version that ships a newer list replaces this one "
            "and downloads the new list once.",
            "",
            "| File | Size | SHA-256 |",
            "| --- | --- | --- |",
            f"| `{asset.asset_name}` | {megabytes(asset.xz_size)} | `{asset.xz_sha256}` |",
            f"| decompressed `{asset.plain_name}` | {megabytes(asset.plain_size)} | `{asset.plain_sha256}` |",
            "",
        ]
    )


def write_sha256sums(files: list[AssetFile], dest: Path) -> None:
    dest.write_text(
        "".join(f"{f.sha256}  {f.name}\n" for f in files), encoding="utf-8"
    )


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="mode", required=True)

    win = sub.add_parser("windows", help="Windows section of a version release")
    win.add_argument("--version", required=True)
    win.add_argument("--changelog-notes", type=Path, help="curated CHANGELOG section to put first")
    win.add_argument("--zip", type=Path)
    win.add_argument("--exe", type=Path)
    win.add_argument("--onedir", type=Path, required=True, help="the folder build (dist/adscan)")
    win.add_argument("--out", type=Path, required=True)
    win.add_argument("--sha256sums", type=Path, help="also write a SHA256SUMS.txt here")

    wl = sub.add_parser("wordlist", help="notes of the audit wordlist release")
    wl.add_argument("--out", type=Path, required=True)

    args = parser.parse_args(argv)
    asset = _load_asset_module().AUDIT_WORDLIST

    if args.mode == "wordlist":
        args.out.write_text(render_wordlist_release(asset), encoding="utf-8")
        return 0

    zip_file = describe(args.zip) if args.zip else None
    exe_file = describe(args.exe) if args.exe else None
    if zip_file is None and exe_file is None:
        parser.error("pass --zip and/or --exe")
    components, total = measure_components(args.onedir)
    section = render_windows_section(
        version=args.version,
        zip_file=zip_file,
        exe_file=exe_file,
        components=components,
        onedir_total=total,
        asset=asset,
    )
    head = ""
    if args.changelog_notes and args.changelog_notes.is_file():
        head = args.changelog_notes.read_text(encoding="utf-8").strip() + "\n\n"
    args.out.write_text(head + section, encoding="utf-8")
    if args.sha256sums:
        write_sha256sums([f for f in (zip_file, exe_file) if f], args.sha256sums)
    return 0


if __name__ == "__main__":
    sys.exit(main())
