# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the Windows onefile ``adscan.exe`` (LITE).

This is the LONG-TERM Windows distribution target: a single file a sysadmin
downloads and runs, like PingCastle.exe. It builds ON TOP of the same inputs
as the validated folder-bundle assembled by ``scripts/build_adscan_windows.ps1``
(the embeddable-CPython + ``site\\`` + ``vendor\\`` + engine-source layout).

SEPARATE from the Linux ``adscan.spec`` on purpose:
  * entry point is ``adscan.py`` directly (no PyArmor pack, LITE strips ``pro/``),
  * NO Linux terminfo datas (Windows console needs none of it),
  * NO POSIX runtime paths (no opt-adscan tree, no usr-bin Chromium) — the
    Playwright browser is resolved from the exe's ``_MEIPASS`` by a Windows
    runtime hook,
  * the vendored native stack and its transitive pure-python deps are declared
    as hiddenimports so onefile analysis does not miss the runtime imports the
    embeddable ``._pth`` covers in the folder-bundle.

VALIDATED vs TODO
-----------------
VALIDATED (proven by the hand-assembled folder-bundle that compromised a domain):
  * the vendored-stack import set (aardwolf/aiosmb/asysocks/badauth/badldap/
    kerbad/pypykatz/winacl) and its transitive pure-python deps below,
  * the engine-source layout (adscan.py + adscan_internal + adscan_core, LITE).

TODO (author-only here; NOT yet proven end-to-end in onefile form):
  * embedded tool binaries under ``tools\\`` (hashcat/john/kerbrute/
    PKINITtools) and Chromium — the recipe stages the dirs; the actual pinned
    downloads are marked TODO in the recipe. The ``binaries``/``datas`` globs
    below pick them up once staged, but onefile packaging of large native
    tools has not been validated.
  * ``arc4`` and the ``bitstruct`` C accelerator are RDP-optional (aardwolf).
    They were NOT in the working bundle and RDP degraded gracefully; add them
    to the folder-bundle + ``hiddenimports`` if full RDP is required.
  * onefile end-to-end was intentionally NOT built/run in this change.
  * code-signing (``codesign_identity`` / an Authenticode step) is unset.
"""

import os

from PyInstaller.utils.hooks import collect_all, collect_submodules

# ---------------------------------------------------------------------------
# Data files embedded into the onefile archive (extracted to _MEIPASS at run).
# Only Windows-relevant, LITE-safe assets. NO pro/ templates, NO terminfo.
#
# Each source dir is verified to exist before being added. A hard-coded literal
# list here previously caused a PyInstaller ERROR (not a hard failure — the
# build proceeded and produced a BROKEN adscan.exe) when report_samples/ was
# missing from a checkout: report_samples/ ships the Client Deliverable Kit
# sample PDFs LITE shows the operator as a PRO upsell (see
# adscan_internal/cli/_sample_kit.py), so it is genuinely part of LITE — it was
# a public-repo sync misconfiguration (fixed in scripts/sync_public_repo.exclude
# and .forbidden) that dropped it, not a Windows-only asset. Warn and skip a
# missing dir instead of silently shipping a corrupt exe.
# ---------------------------------------------------------------------------
_REQUIRED_DATA_DIRS = [
    ("adscan_internal/services/report_design/_css", "adscan_internal/services/report_design/_css"),
    # The report faces (static woff2 + their OFL licences): every PDF is drawn
    # from them, and no render may fetch a font over the network.
    ("adscan_internal/services/report_design/_fonts", "adscan_internal/services/report_design/_fonts"),
    # The bundled Cytoscape scripts the route diagrams are laid out with. The
    # exposure report draws its routes through them and never fetches a script,
    # so without this dir the PDF keeps its step lists and loses the diagrams.
    ("adscan_internal/services/report_diagrams/vendor_js", "adscan_internal/services/report_diagrams/vendor_js"),
    ("adscan_internal/assets/logos", "adscan_internal/assets/logos"),
    ("adscan_internal/assets/demo_workspace", "adscan_internal/assets/demo_workspace"),
    # The Client Deliverable Kit sample PDFs (LITE's PRO-upsell preview) —
    # see the module note above.
    ("adscan_internal/assets/report_samples", "adscan_internal/assets/report_samples"),
    # assets/rules ships the hashcat effort-ladder rule files: the committed
    # best64.rule + OneRuleToRuleThemStill-10k.rule, AND — once the recipe has
    # fetched it into this dir — the full 48k OneRuleToRuleThemStill.rule (the
    # effort ladder's top rung, resolved module-relatively at runtime; a missing
    # 48k rule degrades to the committed 10k prefix).
    ("adscan_internal/assets/rules", "adscan_internal/assets/rules"),
    # assets/cracking holds john.conf (the John the Ripper rule ladder). It is
    # resolved via a module-relative path at runtime, so the onefile archive must
    # carry the data dir explicitly or Windows John cracking loses its ruleset.
    ("adscan_internal/assets/cracking", "adscan_internal/assets/cracking"),
    # The pinned country snapshot (CLDR + IANA tz) the environment language
    # profile reads to turn a country into its languages and seasons.
    ("adscan_core/directory_locale/data", "adscan_core/directory_locale/data"),
]

# The recipe stages the pinned 48k OneRuleToRuleThemStill.rule into the BUNDLE's
# copy of assets/rules, not the repo's (it is too large to commit). Read the
# bundle copy when the recipe exports it, or the top rung never reaches the .exe.
_rules_override = os.environ.get("ADSCAN_WIN_RULES")
if _rules_override and os.path.isdir(_rules_override):
    _REQUIRED_DATA_DIRS = [
        (_rules_override, _dest) if _dest == "adscan_internal/assets/rules" else (_src, _dest)
        for _src, _dest in _REQUIRED_DATA_DIRS
    ]

datas = []
for _src, _dest in _REQUIRED_DATA_DIRS:
    if os.path.isdir(_src):
        datas.append((_src, _dest))
    else:
        print(f"WARNING: '{_src}' is missing — skipping (the .exe will lack this asset).")

# Bundled wordlists + tool binaries, embedded only when the recipe has staged
# them (they are large and fetched by the recipe, not tracked in git). Guarded so
# the spec parses and builds even before Phase 4 staging.
#
# CRITICAL: PyInstaller runs from the REPO ROOT, but the recipe builds the merged
# combined_audit_base.txt and stages the tools INTO THE BUNDLE dir
# (dist/adscan-windows/{wordlists,tools}) — a DIFFERENT dir from the repo's own
# gitignored ./wordlists (which in CI holds only rockyou). A bare
# ``os.path.isdir("wordlists")`` therefore bundled the REPO's rockyou-only dir and
# silently DROPPED the 94M-line combined the recipe just built. The recipe now
# exports ADSCAN_WIN_WORDLISTS / ADSCAN_WIN_TOOLS with the absolute BUNDLE paths;
# read those, falling back to the repo-relative dir for a manual build that stages
# next to the spec.
_bundle_wordlists = os.environ.get("ADSCAN_WIN_WORDLISTS") or "wordlists"
_bundle_tools = os.environ.get("ADSCAN_WIN_TOOLS") or "tools"

# The wordlists dir carries ONE file: rockyou.txt.xz, the offline cracking
# floor (decompressed once into the user's wordlists dir on first use). The
# ~94M-line audit base, combined_audit_base.txt, is deliberately NOT embedded:
# it is a separate, SHA-256-pinned release asset (adscan_core/audit_wordlist_asset.py)
# the engine downloads or imports and verifies before use. Mapped to
# <_MEIPASS>/wordlists so _bundled_wordlists_dir() (cracking_wordlist_policy)
# resolves it.
if os.path.isdir(_bundle_wordlists):
    datas.append((_bundle_wordlists, "wordlists"))

binaries = []
# tools\ holds the embedded native helper binaries (hashcat/john/
# kerbrute/PKINITtools) and, when staged, the bundled Chromium. They are
# executables, so they go into `binaries` (marked as data-like via a nested
# dest dir); the Windows Playwright runtime hook points Chromium at _MEIPASS.
if os.path.isdir(_bundle_tools):
    for root, _dirs, files in os.walk(_bundle_tools):
        for fname in files:
            src = os.path.join(root, fname)
            # dest must be the tools-relative subpath (so <_MEIPASS>/tools/...),
            # NOT relative to CWD — the bundle dir may be an absolute path.
            dest = os.path.join("tools", os.path.relpath(root, _bundle_tools))
            binaries.append((src, dest))

# ---------------------------------------------------------------------------
# Hidden imports: the vendored native stack + its transitive PURE-PYTHON deps.
# In the folder-bundle these resolve via the embeddable ._pth; onefile analysis
# must be told about them explicitly.
# ---------------------------------------------------------------------------
hiddenimports = [
    # Vendored skelsec native AD stack (must match the ._pth in the recipe).
    "aardwolf",
    "aiosmb",
    "asysocks",
    "badauth",
    "badldap",
    "kerbad",
    "pypykatz",
    "winacl",
    # Transitive pure-python deps that had to be present in the working bundle.
    "unicrypto",
    "unicrypto.backends.pycryptodomex",
    "asn1crypto",
    "asn1tools",
    "pyparsing",
    "bitstruct",
    "unidns",
    "minidump",
    "aiowinreg",
    "aesedb",
    "pyperclip",
    "tabulate",
    "colorama",
    # Normal runtime deps.
    "Cryptodome",
    "cryptography",
    "cffi",
    "_cffi_backend",
    "pycparser",
    "h11",
    "dns",
    "dns.resolver",
    "rich",
    "pypdf",
    "msoffcrypto",
    "olefile",
    "questionary",
    "prompt_toolkit",
    "wcwidth",
    "PIL",
    "six",
    "tqdm",
    "jinja2",
    "certifi",
    "playwright",
    "playwright.sync_api",
    # Engine internals PyInstaller cannot always trace from a dynamic import.
    "adscan_internal.services.attack_graph_service",
    # The audit wordlist fetch/import (`adscan wordlists`, and the first-use
    # download before a real-world crack): imported lazily from the dispatcher.
    "adscan_internal.cli.wordlists_cmd",
    "adscan_internal.services.audit_wordlist_fetch",
    "adscan_internal.services.audit_wordlist_store",
    "adscan_core.audit_wordlist_asset",
    "lzma",
    "_lzma",
    # The graph store backend is imported lazily by its factory, and it is the
    # one module that needs the stdlib sqlite3 extension (_sqlite3.pyd).
    "sqlite3",
    "adscan_core.graph_store.sqlite_backend",
]

# The share secret engine's compiled extension, its password judge and the
# judge's pinned model, when the recipe installed the pinned wheel into site\
# (-SecretEngineWheelhouse). Imported only through a guarded import in its
# facade, so analysis must be told; absent, it is skipped.
try:
    import importlib.util as _ilu

    if _ilu.find_spec("adscan_secret_engine") is not None:
        _se_datas, _se_bins, _se_mods = collect_all("adscan_secret_engine")
        hiddenimports += ["adscan_secret_engine", "adscan_secret_engine._core", *_se_mods]
        datas += _se_datas
except Exception:  # noqa: BLE001 - optional component; the facade states its absence
    pass

# collect_submodules pulls in the deep module trees of the vendored stack so no
# dynamically-imported submodule is dropped from the onefile archive.
for _pkg in ("aardwolf", "aiosmb", "asysocks", "badauth", "badldap", "kerbad", "pypykatz", "winacl"):
    hiddenimports += collect_submodules(_pkg)

# The console/TUI layer (rich, questionary, prompt_toolkit) is reached through
# the output SSOT, not by a top-level static import PyInstaller can trace — a
# missing `rich` here is a HARD startup crash (ModuleNotFoundError on adscan.py
# line 3). collect_all also grabs each package's bundled DATA (rich ships its
# default theme/emoji tables), so a hiddenimport alone is not enough. Belt-and-
# suspenders: full module tree + data for every UI dependency.
for _ui_pkg in ("rich", "questionary", "prompt_toolkit", "wcwidth", "colorama"):
    # collect_all returns (datas, binaries, hiddenimports) — in THAT order.
    _datas, _bins, _mods = collect_all(_ui_pkg)
    datas += _datas
    binaries += _bins
    hiddenimports += _mods
hiddenimports += collect_submodules("unicrypto")
hiddenimports += collect_submodules("Cryptodome")
hiddenimports += collect_submodules("jinja2")
hiddenimports += collect_submodules("playwright")
# The directory-locale registry loads one data module per locale by name, and
# each references its password pack module: PyInstaller does not read names.
hiddenimports += collect_submodules("adscan_core.directory_locale")
hiddenimports += collect_submodules("adscan_core.password_locales")


# The recipe pip-installs the whole ``.[cli]`` dep tree (rich, questionary,
# playwright, impacket, …) into the bundle's ``site\`` with ``pip install
# --target`` — NOT into the build Python's own site-packages. PyInstaller runs
# under the build Python, so unless ``site\`` is on the analysis path it cannot
# import those deps and the onefile .exe dies at startup with
# ``ModuleNotFoundError: No module named 'rich'`` (adscan.py line 3). The recipe
# exports ADSCAN_WIN_SITE with the absolute site dir; fall back to the default
# -OutDir layout so a manual ``pyinstaller adscan.windows.spec`` still resolves.
import os as _os

_site_dir = _os.environ.get("ADSCAN_WIN_SITE") or _os.path.join(
    "dist", "adscan-windows", "site"
)

a = Analysis(
    ["adscan.py"],
    pathex=[
        # The vendored editable installs live under vendor\<lib>; keep them on
        # the analysis path so imports resolve the same way the ._pth does.
        "vendor/aardwolf",
        "vendor/aiosmb",
        "vendor/asysocks",
        "vendor/badauth",
        "vendor/badldap",
        "vendor/kerbad",
        "vendor/pypykatz",
        "vendor/winacl",
        # The whole pip-installed dependency tree (rich/questionary/playwright/
        # impacket/native transitive deps) lives here — MUST be on pathex.
        # It comes AFTER vendor/: the vendored libs must win over any PyPI copy.
        _site_dir,
    ],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=["pyinstaller_hooks"],
    hooksconfig={},
    # Reuse the pydantic-plugin disable hook (platform-neutral). The Playwright
    # runtime hook is Windows-specific and resolves the browser from _MEIPASS —
    # do NOT reuse the Linux pyinstaller_runtime_hook_playwright.py, which
    # hardcodes POSIX runtime paths (the opt-adscan tree + a usr-bin Chromium).
    runtime_hooks=[
        "pyinstaller_runtime_hook_disable_pydantic_plugins.py",
        "pyinstaller_runtime_hook_playwright_windows.py",
    ],
    excludes=[],
    noarchive=False,
    optimize=0,
)

# selenium (a transitive dependency) ships its selenium-manager helper for
# every platform. Only the Windows one can run here; the Linux and macOS
# binaries are dead weight inside a Windows executable.
def _foreign_platform_payload(dest: str) -> bool:
    norm = dest.replace("\\", "/").lower()
    return "selenium/webdriver/common/" in norm and any(
        f"/common/{plat}/" in norm for plat in ("linux", "linux-arm64", "linux-x86_64", "macos")
    )


a.binaries = [entry for entry in a.binaries if not _foreign_platform_payload(entry[0])]
a.datas = [entry for entry in a.datas if not _foreign_platform_payload(entry[0])]

pyz = PYZ(a.pure)

# Two distributions from ONE analysis:
#   * onefile (default): a single adscan.exe that unpacks itself into %TEMP% on
#     every launch;
#   * onedir (ADSCAN_WIN_ONEDIR=1): adscan\adscan.exe plus adscan\_internal\,
#     shipped as a zip. Nothing is unpacked at launch, the bundled Python and
#     Chromium files keep their original publisher signatures on disk, and
#     antivirus scans many ordinary files instead of one opaque archive.
# Both set sys._MEIPASS (onedir: the _internal dir), so every runtime resolver
# behaves the same in either form.
_ONEDIR = os.environ.get("ADSCAN_WIN_ONEDIR") == "1"

# Windows version resource (File > Properties > Details). An executable with no
# publisher, product or version metadata is one more thing that makes a tool
# look anonymous. The recipe writes the file from pyproject.toml's version.
_version_file = os.environ.get("ADSCAN_WIN_VERSION_FILE")
if not (_version_file and os.path.isfile(_version_file)):
    _version_file = None

_exe_common = dict(
    name="adscan",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    # UPX can corrupt some Windows native DLLs (and defenders flag it); leave
    # it off for the Windows onefile until validated.
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    # TODO(signing): set codesign_identity / add an Authenticode signing step in
    # the CI workflow so Windows SmartScreen does not block adscan.exe.
    codesign_identity=None,
    entitlements_file=None,
    version=_version_file,
)

if _ONEDIR:
    exe = EXE(pyz, a.scripts, [], exclude_binaries=True, **_exe_common)
    coll = COLLECT(
        exe,
        a.binaries,
        a.datas,
        strip=False,
        upx=False,
        upx_exclude=[],
        name="adscan",
    )
else:
    exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], **_exe_common)
