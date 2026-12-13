#Requires -Version 7.2
<#
.SYNOPSIS
    Assemble the ADscan Windows LITE bundle reproducibly, and optionally wrap it
    into a onefile adscan.exe with PyInstaller.

.DESCRIPTION
    Captures the hand-verified Windows bundle that compromised a domain on a
    Windows Server 2016 test host. The bundle shape (relative to -OutDir):

        py\        embeddable CPython 3.12 (python.exe + python312.zip + dlls),
                   with py\python312._pth edited to expose the app + deps + the
                   vendored native stack.
        site\      all third-party pip deps unpacked (Windows wheels).
        vendor\    the committed skelsec stack (aardwolf/aiosmb/asysocks/
                   badauth/badldap/kerbad/pypykatz/winacl).
        adscan.py + adscan_internal\ + adscan_core\   the engine source (LITE).
        wordlists\ tools\   staged data + embedded-binary dirs (Phase 4).

    The folder-bundle is the VALIDATED intermediate. Passing -OneFile builds the
    long-term distribution target (a single adscan.exe) on top of the SAME
    inputs, using adscan.windows.spec.

    Pinned + integrity-checked embeddable CPython mirrors the host-side
    build-mirror discipline (a pinned commit/version + a recorded sha256), so a
    silently-swapped interpreter fails the build instead of shipping.

    Idempotent, fail-fast, and echoes each step.

.PARAMETER OutDir
    Output bundle directory. Default: dist\adscan-windows.

.PARAMETER PythonVersion
    Embeddable CPython version to fetch. Default: 3.12.10.

.PARAMETER PythonSha256
    Expected sha256 of the embeddable zip. MUST be set to the real hash of the
    pinned download; the placeholder below fails the build unless -SkipHashCheck.

.PARAMETER OneFile
    Also build a onefile adscan.exe via adscan.windows.spec.

.PARAMETER OneDir
    Also build the folder distribution (adscan\adscan.exe + adscan\_internal\)
    via the same spec, and zip it as dist\adscan-<version>-windows-x64.zip.
    Nothing is unpacked at launch, so it starts faster than the onefile and
    keeps the bundled Python and Chromium files with their original signatures.

.PARAMETER SkipHashCheck
    Bypass the sha256 gate (dev only; NEVER in CI).

.PARAMETER SecretEngineWheelhouse
    Directory holding the adscan_secret_engine win_amd64 wheel and its SHA256SUMS,
    built with MSVC by native/share_secrets/scripts/build_wheel_windows.ps1 (private
    Windows CI). The wheel is verified against SHA256SUMS and installed into site\.

.PARAMETER Release
    A release bundle: refuse to build without -SecretEngineWheelhouse. A release
    never ships without the compiled share secret engine; only a development bundle
    may, and its engine then reports itself unavailable.

.EXAMPLE
    pwsh scripts\build_adscan_windows.ps1 -PythonSha256 <real-hash>

.EXAMPLE
    pwsh scripts\build_adscan_windows.ps1 -PythonSha256 <real-hash> -OneFile
#>

[CmdletBinding()]
param(
    [string]$OutDir = "dist/adscan-windows",
    [string]$PythonVersion = "3.12.10",
    # Pinned sha256 of python-3.12.10-embed-amd64.zip from python.org
    # (https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip).
    # If you bump -PythonVersion, pass the matching -PythonSha256 on the command
    # line (this default only matches 3.12.10).
    [string]$PythonSha256 = "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3",
    [switch]$OneFile,
    [switch]$OneDir,
    [switch]$SkipHashCheck,
    [string]$SecretEngineWheelhouse = "",
    [switch]$Release
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Step { param([string]$Message) Write-Host "==> $Message" -ForegroundColor Cyan }
function Fail { param([string]$Message) Write-Error $Message; exit 1 }

# A release bundle never ships without the compiled share secret engine: refuse
# before anything is downloaded or built.
if ($Release -and -not $SecretEngineWheelhouse) {
    Fail ("Release bundle refused: no -SecretEngineWheelhouse. A release must carry the compiled " +
          "share secret engine; build it with native\share_secrets\scripts\build_wheel_windows.ps1 " +
          "and pass its directory. Only a development bundle (no -Release) may be built without it.")
}

# --------------------------------------------------------------------------
# Pinned third-party tool binaries (Phase 4).
#
# Every entry is a PINNED version + official Windows x64 download URL + a
# recorded sha256, mirroring the embeddable-CPython gate above. To bump a
# version: change the URL and the matching *_SHA256 constant here (one edit
# per tool), nothing else. Do NOT swap in an unpinned "-current" URL.
# --------------------------------------------------------------------------

# hashcat 8.0.0 (https://github.com/hashcat/hashcat/releases/tag/v8.0.0). Same
# release the Linux images ship (Dockerfile.runtime HASHCAT_VERSION /
# HASHCAT_SHA256); keep the two in step. 8.0.0 also brings the Windows
# time-service mode (31300, added in 7.1.2) to the bundle.
$HashcatVersion = "8.0.0"
$HashcatUrl     = "https://github.com/hashcat/hashcat/releases/download/v$HashcatVersion/hashcat-$HashcatVersion.7z"
$HashcatSha256  = "9fa86e1bfd5dd898d3c83aa38a67b08db1ba5d2f5252dffa2af44a8c62585f49"

# John the Ripper 1.9.0-jumbo-1 win64 (https://www.openwall.com/john/)
$JohnUrl    = "https://www.openwall.com/john/k/john-1.9.0-jumbo-1-win64.7z"
$JohnSha256 = "ce05a898b72bb30c3c4f703e3ffcf25966c1b1801eb7e095030b44092ef92eaf"


# kerbrute 1.0.3 (bare .exe — https://github.com/ropnop/kerbrute/releases/tag/v1.0.3)
$KerbruteVersion = "1.0.3"
$KerbruteUrl     = "https://github.com/ropnop/kerbrute/releases/download/v$KerbruteVersion/kerbrute_windows_amd64.exe"
$KerbruteSha256  = "d18aa84b7bf0efde9c6b5db2a38ab1ec9484c59c5284c0bd080f5197bf9388b0"

# PKINITtools is a PYTHON project, NOT a compiled Windows binary. It ships as
# scripts (gettgtpkinit.py / getnthash.py) run by the embedded interpreter,
# staged from a pinned commit. There is no .exe to fetch — do not invent one.
$PkinitToolsRepo   = "https://github.com/dirkjanm/PKINITtools.git"
$PkinitToolsCommit = "0f0cfa542b0348609ad494713e84744234b2d3b0"

# OneRuleToRuleThemStill.rule — the full 48,414-rule set (effort-ladder top rung).
# Only the 10k prefix (OneRuleToRuleThemStill-10k.rule) is committed under
# adscan_internal/assets/rules/; the full rule is too large to commit and is a
# managed download. The Linux runtime resolves it from the managed rules dir
# (operator-installed, with a fallback to the bundled 10k). On Windows we fetch it
# at build time into the bundled assets/rules/ dir so the onefile .exe carries the
# top rung. Best-effort: if the fetch fails, the build continues and the effort
# ladder falls back to the committed 10k prefix (mirroring the Linux fallback).
# Upstream: https://github.com/stealthsploit/OneRuleToRuleThemStill
$OneRuleName = "OneRuleToRuleThemStill.rule"
$OneRuleCommit = "f9dc938283d3c320d197174b3f2f0da2e5b1fb3f"
$OneRuleUrl  = "https://raw.githubusercontent.com/stealthsploit/OneRuleToRuleThemStill/$OneRuleCommit/OneRuleToRuleThemStill.rule"
# Pinned to the commit above (48,439 lines), integrity-checked like every
# other download in this recipe. A mismatch fails the build.
$OneRuleSha256 = "3c807cc550fa7d2380dcd58f1950c480f7dddb83ef7fee86a54711a10fd83023"

# rockyou.txt, the offline cracking floor embedded in the bundle (xz). Same
# source and sha256 as wordlists/manifest.json, which the Linux image uses.
$RockyouUrl    = "https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt"
$RockyouSha256 = "6dfa76aa0e02303994fd1062d0ac983f0b69ece5474d85a5bba36362e19c1076"

# The Kaonashi14M delta (GNU GPL v3), embedded in the bundle as its own file with
# its licence and notice beside it. Same URL and digest as KAONASHI_DELTA in
# adscan_core/audit_wordlist_asset.py (a contract test keeps them equal): the
# second asset of the audit wordlist release, already xz-compressed.
$KaonashiDeltaName   = "kaonashi14m_delta-2026.11.txt.xz"
$KaonashiDeltaUrl    = "https://github.com/ADScanPro/adscan/releases/download/audit-wordlist-2026.11/kaonashi14m_delta-2026.11.txt.xz"
$KaonashiDeltaSha256 = "e1a97f0984f98e4d0d0ec049af49616cd7de25c2df998fcc6f1fb9e0b3da5ed2"

function Get-PinnedFile {
    <#
      Download $Url into $OutFile (cached: reuse if present) and verify its
      sha256 against $Sha256. Fail-fast on mismatch. Idempotent.
    #>
    param(
        [Parameter(Mandatory)] [string]$Url,
        [Parameter(Mandatory)] [string]$OutFile,
        [Parameter(Mandatory)] [string]$Sha256,
        [string]$Label = ""
    )
    $name = if ($Label) { $Label } else { Split-Path -Leaf $OutFile }
    if (-not (Test-Path $OutFile)) {
        Write-Step "Downloading pinned $name"
        Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
    } else {
        Write-Step "Reusing cached $name"
    }
    if ($SkipHashCheck) {
        Write-Warning "sha256 gate BYPASSED for $name (-SkipHashCheck). Never do this in CI."
        return
    }
    $actual = (Get-FileHash -Algorithm SHA256 -Path $OutFile).Hash.ToLower()
    if ($actual -ne $Sha256.ToLower()) {
        Fail "sha256 mismatch for $name. expected=$Sha256 actual=$actual"
    }
    Write-Step "Verified $name (sha256 ok)"
}

function Expand-Archive7z {
    <#
      Extract a .7z archive using an available 7-Zip CLI (7z / 7za / 7zr).
      hashcat and John ship as .7z, which Expand-Archive cannot read.
    #>
    param(
        [Parameter(Mandatory)] [string]$Archive,
        [Parameter(Mandatory)] [string]$DestDir
    )
    $sevenZip = $null
    foreach ($exe in @("7z", "7z.exe", "7za", "7za.exe", "7zr", "7zr.exe")) {
        $cmd = Get-Command $exe -ErrorAction SilentlyContinue
        if ($cmd) { $sevenZip = $cmd.Source; break }
    }
    if (-not $sevenZip) {
        Fail "A 7-Zip CLI (7z/7za/7zr) is required to extract $Archive but none was found on PATH. Install 7-Zip and retry."
    }
    New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
    & $sevenZip x $Archive "-o$DestDir" -y | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "7-Zip extraction failed for $Archive (exit $LASTEXITCODE)." }
}

# Resolve the repo root (this script lives in scripts\).
$RepoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Push-Location $RepoRoot
try {
    $Bundle = Join-Path $RepoRoot $OutDir
    $PyDir = Join-Path $Bundle "py"
    $SiteDir = Join-Path $Bundle "site"
    $VendorDir = Join-Path $Bundle "vendor"

    # The BUILD interpreter (a full CPython 3.12 with pip on PATH — e.g.
    # actions/setup-python) drives pip / playwright / PyInstaller. It is DISTINCT
    # from the embeddable python we unpack into py\ (the runtime, which ships no
    # pip). Both are CPython 3.12 so wheels are ABI-compatible.
    $BuildPy = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $BuildPy) { $BuildPy = (Get-Command python3 -ErrorAction SilentlyContinue).Source }
    if (-not $BuildPy) { Fail "No build Python found on PATH (need a full CPython 3.12 with pip; e.g. actions/setup-python)." }
    Write-Step "Using build Python: $BuildPy"
    & $BuildPy -m pip --version
    if ($LASTEXITCODE -ne 0) { Fail "The build Python has no working pip: $BuildPy" }

    Write-Step "Repo root: $RepoRoot"
    Write-Step "Bundle out: $Bundle"

    # -- (a) Pinned + integrity-checked embeddable CPython -------------------
    $EmbedName = "python-$PythonVersion-embed-amd64.zip"
    $EmbedUrl = "https://www.python.org/ftp/python/$PythonVersion/$EmbedName"
    $CacheDir = Join-Path $env:LOCALAPPDATA "adscan\build-mirror"
    $EmbedZip = Join-Path $CacheDir "$EmbedName"

    New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null
    if (-not (Test-Path $EmbedZip)) {
        Write-Step "Downloading pinned embeddable CPython $PythonVersion"
        Invoke-WebRequest -Uri $EmbedUrl -OutFile $EmbedZip -UseBasicParsing
    } else {
        Write-Step "Reusing cached $EmbedName"
    }

    if ($SkipHashCheck) {
        Write-Warning "sha256 gate BYPASSED (-SkipHashCheck). Never do this in CI."
    } elseif ([string]::IsNullOrWhiteSpace($PythonSha256) -or $PythonSha256 -eq "REPLACE_WITH_REAL_SHA256_OF_EMBEDDABLE_ZIP") {
        Fail "PythonSha256 is not set. Pin the real sha256 of $EmbedName (or pass -SkipHashCheck for a dev run)."
    } else {
        Write-Step "Verifying embeddable CPython sha256"
        $actual = (Get-FileHash -Algorithm SHA256 -Path $EmbedZip).Hash.ToLower()
        if ($actual -ne $PythonSha256.ToLower()) {
            Fail "sha256 mismatch for $EmbedName. expected=$PythonSha256 actual=$actual"
        }
    }

    Write-Step "Reset bundle dir"
    if (Test-Path $Bundle) { Remove-Item -Recurse -Force $Bundle }
    New-Item -ItemType Directory -Force -Path $PyDir | Out-Null
    Expand-Archive -Path $EmbedZip -DestinationPath $PyDir -Force

    # The attack graph's working store (adscan_core\graph_store) is stdlib
    # sqlite3, which the embeddable distribution carries as two files in its
    # root. Without them every scan fails at its first collection stage, so a
    # bundle missing either is broken, not degraded.
    foreach ($sqliteFile in @("_sqlite3.pyd", "sqlite3.dll")) {
        if (-not (Test-Path (Join-Path $PyDir $sqliteFile))) {
            Fail "Embeddable CPython is missing $sqliteFile (needed by the graph store)."
        }
    }

    # -- (b) Create site\ and pip install the project + deps ------------------
    New-Item -ItemType Directory -Force -Path $SiteDir | Out-Null
    # SSOT of the vendored (locally maintained) native stack. pip ignores
    # [tool.uv.sources], so ".[cli]" pulls the PyPI copies of these libs into
    # site\; they are removed right after the install and the ._pth lists
    # vendor\<lib> BEFORE site\ (guard: tests/unit/test_windows_build_recipe.py).
    $VendorLibs = @("aardwolf","aiosmb","asysocks","badauth","badldap","kerbad","pypykatz","winacl")

    Write-Step "pip install project + deps into site\ (from pyproject.toml/uv.lock)"
    # IMPORTANT: install with the BUILD Python (a full CPython with pip on PATH,
    # e.g. actions/setup-python), NOT the embeddable python we just unpacked into
    # py\. The Windows embeddable distribution ships WITHOUT pip and does not load
    # a get-pip'd pip cleanly ("No module named pip"), so using it here silently
    # left site\ EMPTY and PyInstaller later failed for missing deps. The
    # embeddable is the RUNTIME interpreter for the bundle; the build interpreter
    # ($BuildPy, resolved at the top) is what assembles site\. Both are CPython
    # 3.12 → the cp312 win_amd64 wheels pip resolves are ABI-correct.
    # The project's runtime deps (cli extra) unpacked into site\. Fail-fast: an
    # empty site\ is a broken bundle, not a warning.
    & $BuildPy -m pip install --target $SiteDir ".[cli]"
    if ($LASTEXITCODE -ne 0) { Fail "pip install .[cli] --target site\ failed (exit $LASTEXITCODE)." }
    if (-not (Get-ChildItem -Path $SiteDir -ErrorAction SilentlyContinue | Select-Object -First 1)) {
        Fail "site\ is empty after pip install — no dependencies were staged."
    }
    # Remove the PyPI copies of the vendored libs (they would shadow vendor\).
    Write-Step "Remove PyPI copies of vendored libs from site\"
    foreach ($lib in $VendorLibs) {
        Remove-Item -Recurse -Force (Join-Path $SiteDir $lib) -ErrorAction SilentlyContinue
        Get-ChildItem -Path $SiteDir -Directory -Filter "$lib-*.dist-info" -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force
    }
    foreach ($lib in $VendorLibs) {
        if (Test-Path (Join-Path $SiteDir $lib)) {
            Fail "Vendored lib '$lib' is still present in site\ after removal; it would shadow vendor\$lib."
        }
        if (Get-ChildItem -Path $SiteDir -Directory -Filter "$lib-*.dist-info" -ErrorAction SilentlyContinue) {
            Fail "dist-info of vendored lib '$lib' is still present in site\."
        }
    }
    # The vendored editable native stack, installed as plain packages into site\
    # is NOT needed — the ._pth exposes vendor\<lib> directly. We only need the
    # transitive pure-python deps, which ".[cli]" above pulls in.

    # Harden against Windows Defender: remove site\impacket\examples\.
    # Defender's real-time engine (on by default) quarantines impacket's
    # examples/ scripts (ntlmrelayx.py / dcsync.py / atexec.py / secretsdump.py)
    # on sight, and the quarantine can cascade to deleting impacket\__init__.py,
    # which breaks "from impacket import tds" (MSSQL) at runtime. ADscan imports
    # only impacket.tds / .ntlm / .structure — never examples/ — so deleting it
    # shrinks the AV surface with ZERO capability loss. Confirmed live on a
    # Windows Server 2016 test host (Defender deleted impacket files under the
    # bundle). Best-effort: absent examples/ (already stripped, or a slimmer
    # wheel) is not an error.
    Write-Step "Remove site\impacket\examples\ (Windows Defender AV hardening)"
    $ImpacketExamples = Join-Path $SiteDir "impacket\examples"
    if (Test-Path $ImpacketExamples) {
        Remove-Item -Recurse -Force $ImpacketExamples
    }

    # Share secret engine: the PINNED compiled wheel, verified against the
    # SHA256SUMS written from its pin. Its source is private and never built here.
    if ($SecretEngineWheelhouse) {
        Write-Step "Install the verified share secret engine wheel into site\"
        $SumsFile = Join-Path $SecretEngineWheelhouse "SHA256SUMS"
        if (-not (Test-Path $SumsFile)) { Fail "No SHA256SUMS in $SecretEngineWheelhouse." }
        $Pinned = (Get-Content $SumsFile | Select-Object -First 1) -split "\s+"
        if ($Pinned.Count -lt 2 -or $Pinned[1] -notlike "adscan_secret_engine-*-cp312-abi3-win_amd64.whl") {
            Fail "SHA256SUMS in $SecretEngineWheelhouse does not name a win_amd64 abi3 adscan_secret_engine wheel."
        }
        $EngineWheel = Join-Path $SecretEngineWheelhouse $Pinned[1]
        if (-not (Test-Path $EngineWheel)) { Fail "Pinned wheel $($Pinned[1]) is not in $SecretEngineWheelhouse." }
        $Actual = (Get-FileHash -Algorithm SHA256 $EngineWheel).Hash.ToLowerInvariant()
        if ($Actual -ne $Pinned[0].ToLowerInvariant()) { Fail "Secret engine wheel does not match its pin ($Actual)." }
        & $BuildPy -m pip install --no-index --no-deps --target $SiteDir $EngineWheel
        if ($LASTEXITCODE -ne 0) { Fail "pip install of the secret engine wheel failed (exit $LASTEXITCODE)." }
    } else {
        Write-Step "Development bundle without -SecretEngineWheelhouse: it carries no share secret engine"
    }

    # -- (c) Copy vendor\ and the engine source (LITE: exclude pro\) ---------
    Write-Step "Copy vendored native stack"
    New-Item -ItemType Directory -Force -Path $VendorDir | Out-Null
    foreach ($lib in $VendorLibs) {
        Copy-Item -Recurse -Force (Join-Path $RepoRoot "vendor\$lib") (Join-Path $VendorDir $lib)
    }

    Write-Step "Copy engine source (LITE)"
    Copy-Item -Force (Join-Path $RepoRoot "adscan.py") (Join-Path $Bundle "adscan.py")
    Copy-Item -Recurse -Force (Join-Path $RepoRoot "adscan_core") (Join-Path $Bundle "adscan_core")
    Copy-Item -Recurse -Force (Join-Path $RepoRoot "adscan_internal") (Join-Path $Bundle "adscan_internal")
    # LITE strips pro\ — remove it after copy.
    $ProDir = Join-Path $Bundle "adscan_internal\pro"
    if (Test-Path $ProDir) {
        Write-Step "Strip pro\ (LITE)"
        Remove-Item -Recurse -Force $ProDir
    }

    # -- (d) Write py\python312._pth with the exact validated lines ----------
    # Relative to the py\ dir: '..' is the bundle root.
    Write-Step "Write py\python312._pth"
    $pthLines = @(
        "python312.zip",
        ".",
        "#import site",
        ".",
        ".."
    ) + @($VendorLibs | ForEach-Object { "../vendor/$_" }) + @(
        "../site",
        "import site"
    )
    $pthPath = Join-Path $PyDir "python312._pth"
    Set-Content -Path $pthPath -Value $pthLines -Encoding ascii

    # -- (e) Stage wordlists\ and tools\ (Phase 4 embedded binaries) ---------
    Write-Step "Stage wordlists\ and tools\"
    $WordlistsDir = Join-Path $Bundle "wordlists"
    $ToolsDir = Join-Path $Bundle "tools"
    if (Test-Path $WordlistsDir) { Remove-Item -Recurse -Force $WordlistsDir }
    New-Item -ItemType Directory -Force -Path $WordlistsDir | Out-Null
    New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null

    # The bundle carries ONE wordlist: rockyou.txt, xz-compressed, as the offline
    # floor so cracking works out of the box on an air-gapped host. The ~94M-line
    # audit base (combined_audit_base.txt) is deliberately NOT embedded: it is
    # published once as its own release asset, pinned by SHA-256 in
    # adscan_core/audit_wordlist_asset.py, and the engine downloads it (or imports
    # a pre-staged copy) and verifies it before use. Embedding it is what made the
    # .exe a near-gigabyte single file. Nothing from the repo's own gitignored
    # wordlists\ is copied: on a dev checkout that dir holds the 970 MB combined,
    # which would silently land in the binary.
    #
    # Pinned like every other download in this recipe: a fixed URL plus a
    # recorded sha256 (the same pair wordlists/manifest.json records for Linux).
    # A mismatch FAILS the build: shipping without the floor would leave Windows
    # cracking with no wordlist at all, which is the 15.0.0 defect this fixes.
    Write-Step "Stage rockyou.txt (pinned) as the offline cracking floor"
    $RockyouCache = Join-Path $CacheDir "rockyou.txt"
    Get-PinnedFile -Url $RockyouUrl -OutFile $RockyouCache -Sha256 $RockyouSha256 -Label "rockyou.txt"
    $CompressPy = @'
import lzma, os, shutil, sys
src, dst = sys.argv[1], sys.argv[2]
tmp = dst + ".partial"
with open(src, "rb") as fin, lzma.open(tmp, "wb", preset=9) as fout:
    shutil.copyfileobj(fin, fout, length=8 * 1024 * 1024)
os.replace(tmp, dst)
print("compressed %s -> %s (%d -> %d bytes)" % (
    os.path.basename(src), os.path.basename(dst),
    os.path.getsize(src), os.path.getsize(dst)))
'@
    & $BuildPy -c $CompressPy $RockyouCache (Join-Path $WordlistsDir "rockyou.txt.xz")
    if ($LASTEXITCODE -ne 0) { Fail "xz compression of rockyou.txt failed (exit $LASTEXITCODE)." }

    # The Kaonashi14M delta: fetched pinned (a mismatch FAILS the build), staged
    # as kaonashi14m_delta.txt.xz and decompressed once on first use, like rockyou.
    # Its GPL text and modified-version notice travel beside it.
    Write-Step "Stage the Kaonashi14M delta (pinned) with its licence and notice"
    $KaonashiCache = Join-Path $CacheDir $KaonashiDeltaName
    Get-PinnedFile -Url $KaonashiDeltaUrl -OutFile $KaonashiCache -Sha256 $KaonashiDeltaSha256 -Label $KaonashiDeltaName
    Copy-Item -Force $KaonashiCache (Join-Path $WordlistsDir "kaonashi14m_delta.txt.xz")
    foreach ($pair in @(
        @("NOTICE.txt", "kaonashi14m_delta.NOTICE.txt"),
        @("LICENSE-GPL-3.0.txt", "kaonashi14m_delta.LICENSE-GPL-3.0.txt"))) {
        $src = Join-Path $RepoRoot ("licenses\kaonashi\" + $pair[0])
        if (-not (Test-Path $src)) { Fail "missing ${src}: the Kaonashi delta must not ship without its licence." }
        Copy-Item -Force $src (Join-Path $WordlistsDir $pair[1])
    }

    # Fetch the full 48k OneRuleToRuleThemStill.rule (effort-ladder top rung) into
    # the bundled assets/rules/ dir. Only the 10k prefix is committed; the full
    # rule is a managed download. Best-effort — on failure the effort ladder falls
    # back to the committed 10k prefix (mirroring the Linux managed-rule fallback).
    Write-Step "Stage full OneRuleToRuleThemStill.rule (48k top rung)"
    $RulesAssetDir = Join-Path $Bundle "adscan_internal\assets\rules"
    $OneRuleDest = Join-Path $RulesAssetDir $OneRuleName
    New-Item -ItemType Directory -Force -Path $RulesAssetDir | Out-Null
    if (Test-Path $OneRuleDest) {
        Write-Step "OneRuleToRuleThemStill.rule already staged"
    } else {
        # Pinned commit + sha256, fetched like every other pinned download: a
        # failed download or a hash mismatch FAILS the build (Get-PinnedFile),
        # it is never downgraded to a warning. A mismatching cached copy is
        # deleted so the next run downloads it again instead of reusing it.
        $OneRuleCache = Join-Path $CacheDir $OneRuleName
        try {
            Get-PinnedFile -Url $OneRuleUrl -OutFile $OneRuleCache -Sha256 $OneRuleSha256 -Label $OneRuleName
        } catch {
            Remove-Item -Force $OneRuleCache -ErrorAction SilentlyContinue
            throw
        }
        Copy-Item -Force $OneRuleCache $OneRuleDest
        Write-Step "Staged $OneRuleName into assets\rules\"
    }

    # -- Phase 4: fetch the pinned tool binaries + Chromium into tools\ ------
    # Each download is pinned (URL + sha256 constants at the top of this script)
    # and verified before use, mirroring the embeddable-CPython gate. Downloads
    # are cached under $CacheDir; staging into tools\ is idempotent (each tool
    # dir is reset before extraction). A hash mismatch fails the build.
    $DlDir = Join-Path $CacheDir "phase4"
    New-Item -ItemType Directory -Force -Path $DlDir | Out-Null

    # hashcat (.7z) -> tools\hashcat\  (needed: hashcat-<ver>\hashcat.exe + its
    # OpenCL/ data dirs, so the WHOLE extracted tree is kept).
    Write-Step "Stage hashcat $HashcatVersion"
    $HashcatArchive = Join-Path $DlDir "hashcat-$HashcatVersion.7z"
    Get-PinnedFile -Url $HashcatUrl -OutFile $HashcatArchive -Sha256 $HashcatSha256 -Label "hashcat $HashcatVersion"
    $HashcatOut = Join-Path $ToolsDir "hashcat"
    if (Test-Path $HashcatOut) { Remove-Item -Recurse -Force $HashcatOut }
    Expand-Archive7z -Archive $HashcatArchive -DestDir $HashcatOut
    # Sanity: hashcat-<ver>\hashcat.exe must exist inside the extracted tree.
    if (-not (Test-Path (Join-Path $HashcatOut "hashcat-$HashcatVersion\hashcat.exe"))) {
        Fail "hashcat.exe not found under $HashcatOut after extraction."
    }
    # The upstream hashcat archive is cross-platform: every kernel module ships
    # twice, as a Windows .dll AND a Linux .so, plus the Linux hashcat.bin. The
    # Linux half is dead weight on Windows (~60 MB compressed in the 15.0.0 .exe)
    # and a pile of ELF files inside a Windows binary only looks odd to anyone
    # who opens it. Drop it; every .dll stays.
    $HashcatTree = Join-Path $HashcatOut "hashcat-$HashcatVersion"
    $linuxOnly = @(Get-ChildItem -Path $HashcatTree -Recurse -File -Filter "*.so")
    $hashcatBin = Join-Path $HashcatTree "hashcat.bin"
    if (Test-Path $hashcatBin) { $linuxOnly += Get-Item $hashcatBin }
    # 8.x splits the Linux frontend into hashcat.bin + libhashcat.so.<major>,
    # which the "*.so" filter above does not match.
    $linuxOnly += @(Get-ChildItem -Path $HashcatTree -File -Filter "libhashcat.so*")
    $linuxBytes = ($linuxOnly | Measure-Object -Property Length -Sum).Sum
    $linuxOnly | Remove-Item -Force
    Write-Step ("Removed {0} Linux-only hashcat files ({1:N1} MB)" -f $linuxOnly.Count, ($linuxBytes / 1MB))
    if (-not (Test-Path (Join-Path $HashcatTree "modules\module_01000.dll"))) {
        Fail "hashcat Windows modules missing after removing the Linux .so files."
    }
    # 8.x reads wordlists through a feed plugin; without it -a 0 cannot run.
    if (-not (Test-Path (Join-Path $HashcatTree "feeds\feed_wordlist.dll"))) {
        Fail "hashcat wordlist feed (feeds\feed_wordlist.dll) missing from the bundle."
    }

    # John the Ripper jumbo (.7z) -> tools\john\. The WHOLE run\ dir must be
    # bundled: run\john.exe plus its cygwin runtime DLLs (cyg*.dll) live there.
    Write-Step "Stage John the Ripper (jumbo, win64)"
    $JohnArchive = Join-Path $DlDir "john-1.9.0-jumbo-1-win64.7z"
    Get-PinnedFile -Url $JohnUrl -OutFile $JohnArchive -Sha256 $JohnSha256 -Label "John the Ripper 1.9.0-jumbo-1"
    $JohnOut = Join-Path $ToolsDir "john"
    if (Test-Path $JohnOut) { Remove-Item -Recurse -Force $JohnOut }
    Expand-Archive7z -Archive $JohnArchive -DestDir $JohnOut
    if (-not (Test-Path (Join-Path $JohnOut "john-1.9.0-jumbo-1-win64\run\john.exe"))) {
        Fail "john.exe not found under $JohnOut\...\run after extraction."
    }
    # The in-process hash extractors (services/cracking/artifact_hash_extract.py)
    # replaced every ``*2john`` converter; John's own binary, john.conf, rules and
    # charsets stay for the Windows CPU cracking fallback. Drop the converter
    # scripts so no ``*2john`` ships (structural test:
    # tests/unit/test_no_2john_converters_in_runtime.py).
    Get-ChildItem -Path (Join-Path $JohnOut "john-1.9.0-jumbo-1-win64\run") -Filter "*2john*" |
        Remove-Item -Force -ErrorAction SilentlyContinue

    # kerbrute (bare .exe) -> tools\kerbrute\kerbrute.exe (no archive).
    Write-Step "Stage kerbrute $KerbruteVersion"
    $KerbruteOut = Join-Path $ToolsDir "kerbrute"
    if (Test-Path $KerbruteOut) { Remove-Item -Recurse -Force $KerbruteOut }
    New-Item -ItemType Directory -Force -Path $KerbruteOut | Out-Null
    $KerbruteExe = Join-Path $KerbruteOut "kerbrute.exe"
    Get-PinnedFile -Url $KerbruteUrl -OutFile $KerbruteExe -Sha256 $KerbruteSha256 -Label "kerbrute $KerbruteVersion"

    # PKINITtools (PYTHON scripts, not a binary) -> tools\PKINITtools\.
    # Cloned at a pinned commit and run by the embedded interpreter. If the repo
    # already carries a copy under reference\ / vendor\, prefer that; otherwise
    # clone the pinned commit. git is required only for this step.
    Write-Step "Stage PKINITtools (Python scripts @ $PkinitToolsCommit)"
    $PkinitOut = Join-Path $ToolsDir "PKINITtools"
    if (Test-Path $PkinitOut) { Remove-Item -Recurse -Force $PkinitOut }
    $PkinitLocal = Join-Path $RepoRoot "reference\PKINITtools"
    if (Test-Path (Join-Path $PkinitLocal "gettgtpkinit.py")) {
        Write-Step "Copying PKINITtools from reference\PKINITtools"
        Copy-Item -Recurse -Force $PkinitLocal $PkinitOut
    } else {
        $git = Get-Command git -ErrorAction SilentlyContinue
        if (-not $git) {
            Fail "PKINITtools is not under reference\PKINITtools and git is not on PATH. Install git or vendor PKINITtools at commit $PkinitToolsCommit."
        }
        $PkinitTmp = Join-Path $DlDir "PKINITtools-clone"
        if (Test-Path $PkinitTmp) { Remove-Item -Recurse -Force $PkinitTmp }
        & git clone $PkinitToolsRepo $PkinitTmp
        if ($LASTEXITCODE -ne 0) { Fail "git clone of PKINITtools failed." }
        & git -C $PkinitTmp checkout --quiet $PkinitToolsCommit
        if ($LASTEXITCODE -ne 0) { Fail "git checkout of PKINITtools commit $PkinitToolsCommit failed." }
        Remove-Item -Recurse -Force (Join-Path $PkinitTmp ".git")
        Copy-Item -Recurse -Force $PkinitTmp $PkinitOut
        Remove-Item -Recurse -Force $PkinitTmp
    }
    if (-not (Test-Path (Join-Path $PkinitOut "gettgtpkinit.py"))) {
        Fail "gettgtpkinit.py not found under $PkinitOut after staging."
    }

    # Chromium for Playwright. Playwright pins its own Chromium revision for the
    # installed playwright wheel (==1.60.0, from pyproject.toml), so there is no
    # stable direct-download URL to pin here — the canonical, version-correct way
    # is to let Playwright fetch the matching build. Point it at the bundle's
    # tools\ms-playwright, which the Windows runtime hook
    # (pyinstaller_runtime_hook_playwright_windows.py) resolves at launch.
    Write-Step "Install Playwright-pinned Chromium into tools\ms-playwright"
    $MsPlaywrightDir = Join-Path $ToolsDir "ms-playwright"
    New-Item -ItemType Directory -Force -Path $MsPlaywrightDir | Out-Null
    $env:PLAYWRIGHT_BROWSERS_PATH = $MsPlaywrightDir
    # playwright was installed into site\ via --target, NOT into the build python,
    # so `$BuildPy -m playwright` alone raises "No module named playwright". Point
    # PYTHONPATH at site\ so the build interpreter can run the bundle's OWN pinned
    # playwright CLI (==1.60.0) — which downloads the Chromium revision matched to
    # that exact wheel into tools\ms-playwright.
    $prevPyPath = $env:PYTHONPATH
    $env:PYTHONPATH = if ($prevPyPath) { "$SiteDir$([IO.Path]::PathSeparator)$prevPyPath" } else { $SiteDir }
    try {
        # --only-shell: the PDF engine launches headless with no channel, which
        # Playwright serves from the chromium-headless-shell build. A plain
        # `install chromium` ALSO fetches the full headed Chromium, which the
        # 15.0.0 .exe carried unused (~200 MB of its ~760 MB).
        & $BuildPy -m playwright install --only-shell chromium
        $pwExit = $LASTEXITCODE
    } finally {
        $env:PYTHONPATH = $prevPyPath
    }
    if ($pwExit -ne 0) {
        Fail "playwright install chromium failed (exit $pwExit). PDF rendering needs Chromium under tools\ms-playwright."
    }

    # RDP-optional: arc4 + the bitstruct C accelerator were NOT in the working
    # bundle and RDP degraded gracefully. Add them (pip wheels) only if full RDP
    # is required.

    Write-Step "Folder bundle assembled: $Bundle"

    # -- (f) Optional PyInstaller distributions (onefile and/or onedir) -----
    if ($OneFile -or $OneDir) {
        # The deps were pip-installed into $SiteDir (--target), NOT into the
        # build Python's site-packages. PyInstaller's Analysis runs under the
        # build Python, so it can only import those deps (rich/questionary/…) if
        # $SiteDir is on its analysis path. Export it for the spec's pathex —
        # without this the .exe dies at startup with
        # "ModuleNotFoundError: No module named 'rich'".
        $env:ADSCAN_WIN_SITE = $SiteDir
        # PyInstaller runs from the repo root, but the staged wordlists and tools
        # live in the BUNDLE dir. Point the spec at the bundle dirs.
        $env:ADSCAN_WIN_WORDLISTS = $WordlistsDir
        $env:ADSCAN_WIN_TOOLS = $ToolsDir
        # The rules dir as staged in the BUNDLE: the repo copy lacks the pinned
        # 48k OneRuleToRuleThemStill.rule fetched above, so the spec must read
        # this one or the effort ladder's top rung never reaches the .exe.
        $env:ADSCAN_WIN_RULES = $RulesAssetDir
        Write-Step "PyInstaller analysis path (deps): $SiteDir"
        Write-Step "PyInstaller wordlists: $WordlistsDir  tools: $ToolsDir  rules: $RulesAssetDir"

        # Windows version resource (publisher, product, version), from the single
        # version SSOT in pyproject.toml.
        $verLine = Select-String -Path (Join-Path $RepoRoot "pyproject.toml") -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
        if (-not $verLine) { Fail "Could not read [project].version from pyproject.toml" }
        $AppVersion = $verLine.Matches[0].Groups[1].Value
        $nums = @(($AppVersion -split '[^0-9]+') | Where-Object { $_ -ne "" } | Select-Object -First 4)
        while ($nums.Count -lt 4) { $nums += "0" }
        $verTuple = ($nums -join ", ")
        $VersionFile = Join-Path $Bundle "file_version_info.txt"
        $versionInfo = @"
VSVersionInfo(
  ffi=FixedFileInfo(filevers=($verTuple), prodvers=($verTuple), mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'ADscan'),
      StringStruct('FileDescription', 'ADscan - Active Directory security assessment'),
      StringStruct('FileVersion', '$AppVersion'),
      StringStruct('InternalName', 'adscan'),
      StringStruct('LegalCopyright', 'ADscan. Business Source License 1.1.'),
      StringStruct('OriginalFilename', 'adscan.exe'),
      StringStruct('ProductName', 'ADscan'),
      StringStruct('ProductVersion', '$AppVersion')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"@
        Set-Content -Path $VersionFile -Value $versionInfo -Encoding utf8NoBOM
        $env:ADSCAN_WIN_VERSION_FILE = $VersionFile

        if ($OneFile) {
            Write-Step "Building onefile adscan.exe via adscan.windows.spec"
            $env:ADSCAN_WIN_ONEDIR = "0"
            & $BuildPy -m PyInstaller "adscan.windows.spec" --noconfirm
            if ($LASTEXITCODE -ne 0) { Fail "PyInstaller onefile build failed (exit $LASTEXITCODE)." }
            Write-Step "onefile build finished (see dist\adscan.exe)"
        }
        if ($OneDir) {
            Write-Step "Building the folder distribution via adscan.windows.spec"
            $env:ADSCAN_WIN_ONEDIR = "1"
            try {
                & $BuildPy -m PyInstaller "adscan.windows.spec" --noconfirm
                if ($LASTEXITCODE -ne 0) { Fail "PyInstaller onedir build failed (exit $LASTEXITCODE)." }
            } finally {
                $env:ADSCAN_WIN_ONEDIR = "0"
            }
            $OneDirOut = Join-Path $RepoRoot "dist\adscan"
            if (-not (Test-Path (Join-Path $OneDirOut "adscan.exe"))) { Fail "onedir build produced no dist\adscan\adscan.exe." }
            # Zip with 7-Zip (already required above): Compress-Archive is slow on
            # a ~1 GB tree and has historically mangled large archives. The zip
            # holds a top-level adscan\ folder so extracting it is self-contained.
            $ZipOut = Join-Path $RepoRoot "dist\adscan-$AppVersion-windows-x64.zip"
            if (Test-Path $ZipOut) { Remove-Item -Force $ZipOut }
            $sevenZip = (Get-Command 7z -ErrorAction SilentlyContinue)
            if (-not $sevenZip) { Fail "7-Zip (7z) is required to zip the folder distribution." }
            Push-Location (Join-Path $RepoRoot "dist")
            try {
                & $sevenZip.Source a -tzip -mx=7 $ZipOut "adscan" | Out-Null
                if ($LASTEXITCODE -ne 0) { Fail "7-Zip failed to create $ZipOut (exit $LASTEXITCODE)." }
            } finally {
                Pop-Location
            }
            Write-Step ("Folder distribution zipped: {0} ({1:N1} MB)" -f $ZipOut, ((Get-Item $ZipOut).Length / 1MB))
        }
    }

    Write-Step "Done."
}
finally {
    Pop-Location
}
