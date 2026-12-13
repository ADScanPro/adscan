"""Getting the audit cracking wordlist onto a Windows machine, once.

The Windows build does not embed ``combined_audit_base.txt`` (see
:mod:`adscan_core.audit_wordlist_asset`). This module is the operator-facing
half that puts it on disk:

* :func:`install_audit_wordlist` backs ``adscan wordlists install`` (and
  ``adscan check --fix`` on Windows): use what is on disk, import a file the
  operator copied (``--from``, works offline), or download the published asset.
* :func:`ensure_audit_wordlist_before_crack` is the first-use seam: right before
  a real-world crack on Windows, when the corpus is missing, it is fetched once
  per session (confirmation defaulting to Yes when interactive, unattended
  otherwise).
* :func:`windows_guidance_lines` is what the operator reads when it is missing.

The network is touched ONLY by :func:`download_audit_wordlist`, which refuses
under offline mode (``ADSCAN_OFFLINE`` / ``ADSCAN_NO_EXTERNAL``) and refuses to
fetch anything whose checksum the build does not pin. Integrity, decompression
and the verified marker belong to :mod:`audit_wordlist_store`; when the corpus
is still missing the crack falls back to rockyou and the report declares the
reduced coverage through the existing cracking-coverage block. Linux never
reaches any of this: its runtime image bakes the corpus in.
"""

from __future__ import annotations

from adscan_core import prompt_events as _prompt_events

import hashlib
import os
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Optional

from adscan_core import offline, telemetry
from adscan_core.audit_wordlist_asset import AuditWordlistAsset
from adscan_core.pal.platform import is_windows
from adscan_core.rich_output import (
    confirm_ask,
    create_progress,
    print_exception,
    print_info,
    print_instruction,
    print_success,
    print_warning,
)
from adscan_internal.interaction import is_non_interactive
from adscan_internal.services import audit_wordlist_store as store

#: Offline mode is on, so nothing was downloaded.
OFFLINE = "offline"
#: The download itself failed (network, HTTP, TLS); nothing was kept.
DOWNLOAD_FAILED = "download_failed"
#: The operator stopped the download; nothing was kept.
STOPPED = "stopped"

_DOWNLOAD_TIMEOUT_SECONDS = 60
_CHUNK = 1024 * 1024
_USER_AGENT = "ADscan"
_SESSION_FLAG = "_audit_wordlist_first_use_done"

#: The one line every "it is still missing" message ends with: what cracking
#: does without it, and that the report says so.
_CONTINUES = (
    "Password cracking continues with rockyou.txt, and the report declares "
    "the reduced coverage."
)


def _default_wordlists_dir() -> str:
    from adscan_core.pal.paths import wordlists_dir  # noqa: PLC0415

    return str(wordlists_dir())


def _mb(size: int) -> str:
    return f"{max(1, round(size / (1024 * 1024)))} MB"


def windows_guidance_lines(
    wordlists_dir: Optional[str] = None, *, asset: Optional[AuditWordlistAsset] = None
) -> list[str]:
    """The two ways to add the corpus on Windows, with the real folder."""
    asset = asset or store.current_asset()
    folder = wordlists_dir or _default_wordlists_dir()
    return [
        "To add it on a machine with internet access, run: adscan wordlists install "
        f"(or download {asset.asset_name} from {asset.url}).",
        f"On an offline machine, copy that file into {folder} or run: "
        "adscan wordlists install --from <path-to-file>. It is checked against "
        "its published checksum before it is used.",
    ]


def _print_guidance(wordlists_dir: str) -> None:
    for line in windows_guidance_lines(wordlists_dir):
        print_instruction(line)


def _open_url(url: str, timeout: float):
    """Open ``url`` for streaming. The only network call in this module."""
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310 - pinned https URL


def download_audit_wordlist(
    wordlists_dir: str,
    *,
    asset: Optional[AuditWordlistAsset] = None,
    progress: Optional[store.ProgressCallback] = None,
    stop_check: Optional[Callable[[], bool]] = None,
) -> store.StoreResult:
    """Download the published archive, verify it, install the corpus.

    Streams to a ``.partial`` file (never into memory), checks the pinned
    archive digest and size, renames atomically, then hands the archive to the
    store, which verifies the decompressed digest and deletes the archive.
    Nothing is left behind on any failure.
    """
    asset = asset or store.current_asset()
    refusal = _refusal_before_download(asset)
    if refusal is not None:
        return refusal
    dest_dir = Path(wordlists_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    needed = (asset.xz_size or 0) + (asset.plain_size or 0)
    if needed and not store.has_space_for(dest_dir, needed):
        return store.StoreResult(
            store.NO_SPACE,
            detail=f"not enough free disk space in {dest_dir} (about {_mb(needed)} needed)",
        )
    archive = dest_dir / asset.asset_name
    partial = dest_dir / (asset.asset_name + ".partial")
    digest = hashlib.sha256()
    done = 0
    try:
        with _open_url(asset.url, _DOWNLOAD_TIMEOUT_SECONDS) as response, open(
            partial, "wb"
        ) as out:
            length = response.headers.get("Content-Length") if response.headers else None
            total = int(length) if length and str(length).isdigit() else asset.xz_size
            cap = asset.xz_size or None
            while True:
                if stop_check is not None and stop_check():
                    raise _Stopped()
                chunk = response.read(_CHUNK)
                if not chunk:
                    break
                done += len(chunk)
                if cap is not None and done > cap:
                    raise _Oversized()
                digest.update(chunk)
                out.write(chunk)
                if progress is not None:
                    progress(done, total or 0)
    except _Stopped:
        store.remove_quietly(partial)
        return store.StoreResult(STOPPED, detail="the download was stopped")
    except _Oversized:
        store.remove_quietly(partial)
        return store.StoreResult(
            store.REJECTED, detail=f"{asset.asset_name} is larger than its published size"
        )
    except (urllib.error.URLError, OSError, ValueError) as exc:
        store.remove_quietly(partial)
        return store.StoreResult(DOWNLOAD_FAILED, detail=_describe(exc), error=exc)
    if digest.hexdigest() != asset.xz_sha256 or (asset.xz_size and done != asset.xz_size):
        store.remove_quietly(partial)
        return store.StoreResult(
            store.REJECTED, detail=f"{asset.asset_name} does not match its published checksum"
        )
    try:
        os.replace(partial, archive)
    except OSError as exc:
        store.remove_quietly(partial)
        return store.StoreResult(store.ERROR, detail=str(exc), error=exc)
    return store.install_from_file(
        str(archive), wordlists_dir, asset=asset, remove_source=True
    )


class _Stopped(Exception):
    pass


class _Oversized(Exception):
    pass


def _describe(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"the server answered HTTP {exc.code}"
    if isinstance(exc, urllib.error.URLError):
        return f"the server could not be reached ({exc.reason})"
    return str(exc) or type(exc).__name__


# --- rendering ----------------------------------------------------------------


def _outcome_line(result: store.StoreResult, *, source: str = "") -> str:
    """The one operator line for an outcome that did not install the corpus."""
    asset = store.current_asset()
    status = result.status
    if status == store.REJECTED:
        if source:
            return (
                f"{source} failed its integrity check ({result.detail}). "
                "Nothing was installed and the file was not used."
            )
        return (
            f"The audit wordlist failed its integrity check ({result.detail}). "
            "It was deleted and was not used."
        )
    if status == DOWNLOAD_FAILED:
        return f"Could not download the audit wordlist: {result.detail}."
    if status == OFFLINE:
        return (
            "The audit wordlist is not on this machine and offline mode is on, "
            "so it was not downloaded."
        )
    if status == store.PENDING_DIGEST:
        return (
            "This development build does not pin the audit wordlist checksum "
            "(AUDIT_WORDLIST.xz_sha256 is a placeholder), so "
            f"{asset.asset_name} is not downloaded or accepted."
        )
    if status == STOPPED:
        return "The audit wordlist download was stopped. Nothing was kept."
    if status == store.INVALID_SOURCE:
        return f"Could not import the audit wordlist: {result.detail}."
    if status == store.MISSING:
        return "The audit wordlist is not on this machine."
    if status == store.OUTDATED:
        return (
            "This version of ADscan uses a newer audit wordlist "
            f"({asset.release_tag}). The previous one ({result.detail}) was removed."
        )
    return f"Could not install the audit wordlist: {result.detail}."


def _report(
    result: store.StoreResult,
    wordlists_dir: str,
    *,
    source: str = "",
    continues: bool = False,
    guidance: bool = True,
) -> bool:
    """Render an outcome. True when the corpus is installed.

    ``continues`` adds what the crack does without it (the first-use seam);
    ``guidance`` adds the two ways to add it. A pending-digest build gets no
    guidance: nothing it says would be accepted.
    """
    if result.status == store.READY:
        print_success(f"Audit wordlist ready and verified: {result.path}")
        return True
    if result.error is not None and result.status in (store.ERROR, DOWNLOAD_FAILED):
        telemetry.capture_exception(result.error)
        print_exception(exception=result.error)
    line = _outcome_line(result, source=source)
    print_warning(f"{line} {_CONTINUES}" if continues else line)
    if guidance and result.status != store.PENDING_DIGEST:
        _print_guidance(wordlists_dir)
    return False


def _refusal_before_download(
    asset: Optional[AuditWordlistAsset] = None,
) -> Optional[store.StoreResult]:
    """Why a download must not even start (offline, unpinned build), or None."""
    asset = asset or store.current_asset()
    if offline.offline_mode_enabled():
        return store.StoreResult(OFFLINE, detail="offline mode is on")
    if not store.digest_is_pinned(asset.xz_sha256):
        return store.StoreResult(
            store.PENDING_DIGEST,
            detail="this build does not pin the audit wordlist archive checksum yet",
        )
    return None


def _download_with_progress(wordlists_dir: str, *, shell: Any = None) -> store.StoreResult:
    """Run the download as a stoppable long step with a progress bar."""
    from adscan_core.scan_control import scan_control  # noqa: PLC0415

    refusal = _refusal_before_download()
    if refusal is not None:
        return refusal
    asset = store.current_asset()
    size_note = f" ({_mb(asset.xz_size)})" if asset.xz_size else ""
    print_info(
        f"Downloading the audit wordlist{size_note}. This happens once; it is "
        "verified against its published checksum before it is used."
    )
    with scan_control().step(
        "audit_wordlist_download",
        label="Audit wordlist download",
        long=True,
        unit="MB",
        total=(asset.xz_size // (1024 * 1024)) or None,
        record_gap=False,  # the cracking-coverage block declares the gap
    ) as step:
        if is_non_interactive(shell):
            return download_audit_wordlist(wordlists_dir, stop_check=step.should_stop)
        with create_progress(show_time_remaining=True, transient=True) as bar:
            task = bar.add_task("Audit wordlist", total=asset.xz_size or None)

            def _tick(done: int, total: int) -> None:
                bar.update(task, completed=done, total=total or None)
                step.progress(done=done // (1024 * 1024))

            return download_audit_wordlist(
                wordlists_dir, progress=_tick, stop_check=step.should_stop
            )


def _available(wordlists_dir: str) -> bool:
    from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
        audit_base_is_available,
    )

    return audit_base_is_available(wordlists_dir)


# --- entry points ---------------------------------------------------------------


def install_audit_wordlist(
    wordlists_dir: Optional[str] = None,
    *,
    source: Optional[str] = None,
    shell: Any = None,
) -> bool:
    """Put the verified corpus on disk. The body of ``adscan wordlists install``.

    ``source`` imports a file the operator copied (the ``.xz`` or the plain
    corpus) and never needs the network. Without it: what is already on disk
    first, then the download. Returns True when the corpus is ready.
    """
    folder = wordlists_dir or _default_wordlists_dir()
    if source:
        print_info(f"Verifying and installing the audit wordlist from {source}.")
        return _report(store.install_from_file(source, folder), folder, source=source)
    local = store.prepare_local(folder)
    if local.status == store.READY:
        print_success(f"Audit wordlist already installed and verified: {local.path}")
        return True
    if local.status == store.OUTDATED:
        print_info(_outcome_line(local))
    elif local.status != store.MISSING:
        _report(local, folder, guidance=False)
    return _report(_download_with_progress(folder, shell=shell), folder)


def ensure_audit_wordlist_before_crack(shell: Any, wordlists_dir: str) -> None:
    """First-use seam: fetch the corpus once before a real-world crack on Windows.

    A no-op on Linux (the image bakes it in), for the rockyou profile, off the
    foreground thread (a background job never prints, prompts or downloads), and
    after the first call in a session. Never raises into the crack flow.
    """
    try:
        if not is_windows():
            return
        from adscan_internal.services.cracking_wordlist_policy import (  # noqa: PLC0415
            _uses_real_world_wordlists,
            shell_wordlist_profile,
        )

        if not _uses_real_world_wordlists(shell_wordlist_profile(shell)):
            return
        if threading.current_thread() is not threading.main_thread():
            return
        if getattr(shell, _SESSION_FLAG, False):
            return
        try:
            setattr(shell, _SESSION_FLAG, True)
        except Exception:  # noqa: BLE001 - a frozen shell still gets one attempt
            pass

        local = store.prepare_local(wordlists_dir)
        if local.status == store.READY:
            return
        if local.status == store.OUTDATED:
            print_info(_outcome_line(local))
        elif local.status != store.MISSING:
            _report(local, wordlists_dir, guidance=False)
        if _available(wordlists_dir):
            return  # a copy inside the executable covers it

        refusal = _refusal_before_download()
        if refusal is not None:
            _report(refusal, wordlists_dir, continues=True)
            return

        if not is_non_interactive(shell):
            asset = store.current_asset()
            size_note = f" ({_mb(asset.xz_size)}, once)" if asset.xz_size else " (once)"
            if not _prompt_events.ask_as("audit_wordlist_fetch.ensure_audit_wordlist_before_crack", confirm_ask)(
                "The audit wordlist is not on this machine. Download it now"
                f"{size_note}?",
                default=True,
            ):
                print_warning(f"The audit wordlist was not downloaded. {_CONTINUES}")
                _print_guidance(wordlists_dir)
                return

        _report(_download_with_progress(wordlists_dir, shell=shell), wordlists_dir, continues=True)
    except Exception as exc:  # noqa: BLE001 - never fail a crack over its wordlist
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


__all__ = [
    "DOWNLOAD_FAILED",
    "OFFLINE",
    "STOPPED",
    "download_audit_wordlist",
    "ensure_audit_wordlist_before_crack",
    "install_audit_wordlist",
    "windows_guidance_lines",
]
