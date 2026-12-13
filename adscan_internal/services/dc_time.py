"""Read the wall-clock time of a Domain Controller via multiple channels.

Decouples "where does DC time come from" from "how do we apply it locally".
Reading is pre-auth, no priv, no shell-out for the primary path.

Channel order (best-effort, returns first success):
    1. SMB Negotiate (aiosmb)  — pre-auth, no creds, 445 always open on DC.
                                  Reads SystemTime from NEGOTIATE_PROTOCOL_RESPONSE.
    2. NTP (ntpdate/ntpdig)    — fast in corporate envs; fails in many HTB/lab
                                  scenarios where UDP/123 is filtered or absent.
    3. Samba ``net time``      — legacy RPC fallback (srvsvc.NetRemoteTOD); kept
                                  for environments where SMB Negotiate refuses
                                  before delivering a response (rare). Requires
                                  a *separate* timezone query to convert the
                                  DC's local time back to UTC — see the channel
                                  implementation for the full gymnastics.

The aiosmb path is the primary because:
    - Pre-auth, no creds needed.
    - 445 is always reachable on a working DC.
    - aiosmb is a vendored async library — coherent with the LDAP/Kerberos
      stack and no SO-level binary dependency.
    - ``SystemTime`` is FILETIME with 100ns precision (returned as UTC datetime).

This module ONLY reads DC time. Applying the reading to the local system is
the caller's responsibility (cli/kerberos.py drives that via the host helper
``set_system_time`` op).

Posture detection:
    Time-read failures are NOT a posture signal — they reflect transport
    reachability, not AD hardening. This module does not emit ``PostureSignal``.
    All failures route through ``telemetry.capture_exception`` and verbose
    debug logging only.
"""
from __future__ import annotations

import asyncio
import re
import time
from adscan_core.cross_loop_lock import CrossLoopLock
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any

from adscan_core import telemetry
from adscan_core.reporting.clock_frame import (
    CLOCK_SYNC_KEY,
    build_clock_sync_record,
    merge_clock_sync_record,
)
from adscan_core.rich_output import (
    mark_sensitive,
    print_info_debug,
    print_success_verbose,
    print_warning,
    print_warning_debug,
)
from adscan_core.rich_output import print_exception


class DCTimeChannel(str, Enum):
    """Channel used to read the wall-clock time of a DC."""

    SMB_NEGOTIATE = "smb_negotiate"
    NTP = "ntp"
    NET_TIME = "net_time"


@dataclass(frozen=True)
class DCTimeReading:
    """A successful DC time reading.

    Attributes:
        when_utc: Timezone-aware UTC datetime reported by the DC.
        channel: Which channel returned the reading.
        rtt_ms: Roundtrip time of the read in milliseconds (sanity check).
        server_endpoint: The ``ip:port`` (or ``ip``) that responded, for logging.
    """

    when_utc: datetime
    channel: DCTimeChannel
    rtt_ms: int
    server_endpoint: str


class DCTimeChannelError(RuntimeError):
    """Raised when a single channel attempt fails."""


class DCTimeUnavailable(RuntimeError):
    """Raised when every configured channel failed to read DC time."""


# ----- Diagnostics ----------------------------------------------------------


def _describe_exception(exc: Any) -> str:
    """Render an aiosmb exception/error tuple with enough detail to debug.

    aiosmb routinely returns ``err`` objects whose ``__str__`` is empty
    (typed exceptions without an explicit message, or NoneType-style
    wrappers); we surface the type name and a repr to give the operator
    a real diagnostic instead of an empty trailing colon in the log.
    """
    if exc is None:
        return "None"
    type_name = type(exc).__name__
    try:
        text = str(exc).strip()
    except Exception:  # noqa: BLE001 — defensive: __str__ can raise
        text = ""
    if not text:
        try:
            text = repr(exc)
        except Exception:  # noqa: BLE001 — defensive: __repr__ can raise
            text = "<unrepresentable>"
    return f"{type_name}: {text}"


# ----- Channel 1: SMB Negotiate (primary) -----------------------------------


async def _tcp_port_open(ip: str, port: int, timeout: float = 2.0) -> bool:
    """Quick TCP connect check (no SMB protocol).

    Distinguishes "port filtered/closed" from "aiosmb library issue"
    when the higher-level SMB Negotiate fails — useful diagnostic when
    a previous SMB-heavy operation may have left state in a weird place.

    Args:
        ip: IPv4 address of the target.
        port: TCP port to probe (typically 445).
        timeout: Soft timeout in seconds for the connect attempt.

    Returns:
        True if a TCP connection could be established, False otherwise.
        Never raises — this is a best-effort pre-check.
    """
    writer = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
        return True
    except Exception:  # noqa: BLE001 — pre-check must never raise
        return False
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:  # noqa: BLE001 — best effort
                pass


async def _do_smb_negotiate_read(
    dc_ip: str, *, port: int = 445, timeout: float = 5.0
) -> DCTimeReading:
    """Single SMB Negotiate read attempt.

    Lives separately from ``get_dc_time_via_smb_negotiate`` so the retry
    wrapper can call it without losing exception context across attempts.

    Raises:
        DCTimeChannelError: On TCP unreachable, SMB connect failure,
            SMB negotiate failure, or missing ``SystemTime``.
    """
    # Import lazily — aiosmb is a heavy dependency we do not want to pay for
    # when the caller only needs the NTP/net-time channels.
    from aiosmb.commons.connection.target import SMBTarget
    from aiosmb.connection import SMBConnection

    # Pre-check: a fast TCP connect tells us whether 445 is reachable at all.
    # If aiosmb later returns an empty error, this gives the operator a real
    # signal that the DC is reachable but the SMB stack is unhappy.
    if not await _tcp_port_open(dc_ip, port, timeout=min(2.0, timeout)):
        raise DCTimeChannelError(
            f"TCP {dc_ip}:{port} unreachable (pre-check failed)"
        )

    target = SMBTarget(ip=dc_ip, port=port, timeout=int(max(1, timeout)))
    conn = SMBConnection(gssapi=None, target=target, preserve_gssapi=False)
    start = time.monotonic()
    try:
        async with conn:
            _, err = await conn.connect()
            if err is not None:
                raise DCTimeChannelError(
                    f"SMB connect failed: {_describe_exception(err)}"
                ) from err
            res, rply, err = await conn.negotiate(protocol_test=True)
            if not res or rply is None or err is not None:
                detail = _describe_exception(err) if err is not None else "no rply"
                raise DCTimeChannelError(f"SMB negotiate failed: {detail}")
            system_time = getattr(getattr(rply, "command", None), "SystemTime", None)
            if system_time is None:
                raise DCTimeChannelError(
                    "SMB negotiate response missing SystemTime"
                )
            # aiosmb parses FILETIME via ``timestamp2datetime`` which returns
            # a naive UTC datetime. Force timezone awareness so callers can
            # compute offsets safely.
            if system_time.tzinfo is None:
                system_time = system_time.replace(tzinfo=timezone.utc)
            rtt_ms = int((time.monotonic() - start) * 1000)
            return DCTimeReading(
                when_utc=system_time,
                channel=DCTimeChannel.SMB_NEGOTIATE,
                rtt_ms=rtt_ms,
                server_endpoint=f"{dc_ip}:{port}",
            )
    except DCTimeChannelError:
        raise
    except Exception as exc:
        raise DCTimeChannelError(
            f"SMB negotiate channel error: {_describe_exception(exc)}"
        ) from exc


# ----- Engagement scope -------------------------------------------------------
#
# A clock read is a contact with the time source (the pre-auth SMB2 NEGOTIATE,
# or an NTP / ``net time`` query the HOST HELPER sends from its own process,
# which no in-process check can see). So each channel asks the engagement-scope
# SSOT first, describing what it opens: an excluded domain controller is
# never read, and the caller falls back to the in-memory Kerberos offset.

_SCOPE_REFUSAL = "the time source is excluded from the engagement scope"

#: Time sources whose refusal was already announced (plain strings: no loop- or
#: session-bound object is kept).
_SCOPE_REFUSALS_ANNOUNCED: set[str] = set()


def _time_source_in_scope(dc_ip: str, *, smb_negotiate: bool = False) -> bool:
    """Whether the engagement scope lets the clock be read from ``dc_ip`` (quiet).

    The channel says what it opens and the scope SSOT derives the rest: an NTP
    exchange, or (``smb_negotiate``) an SMB negotiate that never opens a
    session. Fails closed: a verdict that cannot be computed reads the clock
    from nobody.
    """
    try:
        from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
            Contact,
            session_host_verdict,
        )

        contact = Contact("smb", negotiate_only=True) if smb_negotiate else Contact("ntp")
        return bool(session_host_verdict(host=dc_ip, contact=contact).allowed)
    except Exception as exc:  # noqa: BLE001
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def _require_time_source_in_scope(dc_ip: str, *, smb_negotiate: bool = False) -> None:
    """Raise :class:`DCTimeChannelError` when ``dc_ip`` may not be read for time."""
    if not _time_source_in_scope(dc_ip, smb_negotiate=smb_negotiate):
        raise DCTimeChannelError(_SCOPE_REFUSAL)


async def get_dc_time_via_smb_negotiate(
    dc_ip: str,
    *,
    port: int = 445,
    timeout: float = 5.0,
    max_attempts: int = 3,
) -> DCTimeReading:
    """Read DC system time via SMB2 NEGOTIATE.

    Pre-auth: no credentials, no privilege. The DC's ``SystemTime`` is parsed
    from the NEGOTIATE_PROTOCOL_RESPONSE PDU (FILETIME, 100ns precision).

    Retries up to ``max_attempts`` times with exponential backoff
    (0.5s, 1s, 2s) for transient connection failures — connection pool
    exhaustion from a previous SMB-heavy operation (a share review),
    DC ratelimit, or a brief network blip — all of which usually clear
    within a couple of seconds. Each attempt re-opens a fresh aiosmb
    ``SMBConnection`` so a stuck session cannot poison the retry chain.

    Args:
        dc_ip: IPv4 address of the DC.
        port: SMB port (default 445).
        timeout: Soft socket timeout in seconds.
        max_attempts: Maximum number of attempts (default 3).

    Returns:
        A populated ``DCTimeReading``.

    Raises:
        DCTimeChannelError: When every attempt fails. The message includes
            the last exception type and detail for diagnostics. Also when the
            engagement scope excludes ``dc_ip``: nothing is sent to it.
    """
    _require_time_source_in_scope(dc_ip, smb_negotiate=True)
    last_exc: Exception | None = None
    backoff = 0.5
    for attempt in range(1, max_attempts + 1):
        try:
            return await _do_smb_negotiate_read(dc_ip, port=port, timeout=timeout)
        except DCTimeChannelError as exc:
            last_exc = exc
            print_info_debug(
                f"[clock-sync] smb_negotiate attempt {attempt}/{max_attempts} "
                f"failed: {_describe_exception(exc)}"
            )
            if attempt < max_attempts:
                await asyncio.sleep(backoff)
                backoff *= 2.0
    assert last_exc is not None  # loop guarantees we set it on the failure path
    raise DCTimeChannelError(
        f"SMB negotiate failed after {max_attempts} attempts: "
        f"{_describe_exception(last_exc)}"
    ) from last_exc


# ----- NTP / net-time output parsers (used by host-helper channels) ---------

# ``ntpdate -q`` sample: ``server 192.168.180.10, stratum 4, offset +0.001234, delay 0.02567``
_NTPDATE_OFFSET_RE = re.compile(
    r"offset\s+([+-]?\d+(?:\.\d+)?)", re.IGNORECASE
)
# ``ntpdig`` sample: ``2026-05-19 19:20:34.123456 (+0000) +0.001234 +/- 0.012345 ...``
_NTPDIG_ISO_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s*\(([+-]\d{4})\)"
)
# ``net time -S <ip>`` sample: ``Mon May 19 19:20:34 2026``  or
# ``Time at 192.168.180.10 is Mon May 19 19:20:34 2026``
_NET_TIME_ASCTIME_RE = re.compile(
    r"((?:Sun|Mon|Tue|Wed|Thu|Fri|Sat)\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})"
)
# ``net time zone -S <ip>`` sample: ``-14400`` (seconds east of UTC, EDT = -4h).
# Some Samba builds prefix with a label; tolerate both shapes.
_NET_TIME_ZONE_RE = re.compile(r"(-?\d{1,6})")


def _parse_ntp_query_output(stdout: str | None) -> datetime | None:
    """Parse ``ntpdate -q`` / ``ntpdig`` output into a UTC datetime.

    Strategy: ntpdig emits an ISO timestamp; ntpdate emits an offset relative
    to local time. When only an offset is present, apply it to the host's
    current UTC time — the result is approximate to the offset's precision
    but accurate enough for the ≤5min Kerberos skew tolerance.

    Returns ``None`` when parsing fails.
    """
    if not stdout:
        return None
    iso_match = _NTPDIG_ISO_RE.search(stdout)
    if iso_match:
        ts_str, tz_str = iso_match.group(1), iso_match.group(2)
        ts_str = ts_str.replace(" ", "T")
        try:
            # Normalise +HHMM → +HH:MM for fromisoformat (3.10 tolerates both).
            normalized = f"{ts_str}{tz_str[:3]}:{tz_str[3:]}"
            parsed = datetime.fromisoformat(normalized)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            pass
    offset_match = _NTPDATE_OFFSET_RE.search(stdout)
    if offset_match:
        try:
            offset_s = float(offset_match.group(1))
            now = datetime.now(timezone.utc)
            return now.replace(microsecond=0) + timedelta(seconds=offset_s)
        except ValueError:
            return None
    return None


def _parse_net_time_local_output(stdout: str | None) -> datetime | None:
    """Parse Samba ``net time -S <ip>`` output as a *naive local* datetime.

    CRITICAL: ``net time -S <ip>`` returns the DC's wall-clock in the DC's
    *local* timezone, NOT UTC. Treating the parsed datetime as UTC produces
    a clock offset equal to the DC's timezone offset (e.g. -4h on EDT) —
    which then poisons the host clock for the whole session.

    The returned datetime is intentionally naive: the caller MUST combine
    it with the offset reported by ``net time zone`` to derive UTC.
    """
    if not stdout:
        return None
    match = _NET_TIME_ASCTIME_RE.search(stdout)
    if not match:
        return None
    try:
        return datetime.strptime(match.group(1), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None


def _parse_net_time_zone_output(stdout: str | None) -> int | None:
    """Parse Samba ``net time zone -S <ip>`` output → seconds east of UTC.

    Samba prints a single signed integer (e.g. ``-14400`` for EDT, ``+3600``
    for CET). We accept a leading whitespace/label and pluck the integer.

    Returns ``None`` when no integer can be extracted. Sane bound check:
    timezone offsets are within ±14h (50400 seconds).
    """
    if not stdout:
        return None
    text = stdout.strip()
    if not text:
        return None
    match = _NET_TIME_ZONE_RE.search(text)
    if not match:
        return None
    try:
        offset = int(match.group(1))
    except ValueError:
        return None
    # Sanity: real-world TZ offsets are within ±14h. Reject anything larger
    # — parser likely matched a stray number unrelated to the timezone.
    if offset < -50400 or offset > 50400:
        return None
    return offset


# Backwards-compat: keep the old name in case anything external imports it.
# Internal callers MUST use the two new parsers above (one for the local
# time, one for the timezone) so the UTC conversion is explicit.
_parse_net_time_output = _parse_net_time_local_output


# ----- Channel 2: NTP (host-helper) -----------------------------------------


async def get_dc_time_via_ntp(
    dc_ip: str, *, sock_path: str, timeout: float = 10.0
) -> DCTimeReading:
    """Read DC time via the host helper ``ntp_query`` op.

    Args:
        dc_ip: IPv4 address.
        sock_path: Host-helper Unix socket path.
        timeout: Soft timeout for the helper call.

    Raises:
        DCTimeChannelError: When the helper fails or output cannot be parsed,
            or the engagement scope excludes ``dc_ip`` (the helper is never asked).
    """
    from adscan_internal.host_privileged_helper import (
        HostHelperError,
        host_helper_client_request,
    )

    _require_time_source_in_scope(dc_ip)
    start = time.monotonic()
    try:
        resp = await asyncio.to_thread(
            host_helper_client_request,
            sock_path,
            op="ntp_query",
            payload={"host": dc_ip},
        )
    except (HostHelperError, OSError) as exc:
        raise DCTimeChannelError(
            f"NTP host-helper call failed: {_describe_exception(exc)}"
        ) from exc

    if not getattr(resp, "ok", False):
        raise DCTimeChannelError(
            f"NTP host-helper returned not-ok: rc={getattr(resp, 'returncode', None)} "
            f"msg={getattr(resp, 'message', None)!r}"
        )

    when_utc = _parse_ntp_query_output(getattr(resp, "stdout", None))
    if when_utc is None:
        when_utc = _parse_ntp_query_output(getattr(resp, "stderr", None))
    if when_utc is None:
        raise DCTimeChannelError(
            "NTP host-helper output could not be parsed for a timestamp"
        )

    rtt_ms = int((time.monotonic() - start) * 1000)
    return DCTimeReading(
        when_utc=when_utc,
        channel=DCTimeChannel.NTP,
        rtt_ms=rtt_ms,
        server_endpoint=dc_ip,
    )


# ----- Channel 3: net time (host-helper) ------------------------------------


async def _query_net_time_local(dc_ip: str, sock_path: str) -> str:
    """Run ``net time -S <ip>`` via the host helper and return stdout.

    Raises:
        DCTimeChannelError: When the helper call fails or the response
            indicates a non-zero exit status.
    """
    from adscan_internal.host_privileged_helper import (
        HostHelperError,
        host_helper_client_request,
    )

    try:
        resp = await asyncio.to_thread(
            host_helper_client_request,
            sock_path,
            op="net_time_query",
            payload={"host": dc_ip},
        )
    except (HostHelperError, OSError) as exc:
        raise DCTimeChannelError(
            f"net time host-helper call failed: {_describe_exception(exc)}"
        ) from exc

    if not getattr(resp, "ok", False):
        raise DCTimeChannelError(
            f"net time host-helper returned not-ok: rc={getattr(resp, 'returncode', None)} "
            f"msg={getattr(resp, 'message', None)!r}"
        )
    return getattr(resp, "stdout", "") or getattr(resp, "stderr", "") or ""


async def _query_net_time_zone(dc_ip: str, sock_path: str) -> int:
    """Run ``net time zone -S <ip>`` via the host helper and return the offset.

    The offset is seconds east of UTC — positive for east, negative for west.

    Raises:
        DCTimeChannelError: When the helper call fails, the response is
            non-ok, or the output cannot be parsed for a plausible offset.
            We refuse to apply a "best guess" — a missing timezone read
            means the net_time channel must abort cleanly so the caller
            falls through to the next channel or surfaces the error.
    """
    from adscan_internal.host_privileged_helper import (
        HostHelperError,
        host_helper_client_request,
    )

    try:
        resp = await asyncio.to_thread(
            host_helper_client_request,
            sock_path,
            op="net_time_zone_query",
            payload={"host": dc_ip},
        )
    except (HostHelperError, OSError) as exc:
        raise DCTimeChannelError(
            f"net time zone host-helper call failed: {_describe_exception(exc)}"
        ) from exc

    if not getattr(resp, "ok", False):
        raise DCTimeChannelError(
            f"net time zone host-helper returned not-ok: "
            f"rc={getattr(resp, 'returncode', None)} "
            f"msg={getattr(resp, 'message', None)!r}"
        )

    offset = _parse_net_time_zone_output(getattr(resp, "stdout", None))
    if offset is None:
        offset = _parse_net_time_zone_output(getattr(resp, "stderr", None))
    if offset is None:
        raise DCTimeChannelError(
            "net time zone output could not be parsed for an integer offset"
        )
    return offset


async def get_dc_time_via_net_time(
    dc_ip: str, *, sock_path: str, timeout: float = 30.0
) -> DCTimeReading:
    """Read DC time via the host helper ``net_time_query`` op (Samba ``net time``).

    Why the gymnastics: ``net time -S <ip>`` returns the DC's wall-clock in
    the DC's *local* timezone, not UTC. To recover a true UTC timestamp we
    issue a second helper call (``net_time_zone_query``) which executes
    ``net time zone -S <ip>`` and returns the offset in seconds east of UTC,
    then subtract the offset from the parsed local datetime.

    If the timezone query is unavailable (Samba too old, ``net`` not present,
    helper not running), we **abort the channel** instead of inventing a
    UTC equivalent. A wrong clock is much more dangerous than a missing
    sync — it silently breaks Kerberos and trips downstream auth retries.

    Raises:
        DCTimeChannelError: When either helper call fails, output cannot
            be parsed, or the timezone query is unavailable. Also when the
            engagement scope excludes ``dc_ip`` (the helper is never asked).
    """
    # `net time` reads the server time from the SMB negotiate reply and opens no
    # session, so it is the same contact as the pre-authentication read.
    _require_time_source_in_scope(dc_ip, smb_negotiate=True)
    start = time.monotonic()
    local_raw = await _query_net_time_local(dc_ip, sock_path)
    naive_local = _parse_net_time_local_output(local_raw)
    if naive_local is None:
        raise DCTimeChannelError(
            "net time host-helper output could not be parsed for a timestamp"
        )

    # Second call: timezone offset. If this fails, abort — do not pretend the
    # local time is UTC (that's the bug that put the host clock 4h behind on
    # the Cicada engagement).
    zone_offset_seconds = await _query_net_time_zone(dc_ip, sock_path)

    utc_dt = (naive_local - timedelta(seconds=zone_offset_seconds)).replace(
        tzinfo=timezone.utc
    )

    rtt_ms = int((time.monotonic() - start) * 1000)
    return DCTimeReading(
        when_utc=utc_dt,
        channel=DCTimeChannel.NET_TIME,
        rtt_ms=rtt_ms,
        server_endpoint=dc_ip,
    )


# ----- Channel orchestration ------------------------------------------------


DEFAULT_CHANNELS: tuple[DCTimeChannel, ...] = (
    DCTimeChannel.SMB_NEGOTIATE,
    DCTimeChannel.NTP,
    DCTimeChannel.NET_TIME,
)


async def get_dc_time(
    dc_ip: str,
    *,
    port: int = 445,
    timeout: float = 5.0,
    channels: tuple[DCTimeChannel, ...] = DEFAULT_CHANNELS,
    sock_path: str | None = None,
) -> DCTimeReading:
    """Try channels in order until one succeeds.

    Args:
        dc_ip: IPv4 address of the DC.
        port: SMB port for the SMB_NEGOTIATE channel.
        timeout: Per-channel soft timeout.
        channels: Channel order to attempt.
        sock_path: Host-helper socket path; required for NTP / NET_TIME
            channels when invoked from inside the container. When ``None``
            those channels are skipped (with a debug log).

    Returns:
        The first successful ``DCTimeReading``.

    Raises:
        DCTimeUnavailable: When every channel failed. The exception message
            chains the per-channel failure reasons for diagnostics. Also when
            the engagement scope excludes ``dc_ip``: no channel is tried, and
            the refusal is recorded once in the scope record.
    """
    marked_dc = mark_sensitive(dc_ip, "ip")
    failures: list[str] = []

    if not _time_source_in_scope(dc_ip):
        # Announced and recorded ONCE per source here (the channels below stay
        # quiet): the transports ask for a clock sync on every Kerberos
        # connection, and a refused read is never memoised as fresh.
        if dc_ip not in _SCOPE_REFUSALS_ANNOUNCED:
            _SCOPE_REFUSALS_ANNOUNCED.add(dc_ip)
            try:
                from adscan_internal.services.engagement_scope import (  # noqa: PLC0415
                    Contact,
                    require_session_host_in_scope,
                )

                require_session_host_in_scope(
                    host=dc_ip,
                    contact=Contact("ntp"),
                    surface="clock_read",
                    what="Clock read",
                )
            except Exception as exc:  # noqa: BLE001 - the refusal stands either way
                telemetry.capture_exception(exc)
                print_exception(exception=exc)
        raise DCTimeUnavailable(f"No DC time channel was tried: {_SCOPE_REFUSAL}")

    for channel in channels:
        print_info_debug(f"[clock-sync] trying channel={channel.value} dc={marked_dc}")
        try:
            if channel is DCTimeChannel.SMB_NEGOTIATE:
                reading = await get_dc_time_via_smb_negotiate(
                    dc_ip, port=port, timeout=timeout
                )
            elif channel is DCTimeChannel.NTP:
                if not sock_path:
                    raise DCTimeChannelError(
                        "NTP channel requires sock_path (host helper socket)"
                    )
                reading = await get_dc_time_via_ntp(
                    dc_ip, sock_path=sock_path, timeout=timeout
                )
            elif channel is DCTimeChannel.NET_TIME:
                if not sock_path:
                    raise DCTimeChannelError(
                        "net_time channel requires sock_path (host helper socket)"
                    )
                reading = await get_dc_time_via_net_time(
                    dc_ip, sock_path=sock_path, timeout=timeout
                )
            else:  # pragma: no cover — defensive
                raise DCTimeChannelError(f"Unknown channel: {channel}")
        except DCTimeChannelError as exc:
            failures.append(f"{channel.value}: {_describe_exception(exc)}")
            print_warning_debug(
                f"[clock-sync] channel={channel.value} failed: {_describe_exception(exc)}"
            )
            continue
        except Exception as exc:  # noqa: BLE001 — surface any unknown failure
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            failures.append(
                f"{channel.value}: unexpected: {_describe_exception(exc)}"
            )
            print_warning_debug(
                f"[clock-sync] channel={channel.value} unexpected error: "
                f"{_describe_exception(exc)}"
            )
            continue

        print_info_debug(
            f"[clock-sync] channel={channel.value} ok rtt={reading.rtt_ms}ms "
            f"when_utc={reading.when_utc.isoformat()}"
        )
        return reading

    raise DCTimeUnavailable(
        "All DC time channels failed: " + " | ".join(failures)
    )


# ----- ISO 8601 validation (for set_system_time payload) --------------------

# Strict ISO 8601: ``YYYY-MM-DDTHH:MM:SS[.ffffff]<+HH:MM|-HH:MM|Z>``.
# Reject sloppy inputs because this string ends up in a privileged shell call.
ISO_8601_STRICT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?"
    r"(?:Z|[+-]\d{2}:\d{2})$"
)


def is_valid_iso8601(value: str) -> bool:
    """Strict ISO 8601 validation gate for the privileged ``set_system_time`` op.

    The string must include an explicit timezone (``Z`` or ``±HH:MM``). Naive
    timestamps are rejected because applying them to a privileged host clock
    is ambiguous.
    """
    if not isinstance(value, str):
        return False
    if not ISO_8601_STRICT_RE.match(value):
        return False
    try:
        # fromisoformat handles both ``Z`` (3.11+) and ``±HH:MM``.
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None


# ----- Sanity gates (caller-side, before applying to host clock) ------------

# Hardcoded bounds — non-configurable on purpose. If we receive a timestamp
# from outside this window something is catastrophically wrong (parser bug,
# DC misconfigured, helper returning junk) and applying it to the host clock
# can break TLS certs, cron, the container's view of "now", etc. Updated when
# we cross calendar boundaries.
_MIN_PLAUSIBLE_YEAR = 2024
_MAX_PLAUSIBLE_YEAR = 2030

# An RTT above this threshold means the channel was lagging during the read
# — the reading is potentially stale by seconds, which is enough to put us
# back across the 5-minute Kerberos skew tolerance after a few syncs.
MAX_PLAUSIBLE_RTT_MS = 10_000


def is_plausible_reading(reading: DCTimeReading) -> tuple[bool, str | None]:
    """Sanity-check a ``DCTimeReading`` before applying it to the host clock.

    Two checks:
        1. Year must be within ``[_MIN_PLAUSIBLE_YEAR, _MAX_PLAUSIBLE_YEAR]``.
           A timestamp from 1601 or 2099 indicates a parser bug or a
           corrupted DC response — applying it would brick the host clock.
        2. RTT must be ≤ ``MAX_PLAUSIBLE_RTT_MS``. A slow read may have
           captured a stale snapshot of the DC clock; better to abort and
           retry than to apply a reading that was already seconds old when
           it left the wire.

    Returns:
        ``(True, None)`` when the reading is safe to apply. Otherwise
        ``(False, reason)`` with a human-readable explanation suitable
        for surfacing to the operator.
    """
    year = reading.when_utc.year
    if year < _MIN_PLAUSIBLE_YEAR or year > _MAX_PLAUSIBLE_YEAR:
        return (
            False,
            f"DC time channel={reading.channel.value} returned implausible "
            f"year {year}; aborting clock sync to avoid corrupting host clock.",
        )
    if reading.rtt_ms > MAX_PLAUSIBLE_RTT_MS:
        return (
            False,
            f"DC time channel={reading.channel.value} took {reading.rtt_ms}ms — "
            f"reading may be stale; aborting clock sync.",
        )
    return (True, None)


# ----- SSOT physical clock-sync freshness guard -----------------------------
#
# Mirrors ``ensure_posture_fresh`` (posture_orchestration.py): an idempotent,
# per-domain, race-safe guard that the Kerberos-heavy entry points converge
# through so the PHYSICAL host clock is fresh-synced (and host NTP held off)
# before PKINIT / U2U / shadow-creds run. The per-request kerbad clock-skew
# offset works for AS/TGS but is INSUFFICIENT for PKINIT (proven empirically:
# shadow-creds failed KDC_ERR_CLIENT_NOT_TRUSTED on a 7h-skewed engagement until
# the host clock was physically stepped). This guard is best-effort: on any
# failure it returns a non-fatal result and the kerbad per-request skew remains
# the fallback. It NEVER raises.

# Step the host clock only when the measured offset exceeds this tolerance.
# Below it we no-op (the kerbad per-request skew comfortably covers sub-2min
# drift) — this is the no-skew / GOAD regression guard: a lab in sync must NOT
# have its clock stepped, and host NTP must NOT be disabled.
_CLOCK_TOLERANCE_SECONDS = 120

# Default freshness TTL: once synced, treat the clock as fresh for this long so
# back-to-back Kerberos steps in one attack chain do not re-read the DC clock.
_CLOCK_FRESH_TTL_SECONDS = 180


class ClockSyncOutcome(str, Enum):
    """Outcome of an ``ensure_clock_synced_fresh`` call."""

    ALREADY_FRESH = "already_fresh"
    NOOP_IN_TOLERANCE = "noop_in_tolerance"
    SYNCED = "synced"
    FELL_BACK_TO_REQUEST_SKEW = "fell_back_to_request_skew"
    FAILED = "failed"


@dataclass(frozen=True)
class ClockSyncResult:
    """Result of an ``ensure_clock_synced_fresh`` call.

    Attributes:
        outcome: One of :class:`ClockSyncOutcome`.
        offset_seconds: Measured DC-vs-host offset before stepping, when known.
        channel: DC-time channel that produced the reading, when known.
        detail: Human-readable diagnostic suitable for a debug log.
        dc_time_utc: The domain controller's time as read, when a reading was
            taken. The host's time at that instant is
            ``dc_time_utc - offset_seconds``.
    """

    outcome: ClockSyncOutcome
    offset_seconds: float | None = None
    channel: str | None = None
    detail: str | None = None
    dc_time_utc: datetime | None = None

    @property
    def stepped(self) -> bool:
        """True when the host clock was physically stepped."""
        return self.outcome is ClockSyncOutcome.SYNCED

    @property
    def compensated_in_memory(self) -> bool:
        """True when a real offset was measured and seeded into Kerberos, not stepped."""
        return (
            self.outcome is ClockSyncOutcome.FELL_BACK_TO_REQUEST_SKEW
            and self.offset_seconds is not None
        )


# Per-domain freshness memo + lock live on the ``shell`` (NOT in domains_data —
# they must never be JSON-serialized into the workspace; per CLAUDE.md). The
# lock dict is created lazily on first use.
_CLOCK_SYNCED_ATTR = "_clock_synced_at"
_CLOCK_LOCKS_ATTR = "_clock_sync_locks"
_CLOCK_LAST_MEASUREMENT_ATTR = "_clock_last_measurement"
_CLOCK_STEP_FORBIDDEN_ATTR = "_clock_step_forbidden"


def forbid_clock_step(shell: Any) -> None:
    """Declare that this session never changes the host clock.

    For a session that must leave the machine as it found it, such as the
    connection check (``adscan doctor``): the clock guard still measures the
    domain controller's offset, and seeds it into Kerberos in memory, exactly
    as it does where no host helper can step the clock. Every caller of the
    guard (the transport seams, the PKINIT backstop, ``sync_clock_with_pdc``)
    inherits the decision from here, so no path of that session can step it.
    """
    try:
        setattr(shell, _CLOCK_STEP_FORBIDDEN_ATTR, True)
    except Exception:  # noqa: BLE001 - a frozen stub cannot carry the flag
        pass


def clock_step_allowed(shell: Any) -> bool:
    """False when :func:`forbid_clock_step` was declared for this session."""
    return not bool(getattr(shell, _CLOCK_STEP_FORBIDDEN_ATTR, False))


def last_clock_measurement(shell: Any, domain: str) -> ClockSyncResult | None:
    """The guard's latest measured reading for ``domain`` in this session.

    ``None`` when no reading was taken. Lets a caller explain an authentication
    failure with the measured offset (both times) instead of guessing, and
    without reading the domain controller's clock a second time.
    """
    memo = getattr(shell, _CLOCK_LAST_MEASUREMENT_ATTR, None)
    if not isinstance(memo, dict):
        return None
    result = memo.get(str(domain or "").strip().lower())
    return result if isinstance(result, ClockSyncResult) else None


def _remember_measurement(shell: Any, domain_norm: str, result: ClockSyncResult) -> ClockSyncResult:
    """Keep ``result`` as the latest reading for ``domain_norm`` when it carries one."""
    if result.offset_seconds is None or result.dc_time_utc is None:
        return result
    memo = getattr(shell, _CLOCK_LAST_MEASUREMENT_ATTR, None)
    if not isinstance(memo, dict):
        memo = {}
        try:
            setattr(shell, _CLOCK_LAST_MEASUREMENT_ATTR, memo)
        except Exception:  # noqa: BLE001 - shell may be a stub in tests
            return result
    memo[domain_norm] = result
    return result


def _clock_synced_at(shell: Any) -> dict:
    """Return (lazily creating) the per-domain last-sync timestamp map."""
    memo = getattr(shell, _CLOCK_SYNCED_ATTR, None)
    if not isinstance(memo, dict):
        memo = {}
        try:
            setattr(shell, _CLOCK_SYNCED_ATTR, memo)
        except Exception:  # noqa: BLE001 — shell may be a stub in tests
            pass
    return memo


def _clock_lock_for(shell: Any, domain_norm: str) -> "CrossLoopLock | None":
    """Return (lazily creating) the per-domain clock lock, or None on failure.

    A :class:`CrossLoopLock`, not an ``asyncio.Lock``: this guard is reached from
    a fresh ``asyncio.run`` loop per sync call (``do_ensure_clock_synced_fresh``)
    and from worker threads, and an asyncio lock raises "bound to a different
    event loop" for a waiter from any loop but the first.
    """
    locks = getattr(shell, _CLOCK_LOCKS_ATTR, None)
    if not isinstance(locks, dict):
        locks = {}
        try:
            setattr(shell, _CLOCK_LOCKS_ATTR, locks)
        except Exception:  # noqa: BLE001
            return None
    lock = locks.get(domain_norm)
    if lock is None:
        lock = CrossLoopLock()
        locks[domain_norm] = lock
    return lock


def _host_helper_sock_path() -> str | None:
    """Return the host-helper socket path, or None when unavailable.

    The physical clock step requires the privileged host helper (container
    runtime). When the socket is unset we cannot step the clock and must fall
    back to the per-request kerbad skew.
    """
    import os

    sock_path = os.getenv("ADSCAN_HOST_HELPER_SOCK", "").strip()
    return sock_path or None


async def _read_offset_seconds(
    dc_ip: str, sock_path: str | None
) -> tuple[float | None, DCTimeReading | None]:
    """Read DC time and compute the host-vs-DC offset in seconds.

    Returns ``(offset_seconds, reading)``. On any read failure returns
    ``(None, None)`` — never raises. ``offset_seconds`` is positive when the
    DC clock is AHEAD of the host.
    """
    try:
        reading = await get_dc_time(dc_ip, sock_path=sock_path)
    except DCTimeUnavailable as exc:
        print_info_debug(f"clock-sync-guard DC-time read failed: {exc}")
        return (None, None)
    except Exception as exc:  # noqa: BLE001 — guard must never raise
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"clock-sync-guard DC-time read raised: {exc}")
        return (None, None)
    now_utc = datetime.now(timezone.utc)
    offset = (reading.when_utc - now_utc).total_seconds()
    _record_licence_dc_witness(reading.when_utc)
    return (offset, reading)


def _record_licence_dc_witness(dc_now: datetime) -> None:
    """Hand the DC time just measured to the PRO licence as an expiry witness.

    No new network call: this is the reading the clock guard already took. The
    licence uses it only to notice that its offline document expired by the
    client DC's clock (beyond a 72-hour drift tolerance); it never extends
    validity. Best-effort and silent: a licence concern never affects clock sync.
    """
    try:
        from adscan_core.pro_license.state import ProLicenseStore

        store = ProLicenseStore()
        if store.has_licence_file():
            store.record_dc_time_witness(dc_now)
    except Exception as exc:  # noqa: BLE001 — never affects the clock guard
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


#: Shown when the web-session host-helper refused to step the clock because
#: another assessment on this machine holds it for a different domain
#: controller (``adscan_core.host_helper_session.CLOCK_HELD_ELSEWHERE``). The run
#: goes on with the in-memory correction, which covers ordinary Kerberos but not
#: certificate authentication.
CLOCK_HELD_ELSEWHERE_NOTICE = (
    "Another assessment on this machine holds the host clock for a different domain "
    "controller, so this one corrects the time difference in memory instead. Steps "
    "that sign in with a certificate (PKINIT) may fail until the other assessment ends."
)


def _clock_held_by_another_run(resp: Any) -> bool:
    """True when the session helper refused the step for another run's hold."""
    from adscan_core.host_helper_session import CLOCK_HELD_ELSEWHERE

    return str(getattr(resp, "message", "") or "").startswith(CLOCK_HELD_ELSEWHERE)


def _seed_kerbad_offset(realm: str, offset: float) -> None:
    """Best-effort: seed a MEASURED host↔DC offset into kerbad's realm skew cache.

    Used when the guard measured a real offset but could NOT physically step the
    host clock (no host helper). Seeding lets kerbad apply the correction
    in-memory to every fresh AIOKerberosClient (LDAP + SMB + …) proactively,
    instead of each transport having to re-learn the skew reactively. Never
    raises — clock recovery must never break the auth it is trying to help.
    """
    try:
        from adscan_internal.services._kerberos_recovery import (  # noqa: PLC0415
            seed_realm_skew,
        )

        seed_realm_skew(realm, offset)
    except Exception:  # noqa: BLE001
        pass


def _record_clock_agreement(
    shell: Any,
    domain_norm: str,
    *,
    stepped: bool,
    offset_seconds: float | None,
    channel: str,
) -> None:
    """Persist that the host clock now agrees with this domain's controller.

    A report that prints an absolute instant has to say which clock produced it,
    and after a step every stamp the scan writes reads the DC's clock while still
    carrying a UTC suffix. Nothing in the workspace said so, so the containment
    section printed an instant the client could not find and then drew a
    conclusion from the empty result. This is the record that lets it state the
    frame instead (read back by
    :func:`~adscan_core.reporting.clock_frame.resolve_stamp_frame`).

    Written on the clock as it stands AFTER any step, because that is the
    boundary later stamps are compared against. Best-effort and never raises:
    clock recovery must not break the auth it exists to help, and a missing
    record degrades the report to naming no instant rather than a wrong one.
    """
    try:
        store = getattr(shell, "domains_data", None)
        if not isinstance(store, dict):
            return
        key = next(
            (name for name in store if str(name).strip().lower() == domain_norm),
            None,
        )
        if key is None:
            return
        entry = store.get(key)
        if not isinstance(entry, dict):
            return
        fresh = build_clock_sync_record(
            stepped=stepped,
            offset_seconds=offset_seconds,
            channel=channel,
            at_iso=datetime.now(timezone.utc).isoformat(),
        )
        entry[CLOCK_SYNC_KEY] = merge_clock_sync_record(entry.get(CLOCK_SYNC_KEY), fresh)
        store[key] = entry
        save = getattr(shell, "save_workspace_data", None)
        if callable(save):
            save()
    except Exception as exc:  # noqa: BLE001 — never break clock recovery
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"clock-sync-guard could not persist the clock frame: {exc}")


async def ensure_clock_synced_fresh(
    shell: Any,
    *,
    domain: str,
    dc_ip: str,
    ttl_seconds: int = _CLOCK_FRESH_TTL_SECONDS,
    force: bool = False,
) -> ClockSyncResult:
    """Idempotent physical-clock freshness guard. Safe to call from any consumer.

    Mirrors ``ensure_posture_fresh``: cheap no-op when the clock was synced
    within ``ttl_seconds``; otherwise measures the DC offset, holds host NTP
    off (once per session), steps the host clock when the offset exceeds the
    ±120s tolerance, and verifies the step landed.

    Best-effort: NEVER raises. On any failure the per-request kerbad clock-skew
    offset remains the fallback, so callers can invoke this without guarding.

    Args:
        shell: PentestShell instance (carries the per-domain freshness memo,
            the lock map, and the ``_host_ntp_disabled_once`` once-flag).
        domain: Target domain (used only as the freshness key).
        dc_ip: PDC/KDC IP for the target domain (resolve via ``resolve_dc_ip``).
        ttl_seconds: Freshness window. Within it the guard is a ~1ms no-op.
        force: Force re-measure + re-step even if the clock is fresh.

    Returns:
        :class:`ClockSyncResult` describing the outcome.
    """
    domain_str = (domain or "").strip()
    dc_ip_str = (dc_ip or "").strip()
    if not domain_str or not dc_ip_str:
        return ClockSyncResult(
            outcome=ClockSyncOutcome.FELL_BACK_TO_REQUEST_SKEW,
            detail="missing domain or dc_ip",
        )
    from adscan_core.offline_analysis import offline_analysis_active  # noqa: PLC0415

    if offline_analysis_active(shell):
        # An offline analysis contacts no host and never moves the host clock.
        return ClockSyncResult(
            outcome=ClockSyncOutcome.FELL_BACK_TO_REQUEST_SKEW,
            detail="offline analysis: the domain controller is not contacted",
        )

    domain_norm = domain_str.lower()
    lock = _clock_lock_for(shell, domain_norm)
    if lock is None:
        # Cannot create a lock (stub shell) — run without serialization.
        return await _ensure_clock_synced_fresh_locked(
            shell, domain_norm, dc_ip_str, ttl_seconds, force
        )
    async with lock:
        return await _ensure_clock_synced_fresh_locked(
            shell, domain_norm, dc_ip_str, ttl_seconds, force
        )


async def _ensure_clock_synced_fresh_locked(
    shell: Any,
    domain_norm: str,
    dc_ip: str,
    ttl_seconds: int,
    force: bool,
) -> ClockSyncResult:
    """Core algorithm, executed under the per-domain lock."""
    marked_dc = mark_sensitive(dc_ip, "ip")

    # 1. Per-domain freshness check (monotonic clock — immune to the step we
    #    are about to perform on the wall clock).
    memo = _clock_synced_at(shell)
    last = memo.get(domain_norm)
    now_mono = time.monotonic()
    if not force and isinstance(last, (int, float)) and (now_mono - last) < ttl_seconds:
        print_info_debug(
            f"clock-sync-guard fresh (synced {int(now_mono - last)}s ago, "
            f"ttl={ttl_seconds}s) dc={marked_dc}"
        )
        return ClockSyncResult(outcome=ClockSyncOutcome.ALREADY_FRESH)

    # 2. Measure the offset FIRST. No host helper → cannot step → fall back.
    sock_path = _host_helper_sock_path()
    offset, reading = await _read_offset_seconds(dc_ip, sock_path)
    if offset is None or reading is None:
        return ClockSyncResult(
            outcome=ClockSyncOutcome.FELL_BACK_TO_REQUEST_SKEW,
            detail="DC-time read unavailable",
        )

    def _measured(**fields: Any) -> ClockSyncResult:
        # Every outcome below carries the reading it was decided on, and is kept
        # as the session's latest measurement for this domain.
        return _remember_measurement(
            shell, domain_norm, ClockSyncResult(dc_time_utc=reading.when_utc, **fields)
        )

    # Within tolerance → stamp fresh and DO NOT step. This is the no-skew /
    # GOAD regression guard: a lab in sync must keep host NTP on and its clock
    # untouched.
    if abs(offset) < _CLOCK_TOLERANCE_SECONDS:
        memo[domain_norm] = now_mono
        _record_clock_agreement(
            shell,
            domain_norm,
            stepped=False,
            offset_seconds=offset,
            channel=reading.channel.value,
        )
        print_info_debug(
            f"clock-sync-guard offset {offset:+.1f}s within tolerance "
            f"(<{_CLOCK_TOLERANCE_SECONDS}s); no step dc={marked_dc} "
            f"channel={reading.channel.value}"
        )
        return _measured(
            outcome=ClockSyncOutcome.NOOP_IN_TOLERANCE,
            offset_seconds=offset,
            channel=reading.channel.value,
        )

    # A session that declared it never changes the host clock (the connection
    # check) gets the same in-memory correction as a host without a helper,
    # from every caller, the PKINIT backstop included.
    if not clock_step_allowed(shell):
        _seed_kerbad_offset(domain_norm, offset)
        # Memoised like a step: the correction is in place for every later
        # Kerberos client of this session, and the step it would retry is never
        # allowed here, so re-reading the DC's clock per connection buys nothing.
        memo[domain_norm] = now_mono
        print_info_debug(
            f"clock-sync-guard offset {offset:+.1f}s; this session does not step "
            f"the host clock, seeded the Kerberos offset dc={marked_dc} "
            f"channel={reading.channel.value}"
        )
        return _measured(
            outcome=ClockSyncOutcome.FELL_BACK_TO_REQUEST_SKEW,
            offset_seconds=offset,
            channel=reading.channel.value,
            detail="session does not step the host clock (seeded kerbad offset)",
        )

    # Stepping the host clock requires the privileged host helper.
    if not sock_path:
        # Cannot physically step, but we DID measure a real offset: seed it into
        # kerbad's realm skew cache so every fresh Kerberos client (LDAP + SMB +
        # …) applies the correction in-memory. Without this the SMB collector's
        # member-server auth failed under skew where the LDAP path had reactively
        # learned the offset first.
        _seed_kerbad_offset(domain_norm, offset)
        return _measured(
            outcome=ClockSyncOutcome.FELL_BACK_TO_REQUEST_SKEW,
            offset_seconds=offset,
            channel=reading.channel.value,
            detail="host helper socket unavailable; cannot step clock (seeded kerbad offset)",
        )

    from adscan_internal.host_privileged_helper import (
        HostHelperError,
        host_helper_client_request,
    )

    # 3. Hold host NTP off — once per session (honour the existing flag so a
    #    coarse caller that already disabled it does not toggle it again).
    try:
        if not getattr(shell, "_host_ntp_disabled_once", False):
            ntp_off = await asyncio.to_thread(
                host_helper_client_request,
                sock_path,
                op="timedatectl_set_ntp",
                payload={"value": False},
            )
            if getattr(ntp_off, "returncode", None) == 127:
                print_info_debug(
                    "clock-sync-guard timedatectl not found on host; continuing"
                )
            elif not getattr(ntp_off, "ok", False):
                print_warning_debug(
                    "clock-sync-guard could not disable host NTP; "
                    f"msg={getattr(ntp_off, 'message', None)!r}"
                )
            try:
                setattr(shell, "_host_ntp_disabled_once", True)
            except Exception:  # noqa: BLE001
                pass
    except (HostHelperError, OSError) as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"clock-sync-guard NTP-off host-helper error: {exc}")
        # Continue: we can still try to step the clock.

    # 4. Step the host clock — sanity-gate the reading first.
    plausible, reason = is_plausible_reading(reading)
    if not plausible:
        print_warning_debug(reason or "clock-sync-guard reading failed sanity check")
        return _measured(
            outcome=ClockSyncOutcome.FAILED,
            offset_seconds=offset,
            channel=reading.channel.value,
            detail=reason,
        )
    try:
        set_resp = await asyncio.to_thread(
            host_helper_client_request,
            sock_path,
            op="set_system_time",
            payload={"datetime_iso": reading.when_utc.isoformat()},
        )
    except (HostHelperError, OSError) as exc:
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"clock-sync-guard set_system_time host-helper error: {exc}")
        # Physical step failed but the reading passed sanity: seed the measured
        # offset so kerbad still applies it in-memory across every transport.
        _seed_kerbad_offset(domain_norm, offset)
        return _measured(
            outcome=ClockSyncOutcome.FAILED,
            offset_seconds=offset,
            channel=reading.channel.value,
            detail=str(exc),
        )
    if not getattr(set_resp, "ok", False):
        print_warning_debug(
            "clock-sync-guard set_system_time failed; "
            f"rc={getattr(set_resp, 'returncode', None)} "
            f"msg={getattr(set_resp, 'message', None)!r}"
        )
        if _clock_held_by_another_run(set_resp):
            print_warning(CLOCK_HELD_ELSEWHERE_NOTICE)
        _seed_kerbad_offset(domain_norm, offset)
        return _measured(
            outcome=ClockSyncOutcome.FAILED,
            offset_seconds=offset,
            channel=reading.channel.value,
            detail="set_system_time not ok",
        )

    # 5. Verify the step landed (re-read; confirm we are now within tolerance).
    new_offset, _ = await _read_offset_seconds(dc_ip, sock_path)
    if new_offset is None:
        # We stepped but cannot confirm. Stamp fresh optimistically: the step
        # reported ok and a transient re-read failure must not undo it.
        memo[domain_norm] = time.monotonic()
        _record_clock_agreement(
            shell,
            domain_norm,
            stepped=True,
            offset_seconds=offset,
            channel=reading.channel.value,
        )
        print_success_verbose(
            f"Clock stepped to DC {marked_dc} (offset was {offset:+.1f}s; "
            "post-step verification read unavailable)"
        )
        return _measured(
            outcome=ClockSyncOutcome.SYNCED,
            offset_seconds=offset,
            channel=reading.channel.value,
            detail="stepped; verification read unavailable",
        )
    if abs(new_offset) < _CLOCK_TOLERANCE_SECONDS:
        memo[domain_norm] = time.monotonic()
        _record_clock_agreement(
            shell,
            domain_norm,
            stepped=True,
            offset_seconds=offset,
            channel=reading.channel.value,
        )
        print_success_verbose(
            f"Clock synchronized with DC {marked_dc} via {reading.channel.value} "
            f"(offset {offset:+.1f}s -> {new_offset:+.1f}s)"
        )
        return _measured(
            outcome=ClockSyncOutcome.SYNCED,
            offset_seconds=offset,
            channel=reading.channel.value,
        )
    print_warning_debug(
        f"clock-sync-guard step did not converge: offset still {new_offset:+.1f}s "
        f"after stepping dc={marked_dc}"
    )
    return _measured(
        outcome=ClockSyncOutcome.FAILED,
        offset_seconds=offset,
        channel=reading.channel.value,
        detail=f"post-step offset still {new_offset:+.1f}s",
    )


def do_ensure_clock_synced_fresh(
    shell: Any,
    domain: str,
    dc_ip: str,
    *,
    ttl_seconds: int = _CLOCK_FRESH_TTL_SECONDS,
    force: bool = False,
) -> ClockSyncResult:
    """Synchronous wrapper around :func:`ensure_clock_synced_fresh`.

    Drives the coroutine via the shared ``run_async_sync`` bridge so it works
    whether or not the caller already owns an event loop. Best-effort: on any
    failure to drive the coroutine it returns a ``FELL_BACK_TO_REQUEST_SKEW``
    result and never raises.
    """
    from adscan_internal.services.async_bridge import run_async_sync

    try:
        return run_async_sync(
            ensure_clock_synced_fresh(
                shell,
                domain=domain,
                dc_ip=dc_ip,
                ttl_seconds=ttl_seconds,
                force=force,
            )
        )
    except Exception as exc:  # noqa: BLE001 — guard must never raise
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"clock-sync-guard sync wrapper failed: {exc}")
        return ClockSyncResult(
            outcome=ClockSyncOutcome.FELL_BACK_TO_REQUEST_SKEW,
            detail=str(exc),
        )


# ---------------------------------------------------------------------------
# PKINIT reactive backstop — register the physical clock-resync callback
# ---------------------------------------------------------------------------


#: Session shell registered for the TRANSVERSAL, shell-less proactive clock
#: sync. Set once by ``register_clock_resync_for_shell`` (shell setup). Lets any
#: Kerberos TRANSPORT (SMB/LDAP) sync the host clock before auth WITHOUT threading
#: the shell — so clock sync is a property of the auth seam, not a per-caller
#: responsibility a new path can forget (the exact gap that let the SMB collector
#: under-collect member servers under DC clock skew).
_ACTIVE_CLOCK_SHELL: Any = None


async def ensure_clock_synced_for_target(
    domain: str,
    dc_ip: str,
    *,
    ttl_seconds: int = _CLOCK_FRESH_TTL_SECONDS,
) -> None:
    """Shell-less transversal clock-sync guard for the transport auth seam.

    Delegates to :func:`ensure_clock_synced_fresh` using the session shell
    registered via :func:`register_clock_resync_for_shell`. A no-op when no shell
    is registered (unit/standalone) or when domain/dc_ip is missing. TTL-memoized
    and best-effort (never raises), so a transport can call it on every Kerberos
    connection at ~1ms cost when the clock is already fresh — the whole point is
    that NO caller can bypass the sync.
    """
    shell = _ACTIVE_CLOCK_SHELL
    if shell is None:
        return
    if not str(domain or "").strip() or not str(dc_ip or "").strip():
        return
    try:
        await ensure_clock_synced_fresh(
            shell, domain=domain, dc_ip=dc_ip, ttl_seconds=ttl_seconds
        )
    except Exception:  # noqa: BLE001 — best-effort; must never break auth
        pass


def register_clock_resync_for_shell(shell: Any) -> None:
    """Arm the PKINIT physical clock-resync backstop for this session.

    Injects a shell-aware closure into ``_kerberos_recovery`` so that ANY PKINIT
    primitive that slips past the proactive ``ensure_clock_synced_fresh`` guard
    and fails ``KDC_ERR_CLIENT_NOT_TRUSTED`` (0x3E) self-heals at the transport
    layer: the closure resolves the target domain's DC, physically steps the
    host clock via the SSOT guard (``force=True``), and reports whether a step
    occurred so the transport can retry the failed PKINIT call exactly once.

    This is the ONLY adscan-aware part of the backstop — ``_kerberos_recovery``
    itself never imports ``adscan_internal``; the dependency is inverted via this
    injected callback. Call ONCE per session at shell setup, BEFORE the first
    PKINIT, so the backstop is armed for the whole session. Idempotent:
    re-registration simply replaces the previous closure.

    Args:
        shell: The active ``PentestShell`` (owns ``domains_data`` and the
            host-helper clock step).
    """
    # Also register the shell for the transversal PROACTIVE sync
    # (ensure_clock_synced_for_target) so the transport seam can reach it
    # shell-lessly. Same session-scoped registration, one call site.
    global _ACTIVE_CLOCK_SHELL  # noqa: PLW0603
    _ACTIVE_CLOCK_SHELL = shell

    def _resync(realm: str) -> bool:
        """Physically resync the host clock for *realm*'s DC. True iff stepped."""
        try:
            from adscan_internal.models.domain import resolve_dc_ip

            domains_data = getattr(shell, "domains_data", None) or {}
            # kerbad hands us an uppercased realm; domains_data is a
            # CaseInsensitiveDict, but fall back to a case-insensitive scan when
            # it is a plain dict (test stubs).
            domain_data = domains_data.get(realm)
            if domain_data is None:
                for key, value in domains_data.items():
                    if str(key).upper() == realm.upper():
                        domain_data = value
                        break
            if not domain_data:
                print_info_debug(
                    f"clock-resync backstop: no domain data for realm {realm}; skipping."
                )
                return False
            dc_ip = resolve_dc_ip(domain_data)
            if not dc_ip:
                print_info_debug(
                    f"clock-resync backstop: no resolvable DC IP for realm {realm}; skipping."
                )
                return False
            result = do_ensure_clock_synced_fresh(shell, realm, dc_ip, force=True)
            return result.outcome is ClockSyncOutcome.SYNCED
        except Exception as exc:  # noqa: BLE001 — backstop must never raise into kerbad
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            print_info_debug(f"clock-resync backstop closure failed for {realm}: {exc}")
            return False

    try:
        from adscan_internal.services import _kerberos_recovery

        _kerberos_recovery.register_clock_resync_callback(_resync)
        print_info_debug("PKINIT clock-resync backstop armed for the session.")
    except Exception as exc:  # noqa: BLE001 — never break shell startup
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_info_debug(f"failed to arm PKINIT clock-resync backstop: {exc}")


# ----- Wall-clock restore at session end (decision D5) -----------------------
#
# The steps above align the host clock with a DC; nothing used to put it back.
# One DC days off real time then moved the licence's clock high-water mark and
# blocked every later assessment. At session end the wall clock goes back to
# "pre-scan time + elapsed time", never the DC's time (``adscan_core/wall_clock``).


@dataclass(frozen=True)
class WallClockRestoreResult:
    """What the session-end restore did (for logs and tests)."""

    restored: bool
    detail: str


def arm_wall_clock_restore(shell: Any) -> None:
    """Capture this session's wall-clock baseline and arm an exit safety net.

    Call once at shell setup, before anything can step the clock. The explicit
    restore runs from ``do_exit``; ``atexit`` covers an exit that skips it (an
    uncaught exception). Under the Docker runtime the host helper also restores
    when it shuts down, which covers a container killed outright.
    """
    from adscan_core.wall_clock import SessionClock

    if getattr(shell, "_session_wall_clock", None) is None:
        try:
            setattr(shell, "_session_wall_clock", SessionClock())
        except Exception:  # noqa: BLE001
            return
    if not getattr(shell, "_wall_clock_atexit_armed", False):
        import atexit

        atexit.register(_restore_wall_clock_quietly, shell)
        try:
            setattr(shell, "_wall_clock_atexit_armed", True)
        except Exception:  # noqa: BLE001
            pass


def _restore_wall_clock_quietly(shell: Any) -> None:
    try:
        restore_wall_clock_after_session(shell)
    except Exception:  # noqa: BLE001 — interpreter shutdown: never raise
        pass


def _is_container_runtime() -> bool:
    import os

    return os.getenv("ADSCAN_CONTAINER_RUNTIME") == "1"


def restore_wall_clock_after_session(shell: Any) -> WallClockRestoreResult:
    """Put the host wall clock back to pre-scan time + elapsed time.

    Idempotent: a second call finds nothing to do. Never raises. Afterwards
    the Enterprise licence clock mark is advanced from the RESTORED clock, the
    only instant it may come from (it is skipped while any session still holds
    the clock stepped).
    """
    import os

    result = WallClockRestoreResult(restored=False, detail="clock not moved this session")
    session_clock = getattr(shell, "_session_wall_clock", None)
    sock_path = os.getenv("ADSCAN_HOST_HELPER_SOCK", "").strip()
    try:
        if _is_container_runtime():
            if sock_path:
                result = _restore_through_host_helper(sock_path, session_clock)
        elif session_clock is not None:
            target = session_clock.restore_target()
            if target is not None:
                from adscan_core.pal import clock as pal_clock
                from adscan_core.pal.platform import is_windows

                if is_windows() and pal_clock.is_domain_time_synced_natively() is True:
                    # The only Windows step is ``w32tm /resync`` against the
                    # host's own time source, which the OS keeps anyway:
                    # setting the clock back would undo a correct sync.
                    result = WallClockRestoreResult(
                        restored=False,
                        detail="Windows host time is kept by its own domain time source",
                    )
                else:
                    step = pal_clock.set_system_wall_clock(target)
                    result = WallClockRestoreResult(restored=step.stepped, detail=step.reason)
    except Exception as exc:  # noqa: BLE001 — exit path must never raise
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return WallClockRestoreResult(restored=False, detail=f"restore failed: {exc}")
    if result.restored:
        print_info_debug("wall-clock restore: host clock restored to real time")
    else:
        print_info_debug(f"wall-clock restore: {result.detail}")
    _record_license_mark_from_restored_clock()
    return result


def _restore_through_host_helper(sock_path: str, session_clock: Any) -> WallClockRestoreResult:
    """Ask the host helper to release this session's hold on the clock."""
    from adscan_internal.host_privileged_helper import (
        HostHelperError,
        host_helper_client_request,
    )

    try:
        resp = host_helper_client_request(sock_path, op="restore_system_time", payload={})
    except (HostHelperError, OSError) as exc:
        return WallClockRestoreResult(restored=False, detail=f"host helper unavailable: {exc}")
    message = str(getattr(resp, "message", "") or "")
    if not message.startswith("Unsupported op"):
        return WallClockRestoreResult(
            restored=bool(getattr(resp, "ok", False)) and message == "host clock restored",
            detail=message or "host helper answered",
        )
    # An older helper without the op: compute the target from this session's
    # baseline (the container shares the host kernel clock) and set it.
    target = session_clock.restore_target() if session_clock is not None else None
    if target is None:
        return WallClockRestoreResult(restored=False, detail="clock not moved this session")
    try:
        resp = host_helper_client_request(
            sock_path,
            op="set_system_time",
            payload={"datetime_iso": target.isoformat(timespec="seconds")},
        )
    except (HostHelperError, OSError) as exc:
        return WallClockRestoreResult(restored=False, detail=f"host helper unavailable: {exc}")
    return WallClockRestoreResult(
        restored=bool(getattr(resp, "ok", False)),
        detail=str(getattr(resp, "message", "") or "set_system_time"),
    )


def _record_license_mark_from_restored_clock() -> None:
    """Advance the licence clock mark now that the clock is real time again.

    Only for a session that started an assessment: the mark is the license's
    "Last assessment", and a connection check (``doctor``) steps the clock too
    without being one.
    """
    try:
        from adscan_core.tier import is_enterprise_edition

        if not is_enterprise_edition():
            return
        from adscan_core.enterprise_license import (
            assessment_launched_in_process,
            record_last_seen,
        )

        if not assessment_launched_in_process():
            return
        record_last_seen(datetime.now(timezone.utc))
    except Exception:  # noqa: BLE001 — best-effort
        return
