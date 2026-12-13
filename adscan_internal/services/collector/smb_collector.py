"""Native async SMB collector for ADscan.

Collects per-host SMB posture and session/admin relationships via aiosmb:

  * SMB negotiate (unauthenticated) → signing_required, signing_enabled, dialect
  * SRVSVC NetSessEnum            → HasSession edges (Computer → User)
  * SAMR Builtin\\Administrators   → AdminTo edges   (User/Group → Computer)

All Computer nodes in the CollectionResult are processed concurrently up to
``concurrency`` simultaneous connections.  IP resolution is expected to have
already been done by ``dns_resolver.resolve_computer_nodes`` — the collector
falls back to ``dnshostname`` for hosts where no ``ip_address`` was stored.
"""

from __future__ import annotations

import asyncio
import functools
import socket
import struct
from dataclasses import dataclass
from typing import Any, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from adscan_internal.services.domain_posture import DomainPosture
    from adscan_internal.services.posture_sink import PostureSink

from adscan_internal import print_info_debug
from adscan_internal.rich_output import mark_sensitive


# ---------------------------------------------------------------------------
# SMB config for the collector
# ---------------------------------------------------------------------------


@dataclass
class SMBCollectorConfig:
    """Credentials + options for the SMB collection phase."""

    domain: str
    auth_domain: str
    dc_address: str
    username: str | None = None
    password: str | None = None
    nt_hash: str | None = None
    aes_key: str | None = None
    ccache_path: str | None = None
    use_kerberos: bool = False
    kdc_ip: str | None = None
    port: int = 445
    per_host_timeout: int = 15
    concurrency: int = 20
    posture_sink: Optional["PostureSink"] = None
    posture_snapshot: Optional["DomainPosture"] = None


# ---------------------------------------------------------------------------
# Per-host collection helpers
# ---------------------------------------------------------------------------


_SMB1_NEGOTIATE_REQUEST = bytes([
    # NetBIOS Session Service: type=0x00, length=47 (3 bytes big-endian)
    0x00, 0x00, 0x00, 0x2F,
    # SMBv1 header (32 bytes)
    0xFF, 0x53, 0x4D, 0x42,  # Magic: \xFFSMB
    0x72,                    # Command: NEGOTIATE_PROTOCOL
    0x00, 0x00, 0x00, 0x00,  # NT Status: Success
    0x18,                    # Flags: canonical, case-insensitive
    0x01, 0xC8,              # Flags2
    0x00, 0x00,              # PID High
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  # Signature (8 bytes)
    0x00, 0x00,              # Reserved
    0xFF, 0xFF,              # Tree ID
    0xFE, 0xFF,              # Process ID
    0x00, 0x00,              # User ID
    0x20, 0x00,              # Multiplex ID
    # Parameter block
    0x00,                    # WordCount = 0
    # Data block
    0x0C, 0x00,              # ByteCount = 12
    # Dialect: "NT LM 0.12\0"
    0x02, 0x4E, 0x54, 0x20, 0x4C, 0x4D, 0x20, 0x30, 0x2E, 0x31, 0x32, 0x00,
])


async def smb1_probe(ip: str, port: int = 445, timeout: float = 3.0) -> bool | None:
    """Probe SMBv1 support with a raw ``NT LM 0.12`` negotiate — TRI-STATE.

    Sends a minimal NT LM 0.12 negotiate packet and checks whether the server
    returns a valid SMBv1 response (``\\xFFSMB`` magic with status 0x00000000).
    This is the same probe NXC uses for its SMBv1 detection.

    Returns:
        ``True``  — host answered with a valid SMBv1 negotiate (SMBv1 ENABLED).
        ``False`` — SMBv1 refused with certainty (an observed-good fact, the
                    twin the positive-control evidence greens): either the host
                    answered with something that is not a valid SMBv1 negotiate,
                    or the SMB server we connected to dropped the connection on
                    our SMBv1-only negotiate before sending a single byte. The
                    second is how Windows refuses the dialect when SMBv1 is
                    disabled (observed on Windows Server 2019: TCP 445 accepts,
                    then the negotiate is answered with a connection reset).
        ``None``  — the probe was inconclusive (connect failure, timeout, or a
                    reply cut part-way after some bytes arrived):
                    we did NOT observe the host's SMBv1 posture. This is the
                    ``NOT_ASSESSED`` state — it must NEVER be read as "SMBv1 off"
                    (the INFERRED_BY_ABSENCE falsehood), so callers persist a
                    positive only on an explicit ``False``.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
    except Exception:
        return None  # never reached the host: inconclusive, not "refused"
    received_any = False
    try:
        writer.write(_SMB1_NEGOTIATE_REQUEST)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        # Read NetBIOS header (4 bytes) to get body length
        header = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        received_any = True
        body_len = struct.unpack(">I", header)[0] & 0x00FFFFFF
        if body_len < 4:
            # Host answered but the reply is not a usable SMBv1 negotiate.
            return False
        body = await asyncio.wait_for(
            reader.readexactly(min(body_len, 256)), timeout=timeout
        )
        # SMBv1 success: magic \xFFSMB + NT Status 0x00000000
        return (
            len(body) >= 9
            and body[:4] == b"\xff\x53\x4d\x42"
            and body[5:9] == b"\x00\x00\x00\x00"
        )
    except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError) as exc:
        # We reached an SMB server (TCP 445 accepted) and it dropped the
        # connection on our SMBv1-only negotiate. With nothing received, that is
        # the server refusing the SMBv1 dialect: a certain observation. If some
        # bytes had already arrived, the reply was cut part-way instead, which
        # says nothing either way.
        if received_any or (isinstance(exc, asyncio.IncompleteReadError) and exc.partial):
            return None
        return False
    except Exception:
        # Timeout or any other failure after connecting: we cannot state the
        # SMBv1 posture either way -> inconclusive.
        return None
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def negotiate_only(ip: str, port: int, timeout: int) -> dict[str, Any]:
    """Return SMB signing posture via an unauthenticated negotiate exchange."""
    try:
        from aiosmb.commons.connection.factory import SMBConnectionFactory
        from aiosmb.protocol.smb2.commands.negotiate import NegotiateDialects
    except ImportError:
        return {}

    # The URL identity is a placeholder only: ``protocol_test`` performs TCP connect
    # + NEGOTIATE and never a session setup (vendor/aiosmb connection.py), so no
    # credential or guest sign-in is ever sent and the sign-in guard is not engaged.
    url = f"smb+ntlm-password://WORKGROUP\\guest:@{ip}:{port}"
    try:
        factory = SMBConnectionFactory.from_url(url)
        conn = factory.get_connection()
        # WILDCARD excluded intentionally: when protocol_test=True aiosmb sends
        # only ['NT LM 0.12'] if WILDCARD is present, returning an SMBMessage
        # (v1) that has no DialectRevision and may report incorrect v2 signing.
        # SMBv1 detection is handled by the separate smb1_probe() below.
        dialects = [
            NegotiateDialects.SMB202,
            NegotiateDialects.SMB210,
            NegotiateDialects.SMB300,
            NegotiateDialects.SMB302,
            NegotiateDialects.SMB311,
        ]
        # return_exceptions: the two operations are independent, so a failure of
        # one (guest negotiate refused/raised) must never discard the other's
        # conclusive result.
        negotiate_res, smb_v1_res = await asyncio.gather(
            asyncio.wait_for(conn.protocol_test(dialects), timeout=timeout),
            smb1_probe(ip, port, timeout=min(timeout, 5)),
            return_exceptions=True,
        )
        # smb_v1 is tri-state (True/False/None). Only stamp the property when the
        # probe was CONCLUSIVE: True (enabled) or False (refused-with-certainty).
        # None (error/timeout/raised) leaves the key ABSENT so downstream never
        # reads an inconclusive probe as "SMBv1 off" -- the finding stays silent
        # AND no positive is greened (third-state / NOT_ASSESSED discipline).
        smb_v1 = smb_v1_res if isinstance(smb_v1_res, bool) else None
        out: dict[str, Any] = {}
        negotiated = False
        sign_en = sign_req = rply = None
        if not isinstance(negotiate_res, BaseException):
            _sign_negotiate, sign_en, sign_req, rply, err = negotiate_res
            negotiated = err is None
        if negotiated:
            dialect_val = None
            try:
                dr = getattr(getattr(rply, "command", None), "DialectRevision", None)
                if dr is not None:
                    # NegotiateDialects is an enum -- .name gives "SMB311", etc.
                    dialect_val = getattr(dr, "name", str(dr))
            except Exception:
                pass
            out.update(
                {
                    "smb_signing_enabled": bool(sign_en),
                    "smb_signing_required": bool(sign_req),
                    "smb_dialect": dialect_val,
                }
            )
        # The raw SMBv1 negotiate is independent of the guest SMB2 session, so a
        # hardened host that refuses the guest negotiate still yields its SMBv1
        # observation here.
        if smb_v1 is not None:
            out["smb_v1"] = smb_v1
        return out
    except Exception:
        return {}


# --- Session filtering --------------------------------------------------------
# SRVSVC NetSessEnum returns the collector's OWN authenticated session, so a
# naive collector mints a bogus ``HasSession`` edge for its own principal — and
# a privileged refresh makes the host falsely advertise a live Domain Admin
# session to impersonate. We filter the collector's own session + noise HERE,
# the single point where the (username, origin) tuple is first available, so the
# edge builder can trust the output. Mirrors the filter set every BloodHound
# collector applies (BloodHound.py computer.py:494-521).

# Account names that are never a genuine interactive third-party session.
_NON_SESSION_USERNAMES: frozenset[str] = frozenset(
    {"anonymous logon", "system", "local service", "network service"}
)
_LOOPBACK_ORIGINS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})


@functools.lru_cache(maxsize=1)
def _collector_local_ips() -> frozenset[str]:
    """Best-effort set of THIS host's own non-loopback IPs.

    Used to drop the collector's own NetSessEnum session by origin, as defense
    in depth behind the authoritative self-user filter. Best-effort: an empty
    set simply means only the self-user / loopback filters apply.
    """
    ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            addr = info[4][0]
            if isinstance(addr, str):
                ips.add(addr.lower())
    except Exception:  # noqa: BLE001 -- detection is best-effort, never fatal
        pass
    return frozenset(ips - {"127.0.0.1", "::1"})


def _source_ip_toward(target_ip: str) -> str | None:
    """Return the local source IP the kernel routes to ``target_ip``.

    Uses a connected UDP socket (no packets are sent) so ``getsockname`` reflects
    the routing decision — this is EXACTLY the origin IP the target's NetSessEnum
    reports for the collector's own session. Being username-agnostic, it filters
    the collector's own session even when the authenticating principal differs
    from ``self_user`` (e.g. a privileged refresh whose ccache principal is not
    the labelled user). Best-effort: ``None`` on any error (falls back to the
    local-IP set + self-user filter).
    """
    if not target_ip:
        return None
    from adscan_internal.services.listener_ip import (  # noqa: PLC0415
        kernel_source_ip_toward,
    )

    src = kernel_source_ip_toward(str(target_ip))
    return str(src).lower() if src else None


def _normalize_session_username(username: str) -> str:
    """Strip ``DOMAIN\\`` prefix and ``@domain`` suffix; return lowercased sAM."""
    name = (username or "").strip()
    if "\\" in name:
        name = name.split("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    return name.lower()


def keep_session(
    username: str,
    origin: str,
    *,
    self_user: str | None,
    own_ips: frozenset[str] = frozenset(),
) -> bool:
    """Return True only for a genuine third-party SMB session worth a HasSession edge.

    Drops the collector's OWN session and noise: blank / ``\\``-prefixed, machine
    accounts (``$``), anonymous / well-known service principals, the authenticating
    (self) user, and loopback / own-host origins. Single source of truth for
    session sanitisation — the edge builder trusts its output.
    """
    raw = (username or "").strip()
    if not raw or raw.startswith("\\"):
        return False
    norm = _normalize_session_username(raw)
    if not norm or norm.endswith("$"):  # machine account
        return False
    if norm in _NON_SESSION_USERNAMES:
        return False
    if self_user and norm == _normalize_session_username(self_user):
        return False  # the collector's own authenticated session — the core fix
    origin_norm = (origin or "").strip().lstrip("\\").strip("[]").lower()
    if origin_norm and (origin_norm in _LOOPBACK_ORIGINS or origin_norm in own_ips):
        return False
    return True


async def collect_sessions(
    machine: Any,
    *,
    self_user: str | None = None,
    target_ip: str | None = None,
) -> tuple[list[tuple[str, str]], str | None]:
    """Return ``(sessions, error_reason)`` — (username, origin) third-party SMB
    sessions via SRVSVC NetSessEnum, with the collector's OWN session and noise
    filtered out (see :func:`keep_session`), plus the accounts logged on to the
    host (WKSSVC, origin ``""``) when SRVSVC succeeded (see
    :func:`_add_logged_on_users`). ``error_reason`` is ``None`` on
    success, else the failure string (denial vs connection drop), surfaced for
    per-stage outcome telemetry.

    ``self_user`` filters by the collector's authenticating principal; ``target_ip``
    additionally filters by the collector's SOURCE IP toward that target (the
    origin NetSessEnum reports for our own session) — username-agnostic, so it
    drops the collector's own session even when the real authenticating principal
    differs from ``self_user`` (e.g. a privileged refresh using a ccache whose
    principal is not the labelled user)."""
    sessions: list[tuple[str, str]] = []
    error_reason: str | None = None
    own_ips = _collector_local_ips()
    src_ip = _source_ip_toward(target_ip) if target_ip else None
    if src_ip:
        own_ips = own_ips | {src_ip}
    dropped = 0
    try:
        async for sess, err in machine.list_sessions(level=10):
            if err is not None:
                error_reason = str(err)
                break
            if sess is not None:
                uname = str(getattr(sess, "username", "") or "").strip()
                ip = str(getattr(sess, "ip_addr", "") or "").strip()
                if keep_session(uname, ip, self_user=self_user, own_ips=own_ips):
                    sessions.append((uname, ip))
                else:
                    dropped += 1
                    print_info_debug(
                        "session dropped (self/noise): user="
                        f"{mark_sensitive(uname or '-', 'user')} origin={ip or '-'}"
                    )
    except Exception as exc:
        error_reason = f"{type(exc).__name__}: {exc}"
        print_info_debug(f"sessions enum error: {exc}")
    logged_on = 0
    if error_reason is None:
        logged_on = await _add_logged_on_users(machine, sessions, self_user=self_user)
    print_info_debug(
        f"sessions: kept={len(sessions)} dropped={dropped} logged_on_added={logged_on} "
        f"self_user={mark_sensitive(self_user or '-', 'user')} "
        f"own_ips={','.join(sorted(own_ips)) or '-'}"
    )
    return sessions, error_reason


async def _add_logged_on_users(
    machine: Any,
    sessions: list[tuple[str, str]],
    *,
    self_user: str | None,
) -> int:
    """Append the accounts logged on to the host itself (WKSSVC NetrWkstaUserEnum
    level 1) that SRVSVC did not already report. Returns how many were added.

    SRVSVC lists INBOUND SMB sessions: a user signed in at the console or over
    Remote Desktop appears there only while some process of theirs happens to
    hold an SMB connection to the host, so a session the collector should see
    shows up or not depending on timing. NetrWkstaUserEnum lists the logons on
    the host, which is exactly what HasSession means (the credential sits in
    that host's LSASS). Both need local administrator rights on Windows Server
    2016 and later, so this runs only after SRVSVC succeeded: a host that
    refused SRVSVC is not asked a second time.

    Runs on the same connection AFTER SRVSVC completed (one pipe in flight per
    aiosmb connection). Best-effort: a failure here leaves the SRVSVC result
    and the stage outcome untouched. Logon entries carry no origin; the
    machine account and the collector's own account are dropped by
    :func:`keep_session`.
    """
    enumerate_logons = getattr(machine, "wkstlist_sessions", None)
    if enumerate_logons is None:
        return 0
    seen = {_normalize_session_username(name) for name, _origin in sessions}
    added = 0
    try:
        async for sess, err in enumerate_logons(level=1):
            if err is not None:
                print_info_debug(f"logged-on users enum error: {err}")
                break
            if sess is None:
                continue
            raw = str(getattr(sess, "username", "") or "").strip()
            name = _normalize_session_username(raw)
            if not name or name in seen:
                continue
            if not keep_session(raw, "", self_user=self_user):
                continue
            seen.add(name)
            sessions.append((name, ""))
            added += 1
    except Exception as exc:  # noqa: BLE001 -- best-effort, SRVSVC result stands
        print_info_debug(f"logged-on users enum error: {type(exc).__name__}: {exc}")
    return added


# BUILTIN group RIDs relevant for attack paths
_BUILTIN_GROUPS: dict[int, str] = {
    544: "AdminTo",  # BUILTIN\Administrators
    555: "CanRDP",  # BUILTIN\Remote Desktop Users
    580: "CanPSRemote",  # BUILTIN\Remote Management Users
}


async def collect_builtin_group_members(
    machine: Any,
) -> tuple[dict[str, list[str]], str | None]:
    """Return ``({relation: [sid, ...]}, error_reason)`` for all three BUILTIN
    groups via the consolidated SAMR service. ``error_reason`` is ``None`` when
    the enumeration completed, else ``"<status>: <err>"`` (e.g. an access denial
    or connection drop), surfaced so per-stage outcome telemetry is accurate
    instead of counting a swallowed denial as "ok"."""
    from adscan_internal.services.native_samr_service import enumerate_alias_members_via

    result: dict[str, list[str]] = {rel: [] for rel in _BUILTIN_GROUPS.values()}
    error_reason: str | None = None
    members_by_rid, status, err = await enumerate_alias_members_via(
        machine, builtin_alias_rids=list(_BUILTIN_GROUPS.keys())
    )
    if status != "done":
        error_reason = f"{status}: {err}"
        print_info_debug(f"[smb-collector] BUILTIN groups: status={status} err={err}")
        # Fall through — partial members per RID may still be present.
    for rid, relation in _BUILTIN_GROUPS.items():
        result[relation] = [m.sid for m in members_by_rid.get(rid, [])]
    return result, error_reason


# ---------------------------------------------------------------------------
# Domain-level collection helpers
# ---------------------------------------------------------------------------


def resolve_target_ip(node: Any) -> str | None:
    """Return the IP to connect to for a Computer node."""
    ip = str(node.properties.get("ip_address") or "").strip()
    if ip:
        return ip
    dns = str(node.properties.get("dnshostname") or "").strip()
    if dns:
        return dns
    return None


def resolve_target_hostname(node: Any) -> str | None:
    """Return the Kerberos SPN hostname for a Computer node, when known."""
    dns = str(node.properties.get("dnshostname") or "").strip()
    if dns:
        return dns
    name = str(getattr(node, "name", "") or "").strip().rstrip("$")
    domain = str(getattr(node, "domain", "") or "").strip()
    if name and domain and "." not in name:
        return f"{name}.{domain}".lower()
    if name and "." in name:
        return name
    return None


def sid_to_object_id(sid_str: str) -> str:
    """Normalise a SID string to upper-case object ID key."""
    return sid_str.strip().upper()
