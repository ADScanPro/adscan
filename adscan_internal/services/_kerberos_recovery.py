"""Centralised Kerberos error recovery for the entire native stack.

Importing this module monkey-patches ``kerbad.aioclient.AIOKerberosClient.with_clock_skew``
so that **every** kerbad-driven flow — kerberos_transport, badauth (LDAP / SMB / RPC),
badldap, aiosmb — transparently recovers from:

* ``KRB_AP_ERR_SKEW``        — clock drift (already covered by kerbad upstream)
* ``KRB_AP_ERR_TKT_EXPIRED`` — TGT/ticket lifetime exhausted mid-run
* ``KRB_AP_ERR_TKT_NYV``     — ticket not yet valid (boundary skew variant)
* ``KDC_ERR_TGT_REVOKED``    — TGT revoked / forced renewal

When the wrapped function is anything other than ``get_TGT`` itself and the
client's ``KerberosCredential`` carries a renewable secret (password, NT hash,
AES key, certificate / PKINIT material), the patched wrapper re-issues an
AS-REQ via ``client.get_TGT(...)`` and retries the original call **once**.
Cred-only-via-CCACHE situations propagate the original error untouched —
without the secret, no fresh TGT is possible from this layer.

Single source of truth: every callsite that uses ``client.with_clock_skew(...)``
inherits the recovery transparently, including the badauth path that performs
``self.kc.with_clock_skew(self.kc.get_TGS, spn)`` after a stale CCACHE TGT.

This module is import-once, idempotent, and never imports anything from
``adscan_internal`` to keep the dependency direction clean.

Patch A — global realm skew cache + ``AIOKerberosClient.__init__`` pre-seeding
    ``_REALM_SKEW_CACHE`` (keyed by uppercase realm) is populated whenever
    kerbad's ``with_clock_skew`` wrapper successfully learns a skew (from a
    KRB-ERROR stime).  ``kerbad.aioclient.AIOKerberosClient.__init__`` is
    patched to read the cache at construction time so every fresh ``kc``
    created for the same realm starts with the correct offset.
"""

from __future__ import annotations

import contextvars
import datetime
import logging
from typing import Any, Callable

logger = logging.getLogger(__name__)


_PATCH_MARKER = "_adscan_recovery_patched"

# ---------------------------------------------------------------------------
# Patch A — module-level realm skew cache
# ---------------------------------------------------------------------------
# Plain dict: asyncio is single-threaded within an event loop so no lock
# is needed for dict reads and writes in coroutines.  Background threads are
# not expected to write here.
_REALM_SKEW_CACHE: dict[str, datetime.timedelta] = {}

# ---------------------------------------------------------------------------
# Expiry auto-renewal — shell-aware re-mint reminters (dependency inversion)
# ---------------------------------------------------------------------------
# A reminter is a zero-arg callback returning a path to a FRESH ccache (or
# None when it could not re-mint). It is registered by a higher layer
# (the transport, which DOES hold the principal secret via CredentialContext)
# and consulted here when a mid-bind KRB_AP_ERR_TKT_EXPIRED hits a credential
# that is ccache-only (no renewable secret at this layer). Same single-loop
# rationale as _REALM_SKEW_CACHE: asyncio is single-threaded within an event
# loop, so plain dict reads/writes are safe.
#
# Layering: this module MUST NOT import anything from adscan_internal. The
# reminter is injected as an opaque callback so the dependency direction stays
# clean (the transport depends on us, never the reverse).
#
# Keyed realm -> {principal_key: callback}. The principal key is the normalized
# sAMAccountName the reminter re-mints, or "" for a legacy principal-agnostic
# registration. Principal scoping matters because several principals of one
# realm are authenticated within a single scan: a reminter registered for user A
# must never "recover" a ticket expiry hit while binding as user B, which would
# swap in A's ticket and silently authenticate as the wrong principal — the
# exact failure class ``ensure_user_ccache`` exists to prevent. The result of
# every re-mint is additionally verified against the expired ticket's own client
# principal before it is used (see ``_try_reminter_refresh``), so a wrong
# principal cannot slip through even on the legacy key.
_REALM_EXPIRY_REMINTERS: dict[str, dict[str, "Callable[[], str | None]"]] = {}

# Re-entrancy guard: set while a reminter callback runs so a reminter that
# triggers its own Kerberos primitive (e.g. its re-mint issues a TGS) cannot
# recurse back into expiry auto-renewal.
_REMINTER_RUNNING = False

# ---------------------------------------------------------------------------
# PKINIT physical clock-resync backstop (dependency inversion)
# ---------------------------------------------------------------------------
# Reactive last line of defence for PKINIT: kerbad's per-request ``clock_skew``
# offset is IN-MEMORY only -- it never touches the system clock. That is correct
# and sufficient for AS/TGS (``KRB_AP_ERR_SKEW``, 0x25), but INSUFFICIENT for
# PKINIT: the KDC validates the certificate's notBefore/notAfter window AND the
# CMS-signed ``PKAuthenticator`` against the DC's REAL time, which only a
# PHYSICAL clock step fixes. A host clock that drifted far enough (observed ~7h
# behind) makes PKINIT fail ``KDC_ERR_CLIENT_NOT_TRUSTED`` (0x3E) no matter how
# we adjust the in-memory offset.
#
# A proactive guard (``dc_time.ensure_clock_synced_fresh``) physically steps the
# clock at the known PKINIT/attack-path/DCSync entry points. This callback is the
# REACTIVE BACKSTOP so a MISSED or future PKINIT path self-heals at the transport
# layer: on a 0x3E with a PKINIT cert credential in play, we invoke the
# registered resync callback (which physically steps the clock) and retry once.
#
# The callback takes a realm/domain and returns True iff it physically resynced
# (so a retry is worthwhile). It is injected by a higher layer (ADscan, which
# owns the shell + the host-helper clock step). Layering: this module MUST NOT
# import anything from adscan_internal -- the callback is an opaque ``Callable``
# so the dependency direction stays clean. Same single-loop rationale as
# ``_REALM_SKEW_CACHE``: asyncio is single-threaded within an event loop, so a
# plain module global is safe.
_CLOCK_RESYNC_CALLBACK: "Callable[[str], bool] | None" = None

# Re-entrancy guard: set while the resync callback runs so a resync that itself
# triggers a Kerberos primitive (the DC-time read uses SMB Negotiate, not
# Kerberos, but defence in depth) cannot recurse back into the 0x3E backstop.
_CLOCK_RESYNC_RUNNING = False


def register_clock_resync_callback(callback: "Callable[[str], bool]") -> None:
    """Register the PKINIT physical clock-resync backstop callback.

    Args:
        callback: Takes a realm/domain string, physically resyncs the host
            clock against that domain's DC, and returns ``True`` iff a physical
            step occurred (so retrying the failed PKINIT primitive is
            worthwhile). A return of ``False`` (already in tolerance, no DC IP,
            sync failed) leaves the existing behavior untouched.

    Single callback for the whole session (one event loop, one host clock).
    Re-registration replaces the previous callback.
    """
    global _CLOCK_RESYNC_CALLBACK
    _CLOCK_RESYNC_CALLBACK = callback


def unregister_clock_resync_callback() -> None:
    """Remove the registered clock-resync callback (no-op when absent)."""
    global _CLOCK_RESYNC_CALLBACK
    _CLOCK_RESYNC_CALLBACK = None


def _try_clock_resync(credential: Any) -> bool:
    """Invoke the registered physical clock-resync callback for *credential*'s realm.

    Returns ``True`` only when a callback is registered, a realm is resolvable,
    and the callback reports it physically stepped the clock (so a single retry
    of the failed PKINIT primitive is worthwhile). Re-entrancy guarded so a
    resync that itself triggers Kerberos cannot recurse. Best-effort: a broken
    callback never masks the original Kerberos error.
    """
    global _CLOCK_RESYNC_RUNNING
    if _CLOCK_RESYNC_RUNNING:
        return False
    callback = _CLOCK_RESYNC_CALLBACK
    if callback is None:
        return False
    realm = (getattr(credential, "domain", None) or "").strip()
    if not realm:
        return False
    _CLOCK_RESYNC_RUNNING = True
    try:
        stepped = bool(callback(realm))
    except Exception as exc:  # noqa: BLE001 -- a broken backstop must not mask the original error
        logger.warning("PKINIT clock-resync backstop raised for realm %s: %r", realm, exc)
        return False
    finally:
        _CLOCK_RESYNC_RUNNING = False
    if stepped:
        logger.warning(
            "PKINIT failed CLIENT_NOT_TRUSTED with a cert credential; physically "
            "resynced the host clock for realm %s and retrying once.",
            realm,
        )
    else:
        logger.debug(
            "PKINIT CLIENT_NOT_TRUSTED backstop: resync callback reported no "
            "physical step for realm %s; propagating.",
            realm,
        )
    return stepped


def _normalize_principal(principal: Any) -> str:
    """Normalize a principal to a comparable key (bare name, lowercased).

    NOTE — deliberately NOT routed through the shared
    ``adscan_internal.services._principal_normalization`` splitters even
    though the ``\\``/``@`` logic below is the same primitive they provide.
    This module's own docstring documents a hard invariant: it never imports
    anything from ``adscan_internal`` to keep the dependency direction clean
    (it is imported for its monkey-patch side effect, before a shell exists).
    Importing a sibling ``adscan_internal.services`` module here would
    violate that invariant, so the two-line split is kept inline. The
    ``/realm``-style SPN suffix strip below is unique to this helper and is
    NOT part of the shared splitters either way (an SPN suffix is not a
    username-qualifier to sanitize before storage).
    """
    name = str(principal or "").strip()
    if not name:
        return ""
    if "\\" in name:
        name = name.split("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    if "/" in name:
        name = name.split("/", 1)[0]
    return name.strip().lower()


def register_expiry_reminter(
    realm: str,
    callback: "Callable[[], str | None]",
    *,
    principal: str | None = None,
) -> None:
    """Register a re-mint callback for *realm* (uppercased).

    The callback takes no arguments and returns the path to a freshly minted
    ccache for the principal, or ``None`` when it could not re-mint.

    Args:
        realm: Kerberos realm / AD domain the reminter can re-mint in.
        callback: Zero-argument re-mint callable.
        principal: The principal the callback re-mints. Strongly preferred:
            it scopes the reminter so an expiry hit while binding as a
            *different* principal of the same realm does not pick it up.
            ``None`` registers a legacy realm-wide reminter.

    A transport whose reminter is bound to one operation (e.g. a bind's
    ``CredentialContext``) deregisters it in a ``finally``. A reminter armed at
    an auth seam for a workspace principal may stay registered for the session:
    it re-mints exactly that principal, and the result is principal-verified
    before use.
    """
    if not realm:
        return
    _REALM_EXPIRY_REMINTERS.setdefault(realm.upper(), {})[
        _normalize_principal(principal)
    ] = callback


def unregister_expiry_reminter(
    realm: str,
    *,
    principal: str | None = None,
    callback: "Callable[[], str | None] | None" = None,
) -> None:
    """Remove a reminter registered for *realm* (no-op when absent).

    Removes only the entry for *principal* (default: the legacy realm-wide
    slot). When *callback* is given, the entry is removed only if it is still
    that exact callable — so a transport tearing down its own scoped reminter
    cannot delete one another seam registered in the meantime.
    """
    if not realm:
        return
    bucket = _REALM_EXPIRY_REMINTERS.get(realm.upper())
    if not bucket:
        return
    key = _normalize_principal(principal)
    if callback is not None and bucket.get(key) is not callback:
        return
    bucket.pop(key, None)
    if not bucket:
        _REALM_EXPIRY_REMINTERS.pop(realm.upper(), None)


def _credential_can_refresh_tgt(credential: Any) -> bool:
    """Return True when the credential carries a secret usable for a fresh AS-REQ."""
    if credential is None:
        return False
    secret_attrs = (
        "password",
        "nt_hash",
        "kerberos_key_aes_256",
        "kerberos_key_aes_128",
        "kerberos_key_rc4",
        "kerberos_key_des3",
        "kerberos_key_des",
        "certificate",
    )
    for attr in secret_attrs:
        if getattr(credential, attr, None):
            return True
    return False


def _is_recoverable_ticket_error(exc: BaseException, error_code_cls: Any) -> bool:
    """True if ``exc`` is a Kerberos ticket-expired/revoked/not-yet-valid error."""
    code = getattr(exc, "errorcode", None)
    if code is None:
        return False
    candidates = []
    for name in ("KRB_AP_ERR_TKT_EXPIRED", "KRB_AP_ERR_TKT_NYV", "KDC_ERR_TGT_REVOKED"):
        value = getattr(error_code_cls, name, None)
        if value is not None:
            candidates.append(value)
    return code in candidates


def install() -> None:
    """Install all recovery patches.  Idempotent: re-imports do not stack patches."""
    _install_kerbad_with_clock_skew()
    _install_patch_a_init()
    _install_sync_kerbad_patches()
    _install_auth_attempt_guard()
    _install_ntlm_auth_guard()


# ---------------------------------------------------------------------------
# Existing patch — kerbad with_clock_skew + ticket-expired recovery
# ---------------------------------------------------------------------------


def _ccache_client_principal(ccache: Any) -> str:
    """Return the normalized client principal recorded in a CCACHE object."""
    try:
        for cred in list(getattr(ccache, "credentials", []) or []):
            principal = getattr(cred, "client", None)
            if principal is None:
                continue
            name = principal.to_string(separator="/")
            if name:
                return _normalize_principal(name)
    except Exception:  # noqa: BLE001 — identity check must never raise
        return ""
    return ""


def _select_reminter(realm: str, principal: str) -> "Callable[[], str | None] | None":
    """Pick the reminter for ``principal@realm``.

    An exact principal match wins. The legacy realm-wide slot (registered
    without a principal) is the fallback, and its result is still verified
    against the expired ticket's own principal before being used.
    """
    bucket = _REALM_EXPIRY_REMINTERS.get(realm)
    if not bucket:
        return None
    if principal and principal in bucket:
        return bucket[principal]
    return bucket.get("")


def _try_reminter_refresh(client: Any) -> bool:
    """Run a registered reminter for the client's realm and reload its ccache.

    Returns ``True`` when a reminter produced a fresh ccache *for the same
    principal* that was reloaded into ``client.credential.ccache`` (and
    ``client.kerberos_TGT`` was reset so the retried primitive re-reads it);
    ``False`` when there is no reminter, it returned ``None``, reloading failed,
    or the fresh ticket belongs to a different principal. Re-entrancy guarded so
    a reminter that triggers its own Kerberos primitive cannot recurse.
    """
    global _REMINTER_RUNNING
    if _REMINTER_RUNNING:
        return False
    credential = getattr(client, "credential", None)
    realm = (getattr(credential, "domain", None) or "").upper()
    if not realm:
        return False
    requested_principal = _normalize_principal(getattr(credential, "username", None))
    if not requested_principal:
        # A ccache bind that named no principal: fall back to whoever the
        # expired ticket itself belongs to, so the identity check below still
        # has something to compare against.
        requested_principal = _ccache_client_principal(
            getattr(client, "ccache", None) or getattr(credential, "ccache", None)
        )
    reminter = _select_reminter(realm, requested_principal)
    if reminter is None:
        return False
    _REMINTER_RUNNING = True
    try:
        fresh_path = reminter()
    except Exception as exc:  # noqa: BLE001 — a broken reminter must not mask the original error
        logger.warning("Kerberos expiry reminter raised for realm %s: %r", realm, exc)
        return False
    finally:
        _REMINTER_RUNNING = False
    if not fresh_path:
        logger.debug("Kerberos expiry reminter for realm %s returned no ccache.", realm)
        return False
    try:
        from kerbad.common.ccache import CCACHE  # noqa: PLC0415

        fresh_ccache = CCACHE.from_file(fresh_path)
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "Kerberos expiry reminter produced ccache %s but reload failed: %r",
            fresh_path,
            exc,
        )
        return False
    # Identity gate: a re-mint must reproduce the SAME principal. This is what
    # makes a session-scoped reminter safe — a fresh ticket for a different
    # principal would silently rebind the connection as somebody else (the
    # ambient-ccache hijack class), so it is refused and the original expiry
    # error propagates instead.
    fresh_principal = _ccache_client_principal(fresh_ccache)
    if (
        requested_principal
        and fresh_principal
        and fresh_principal != requested_principal
    ):
        logger.warning(
            "Kerberos expiry reminter for realm %s returned a ticket for a "
            "different principal; refusing the swap and propagating the "
            "original expiry error.",
            realm,
        )
        return False
    # Reload the fresh ccache into BOTH the credential AND the client's OWN
    # ``self.ccache``. get_TGS -> tgs_from_ccache and tgt_from_ccache read
    # ``client.ccache`` (aioclient captures it ONCE at __init__, a SEPARATE
    # reference from ``credential.ccache`` — see aioclient.py:46-48). Setting only
    # ``credential.ccache`` left the retried get_TGS reading the stale, expired
    # ticket, so it re-raised TKT_EXPIRED on every retry (the observed loop).
    # Clear the cached TGT/TGS so the next primitive re-derives them from the
    # fresh ccache.
    credential.ccache = fresh_ccache
    client.ccache = fresh_ccache
    client.kerberos_TGT = None
    client.kerberos_TGT_encpart = None
    client.kerberos_TGS = None
    logger.warning(
        "Kerberos ticket expired (ccache-only credential); re-minted via reminter "
        "for realm %s and retrying.",
        realm,
    )
    return True


def _install_kerbad_with_clock_skew() -> None:
    try:
        from kerbad.aioclient import AIOKerberosClient  # noqa: PLC0415
        from kerbad.protocol.errors import KerberosError, KerberosErrorCode  # noqa: PLC0415
    except ImportError:
        return

    if getattr(AIOKerberosClient.with_clock_skew, _PATCH_MARKER, False):
        return

    original_with_clock_skew = AIOKerberosClient.with_clock_skew

    async def _refresh_tgt(client: AIOKerberosClient) -> None:
        """Re-issue an AS-REQ in place using the credential's renewable secret."""
        override_etypes = (
            list(getattr(client.credential, "override_etypes", []) or []) or None
        )
        # Use the original, un-patched ``with_clock_skew`` so a refresh does not
        # recurse into our patched wrapper while it is itself recovering.
        await original_with_clock_skew(
            client, client.get_TGT, override_etype=override_etypes
        )

    async def with_clock_skew_recovery(
        self: AIOKerberosClient,
        func: Callable[..., Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        try:
            result = await original_with_clock_skew(self, func, *args, **kwargs)
            # Patch A: persist any skew kerbad just learned to the realm cache.
            # kerbad sets self.clock_skew when it detects KRB_AP_ERR_SKEW;
            # we mirror it to _REALM_SKEW_CACHE so fresh kc instances
            # start with the correct offset.
            _sync_skew_to_cache(self)
            return result
        except KerberosError as exc:
            # Mirror skew even on failure (kerbad may have set it before re-raising).
            _sync_skew_to_cache(self)
            # PKINIT physical clock-resync backstop (async path). A PKINIT cert
            # credential that flows through the async client surfaces a stale
            # signed ctime / out-of-window cert as KDC_ERR_CLIENT_NOT_TRUSTED
            # (0x3E), NOT KRB_AP_ERR_SKEW — and the in-memory offset cannot fix
            # it (the KDC validates against its REAL time). Trigger a PHYSICAL
            # host-clock resync and retry once when it stepped. PKINIT normally
            # runs on the SYNC client, but this keeps any future async PKINIT
            # path self-healing too.
            _cred = getattr(self, "credential", None)
            if (
                getattr(exc, "errorcode", None)
                == KerberosErrorCode.KDC_ERR_CLIENT_NOT_TRUSTED
                and getattr(_cred, "certificate", None) is not None
                and _try_clock_resync(_cred)
            ):
                result = await original_with_clock_skew(self, func, *args, **kwargs)
                _sync_skew_to_cache(self)
                return result
            if not _is_recoverable_ticket_error(exc, KerberosErrorCode):
                raise
            # Avoid recursion: if we were already inside get_TGT, a fresh TGT
            # won't fix anything (the AS-REQ itself returned the error).
            if getattr(func, "__name__", "") == "get_TGT":
                raise
            if not _credential_can_refresh_tgt(getattr(self, "credential", None)):
                # Ccache-only credential (LDAP/SMB bind path): this layer has no
                # secret to re-issue an AS-REQ, but a higher layer may have
                # registered a shell-aware reminter that DOES. Consult it; on a
                # fresh ccache, reload it and retry the original primitive once.
                if _try_reminter_refresh(self):
                    result = await original_with_clock_skew(self, func, *args, **kwargs)
                    _sync_skew_to_cache(self)
                    return result
                logger.debug(
                    "Kerberos ticket expired but credential has no renewable "
                    "secret (ccache-only) and no reminter is registered for the "
                    "realm; propagating."
                )
                raise
            # Apply clock_skew from the KRB_ERROR's stime before refreshing.
            # TKT_EXPIRED is server-side, but if the local clock has drifted
            # since the original TGT was issued, the refresh AS-REQ would
            # otherwise carry skewed timestamps and fail with KRB_AP_ERR_SKEW
            # on the very next call. Cost is zero — stime is already in the
            # error message we just received.
            try:
                server_time = exc.krb_err_msg["stime"]
                local_time = datetime.datetime.now(datetime.timezone.utc)
                self.clock_skew = server_time - local_time
                _sync_skew_to_cache(self)
            except Exception:  # noqa: BLE001 — best-effort sync, never fatal
                pass
            logger.warning(
                "Kerberos ticket expired (%s); refreshing TGT and retrying %s.",
                getattr(exc, "errorcode", "?"),
                getattr(func, "__name__", repr(func)),
            )
            await _refresh_tgt(self)
            result = await original_with_clock_skew(self, func, *args, **kwargs)
            _sync_skew_to_cache(self)
            return result

    setattr(with_clock_skew_recovery, _PATCH_MARKER, True)
    AIOKerberosClient.with_clock_skew = with_clock_skew_recovery

    # Auto-route every Kerberos primitive through with_clock_skew so callers
    # cannot bypass clock-skew + ticket-expired recovery by accident. Any future
    # `await client.S4U2self(...)` style call inherits the same recovery as
    # explicit `client.with_clock_skew(client.S4U2self, ...)`. Idempotent.
    _AUTO_WRAP_METHODS = (
        "get_TGT",
        "get_TGS",
        "S4U2self",
        "S4U2proxy",
        "getST",
        "U2U",
        "get_referral_ticket",
    )
    for _method_name in _AUTO_WRAP_METHODS:
        original = getattr(AIOKerberosClient, _method_name, None)
        if original is None or getattr(original, _PATCH_MARKER, False):
            continue

        def _make_wrapper(method_name: str, original_func: Callable[..., Any]):
            async def _auto_clock_skew_wrapper(self, *args: Any, **kwargs: Any) -> Any:
                return await self.with_clock_skew(original_func, self, *args, **kwargs)

            setattr(_auto_clock_skew_wrapper, _PATCH_MARKER, True)
            _auto_clock_skew_wrapper.__name__ = method_name
            _auto_clock_skew_wrapper.__qualname__ = f"AIOKerberosClient.{method_name}"
            return _auto_clock_skew_wrapper

        setattr(AIOKerberosClient, _method_name, _make_wrapper(_method_name, original))


def _sync_skew_to_cache(client: Any) -> None:
    """Write *client*.clock_skew into _REALM_SKEW_CACHE if non-None."""
    skew = getattr(client, "clock_skew", None)
    if skew is None:
        return
    try:
        realm = client.credential.domain.upper()
        if realm:
            _REALM_SKEW_CACHE[realm] = skew
            logger.debug("Realm skew cache updated: %s → %s", realm, skew)
    except Exception:  # noqa: BLE001
        pass


def get_realm_skew(realm: str) -> datetime.timedelta | None:
    """Return the clock skew currently applied to ``realm``, if any.

    Read-only accessor for diagnostics: a Kerberos auth failure is only
    interpretable alongside the skew correction that was in force when the
    request was built. Never raises.
    """
    try:
        return _REALM_SKEW_CACHE.get((realm or "").upper())
    except Exception:  # noqa: BLE001
        return None


def seed_realm_skew(realm: str, offset_seconds: float) -> None:
    """Proactively seed the realm clock-skew cache from a MEASURED DC offset.

    Called by the proactive clock-sync guard (``dc_time``) when it measured a
    real host↔DC offset but could NOT physically step the host clock (no
    privileged host helper — the source-mount harness, or any environment
    without one). Seeding here makes kerbad's Patch-A ``__init__`` pre-seed
    apply the correction IN-MEMORY to EVERY fresh ``AIOKerberosClient`` — LDAP,
    SMB, and every other Kerberos auth — without waiting for a reactive
    ``KRB_AP_ERR_SKEW`` round-trip (which the SMB collector path did not always
    get before a member-server auth, so it failed under skew where LDAP
    recovered).

    Sign matches kerbad's ``now + clock_skew`` timestamp convention: the guard's
    ``offset = DC_time - host_time`` (positive when the DC is ahead) is exactly
    the timedelta to add to the host clock to reach DC time.
    """
    try:
        key = (realm or "").upper()
        if not key:
            return
        _REALM_SKEW_CACHE[key] = datetime.timedelta(seconds=offset_seconds)
        logger.debug(
            "Realm skew cache SEEDED from clock-sync guard: %s → %+.1fs",
            key,
            offset_seconds,
        )
    except Exception:  # noqa: BLE001
        pass


# ---------------------------------------------------------------------------
# Patch A — kerbad AIOKerberosClient.__init__ pre-seeding from realm cache
# ---------------------------------------------------------------------------


def _install_patch_a_init() -> None:
    """Patch kerbad AIOKerberosClient.__init__ to pre-seed clock_skew from cache."""
    try:
        from kerbad.aioclient import AIOKerberosClient  # noqa: PLC0415
    except ImportError:
        return

    if getattr(AIOKerberosClient.__init__, _PATCH_MARKER, False):
        return

    original_init = AIOKerberosClient.__init__

    def patched_init(self, *args: Any, **kwargs: Any) -> None:
        original_init(self, *args, **kwargs)
        # If we already know the clock skew for this realm, pre-seed it so
        # the very first Kerberos request uses the correct timestamp without
        # needing a KRB-ERROR round-trip.
        try:
            realm = (getattr(self.credential, "domain", None) or "").upper()
            if realm and realm in _REALM_SKEW_CACHE:
                self.clock_skew = _REALM_SKEW_CACHE[realm]
                logger.debug(
                    "Pre-seeded clock_skew=%s for realm %s from cache",
                    self.clock_skew,
                    realm,
                )
        except Exception:  # noqa: BLE001
            pass

    setattr(patched_init, _PATCH_MARKER, True)
    AIOKerberosClient.__init__ = patched_init


# ---------------------------------------------------------------------------
# Sync client patches — kerbad KerbrosClient (used by PKINIT / shadow creds)
# ---------------------------------------------------------------------------


def _install_sync_kerbad_patches() -> None:
    """Mirror the skew recovery onto the SYNC ``KerbrosClient``.

    Shadow-credentials / PKINIT build the SYNC ``kerbad.client.KerbrosClient``
    via ``get_client_blocking()`` — which the async-only patches above never
    touch. Without this, the sync client starts with ``clock_skew=None`` and
    stamps the PKINIT PKAuthenticator ``ctime`` on the un-skewed local clock; a
    skewed PKINIT AS-REQ is rejected by the KDC with
    ``KDC_ERR_CLIENT_NOT_TRUSTED (0x3E)`` (PKINIT reports a stale *signed*
    timestamp as a client-trust failure, NOT ``KRB_AP_ERR_SKEW (0x25)``), and the
    stock sync ``with_clock_skew`` only recovers from ``0x25``. Two fixes:

    1. ``__init__`` pre-seed from ``_REALM_SKEW_CACHE`` (same as Patch A on the
       async client) — the realm skew the async transports already learned makes
       the very first PKINIT request correct, no round-trip wasted.
    2. ``with_clock_skew`` also recovers from ``0x3E`` when a PKINIT certificate
       credential is in play: the KRB-ERROR still carries the server ``stime``,
       so we learn the real skew, mirror it to the cache, and retry once.
    """
    try:
        from kerbad.client import KerbrosClient  # noqa: PLC0415
        from kerbad.protocol.errors import (  # noqa: PLC0415
            KerberosError,
            KerberosErrorCode,
        )
    except ImportError:
        return

    if not getattr(KerbrosClient.__init__, _PATCH_MARKER, False):
        original_init = KerbrosClient.__init__

        def patched_sync_init(self, *args: Any, **kwargs: Any) -> None:
            original_init(self, *args, **kwargs)
            try:
                realm = (getattr(self.credential, "domain", None) or "").upper()
                if realm and realm in _REALM_SKEW_CACHE:
                    self.clock_skew = _REALM_SKEW_CACHE[realm]
                    logger.debug(
                        "Pre-seeded sync clock_skew=%s for realm %s from cache",
                        self.clock_skew,
                        realm,
                    )
            except Exception:  # noqa: BLE001
                pass

        setattr(patched_sync_init, _PATCH_MARKER, True)
        KerbrosClient.__init__ = patched_sync_init

    if not getattr(KerbrosClient.with_clock_skew, _PATCH_MARKER, False):

        def sync_with_clock_skew(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
            try:
                result = func(*args, **kwargs)
                _sync_skew_to_cache(self)
                return result
            except KerberosError as exc:
                code = getattr(exc, "errorcode", None)
                is_skew = code == KerberosErrorCode.KRB_AP_ERR_SKEW
                # PKINIT (cert credential) surfaces a stale signed ctime as
                # CLIENT_NOT_TRUSTED, not SKEW.
                is_pkinit_trust = (
                    code == KerberosErrorCode.KDC_ERR_CLIENT_NOT_TRUSTED
                    and getattr(getattr(self, "credential", None), "certificate", None)
                    is not None
                )
                if not (is_skew or is_pkinit_trust):
                    raise
                # PKINIT backstop: the in-memory ``clock_skew`` offset does NOT
                # touch the system clock and is INSUFFICIENT for PKINIT — the KDC
                # validates the cert window + the CMS-signed PKAuthenticator
                # against its REAL time. Trigger a PHYSICAL host-clock resync (via
                # the injected backstop callback) and, when it stepped, retry once.
                # The physical step makes the cert window + signed authenticator
                # valid; the in-memory offset path below would NOT.
                if is_pkinit_trust and _try_clock_resync(getattr(self, "credential", None)):
                    result = func(*args, **kwargs)
                    _sync_skew_to_cache(self)
                    return result
                # KRB_AP_ERR_SKEW (and the no-resync PKINIT fallback): the
                # in-memory offset recovery is correct + sufficient for AS/TGS.
                try:
                    server_time = exc.krb_err_msg["stime"]
                    local_time = datetime.datetime.now(datetime.timezone.utc)
                    self.clock_skew = server_time - local_time
                except Exception:  # noqa: BLE001
                    raise exc
                logger.warning(
                    "Clock skew detected on sync client (code=%s); adjusting by %s "
                    "and retrying once.",
                    code,
                    self.clock_skew,
                )
                _sync_skew_to_cache(self)
                result = func(*args, **kwargs)
                _sync_skew_to_cache(self)
                return result

        setattr(sync_with_clock_skew, _PATCH_MARKER, True)
        KerbrosClient.with_clock_skew = sync_with_clock_skew


# ---------------------------------------------------------------------------
# Lockout guard — every AS exchange that carries a secret
# ---------------------------------------------------------------------------
#
# ``get_TGT`` is the one place in the native stack where a password, NT hash or
# AES key is proven against the KDC: aiosmb, badldap and aardwolf call it through
# badauth, and ADscan's own transports call it directly or through
# ``with_clock_skew``. Wrapping it here makes the lockout guard
# (``adscan_core.auth_attempt_guard``) a property of the Kerberos seam itself,
# so no caller can send an AS exchange the guard has not seen.
#
# Only an exchange that can count against ``badPwdCount`` is judged: a secret is
# present, no certificate (PKINIT), pre-authentication not disabled (AS-REP
# roasting sends no secret), and the client's ccache does not already hold the
# TGT (``get_TGT`` then returns without touching the wire). The outcome is
# classified by ``adscan_core.auth_outcome.classify_kerberos_as``: only
# ``KDC_ERR_PREAUTH_FAILED`` counts, so an etype, clock, realm or salt problem
# never withholds the correct secret from the retry that fixes it.
#
# kerbad retries pre-authentication ONCE inside ``get_TGT`` when the first
# rejection may be a salt mismatch, so one ``get_TGT`` call can cost the account
# two failed sign-ins. ``do_preauth`` is wrapped to count the rejections the KDC
# actually sent, and the failure is recorded with that weight.

#: The guard's OWN patch marker. It must differ from ``_PATCH_MARKER``: the
#: clock-skew recovery above auto-wraps ``get_TGT`` and stamps that marker on its
#: wrapper, so reusing it made the guard believe it was already installed and
#: left every async AS exchange unguarded.
_GUARD_MARKER = "_adscan_auth_guard_patched"

_PREAUTH_REJECTIONS: "contextvars.ContextVar[list[int] | None]" = contextvars.ContextVar(
    "adscan_kerberos_preauth_rejections", default=None
)


def _guarded_as_target(client: Any) -> "tuple[str, str, str] | None":
    """``(realm, principal, secret)`` when this AS exchange sends a secret.

    A credential whose only "secret" is an empty password returns ``""`` so the
    guard refuses it (or, inside ``allow_empty_secret``, judges it).
    """
    credential = getattr(client, "credential", None)
    if credential is None:
        return None
    if getattr(credential, "certificate", None) is not None:
        return None
    if getattr(credential, "nopreauth", False):
        return None
    secret = None
    for attr in (
        "password",
        "nt_hash",
        "kerberos_key_aes_256",
        "kerberos_key_aes_128",
        "kerberos_key_rc4",
    ):
        value = getattr(credential, attr, None)
        if value is not None and value != "":
            secret = value.hex() if isinstance(value, (bytes, bytearray)) else str(value)
            break
    if secret is None and getattr(credential, "password", None) == "":
        secret = ""  # an empty password is still a sign-in the domain counts
    if secret is None:
        return None
    principal = str(getattr(credential, "username", "") or "")
    realm = str(getattr(credential, "domain", "") or "")
    if not principal or not realm:
        return None
    return realm, principal, secret


def _ccache_already_holds_tgt(client: Any) -> bool:
    try:
        _, err = client.tgt_from_ccache()
    except Exception:  # noqa: BLE001
        return False
    return err is None


def _kerberos_error_code(exc: "BaseException | None") -> Any:
    if exc is None:
        return None
    code = getattr(exc, "errorcode", None)
    if code is not None:
        return getattr(code, "name", code)
    getter = getattr(exc, "getErrorCode", None)  # impacket KerberosError
    if callable(getter):
        try:
            return int(getter())
        except Exception:  # noqa: BLE001
            return None
    return None


def _is_preauth_rejection(exc: BaseException) -> bool:
    code = _kerberos_error_code(exc)
    return code in ("KDC_ERR_PREAUTH_FAILED", 24)


def _record_as_outcome(
    target: "tuple[str, str, str]", exc: "BaseException | None", *, rejections: int = 1
) -> None:
    from adscan_core import auth_attempt_guard  # noqa: PLC0415
    from adscan_core.auth_outcome import SUCCESS, classify_kerberos_as  # noqa: PLC0415

    realm, principal, secret = target
    code = _kerberos_error_code(exc)
    verdict = SUCCESS if exc is None else classify_kerberos_as(code)
    auth_attempt_guard.record_verdict(
        realm,
        principal,
        secret,
        verdict,
        weight=max(1, rejections),
        signal=code if isinstance(code, str) else "",
    )


def _make_counting_do_preauth_async(original: Callable[..., Any]) -> Callable[..., Any]:
    async def counting_do_preauth(self: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            return await original(self, *args, **kwargs)
        except BaseException as exc:
            counter = _PREAUTH_REJECTIONS.get()
            if counter is not None and _is_preauth_rejection(exc):
                counter[0] += 1
            raise

    setattr(counting_do_preauth, _GUARD_MARKER, True)
    return counting_do_preauth


def _make_counting_do_preauth_sync(original: Callable[..., Any]) -> Callable[..., Any]:
    def counting_do_preauth(self: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            return original(self, *args, **kwargs)
        except BaseException as exc:
            counter = _PREAUTH_REJECTIONS.get()
            if counter is not None and _is_preauth_rejection(exc):
                counter[0] += 1
            raise

    setattr(counting_do_preauth, _GUARD_MARKER, True)
    return counting_do_preauth


def _make_guarded_get_tgt_async(original: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap an async ``get_TGT`` with the lockout guard."""
    from adscan_core import auth_attempt_guard  # noqa: PLC0415

    async def guarded_get_tgt(self: Any, *args: Any, **kwargs: Any) -> Any:
        target = _guarded_as_target(self)
        if target is None or _ccache_already_holds_tgt(self):
            return await original(self, *args, **kwargs)
        auth_attempt_guard.check_attempt(*target)
        counter = [0]
        token = _PREAUTH_REJECTIONS.set(counter)
        try:
            result = await original(self, *args, **kwargs)
        except BaseException as exc:
            _record_as_outcome(target, exc, rejections=counter[0])
            raise
        finally:
            _PREAUTH_REJECTIONS.reset(token)
        _record_as_outcome(target, None)
        return result

    setattr(guarded_get_tgt, _GUARD_MARKER, True)
    return guarded_get_tgt


def _make_guarded_get_tgt_sync(original: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap a sync ``get_TGT`` (PKINIT / shadow-credential client) the same way."""
    from adscan_core import auth_attempt_guard  # noqa: PLC0415

    def guarded_get_tgt_sync(self: Any, *args: Any, **kwargs: Any) -> Any:
        target = _guarded_as_target(self)
        if target is None or _ccache_already_holds_tgt(self):
            return original(self, *args, **kwargs)
        auth_attempt_guard.check_attempt(*target)
        counter = [0]
        token = _PREAUTH_REJECTIONS.set(counter)
        try:
            result = original(self, *args, **kwargs)
        except BaseException as exc:
            _record_as_outcome(target, exc, rejections=counter[0])
            raise
        finally:
            _PREAUTH_REJECTIONS.reset(token)
        _record_as_outcome(target, None)
        return result

    setattr(guarded_get_tgt_sync, _GUARD_MARKER, True)
    return guarded_get_tgt_sync


def _install_auth_attempt_guard() -> None:
    """Wrap async and sync ``get_TGT`` / ``do_preauth`` with the lockout guard. Idempotent."""
    try:
        from kerbad.aioclient import AIOKerberosClient  # noqa: PLC0415
    except ImportError:
        AIOKerberosClient = None  # type: ignore[assignment]  # noqa: N806
    if AIOKerberosClient is not None:
        if not getattr(AIOKerberosClient.get_TGT, _GUARD_MARKER, False):
            AIOKerberosClient.get_TGT = _make_guarded_get_tgt_async(AIOKerberosClient.get_TGT)
        if not getattr(AIOKerberosClient.do_preauth, _GUARD_MARKER, False):
            AIOKerberosClient.do_preauth = _make_counting_do_preauth_async(
                AIOKerberosClient.do_preauth
            )

    try:
        from kerbad.client import KerbrosClient  # noqa: PLC0415
    except ImportError:
        return
    if not getattr(KerbrosClient.get_TGT, _GUARD_MARKER, False):
        KerbrosClient.get_TGT = _make_guarded_get_tgt_sync(KerbrosClient.get_TGT)
    if not getattr(KerbrosClient.do_preauth, _GUARD_MARKER, False):
        KerbrosClient.do_preauth = _make_counting_do_preauth_sync(KerbrosClient.do_preauth)


# ---------------------------------------------------------------------------
# Lockout guard — every NTLM AUTHENTICATE the native stack builds (badauth)
# ---------------------------------------------------------------------------
#
# aiosmb, badldap and aardwolf all build their NTLM AUTHENTICATE in
# ``badauth.protocols.ntlm.client.native.NTLMClientNative.authenticate`` (the
# second call, after the server CHALLENGE). Checking there means a sign-in that
# bypasses the transport seams (a direct ``SMBConnectionFactory`` in an ADCS
# enrollment, a CA backup read) is still refused when its secret is known bad,
# its account unusable, its principal at its budget, or its secret empty. This
# layer only CHECKS: the verdict arrives in the transport's reply, which the
# transport seams (SMB session setup, LDAP bind, RDP CredSSP) classify and record.
# A host-local logon (no domain, or ".") is left to the seam that knows the host,
# and the deliberate guest probe (``Guest`` with no password) is not judged. A
# guest sign-in marked by its transport (``guest_sign_in``) is judged by rule 6
# (``check_guest_attempt``); nothing else with an empty secret is.


def _ntlm_guard_target(credential: Any) -> "tuple[str, str, str] | None":
    if credential is None:
        return None
    username = str(getattr(credential, "username", "") or "")
    realm = str(getattr(credential, "domain", "") or "").strip()
    if not username or not realm or realm == ".":
        return None
    secret_value = getattr(credential, "secret", None)
    secret = (
        secret_value.hex()
        if isinstance(secret_value, (bytes, bytearray))
        else str(secret_value or "")
    )
    if getattr(credential, "is_guest", False) or (
        username.lower() == "guest" and not secret
    ):
        return None
    return realm, username, secret


def _make_guarded_ntlm_authenticate(original: Callable[..., Any]) -> Callable[..., Any]:
    from adscan_core import auth_attempt_guard  # noqa: PLC0415

    async def guarded_authenticate(self: Any, authData: Any, *args: Any, **kwargs: Any) -> Any:  # noqa: N803
        if getattr(self, "iteration_cnt", 0) >= 1 and authData is not None:
            target = _ntlm_guard_target(getattr(self, "credential", None))
            if target is not None:
                realm, principal, secret = target
                try:
                    if not secret and auth_attempt_guard.guest_sign_in_active(realm, principal):
                        # Rule 6: only the guest sign-in a guest transport marked
                        # for exactly this principal; a declared name with an
                        # empty secret anywhere else stays under rule 4.
                        auth_attempt_guard.check_guest_attempt(realm, principal)
                    else:
                        auth_attempt_guard.check_attempt(*target)
                except auth_attempt_guard.AuthAttemptRefused as refused:
                    return None, None, refused
        return await original(self, authData, *args, **kwargs)

    setattr(guarded_authenticate, _GUARD_MARKER, True)
    return guarded_authenticate


def _install_ntlm_auth_guard() -> None:
    """Check every native NTLM AUTHENTICATE against the lockout guard. Idempotent."""
    try:
        from badauth.protocols.ntlm.client.native import NTLMClientNative  # noqa: PLC0415
    except ImportError:
        return
    if not getattr(NTLMClientNative.authenticate, _GUARD_MARKER, False):
        NTLMClientNative.authenticate = _make_guarded_ntlm_authenticate(
            NTLMClientNative.authenticate
        )

install()
