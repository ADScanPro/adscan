"""Apply a finished password crack to the attack graph and the credential provenance.

ONE seam for every crack ADscan runs, foreground or background. Before it
existed, only the foreground crack loop (``cli/cracking.py::execute_cracking``)
moved the attack step that produced the hash: a Kerberoast, AS-REP or timeroast
crack finished by a background job left its edge at ``discovered`` (or at
``attempted`` + ``crack_failed``, stamped the moment the job was handed off),
and a cracked broadcast-poisoning or NetNTLMv1 capture never got its edge. The
report then said "recovered" in the credential testing block and "not
recovered" on the route, for the same account.

The seam decides which writer a crack outcome reaches from two facts:

* the hash FAMILY, from the hashcat mode (roasting, NetNTLMv2, NetNTLMv1, NT);
* the CAPTURE ORIGIN, declared by whoever launched the crack
  (``enqueue_cracking_job(capture_origin=...)``) or, for the foreground loop,
  resolved from the capture provenance the poisoning handler records
  (``domains_data[<domain>]["poison_captured_ntlmv2_users"]``). It is never read
  from the harvest record's ``source``, which is a display field.

Writers:

* roasting: ``update_roast_entry_edge_status`` (``success`` for a recovered
  account, ``failed`` with the credential testing reason for a held one);
* a NetNTLM response (v1 or v2) captured by broadcast poisoning: the CRACK
  event of ``services.poisoning_crack_routes`` (``record_poisoning_crack``),
  which owns the network-segment origin model and gates on the capture
  provenance and the account type. Its CAPTURE event
  (``record_poisoning_capture``) is :func:`apply_capture_event`, called once per
  capture from the drain. ``reconcile_poisoning_routes`` stays the scan-end
  backstop and writes nothing when this seam already applied every event;
* a NetNTLM response from a share bait or a coerced authentication: nothing.
  No relation models that acquisition yet, and borrowing the poisoning one
  would tell the client a broadcast answered when it did not;
* an Office document from a share (``CAPTURE_SHARE_DOCUMENT``): no edge and no
  account; the protected document record takes the outcome
  (``share_document_readability.apply_document_crack_outcome``);
* an NT hash: no edge (the hash already was a usable credential). A drained
  background NT crack stores each password it PROVED to be the cleartext of the
  held hash through the same batch path the blocking stages use
  (:func:`_store_recovered_nt_plaintexts`), so the credential store, the
  credential testing table and the hygiene figures read one recovered set.

Also: a recovered account that the store already holds through another
technique gets this acquisition appended to its provenance
(``append_credential_origin``) instead of being skipped, so a password the
network capture gave away before the replication read it is not credited to the
replication alone.

Foreground only (the background job thread never writes the workspace).
Best-effort: a failure is captured and never breaks a crack or a drain.

Design: docs/superpowers/specs/2026-11-20-background-crack-results-reach-the-graph.md
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from adscan_core import telemetry
from adscan_core.rich_output import print_exception, print_info_debug

from adscan_internal.services.credential_harvest_record import (
    CAPTURE_ASREPROAST,
    CAPTURE_COERCION,
    CAPTURE_HELD_HASH,
    CAPTURE_KERBEROAST,
    CAPTURE_POISONING,
    CAPTURE_SHARE,
    CAPTURE_SHARE_DOCUMENT,
    CAPTURE_TIMEROAST,
)
from adscan_internal.services.cracking.office_hash_shapes import OFFICE_DOCUMENT_MODES

KERBEROAST_MODES: frozenset[str] = frozenset({"13100", "19600", "19700"})
ASREP_MODES: frozenset[str] = frozenset({"18200", "32100", "32200"})
TIMEROAST_MODE = "31300"
NETNTLMV1_MODE = "5500"
NETNTLMV2_MODE = "5600"
NT_MODE = "1000"

FAMILY_KERBEROAST = "kerberoast"
FAMILY_ASREP = "asreproast"
FAMILY_TIMEROAST = "timeroast"
FAMILY_NETNTLMV1 = "netntlmv1"
FAMILY_NETNTLMV2 = "netntlmv2"
FAMILY_NT = "nt"
#: A password-protected Office document from a share: its "accounts" are the
#: documents' labels, so nothing about it touches an account.
FAMILY_OFFICE_DOCUMENT = "office_document"

#: Roast families whose held accounts are stamped (a held timeroast hash is not:
#: the foreground loop never stamped one, and a computer password that held is
#: the expected outcome rather than a finding).
_HELD_STAMPED_FAMILIES: frozenset[str] = frozenset({FAMILY_KERBEROAST, FAMILY_ASREP})
_ROAST_FAMILIES: frozenset[str] = frozenset(
    {FAMILY_KERBEROAST, FAMILY_ASREP, FAMILY_TIMEROAST}
)



def crack_family(mode: object) -> str:
    """The hash family of a hashcat mode, or ``""`` when ADscan does not crack it."""
    m = str(mode or "").strip()
    if m in KERBEROAST_MODES:
        return FAMILY_KERBEROAST
    if m in ASREP_MODES:
        return FAMILY_ASREP
    if m == TIMEROAST_MODE:
        return FAMILY_TIMEROAST
    if m == NETNTLMV1_MODE:
        return FAMILY_NETNTLMV1
    if m == NETNTLMV2_MODE:
        return FAMILY_NETNTLMV2
    if m == NT_MODE:
        return FAMILY_NT
    if m in OFFICE_DOCUMENT_MODES:
        return FAMILY_OFFICE_DOCUMENT
    return ""


def default_capture_origin(mode: object) -> str:
    """The capture origin a mode implies on its own; ``""`` for a NetNTLM mode.

    A roast or a held NT hash has exactly one origin. A NetNTLM response does
    not: the launcher declares it, or the provenance record decides.
    """
    return {
        FAMILY_KERBEROAST: CAPTURE_KERBEROAST,
        FAMILY_ASREP: CAPTURE_ASREPROAST,
        FAMILY_TIMEROAST: CAPTURE_TIMEROAST,
        FAMILY_NT: CAPTURE_HELD_HASH,
        FAMILY_OFFICE_DOCUMENT: CAPTURE_SHARE_DOCUMENT,
    }.get(crack_family(mode), "")


@dataclass(frozen=True)
class CrackOutcome:
    """What one crack attempt established about the accounts of one hash file.

    Attributes:
        domain: The domain the hashes belong to.
        mode: The hashcat mode the crack ran under.
        capture_origin: Where the hash came from (``credential_harvest_record``
            ``CAPTURE_*``), ``""`` when the caller does not know it.
        accounts: Every account whose hash the crack attacked.
        recovered: ``{account: secret}`` for every account it recovered.
        held_settled: Whether the accounts it did NOT recover may be stamped as
            held. False for a crack that never tested anything (every pass cut
            short or ended in an error) and for a hand-off still running.
        wordlist: A label of the pass, recorded on the roast edge's attempts.
        ntlm_version: ``v1`` / ``v2`` for a NetNTLM crack.
    """

    domain: str
    mode: str
    capture_origin: str = ""
    accounts: tuple[str, ...] = ()
    recovered: Mapping[str, str] = field(default_factory=dict)
    held_settled: bool = True
    wordlist: str = ""
    ntlm_version: str = ""
    #: ``details.credential_basis`` to stamp on each recovered account's step
    #: (``step_evidence.EARLIER_RECOVERY_BASIS`` for a reused earlier-recovery
    #: password), ``""`` for an ordinary crack. ``basis_detail`` carries the
    #: display fields the basis needs (``recovered_on`` / ``password_set_on`` /
    #: ``hash_match``), stamped on the same edge notes.
    credential_basis: str = ""
    basis_detail: Mapping[str, Any] = field(default_factory=dict)


@dataclass
class AppliedOutcome:
    """What :func:`apply_crack_outcome` wrote, for the caller's follow-up."""

    edges_written: int = 0
    origins_appended: list[str] = field(default_factory=list)
    plaintexts_stored: list[str] = field(default_factory=list)
    #: Office documents whose password this crack recovered, each with the
    #: document's origin and the password (``share_document_readability``).
    documents_recovered: list[dict[str, Any]] = field(default_factory=list)

    @property
    def graph_changed(self) -> bool:
        return self.edges_written > 0


def _norm(account: object) -> str:
    return str(account or "").strip().lower()


def resolve_capture_origin(shell: Any, outcome: CrackOutcome, account: str) -> str:
    """The capture origin of ``account``'s hash in ``outcome``.

    The declared origin wins; a roast or NT mode implies its own; a NetNTLMv2
    response reads the capture provenance the poisoning handler records. Never
    the harvest ``source``.
    """
    declared = str(outcome.capture_origin or "").strip().lower()
    if declared:
        return declared
    implied = default_capture_origin(outcome.mode)
    if implied:
        return implied
    if crack_family(outcome.mode) == FAMILY_NETNTLMV2 and _in_poison_provenance(
        shell, outcome.domain, account
    ):
        return CAPTURE_POISONING
    return ""


def _in_poison_provenance(shell: Any, domain: str, account: str) -> bool:
    try:
        domains_data = getattr(shell, "domains_data", None) or {}
        captured = (domains_data.get(domain) or {}).get("poison_captured_ntlmv2_users") or []
        if not isinstance(captured, list):
            return False
        return _norm(account) in {_norm(u) for u in captured}
    except Exception:  # noqa: BLE001 - provenance is best-effort
        return False


def _account_already_stored(shell: Any, domain: str, account: str) -> bool:
    try:
        creds = ((getattr(shell, "domains_data", None) or {}).get(domain) or {}).get(
            "credentials"
        ) or {}
        return _norm(account) in {_norm(stored) for stored in creds}
    except Exception:  # noqa: BLE001
        return False


def _write_roast_edges(shell: Any, outcome: CrackOutcome, family: str) -> int:
    from adscan_internal.services.attack_graph_service import (  # noqa: PLC0415
        update_roast_entry_edge_status,
    )
    from adscan_internal.services.credential_testing_state import (  # noqa: PLC0415
        roast_reason_code,
    )

    written = 0
    recovered = {_norm(a) for a, secret in outcome.recovered.items() if secret}
    for account, secret in outcome.recovered.items():
        if not secret:
            continue
        if update_roast_entry_edge_status(
            shell,
            outcome.domain,
            roast_type=family,
            status="success",
            username=account,
            wordlist=outcome.wordlist or None,
            credential_basis=outcome.credential_basis or "",
            basis_detail=dict(outcome.basis_detail or {}),
        ):
            written += 1
    if not outcome.held_settled or family not in _HELD_STAMPED_FAMILIES:
        return written
    for account in sorted({a for a in outcome.accounts if _norm(a) not in recovered}, key=str.lower):
        if update_roast_entry_edge_status(
            shell,
            outcome.domain,
            roast_type=family,
            status="failed",
            username=account,
            wordlist=outcome.wordlist or None,
            reason_code=roast_reason_code(shell, outcome.domain, account),
        ):
            written += 1
    return written


#: Capture origins that are NOT broadcast poisoning: their NetNTLM response is
#: never handed to the poisoning routes (a share bait or a coerced
#: authentication is not a network-segment entry).
_NOT_POISONING_ORIGINS: frozenset[str] = frozenset({CAPTURE_SHARE, CAPTURE_COERCION})


def _write_netntlm_edges(shell: Any, outcome: CrackOutcome, family: str) -> int:
    """Hand each recovered NetNTLM account to the poisoning routes' CRACK event.

    ``services.poisoning_crack_routes.record_poisoning_crack`` owns the model
    (the network-segment origin, the user-account and capture-provenance gates,
    v1 and v2); this seam only decides that the event happened. A response the
    launcher declared as a share bait or a coerced authentication is skipped
    here, before the provenance is even read.
    """
    from adscan_internal.services.poisoning_crack_routes import (  # noqa: PLC0415
        record_poisoning_crack,
    )

    version = "v2" if family == FAMILY_NETNTLMV2 else "v1"
    written = 0
    for account, secret in outcome.recovered.items():
        if not secret:
            continue
        if resolve_capture_origin(shell, outcome, account) in _NOT_POISONING_ORIGINS:
            continue
        if record_poisoning_crack(shell, outcome.domain, account, version=version):
            written += 1
    return written


def apply_capture_event(
    shell: Any, *, domain: str, username: str, version: str, capture_origin: str
) -> bool:
    """A NetNTLM response was CAPTURED: record its entry route before any crack.

    Called once per capture, on the foreground thread, when the capture reaches
    it (the drain of the capture job's result). Only a broadcast-poisoning
    capture has a route before its crack: the poisoning routes record it as
    ``attempted`` with the reason the password is not recovered yet, gated on
    the capture provenance and the account type. Never raises.

    Returns:
        True when an edge was written.
    """
    if str(capture_origin or "").strip().lower() != CAPTURE_POISONING:
        return False
    try:
        from adscan_internal.services.poisoning_crack_routes import (  # noqa: PLC0415
            record_poisoning_capture,
        )

        return bool(record_poisoning_capture(shell, domain, username, version=version))
    except Exception as exc:  # noqa: BLE001 - a route record never breaks a drain
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def apply_crack_outcome(
    shell: Any, outcome: CrackOutcome, *, append_provenance: bool = False
) -> AppliedOutcome:
    """Apply ``outcome`` to the attack graph and, when asked, to the provenance.

    Args:
        shell: The active session (foreground thread).
        outcome: What the crack established.
        append_provenance: Append this acquisition to the provenance of a
            recovered account the store already holds. The foreground loop
            leaves it False: it calls ``add_credential`` itself, which records
            the origin. A drain sets it True: a background crack never
            ``add_credential``\\ s, and an activation skips an account already
            stored.

    Returns:
        What was written. Never raises.
    """
    applied = AppliedOutcome()
    family = crack_family(outcome.mode)
    if not family or not outcome.domain:
        return applied
    if family == FAMILY_OFFICE_DOCUMENT:
        # A document is not an account: its outcome settles the protected
        # document record, and nothing else here applies to it.
        try:
            from adscan_internal.services.share_document_readability import (  # noqa: PLC0415
                apply_document_crack_outcome,
            )

            applied.documents_recovered.extend(apply_document_crack_outcome(shell, outcome))
        except Exception as exc:  # noqa: BLE001 - a record write never fails a crack
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        print_info_debug(
            f"crack-outcome: domain={outcome.domain} family={family} "
            f"documents={len(outcome.accounts)} recovered={len(applied.documents_recovered)}"
        )
        return applied
    _record_recovered_products(shell, outcome)
    try:
        if family in _ROAST_FAMILIES:
            applied.edges_written += _write_roast_edges(shell, outcome, family)
        elif family in {FAMILY_NETNTLMV1, FAMILY_NETNTLMV2}:
            applied.edges_written += _write_netntlm_edges(shell, outcome, family)
    except Exception as exc:  # noqa: BLE001 - a graph write never fails a crack
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    if append_provenance:
        if family == FAMILY_NT:
            applied.plaintexts_stored.extend(_store_recovered_nt_plaintexts(shell, outcome))
        applied.origins_appended.extend(_append_provenance(shell, outcome))
    print_info_debug(
        f"crack-outcome: domain={outcome.domain} family={family} "
        f"origin={outcome.capture_origin or '-'} recovered={len(outcome.recovered)} "
        f"accounts={len(outcome.accounts)} edges={applied.edges_written} "
        f"origins_appended={len(applied.origins_appended)} "
        f"plaintexts_stored={len(applied.plaintexts_stored)}"
    )
    return applied


def _store_recovered_nt_plaintexts(shell: Any, outcome: CrackOutcome) -> list[str]:
    """Store each recovered password in place of the NT hash the store holds.

    The blocking stages of the local NT attack hand their recoveries to the
    replication batch, which stores each password through
    ``add_credentials_batch`` with the hash it came from. The stage that ran in a
    background job (during the scan, or in the continuation after it) only
    appended an origin, so the store kept the hash: every surface that reads the
    store said the password was not recovered while the hygiene figures said it
    was, and the reuse tier of the next crack (``session_cleartexts``) never
    tried it against a captured response of the same account.

    This takes the SAME path as the blocking stages: ``add_credentials_batch``
    with ``offline_crack_sources``, under the origin of the hash it replaces,
    without a sign-in, a ticket or a privilege enumeration (no contact with the
    network: a continuation after the scan must not make one). Only a password
    PROVEN to be the cleartext of the stored hash (its NT hash is computed and
    compared) is stored; an account the store does not hold, or holds as another
    secret, is left alone.

    Returns:
        The accounts whose password was stored.
    """
    stored: list[str] = []
    try:
        from adscan_internal.services.credential_routing import (  # noqa: PLC0415
            looks_like_ntlm_hash,
            same_secret,
        )

        domain_data = ((getattr(shell, "domains_data", None) or {}).get(outcome.domain)) or {}
        creds = domain_data.get("credentials") if isinstance(domain_data, dict) else None
        if not isinstance(creds, dict):
            return stored
        meta_map = domain_data.get("credentials_meta")
        meta_map = meta_map if isinstance(meta_map, dict) else {}
        by_key = {_norm(name): name for name in creds}
        by_origin: dict[str, list[tuple[str, str, str]]] = {}
        for account, secret in outcome.recovered.items():
            name = by_key.get(_norm(account))
            if not secret or name is None:
                continue
            held = str(creds.get(name) or "")
            if not looks_like_ntlm_hash(held) or same_secret(secret, held) is not True:
                continue
            meta = meta_map.get(name)
            origin = str((meta or {}).get("credential_origin") or "") if isinstance(meta, dict) else ""
            by_origin.setdefault(origin, []).append((str(name), str(secret), held))
        if not by_origin:
            return stored
        from adscan_internal.cli.creds import add_credentials_batch  # noqa: PLC0415

        for origin, entries in by_origin.items():
            add_credentials_batch(
                shell=shell,
                domain=outcome.domain,
                credentials=[(name, secret) for name, secret, _held in entries],
                skip_hash_cracking=True,
                offline_crack_sources={name.lower(): held for name, _secret, held in entries},
                credential_origin=origin or None,
                verify_credential=False,
                prompt_for_user_privs_after=False,
                skip_user_privs_enumeration=True,
                ensure_fresh_kerberos_ticket=False,
                ui_silent=True,
            )
            stored.extend(name for name, _secret, _held in entries)
    except Exception as exc:  # noqa: BLE001 - a store write never fails a drain
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return stored


def _record_recovered_products(shell: Any, outcome: CrackOutcome) -> None:
    """Tell the step windows open on ``shell`` which accounts this crack recovered.

    This is what a step whose product is a cracked password reads to decide its
    status (``services/step_credential_products``), never the credential store:
    a stored credential the crack did not recover is not this step's product.
    """
    from adscan_internal.services.step_credential_products import (  # noqa: PLC0415
        SOURCE_CRACK,
        record_step_product,
    )

    for account, secret in outcome.recovered.items():
        if secret:
            record_step_product(
                shell,
                domain=outcome.domain,
                account=account,
                secret=secret,
                source=SOURCE_CRACK,
            )


def _append_provenance(shell: Any, outcome: CrackOutcome) -> list[str]:
    """Record this acquisition for recovered accounts the store already holds."""
    appended: list[str] = []
    try:
        from adscan_internal.services.credential_harvest_view import (  # noqa: PLC0415
            activation_credential_origin,
            harvest_source_for_mode,
        )
        from adscan_internal.services.credentials.privilege_role import (  # noqa: PLC0415
            append_credential_origin,
        )

        for account, secret in outcome.recovered.items():
            if not secret or not _account_already_stored(shell, outcome.domain, account):
                continue
            source = harvest_source_for_mode(
                outcome.mode, resolve_capture_origin(shell, outcome, account)
            )
            origin = activation_credential_origin(source, outcome.ntlm_version)
            if not origin:
                continue
            append_credential_origin(
                shell,
                domain=outcome.domain,
                username=account,
                origin=origin,
                secret=secret,
                secret_kind="password",
            )
            appended.append(account)
    except Exception as exc:  # noqa: BLE001 - provenance is best-effort
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return appended


def outcome_from_job_detail(detail: Mapping[str, Any], *, accounts: Iterable[str] = ()) -> CrackOutcome | None:
    """Build the outcome of a drained background crack job, or ``None``.

    A progress report, a machine capture that was never cracked
    (``uncrackable_machine`` / ``rainbow_pending``) and a job that failed carry
    no outcome. A ladder that never tested a hash (``engine_failed``, or no pass
    walked its candidate set) settles nothing about the accounts it held.
    """
    status = str(detail.get("status") or "")
    if status not in {"cracked", "uncracked"}:
        return None
    mode = str(detail.get("mode") or "")
    if not crack_family(mode):
        return None
    secrets = detail.get("secrets") if isinstance(detail.get("secrets"), Mapping) else {}
    recovered = {str(u): str(s) for u, s in (secrets or {}).items() if str(u or "").strip() and s}
    if status == "cracked" and not recovered and detail.get("secret") and detail.get("user"):
        recovered = {str(detail["user"]): str(detail["secret"])}
    ran = [m for m in detail.get("ran_methods") or () if str(m or "").strip()]
    held_settled = bool(ran) and not bool(detail.get("engine_failed"))
    return CrackOutcome(
        domain=str(detail.get("domain") or ""),
        mode=mode,
        capture_origin=str(detail.get("capture_origin") or ""),
        accounts=tuple(str(a) for a in accounts if str(a or "").strip()),
        recovered=recovered,
        held_settled=held_settled,
        wordlist=str(detail.get("method") or ""),
        ntlm_version=str(detail.get("version") or ""),
    )


def background_crack_pending(shell: Any, account: str) -> bool:
    """Whether a background crack job for ``account`` is still running or queued to run.

    Read from the job registry, the SSOT of what runs off the scan flow, and,
    when the password recovery service owns the workspace, from its job store. The
    roast executor asks it so that handing a hash to a background job is never
    recorded as a crack that failed: the job's outcome settles the step when it
    finishes.
    """
    target = _norm(account)
    if not target:
        return False
    try:
        from adscan_internal.services.background_jobs.registry import (  # noqa: PLC0415
            get_or_create_registry,
        )
        from adscan_internal.services.credential_harvest_view import (  # noqa: PLC0415
            parse_cracking_job_scope,
        )

        registry = get_or_create_registry(shell)
        for job in registry.active():
            if getattr(job, "kind", "") != "cracking":
                continue
            user, _mode = parse_cracking_job_scope(getattr(job, "scope", ""))
            if _norm(user) == target:
                return True
        # With the password recovery service owning this workspace's cracks, an
        # open job in the store is a crack that will run: never "not recovered".
        # Without an owner an open job is only resumable, so it does not count.
        from adscan_internal.services.password_recovery import routing  # noqa: PLC0415

        if routing.service_owner_declared() and routing.open_job_for_account(shell, account):
            return True
    except Exception as exc:  # noqa: BLE001 - unknown reads as not pending
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return False


__all__ = [
    "AppliedOutcome",
    "CrackOutcome",
    "apply_capture_event",
    "apply_crack_outcome",
    "background_crack_pending",
    "crack_family",
    "default_capture_origin",
    "outcome_from_job_detail",
    "resolve_capture_origin",
]
