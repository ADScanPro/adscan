"""PRO licence gate at the engine's licence seams (spec § 9).

Called from :mod:`adscan_internal.cli.enterprise_license_gate` when the
deployment is not Enterprise, at the same three seams:

* :func:`ensure_pro_license_allows_new_scan` — at launch (``ci``,
  ``execute``, ``start``, ``recheck``).
* :func:`ensure_pro_domain_admitted` — where assessment of a domain begins:
  computes the per-partner domain code, shows it, and registers the forest
  under the licence's policy (trial, partner and paid: registered, with the
  grace the licence states for a new code, 7 days by default; offline
  engagement: the environment ledger).
* :func:`record_pro_scan_bands` — at scan end: the identity band of each
  admitted forest (the sum of its domains' account populations,
  :mod:`adscan_internal.services.licence_billing_count`), queued as a band report when it changed, and written on
  this run's usage line with the run's size counts and run status
  (:mod:`adscan_internal.services.licence_run_size`). A trial or partner
  licence also reports those counts on the band report
  (:data:`adscan_core.pro_license.model.RUN_SIZE_EDITIONS`); every other
  edition keeps them in its local register.
* :func:`record_pro_domain_collected` — the collector completed the directory
  read of a domain and persisted it: under a paid or partner licence THIS is
  when the full scan counts (:func:`adscan_core.pro_license.evaluation.record_collection`).
  A run that fails or is stopped before it counts for nothing; one killed after
  it is counted, because the report is queued here, not at scan end.
* :func:`record_pro_recheck_usage` — after ``adscan recheck``: a usage line
  ``run_kind=recheck`` with its parent scan for each code that scan assessed.
  Nothing is queued for the server: a recheck is never billable.

Every admission also records the run's usage line (run kind, run id, date,
licence retest window) and, when a full scan opens a new billable engagement
of an already-known code, an engagement report. The run kind is
:func:`assessment_run_kind`: a recheck session never registers a domain nor
starts its grace (:func:`adscan_core.pro_license.evaluation.admit_domain`).

DORMANT until required (:func:`adscan_core.pro_license.evaluation.enforcement_required`):
LITE never consults it, and PRO without the licensed-build marker and without
an installed licence behaves exactly as before. Never raises: an unexpected
failure on a REQUIRED licence refuses ("could not verify" never reads as
"licensed"); on a dormant one it changes nothing.

Network: the launch check-in (about two seconds at most,
:func:`adscan_core.pro_license.client.launch_check_in`) and a direct
registration attempt (short timeout) when a new domain is admitted; each
contact that reaches the server also sends the queued registrations and
reports (:func:`adscan_core.pro_license.client.flush_pending`), inside its
budget. Whether the channel may connect is
:func:`adscan_core.pro_license.channel.licence_channel_allowed`: every online
licence connects even under ``ADSCAN_OFFLINE`` / ``ADSCAN_NO_EXTERNAL`` (the
first such contact of a run prints one line); an offline engagement licence
and an Enterprise process never do. Offline mode never relaxes a local check.
Telemetry carries the state and outcome only, never a licence id, an
activation key or a domain code.
"""

from __future__ import annotations

from typing import Any

import time as _time

from adscan_core.offline import offline_mode_enabled
from adscan_core.pro_license import channel as pro_channel
from adscan_core.pro_license import client as pro_client
from adscan_core.pro_license import documents as pro_docs
from adscan_core.pro_license import evaluation as pro_eval
from adscan_core.pro_license.billable_engagements import RUN_KIND_FULL_SCAN, RUN_KIND_RECHECK
from adscan_core.pro_license.model import EDITION_TRIAL, POLICY_OFFLINE, ProLicense
from adscan_core.pro_license.state import ProLicenseStore
from adscan_internal import print_error, print_exception, print_info, print_warning, telemetry
from adscan_internal.rich_output import mark_sensitive

#: Same file the Enterprise check reads, monkeypatched by tests.
PRO_LICENSE_MARKER = pro_eval.PRO_LICENSE_MARKER

_MEMO_ATTR = "_pro_domain_admissions"
_DIRECT_TIMEOUT_SECONDS = 5.0
#: Budget of the queue flush that follows a successful admission or scan-end contact.
_FLUSH_BUDGET_SECONDS = 5.0


def _is_pro() -> bool:
    from adscan_core.tier import is_pro

    return is_pro()


def _store() -> ProLicenseStore:
    return ProLicenseStore()


def _assert_licence_code_intact() -> None:
    """In the PRO binary, raise when the licence code was replaced after the build.

    A no-op in source and LITE (the ``# pyarmor:`` line is a comment there). The
    callers run it inside their ``try``, so a failure refuses exactly like a
    verifier crash. See :mod:`adscan_internal.cli.licence_integrity`.
    """
    from adscan_internal.cli.licence_integrity import assert_licence_closure_armored

    # pyarmor: __assert_armored__(assert_licence_closure_armored)
    assert_licence_closure_armored()


def _required(store: ProLicenseStore) -> bool:
    return _is_pro() and pro_eval.enforcement_required(store, marker=PRO_LICENSE_MARKER)


def assessment_run_kind(shell: Any) -> str:
    """The billing run kind of this session: ``recheck`` for ``adscan recheck``, else a full scan."""
    command = str(getattr(shell, "session_command_type", "") or "").strip().lower()
    return RUN_KIND_RECHECK if command == RUN_KIND_RECHECK else RUN_KIND_FULL_SCAN


def _run_id() -> str:
    from adscan_core.engagement.run_identity import current_run_id

    return current_run_id()


def pro_admission_memo(shell: Any) -> dict[str, dict[str, Any]]:
    """Per-session record of PRO domain admissions (read by ``environment_refused_for_run``)."""
    memo = getattr(shell, _MEMO_ATTR, None)
    if not isinstance(memo, dict):
        memo = {}
        try:
            setattr(shell, _MEMO_ATTR, memo)
        except Exception:  # noqa: BLE001 - a shell without attributes still works
            pass
    return memo


def _write_refusal(shell: Any, reason_code: str, message: str) -> None:
    from adscan_internal.cli.enterprise_license_gate import _write_refusal_marker

    _write_refusal_marker(shell, reason_code, message)


def _check_in(store: ProLicenseStore) -> tuple[str, pro_client.CheckInResult | None]:
    """The launch check-in (bounded, never blocks on an unreachable server); its outcome and result."""
    result = pro_client.launch_check_in(store)
    if result is None:
        # Telemetry label only: the channel itself was decided by licence_channel_allowed.
        return ("offline" if offline_mode_enabled() else "skipped"), None
    if result.error is not None:
        telemetry.capture_exception(result.error)
        print_exception(exception=result.error)
    return result.outcome, result


def _announce_licence_notice(store: ProLicenseStore, status: Any, result: Any) -> bool:
    """Tell the operator and the run's event stream what the licence needs. True when printed.

    One derivation (:func:`adscan_core.pro_license.connection.licence_notice`)
    feeds the terminal and the ``licence_notice`` event an integrator's platform
    reads. Only when a check-in ran: a closed channel keeps its own wording.
    Never raises.
    """
    if result is None:
        return False
    try:
        from adscan_core.pro_license import connection
        from adscan_internal.cli.ci_events import emit_event
        from adscan_internal.interaction import is_non_interactive

        notice = connection.licence_notice(store, status, check_in=result)
        block = connection.notice_block(notice)
        if block is not None:
            emit_event("licence_notice", licence_notice=block)
        return connection.print_notice(notice, interactive=not is_non_interactive())
    except Exception as exc:  # noqa: BLE001 - a notice never decides a launch
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def ensure_pro_license_allows_new_scan(command_name: str, *, workspace_dir: str | None = None) -> bool:
    """True when a new assessment may start under the PRO licence.

    Checks in with the licence server first (online only, bounded to about two
    seconds), so a revocation or a changed grant applies to THIS launch, then
    decides from the local signed document exactly as before: offline mode
    skips the check-in, never the local checks. The decision reads the wall
    clock here, before any clock step, and pins the session clock that every
    later decision of this run reads.
    """
    try:
        _assert_licence_code_intact()
        store = _store()
        if not _required(store):
            return True
        check_in, check_in_result = _check_in(store)
        now = pro_docs.utc_now()
        status = pro_eval.check_pro_license(store, record=True, now=now)
        if status.scans_allowed:
            pro_eval.anchor_session_clock(now)
    except Exception as exc:  # noqa: BLE001 - a verifier crash must not pass silently
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(
            "The ADscan PRO licence could not be checked, so new assessments cannot start. "
            "Existing reports and workspaces remain available."
        )
        return False
    telemetry.capture(
        "pro_license_checked",
        properties={
            "command": command_name,
            "state": status.state,
            "scans_allowed": status.scans_allowed,
            "check_in": check_in,
            "notice_level": status.notice_level,
        },
    )
    _announce_licence_notice(store, status, check_in_result)
    if not status.scans_allowed:
        print_error(status.message)
        if workspace_dir:
            from adscan_internal.cli.enterprise_license_gate import _write_refusal_marker_in

            _write_refusal_marker_in(workspace_dir, f"pro_license_{status.state}", status.message)
        return False
    try:
        from adscan_core.pro_license.launch_messages import KIND_STATUS, launch_messages
        from adscan_core.pro_license.status_view import print_status_notice
        from adscan_internal.interaction import is_non_interactive

        # Which messages a launch shows is decided once, for the terminal and
        # the PRO console alike (adscan_core.pro_license.launch_messages); the
        # connection message above is the plan's first.
        plan = launch_messages(store, status, check_in=check_in_result)
        message = plan.message(KIND_STATUS)
        if message is not None:
            print_status_notice(message.level, message.lines[0][1], interactive=not is_non_interactive())
    except Exception as exc:  # noqa: BLE001 - a notice never blocks an allowed launch
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
    return True


class _ChannelSender:
    """The licence channel's direct sender for one admission or scan end.

    Prints the offline-mode line on the first real contact of the run, and
    remembers whether the server answered, so the caller flushes the queue
    after a successful contact.
    """

    def __init__(self, licence: ProLicense, transport: pro_client.HttpTransport) -> None:
        self.licence = licence
        self.transport = transport
        self.reached = False

    def __call__(self, document: Any) -> Any:
        pro_channel.note_offline_contact(self.licence, emit=print_info)
        answer = self.transport.send(document)
        if answer is not None:
            self.reached = True
        return answer

    def flush(self, store: ProLicenseStore) -> int:
        """Send every queued registration and report, within the flush budget."""
        pro_channel.note_offline_contact(self.licence, emit=print_info)
        summary = pro_client.flush_pending(
            store, self.transport, deadline=_time.monotonic() + _FLUSH_BUDGET_SECONDS
        )
        if summary.applied:
            self.reached = True
        return summary.applied


def _channel_sender(licence: ProLicense | None) -> _ChannelSender | None:
    transport = pro_client.channel_transport(licence, timeout=_DIRECT_TIMEOUT_SECONDS)
    if transport is None or licence is None:
        return None
    return _ChannelSender(licence, transport)


def _admit_offline(shell: Any, store: ProLicenseStore, licence: ProLicense, identity: Any) -> tuple[bool, str, str]:
    from datetime import datetime, timezone

    from adscan_core.environment_ledger import admit_environment, confirmed_trust_edges
    from adscan_internal.cli.enterprise_license_gate import _logical_workspace_name

    admission = admit_environment(
        identity,
        license_payload=licence.as_ledger_payload(),
        now=datetime.now(timezone.utc),
        workspace=_logical_workspace_name(shell),
        trust_edges=confirmed_trust_edges(getattr(shell, "domains_data", None) or {}),
        directory=store.directory,
        format_label=lambda label: mark_sensitive(label, "domain"),
        format_person=lambda name: mark_sensitive(name, "user"),
    )
    return admission.allowed, admission.message, admission.reason_code or ""


def _trust_origin_code(shell: Any, identity: Any, store: ProLicenseStore, licence: ProLicense) -> str | None:
    """The code of a forest this licence admitted that ``identity`` is reached from through a trust.

    The free trial covers the client environment found from its origin: every
    forest linked to an admitted forest by a trust ADscan read from an
    assessed domain controller (direct or transitive, either direction;
    :func:`adscan_core.environment_ledger.trust_reachable_names`). The admitted
    forests are this session's (the admission memo) AND every forest this
    licence admitted before, found by the one-way name tags on its register
    entries, so a later session that targets the trusted forest directly, or a
    resume that admits it before the origin, still links it. The server accepts
    such a registration beyond the trial's one-forest limit when the named code
    is one this grant registered (founder decision 2026-11-23). None when no
    admitted forest links to it.
    """
    from adscan_core.environment_ledger import trust_reachable_names
    from adscan_core.pro_license.domain_code import code_for_identity

    own_code, _basis = code_for_identity(licence.domain_code_key, identity)
    goal = {getattr(identity, "forest_dns_name", ""), getattr(identity, "domain_dns_name", "")} - {""}
    reachable = trust_reachable_names(getattr(shell, "domains_data", None) or {}, goal)
    if not reachable:
        return None
    for entry in pro_admission_memo(shell).values():
        known = entry.get("identity")
        if not entry.get("allowed") or not entry.get("domain_code") or known is None:
            continue
        if entry["domain_code"] == own_code:
            continue
        names = {getattr(known, "forest_dns_name", ""), getattr(known, "domain_dns_name", "")} - {""}
        if {n.lower().rstrip(".") for n in names} & reachable:
            return str(entry["domain_code"])
    return pro_eval.registered_code_for_trust_names(store, licence, reachable, exclude=own_code)


#: Where a workspace keeps the forest identity a run confirmed for a domain
#: (``domains_data[<domain>]``): deleted with the workspace, never in the
#: licence directory.
FOREST_IDENTITY_KEY = "forest_identity"


def _stored_forest_identity(shell: Any, domain_norm: str) -> Any:
    """The confirmed forest identity this workspace kept for ``domain_norm`` (None: none)."""
    from adscan_core.environment_ledger import ForestIdentity

    data = (getattr(shell, "domains_data", None) or {}).get(domain_norm)
    record = data.get(FOREST_IDENTITY_KEY) if isinstance(data, dict) else None
    if not isinstance(record, dict):
        return None
    try:
        identity = ForestIdentity(
            forest_dns_name=str(record.get("forest_dns_name") or ""),
            domain_dns_name=str(record.get("domain_dns_name") or ""),
            root_domain_guid=record.get("root_domain_guid"),
            domain_guid=record.get("domain_guid"),
            root_sid=record.get("root_sid") or None,
            source=str(record.get("source") or ""),
        )
    except Exception:  # noqa: BLE001 - an unreadable record is no record
        return None
    if identity.provisional or identity.domain_dns_name != domain_norm:
        return None
    return identity


def _keep_forest_identity(shell: Any, domain_norm: str, identity: Any) -> None:
    """Keep a confirmed forest identity in the workspace's record of ``domain_norm``."""
    domains_data = getattr(shell, "domains_data", None)
    if not isinstance(domains_data, dict) or identity.provisional:
        return
    data = domains_data.setdefault(domain_norm, {})
    if not isinstance(data, dict):
        return
    data[FOREST_IDENTITY_KEY] = {
        "forest_dns_name": identity.forest_dns_name,
        "domain_dns_name": identity.domain_dns_name,
        "root_domain_guid": identity.root_domain_guid,
        "domain_guid": identity.domain_guid,
        "root_sid": identity.root_sid,
        "source": identity.source,
    }


def _known_identity(
    shell: Any, domain_norm: str, store: ProLicenseStore, licence: ProLicense, previous: Any
) -> Any:
    """The identity an admission starts from, never weaker than one already confirmed.

    This session's confirmed identity first; then the one the workspace kept,
    only when this licence vouches for it (the code is in its register and was
    confirmed for this very domain); otherwise this session's provisional one,
    which the admission resolves again. A confirmed identity is never replaced
    by a provisional answer, and is reused without contacting the forest root.
    """
    if previous is not None and not getattr(previous, "provisional", True):
        return previous
    stored = _stored_forest_identity(shell, domain_norm)
    if stored is not None and pro_eval.confirmed_identity_vouched(store, licence, stored):
        return stored
    return previous


def ensure_pro_domain_admitted(shell: Any, domain_norm: str, *, dc_ip: str | None = None, phase: str = "unauth") -> bool:
    """True when assessment of ``domain_norm`` may start under the PRO licence."""
    from adscan_internal.cli.enterprise_license_gate import PHASE_AUTH, resolve_identity_for_admission

    try:
        _assert_licence_code_intact()
        store = _store()
        if not _required(store):
            return True
        memo = pro_admission_memo(shell)
        previous = memo.get(domain_norm)
        if previous is not None and (
            not previous.get("allowed") or phase != PHASE_AUTH or previous.get("auth_retried")
        ):
            return bool(previous.get("allowed"))
        # What the workspace held before this run assessed the domain, so the
        # scan end counts only what this run produced (first admission only).
        size_baseline = (previous or {}).get("size_baseline")
        if size_baseline is None:
            from adscan_internal.services.licence_run_size import capture_size_baseline

            size_baseline = capture_size_baseline(shell, domain_norm)
        # The session clock: the launch instant plus elapsed time, immune to
        # the clock steps ADscan makes for Kerberos during the run.
        status = pro_eval.check_pro_license(store, session_clock=True)
        if not status.scans_allowed or status.licence is None:
            print_error(status.message)
            memo[domain_norm] = {"allowed": False}
            return False
        licence = status.licence
        run_kind = assessment_run_kind(shell)
        run_id = _run_id()
        identity = resolve_identity_for_admission(
            shell,
            domain_norm,
            dc_ip=dc_ip,
            known=_known_identity(shell, domain_norm, store, licence, (previous or {}).get("identity")),
        )
        supersedes = None
        if previous and previous.get("code_basis") != "root_guid" and previous.get("domain_code"):
            supersedes = previous["domain_code"]
        if licence.registration_policy == POLICY_OFFLINE and run_kind != RUN_KIND_RECHECK:
            allowed, message, reason = _admit_offline(shell, store, licence, identity)
            from adscan_core.pro_license.domain_code import code_for_identity

            code, basis = code_for_identity(licence.domain_code_key, identity)
            outcome = "offline_admitted" if allowed else "offline_refused"
        else:
            sender = _channel_sender(licence) if run_kind != RUN_KIND_RECHECK else None
            trust_origin = (
                _trust_origin_code(shell, identity, store, licence)
                if licence.edition == EDITION_TRIAL and run_kind == RUN_KIND_FULL_SCAN
                else None
            )
            result = pro_eval.admit_domain(
                store,
                licence,
                identity,
                now=pro_eval.session_now(),
                engine_version=pro_client.engine_version(),
                send=sender,
                supersedes=supersedes,
                run_kind=run_kind,
                run_id=run_id,
                trust_origin_code=trust_origin,
            )
            allowed, message, reason = result.allowed, result.message, result.reason_code
            code, basis, outcome = result.domain_code, result.code_basis, result.outcome
            if result.receipt_problem:
                print_warning(result.receipt_problem)
            if sender is not None and sender.reached:
                # The server answered: send whatever else is queued (older domains, reports).
                sender.flush(store)
        if not identity.provisional:
            # The forest root answered (now or in an earlier run): keep the
            # confirmed identity with the workspace, and let this licence vouch
            # for it, so a later run that cannot reach the root repeats the code.
            pro_eval.remember_confirmed_identity(store, licence, code, identity)
            _keep_forest_identity(shell, domain_norm, identity)
        if allowed and run_kind == RUN_KIND_FULL_SCAN:
            pro_eval.record_assessment(
                store,
                licence,
                domain_code=code,
                run_kind=run_kind,
                run_id=run_id,
                engine_version=pro_client.engine_version(),
                supersedes=supersedes,
            )
    except Exception as exc:  # noqa: BLE001 - registration must not fail open
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        print_error(
            "The ADscan PRO licence could not register this domain, so its assessment cannot start. "
            "Existing reports and workspaces remain available."
        )
        pro_admission_memo(shell)[domain_norm] = {"allowed": False}
        return False

    if allowed and licence.edition == EDITION_TRIAL and run_kind == RUN_KIND_FULL_SCAN:
        # One-way tags of this forest's names, so a later session can link a
        # forest it reaches through a trust back to this one.
        try:
            pro_eval.remember_trust_tags(store, licence, code, identity)
        except Exception as exc:  # noqa: BLE001 - a missing tag only loses a future link
            telemetry.capture_exception(exc)
    memo[domain_norm] = {
        "allowed": allowed,
        "identity": identity,
        "domain_code": code,
        "code_basis": basis,
        "auth_retried": phase == PHASE_AUTH,
        "size_baseline": size_baseline,
    }
    telemetry.capture("pro_domain_admission", properties={"phase": phase, "outcome": outcome, "basis": basis})
    print_info(
        f"Domain code for {mark_sensitive(identity.label, 'domain')}: {mark_sensitive(code, 'domain')}"
    )
    if not allowed:
        print_error(message)
        _write_refusal(shell, reason or pro_eval.REASON_REGISTRATION_REQUIRED, message)
        return False
    if outcome == pro_eval.OUTCOME_GRACE:
        print_warning(message)
    elif message and outcome != pro_eval.OUTCOME_REGISTERED:
        print_info(message)
    return True


_COLLECTED_ATTR = "_pro_collected_identities"


def _band_rank(band: str) -> int:
    """Order of a size band label (``b0`` < ``b1`` < ...); -1 for none or ``pending``."""
    text = str(band or "")
    return int(text[1:]) if text.startswith("b") and text[1:].isdigit() else -1


def _forest_identities(shell: Any, code: str, domain: str, identities: int | None) -> int | None:
    """This run's account population for the forest ``code``: the sum over the domains collected so far.

    One code is one forest (``domain_code.code_for_identity``), and every
    domain of the forest this run assessed belongs to it, so the forest is
    banded by the sum of its domains' populations: a second, larger domain
    raises the band, never leaves it uncharged.
    """
    memo = getattr(shell, _COLLECTED_ATTR, None)
    if not isinstance(memo, dict):
        memo = {}
        try:
            setattr(shell, _COLLECTED_ATTR, memo)
        except Exception:  # noqa: BLE001
            pass
    per_domain = memo.setdefault(code, {})
    if identities is not None and identities >= 0:
        per_domain[domain] = int(identities)
    else:
        per_domain.setdefault(domain, None)
    known = [value for value in per_domain.values() if value is not None]
    return sum(known) if known else None


def _kept_out_of_scope(shell: Any, domain: str) -> bool:
    """True when a recorded engagement-scope decision keeps ``domain`` out (never bills it).

    Only a definite exclusion counts (the domain list does not name it, or the
    trust decision excluded it). An undecided domain is not judged here: the
    collector only reads a domain the scope lets it contact, so a domain it
    collected is one the run assessed.
    """
    from adscan_internal.services.engagement_scope import (
        BASIS_EXCLUDED,
        BASIS_NOT_IN_SCOPE_DOMAINS,
        domain_scope_verdict,
    )

    verdict = domain_scope_verdict(shell, domain)
    return not verdict.in_scope and verdict.basis in (BASIS_EXCLUDED, BASIS_NOT_IN_SCOPE_DOMAINS)


def record_pro_domain_collected(shell: Any, domain: str, *, identities: int | None = None) -> bool:
    """The directory of ``domain`` was read and stored in this run. Never raises.

    Called by the collector right after it committed the domain's directory
    read (:func:`adscan_internal.services.collector.collection_integrity.directory_read_succeeded`),
    and by a resumed or replayed run that analyses a stored directory
    (:func:`record_pro_stored_directory`). Under a licence that counts at
    collection the run's usage line gets its collection instant and an
    engagement report is queued, then sent at once when the server answers
    (short budget). ``identities`` is the domain's account population
    (:mod:`adscan_internal.services.licence_billing_count`); the forest is
    banded by the sum of its domains, and a later domain that raises the band
    queues a band report. Returns True when something was recorded. Dormant, a
    recheck, a domain this run did not admit, and a licence that counts at
    admission record nothing.
    """
    try:
        domain_norm = str(domain or "").strip().rstrip(".").lower()
        entry = pro_admission_memo(shell).get(domain_norm) or {}
        if not entry.get("allowed") or not entry.get("domain_code"):
            return False
        if assessment_run_kind(shell) != RUN_KIND_FULL_SCAN:
            return False
        if _kept_out_of_scope(shell, domain_norm):
            # Mapped, never assessed: it neither counts nor adds to the band.
            return False
        # The domains this run assessed, for the scan-end band of every edition.
        code = entry["domain_code"]
        total = _forest_identities(shell, code, domain_norm, identities)
        store = _store()
        if not _required(store):
            return False
        licence, _error = store.load_licence()
        if licence is None or not licence.counts_at_collection:
            return False
        run_id = _run_id()
        outcome = pro_eval.record_collection(
            store,
            licence,
            domain_code=code,
            run_id=run_id,
            now=pro_eval.session_now(),
            engine_version=pro_client.engine_version(),
            identities=total,
        )
        recorded = outcome is not None
        if outcome is None and total is not None:
            # Another domain of a forest this run already counted: the forest's
            # band may rise with it.
            line = next((r for r in store.assessment_records() if r.run_id == run_id and r.domain_code == code), None)
            band = licence.band_for(total)
            if line is not None and line.collected_at is not None and _band_rank(band) > _band_rank(line.band):
                store.set_assessment_band(run_id, code, band)
                recorded = pro_client.queue_band_report(store, licence, code, total)
        if not recorded:
            return False
        sender = _channel_sender(licence)
        if sender is not None:
            # Sent now when the code is registered; otherwise it waits, queued,
            # behind its registration (flush_pending's rule).
            sender.flush(store)
        return True
    except Exception as exc:  # noqa: BLE001 - usage recording never breaks a collection
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return False


def record_pro_stored_directory(shell: Any, domain: str) -> bool:
    """A resumed or replayed run analyses ``domain``'s STORED directory without collecting it.

    The analysis of a stored directory is the same assessment as one that
    collects it, so it counts at the same point: the domain is admitted (as a
    collection would be) and counted like a collection, with the band of the
    stored graph's account population. Inside the window of an engagement
    already open for the code it is a free retest, exactly like a collecting
    rerun. Returns False only when the licence refuses the domain, in which
    case the caller must not run the analysis. Never raises (an unexpected
    failure on a required licence refuses, like admission).
    """
    try:
        from adscan_internal.cli.enterprise_license_gate import PHASE_AUTH, ensure_environment_admitted
        from adscan_internal.services.licence_billing_count import count_from_graph

        if not ensure_environment_admitted(shell, domain, phase=PHASE_AUTH):
            return False
        store = _store()
        if not _required(store):
            return True
        # Every edition notes the domain as assessed (its scan-end band); only
        # a licence that counts at collection also counts it here.
        record_pro_domain_collected(shell, domain, identities=count_from_graph(shell, domain))
        return True
    except Exception as exc:  # noqa: BLE001 - must not fail open on a required licence
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        try:
            return not _required(_store())
        except Exception:  # noqa: BLE001
            return False


def _forest_band_counts(shell: Any) -> dict[str, int]:
    """Each forest code's account population this run: the sum over the domains the run ASSESSED.

    Founder decision 2026-11-23: the band is the sum of the enabled identities
    of the domains the run had in scope and collected (or analysed from a
    stored directory), never every domain of the forest, and never a domain
    that was only admitted, kept out of scope, or failed before its
    collection. Each figure is re-read from the stored graph at scan end, the
    same population the count point used (``licence_billing_count``).
    """
    from adscan_internal.services.licence_billing_count import count_from_graph

    collected = getattr(shell, _COLLECTED_ATTR, None)
    if not isinstance(collected, dict):
        return {}
    totals: dict[str, int] = {}
    for code, per_domain in collected.items():
        if not isinstance(per_domain, dict):
            continue
        for domain, at_collection in per_domain.items():
            count = count_from_graph(shell, domain)
            if count is None:
                count = at_collection
            if count is None:
                continue
            totals[code] = totals.get(code, 0) + int(count)
    return totals


def _record_run_sizes(shell: Any, store: ProLicenseStore, licence: ProLicense) -> list[str]:
    """Write this run's size counts and run status on each admitted code's line.

    One line per code (a forest): its ``domain_sizes`` lists the counts of each
    domain of that forest this run ASSESSED (collected, or analysed from a
    stored directory), the same set the band sums (founder decision
    2026-11-23). An admitted domain the run did not assess adds no sizes, but
    its code's line still gets the run status, so a run that failed before
    its collection reads ``partial`` or ``interrupted`` rather than nothing.
    Returns the codes whose line changed. Never raises.
    """
    from adscan_internal.services.licence_run_size import domain_size_counts, run_completion_status

    assessed = getattr(shell, _COLLECTED_ATTR, None)
    assessed_domains = (
        {d for per_domain in assessed.values() if isinstance(per_domain, dict) for d in per_domain}
        if isinstance(assessed, dict)
        else set()
    )
    by_code: dict[str, list[dict[str, Any]]] = {}
    baselines: list[Any] = []
    for domain, entry in pro_admission_memo(shell).items():
        if not entry.get("allowed") or not entry.get("domain_code"):
            continue
        baseline = entry.get("size_baseline")
        baselines.append(baseline)
        sizes = by_code.setdefault(entry["domain_code"], [])
        if domain in assessed_domains:
            sizes.append(domain_size_counts(shell, domain, baseline))
    if not by_code:
        return []
    status = run_completion_status(shell, baseline=next((b for b in baselines if b), None))
    run_id = _run_id()
    return [
        code
        for code, sizes in by_code.items()
        if store.set_assessment_size(run_id, code, domain_sizes=sizes, run_status=status)
    ]


def record_pro_scan_bands(shell: Any) -> None:
    """At scan end: the band, the size counts and the run status of each admitted forest. Never raises.

    Every edition records them on its local usage line. A band report is
    queued when the band changed; a trial or partner licence also reports the run's
    counts (:func:`adscan_core.pro_license.client.queue_run_size_report`).
    """
    try:
        store = _store()
        if not _required(store):
            return
        licence, _error = store.load_licence()
        if licence is None:
            return
        totals = _forest_band_counts(shell)
        if licence.registration_policy == POLICY_OFFLINE:
            for code, count in totals.items():
                store.set_assessment_band(_run_id(), code, licence.band_for(count))
            _record_run_sizes(shell, store, licence)
            return
        queued = 0
        for code, count in totals.items():
            store.set_assessment_band(_run_id(), code, licence.band_for(count))
            if pro_client.queue_band_report(store, licence, code, count):
                queued += 1
        for code in _record_run_sizes(shell, store, licence):
            line = next(
                (r for r in store.assessment_records() if r.run_id == _run_id() and r.domain_code == code), None
            )
            if line is not None and pro_client.queue_run_size_report(
                store,
                licence,
                domain_code=code,
                run_id=line.run_id,
                band=line.band,
                run_status=line.run_status,
                domain_sizes=list(line.domain_sizes or ()),
            ):
                queued += 1
        sender = _channel_sender(licence) if queued else None
        if sender is not None:
            # Registrations first; a band follows its registration, and an
            # unregistered code keeps its band queued (flush_pending's rule).
            sender.flush(store)
    except Exception as exc:  # noqa: BLE001 - a band report never breaks a scan
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


def record_pro_recheck_usage(shell: Any, *, run_id: str, parent_run_id: str) -> int:
    """Record a ``recheck`` usage line for each code the parent scan assessed. Never raises.

    The recheck re-reads what its parent scan found, so its codes are the
    parent's usage lines; nothing is admitted, registered or queued. Returns
    the number of lines written (0 when dormant or when the parent scan left
    no line, e.g. it ran before the licence was activated).
    """
    try:
        store = _store()
        if not _required(store):
            return 0
        licence, _error = store.load_licence()
        if licence is None or not parent_run_id:
            return 0
        codes = sorted(
            {
                r.domain_code
                for r in store.assessment_records()
                if r.run_id == parent_run_id and r.run_kind == RUN_KIND_FULL_SCAN
            }
        )
        for code in codes:
            pro_eval.record_assessment(
                store,
                licence,
                domain_code=code,
                run_kind=RUN_KIND_RECHECK,
                run_id=run_id,
                parent_run_id=parent_run_id,
            )
        return len(codes)
    except Exception as exc:  # noqa: BLE001 - usage recording never breaks a recheck
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return 0


__all__ = [
    "PRO_LICENSE_MARKER",
    "assessment_run_kind",
    "ensure_pro_domain_admitted",
    "ensure_pro_license_allows_new_scan",
    "pro_admission_memo",
    "record_pro_domain_collected",
    "record_pro_stored_directory",
    "record_pro_recheck_usage",
    "record_pro_scan_bands",
]
