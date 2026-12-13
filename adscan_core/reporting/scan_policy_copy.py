"""The client sentences of the scan-policy disclosure, worded once, in the report language.

A run's scan policy is disclosed on every surface: the report's scope block and
methodology section, the LITE report, the web platform and the CLI recap. The
facts come from :mod:`adscan_core.scan_policy` (the persisted
``scan_policy_coverage`` block, the step notes the annotation stamps on each
attack path). The SENTENCES are worded here, through the translation calls, so
a Spanish or Traditional Chinese report reads them in its own language.

Two rules keep the scan artifacts and the renders apart:

* A scan stores English. Every writer in ``adscan_core.scan_policy`` that
  persists one of these sentences calls the builder below inside an English
  scope (:func:`english`), so the stored text never depends on the language of
  whichever render happened to trigger it.
* A render reads in its language. The view rebuilds each stored sentence from
  the structured fields stored next to it (``stored.localized_stored_text``),
  and words every sentence it composes itself here. Outside a render (the web
  backend, the CLI) the active language is English, so those surfaces print
  exactly what they printed before.

Standard library only, plus the report-language runtime. Imports from
``adscan_core.scan_policy`` happen inside the functions that need them, because
those modules import this one.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Iterable, Mapping, TypeVar

from adscan_core.reporting.i18n.formatting import format_int, format_list, join_items, join_sentences
from adscan_core.reporting.i18n.languages import SOURCE_LANGUAGE
from adscan_core.reporting.i18n.runtime import (
    active_report_language,
    gettext,
    gettext_noop,
    pgettext,
    report_language_scope,
    tr,
    trn,
)
from adscan_core.reporting.i18n.stored import localized_stored_text

_T = TypeVar("_T")


def english(build: Callable[[], _T]) -> _T:
    """Run ``build`` in the source language: what a scan persists is English."""
    with report_language_scope(SOURCE_LANGUAGE):
        return build()


# ── Why a mapped attack step did not run (the step chips) ────────────────────
# Founder wording, 2026-11-08 (``adscan_core.scan_policy.execution``). Stored in
# English on the step by the annotation; :func:`step_chip` reads them in the
# report language.

MAP_ONLY_STEP_LABEL = gettext_noop("Mapped, awaiting approval: no operator was present to decide.")
OPERATOR_DECLINED_LABEL = gettext_noop("Not executed: the operator chose not to run it.")
DEPENDS_ON_AWAITING_APPROVAL_LABEL = gettext_noop("Not executed: depends on a step awaiting approval.")
DEPENDS_ON_DECLINED_STEP_LABEL = gettext_noop("Not executed: depends on a step the operator chose not to run.")
DEPENDS_ON_POLICY_EXCLUDED_LABEL = gettext_noop("Not executed: depends on a step your scan policy excludes.")
DEPENDS_ON_INCOMPLETE_STEP_LABEL = gettext_noop("Not executed: depends on an earlier step that did not complete.")
AWAITING_APPROVAL_NOT_ASKED_LABEL = gettext_noop(
    "Mapped, awaiting approval: it was not put to an operator in this run."
)
NOT_RUN_IN_ASSESSMENT_LABEL = gettext_noop("Mapped, not executed in this assessment.")
#: A run that mapped the attack steps without an operator to decide them.
MAP_ONLY_STATEMENT = gettext_noop(
    "The policy leaves each attack step to an operator, and this run had none, so "
    "ADscan mapped the attack steps and executed none of them."
)


def held_back_write_label(excluded_check_title: str) -> str:
    """The chip of a directory write held back because a LATER step of the route is excluded.

    The write itself is allowed, but the route cannot reach its end under the
    policy, so making the change would alter the client's directory without
    proving anything. ``excluded_check_title`` is the later check's title (a
    technique token such as ``CanRDP`` stays as it is).
    """
    title = str(excluded_check_title or "").strip()
    if not title:
        return gettext(
            "Not executed, a later step in this route is excluded by the scan policy, so this "
            "change would lead nowhere"
        )
    return tr(
        "Not executed, {check} later in this route is excluded by the scan policy, so this "
        "change would lead nowhere",
        check=localized_check_title(title),
    )


def operator_declined_label(declined_by: str = "", declined_at: str = "") -> str:
    """Reason 3's chip with who declined and when, as recorded at the decision.

    ``declined_at`` is an ISO-8601 UTC stamp; only its date and minute are shown.
    """
    who = " ".join(str(declined_by or "").split())
    when = str(declined_at or "").strip()
    if len(when) >= 16 and when[10] == "T":
        when = f"{when[:10]} {when[11:16]} UTC"
    parts = [tr("by {who}", who=who) if who else "", when]
    tail = join_items(part for part in parts if part)
    if not tail:
        return gettext(OPERATOR_DECLINED_LABEL)
    return tr("Not executed: the operator chose not to run it ({detail}).", detail=tail)


def awaiting_approval_label(cause: str) -> str:
    """Reason 2's chip naming the wait (``cause`` is already in the active language)."""
    return tr("Mapped, awaiting approval: {cause}.", cause=cause)


# ── The decisions an operator took about attack steps (one row per step) ────
# A decision is recorded on the step it was taken about, whether or not that
# step sits on a route of the client listing. The register states every one,
# each with its own reason: declined by whom and when, or awaiting approval
# with why. Rebuilt here, in the report language, from the fields the scan
# stored (``coverage.OPERATOR_DECIDED_STEPS_KEY``).

OPERATOR_DECISIONS_HEADING = gettext_noop("Attack steps an operator decision kept from running")
#: Translation context of the technique headlines (``attack_relation_labels``).
_TECHNIQUE_CONTEXT = "technique"


def decided_step_title(phrase: str, token: str = "") -> str:
    """A decided step's technique, as the client headline names it, in the report language."""
    head = str(phrase or "").strip()
    if not head:
        return str(token or "").strip()
    text = pgettext(_TECHNIQUE_CONTEXT, head)
    tail = str(token or "").strip()
    return f"{text} ({tail})" if tail and tail != text else text


def decided_step_outcome(row: Mapping[str, Any]) -> str:
    """Why a decided step did not run, in the step chip's own words.

    The same label the step carries on a route (``step_chip``): declined by
    whom and when, or awaiting approval with the wait that lapsed.
    """
    from adscan_core.reporting.reach_claim import awaiting_approval_cause  # noqa: PLC0415
    from adscan_core.scan_policy.execution import REASON_OPERATOR_DECLINED  # noqa: PLC0415

    if str(row.get("reason") or "") == REASON_OPERATOR_DECLINED:
        return operator_declined_label(str(row.get("declined_by") or ""), str(row.get("declined_at") or ""))
    try:
        wait = max(0, int(row.get("timeout_seconds") or 0))
    except (TypeError, ValueError):
        wait = 0
    absent = str(row.get("absent_since") or "")
    if not wait and not absent:
        return gettext(MAP_ONLY_STEP_LABEL)
    return awaiting_approval_label(awaiting_approval_cause(wait, absent))


def decided_steps_summary(declined: int, awaiting: int, stopped: int = 0) -> str:
    """One sentence per kind of decision, or ``""``.

    Declined (an answer about that step), stopped (one answer for every route
    left, such as "Don't run a route now") and awaiting (a question nobody
    answered) are counted apart: a question nobody answered is never a decision.
    """
    parts = []
    if stopped > 0:
        parts.append(
            trn(
                "{n} attack step was not executed because the operator chose to run no further route.",
                "{n} attack steps were not executed because the operator chose to run no further route.",
                stopped,
            )
        )
    if declined > 0:
        parts.append(
            trn(
                "{n} attack step was not executed because the operator declined it.",
                "{n} attack steps were not executed because the operator declined them.",
                declined,
            )
        )
    if awaiting > 0:
        parts.append(
            trn(
                "{n} attack step was not executed and awaits approval: its question got no answer.",
                "{n} attack steps were not executed and await approval: their questions got no answer.",
                awaiting,
            )
        )
    return join_sentences(parts)


def policy_unlock_line(check_titles: Iterable[str]) -> str:
    """"Enabling <checks> in the scan policy would let ADscan prove this route." or ``""``."""
    names: list[str] = []
    for title in check_titles or ():
        text = str(title or "").strip()
        if text and text not in names:
            names.append(text)
    if not names:
        return ""
    return tr(
        "Enabling {checks} in the scan policy would let ADscan prove this route.",
        checks=format_list(names),
    )


def cleanup_unlock_line(check_titles: Iterable[str]) -> str:
    """The sentence beside a route a cleanup-dependent step kept from being proven, or ``""``."""
    names = list(dict.fromkeys(str(t).strip() for t in check_titles or () if str(t or "").strip()))
    if not names:
        return ""
    return tr(
        "A cleanup account able to undo the change of {checks}, or a scan policy that lists "
        "such changes for manual cleanup, would let ADscan prove this route.",
        checks=format_list(names),
    )


def route_unlock_line(policy_titles: Iterable[str], cleanup_titles: Iterable[str]) -> str:
    """What would let ADscan prove a route the policy kept from being walked, or ``""``."""
    return join_sentences([policy_unlock_line(policy_titles), cleanup_unlock_line(cleanup_titles)])


def stored_route_unlock_line(meta: Mapping[str, Any], line_key: str, titles_key: str) -> str:
    """A route's stored unlock sentence, in the report language.

    ``meta`` is the route's ``meta``; the annotation stores the English sentence
    under ``line_key`` and the check titles it named under ``titles_key``
    (``{"policy": [...], "cleanup": [...]}``), from which it is rebuilt. A route
    annotated before the titles were stored keeps its sentence as written.
    """
    stored = str(meta.get(line_key) or "").strip()
    if not stored:
        return ""
    titles = meta.get(titles_key)
    if not isinstance(titles, Mapping):
        return localized_stored_text(stored)
    policy = [str(t) for t in titles.get("policy") or () if t]
    cleanup = [str(t) for t in titles.get("cleanup") or () if t]
    return localized_stored_text(stored, lambda: route_unlock_line(policy, cleanup))


# ── Check titles (the policy's excluded list, the cleanup-account lines) ─────
# The registry (``adscan_core.scan_policy.registry_data``) names each check in
# English. A finding's title comes from the finding catalog in the report
# language; a technique token (``CanRDP``, ``ADCS ESC1``, ``PetitPotam``) is
# the name the field uses and stays as written; the titles below are English
# prose ADscan wrote, so a translated report reads them in its language.
# Drift-locked to the registry by tests/unit/i18n/test_check_titles.py.

#: Module checks and the attack steps whose relation label alone is ambiguous.
CHECK_TITLES: tuple[str, ...] = (
    gettext_noop("Directory Graph & ACLs"),
    gettext_noop("Port Scan"),
    gettext_noop("Sessions & Local Admins"),
    gettext_noop("Shares & Share Permissions"),
    gettext_noop("MSSQL Authorization"),
    gettext_noop("NTLM Auth-Type Sweep"),
    gettext_noop("Credential Reuse"),
    gettext_noop("Local Credential Reuse Across Hosts"),
    gettext_noop("Month/Season + Year"),
    gettext_noop("Account Context + Year"),
    gettext_noop("Found Default Password"),
    gettext_noop("Service Word + Year"),
    gettext_noop("Common Password List"),
    gettext_noop("GPP Autologin Search"),
    gettext_noop("Readable-Share Credential Hunt"),
    gettext_noop("Unauthenticated Attack Surface"),
    gettext_noop("Broadcast Name Poisoning"),
    gettext_noop("Writable-Share Bait Files"),
    gettext_noop("Network Pivot Tunnel"),
    gettext_noop("Kerberos-Only Constrained Delegation"),
    gettext_noop("Password Rotation When the Domain Requires a New Password"),
    gettext_noop("ADCS ESC15 Confirmation Enrollment"),
    gettext_noop("ADCS ESC9 / ESC10 Confirmation Enrollment"),
    gettext_noop("LDAPS Availability Probe"),
    gettext_noop("StartTLS Availability Probe"),
    gettext_noop("LDAP Signing Probe"),
    gettext_noop("LDAP Channel Binding Probe"),
    gettext_noop("NTLM Availability Probe"),
    gettext_noop("Kerberos RC4 and AES-only Probe"),
    gettext_noop("Kerberos Salt Probe"),
    gettext_noop("SMB Signing Probe"),
    gettext_noop("Host Access Check for Each Credential"),
    gettext_noop("Share Access Mapping for Each Credential"),
    gettext_noop("Password Reuse Spray for Each Credential"),
    gettext_noop("ForceChangePassword on a user account"),
    gettext_noop("Shadow credentials"),
    gettext_noop("Targeted Kerberoast (write an SPN)"),
    gettext_noop("Add members to groups"),
    gettext_noop("Cross-Org TGT Delegation"),
    gettext_noop("SeImpersonate Privilege Abuse"),
    gettext_noop("SQL Service Token Theft"),
    gettext_noop("Child Domain Escalation"),
    gettext_noop("xp_cmdshell Command Execution"),
    gettext_noop("Resource-based constrained delegation (RBCD)"),
    gettext_noop("Grant replication rights on the domain (DCSync)"),
    gettext_noop("OU inheritance abuse"),
    gettext_noop("Group Policy abuse"),
)
_CHECK_TITLE_SET = frozenset(CHECK_TITLES)

#: The locked per-target siblings of a step (``check_registry_builder._TARGET_VARIANT_TITLES``).
CHECK_TITLE_VARIANTS: tuple[str, ...] = (
    gettext_noop("{label} on a computer account"),
    gettext_noop("{label} on a krbtgt account"),
    gettext_noop("{label} on a managed service account"),
    gettext_noop("{label} on an Entra ID sync account"),
)


def _finding_title_keys() -> dict[str, str]:
    from adscan_core.reporting.vuln_catalog_meta import VULN_CATALOG_META  # noqa: PLC0415

    return {
        str(meta.get("title") or ""): key
        for key, meta in VULN_CATALOG_META.items()
        if isinstance(meta, Mapping) and meta.get("title")
    }


def localized_check_title(title: str, check_id: str = "") -> str:
    """A scan-policy check's title in the report language.

    ``title`` is the English title the registry carries (and a scan stores);
    ``check_id`` names the check when the caller has it. A finding reads its
    catalog title, ADscan's own prose titles their translation, and a
    technique token stays as written. The source language returns ``title``.
    """
    text = str(title or "").strip()
    cid = str(check_id or "").strip()
    if not text or active_report_language() == SOURCE_LANGUAGE:
        return text
    if text in _CHECK_TITLE_SET:
        return gettext(text)
    for template in CHECK_TITLE_VARIANTS:
        suffix = template.replace("{label}", "", 1)
        if text.endswith(suffix) and len(text) > len(suffix):
            return tr(template, label=localized_check_title(text[: -len(suffix)]))
    key = cid.split(":", 1)[1] if cid.startswith("finding:") else _finding_title_keys().get(text, "")
    if key:
        from adscan_core.reporting.vuln_catalog_meta import vuln_title  # noqa: PLC0415

        return vuln_title(key) or text
    return text


# ── The scan-policy coverage block (scan_policy.coverage) ────────────────────

#: How this run treated attack steps, keyed by the execution decision.
EXECUTION_LINES: dict[str, str] = {
    "unattended": gettext_noop(
        "The policy ran unattended, so ADscan executed the enabled attack steps it "
        "reached without asking."
    ),
    "attended": gettext_noop("An operator decided each attack step during the scan."),
    "map_only": MAP_ONLY_STATEMENT,
}

#: What a check the policy kept off means for the assessment, by outcome.
OUTCOME_LABELS: dict[str, str] = {
    "mapped_not_executed": gettext_noop("Not executed: your scan policy excludes it."),
    "not_assessed": gettext_noop("Not assessed, excluded by the policy"),
    "not_checked": gettext_noop("Not checked, excluded by the policy"),
    "not_collected": gettext_noop("Not collected, excluded by the policy"),
}

#: Where the policy of a run came from.
SOURCE_LABELS: dict[str, str] = {
    "scan_config": gettext_noop("set in the scan configuration"),
    "repl": gettext_noop("set by the operator for this workspace"),
    "workspace": gettext_noop("saved with this workspace"),
    "unreadable": gettext_noop("applied because the saved policy file could not be read"),
}

#: The three groups a client counts checks in (``scan_policy.model.GROUP_LABELS``).
GROUP_LABELS: dict[str, str] = {
    "collection": gettext_noop("Discovery & Collection"),
    "attack_steps": gettext_noop("Attack steps"),
    "vulnerabilities": gettext_noop("Vulnerabilities"),
}

#: The check families (``scan_policy.families``), by family id.
FAMILY_LABELS: dict[str, str] = {
    "collection": gettext_noop("Discovery & Collection"),
    "unauthenticated": gettext_noop("Unauthenticated Access"),
    "credentials_exposed": gettext_noop("Exposed Credentials"),
    "password_attacks": gettext_noop("Password Guessing & Reuse"),
    "kerberos_roasting": gettext_noop("Kerberos Roasting"),
    "acl_abuse": gettext_noop("ACL & Object Control"),
    "password_changes": gettext_noop("Password Changes"),
    "delegation_trusts": gettext_noop("Delegation & Trusts"),
    "adcs": gettext_noop("AD Certificate Services"),
    "coercion_relay": gettext_noop("Coercion, Poisoning & NTLM Relay"),
    "lateral_movement": gettext_noop("Lateral Movement & Remote Execution"),
    "credential_dumping": gettext_noop("Credential Dumping & Secret Reads"),
    "privileged_groups": gettext_noop("Privileged Groups & Tier 0"),
    "mssql": gettext_noop("SQL Server"),
    "cve": gettext_noop("Known Vulnerabilities"),
    "auth_hardening": gettext_noop("Authentication & Protocol Hardening"),
    "hygiene": gettext_noop("Account & Asset Hygiene"),
    "connection_posture": gettext_noop("Connection Posture Probes"),
    "new_credential": gettext_noop("Checks Run With Each Credential Obtained"),
}

DEFAULT_POLICY_HEADLINE = gettext_noop(
    "Full validation, the default policy. Every check ADscan can run was enabled."
)
DEFAULT_POLICY_STATEMENT = gettext_noop(
    "This assessment ran under the default policy, Full validation, which "
    "enables every check ADscan can run."
)
POSTURE_PROBE_OFF_LINE = gettext_noop(
    "The automatic detection of authentication hardening was turned off for this run, "
    "so ADscan relied on what each connection reported."
)


def execution_line(decision: str) -> str:
    """How this run treated attack steps, or ``""`` for a decision with no sentence."""
    key = EXECUTION_LINES.get(str(decision or ""))
    return gettext(key) if key else ""


def outcome_label(outcome: str) -> str:
    """The "what it means" cell of a check the policy kept off."""
    key = OUTCOME_LABELS.get(str(outcome or ""))
    if key:
        return gettext(key)
    # The same English as the family table's column header, which counts checks.
    return pgettext("excluded check reason", "Excluded by the policy")


def dependency_excluded_label(blocker_title: str) -> str:
    """The cell of a check left out because a check it needs is off."""
    return tr("Not run because {check} is excluded", check=blocker_title)


def source_label(source: str) -> str:
    """Where the run's policy came from, or ``""``."""
    key = SOURCE_LABELS.get(str(source or ""))
    return gettext(key) if key else ""


def group_label(group: str) -> str:
    """The client name of a check group, or ``""``."""
    key = GROUP_LABELS.get(str(group or ""))
    return gettext(key) if key else ""


def family_label(family_id: str, fallback: str = "") -> str:
    """The client name of a check family; a family this table does not know keeps ``fallback``."""
    key = FAMILY_LABELS.get(str(family_id or ""))
    if key:
        return gettext(key)
    return localized_stored_text(fallback or family_id)


def kind_label(is_detection: bool) -> str:
    """"Detection" or "Technique" (the cell of a check with no group)."""
    return gettext("Detection") if is_detection else gettext("Technique")


def _policy_phrase(policy: Mapping[str, Any]) -> str:
    name = str(policy.get("name") or "Full validation")
    revision = int(policy.get("revision") or 0)
    base_label = str(policy.get("base_label") or "")
    phrase = tr("the scan policy '{name}'", name=name)
    detail: list[str] = []
    if revision:
        detail.append(tr("revision {n}", n=revision))
    if base_label and base_label not in name:
        detail.append(tr("based on {policy}", policy=base_label))
    if not detail:
        return phrase
    return tr("{policy} ({detail})", policy=phrase, detail=join_items(detail))


#: The outcome of an excluded attack step that stays on the attack paths as
#: not executed. Equals ``adscan_core.scan_policy.coverage.OUTCOME_MAPPED_NOT_EXECUTED``
#: (kept literal: that module imports this one).
_OUTCOME_MAPPED_NOT_EXECUTED = "mapped_not_executed"


def _excluded_attack_step_checks_not_on_paths(block: Mapping[str, Any], steps: int) -> int:
    """How many of the excluded attack-step checks are not drawn on any path.

    Read from the block's own ``excluded`` rows (the same rows the not-assessed
    list prints). Bounded by ``steps`` so a block whose rows and counts disagree
    never yields a negative step count.
    """
    rows = block.get("excluded")
    if not isinstance(rows, (list, tuple)):
        return 0
    count = sum(
        1
        for row in rows
        if isinstance(row, Mapping)
        and str(row.get("group") or "") == "attack_steps"
        and str(row.get("outcome") or "") != _OUTCOME_MAPPED_NOT_EXECUTED
    )
    return max(0, min(count, steps))


def coverage_statement(block: Mapping[str, Any]) -> str:
    """The one-paragraph statement of the run's policy (``scan_policy_coverage.statement``)."""
    if not block.get("policy_set"):
        return gettext(DEFAULT_POLICY_STATEMENT)
    policy = block.get("policy") if isinstance(block.get("policy"), Mapping) else {}
    phrase = _policy_phrase(policy)
    map_only = block.get("execution_decision") == "map_only"
    groups = block.get("group_counts")
    parts: list[str] = []
    if isinstance(groups, Mapping) and groups:
        steps = int((groups.get("attack_steps") or {}).get("excluded", 0) or 0)
        vulns = int((groups.get("vulnerabilities") or {}).get("excluded", 0) or 0)
        collection = int((groups.get("collection") or {}).get("excluded", 0) or 0)
        # An excluded attack-step check whose outcome is not "mapped, not
        # executed" (an active module such as the forced password rotation) is
        # never drawn on an attack path: it is listed as not assessed. Count it
        # as a check, so "N attack steps" matches the steps the paths mark as not
        # executed (gate 15.1.0 read "8 attack steps" over 7 such steps).
        other_checks = _excluded_attack_step_checks_not_on_paths(block, steps)
        steps -= other_checks
        if steps:
            parts.append(trn("{n} attack step", "{n} attack steps", steps))
        if other_checks:
            parts.append(trn("{n} other check", "{n} other checks", other_checks))
        if vulns:
            parts.append(trn("{n} vulnerability check", "{n} vulnerability checks", vulns))
        if collection:
            parts.append(trn("{n} collection step", "{n} collection steps", collection))
    else:
        counts = block.get("counts") if isinstance(block.get("counts"), Mapping) else {}
        techniques = int((counts.get("technique") or {}).get("excluded", 0) or 0)
        detections = int((counts.get("detection") or {}).get("excluded", 0) or 0)
        if techniques:
            parts.append(trn("{n} technique", "{n} techniques", techniques))
        if detections:
            parts.append(trn("{n} detection", "{n} detections", detections))
    tail = gettext(MAP_ONLY_STATEMENT) if map_only else ""
    if not parts:
        return join_sentences([tr("This assessment ran under {policy}, which excluded no check.", policy=phrase), tail])
    return join_sentences(
        [
            tr(
                "This assessment ran under {policy}. It excluded {excluded}. Excluded attack "
                "steps stay on the attack paths as not executed, and every other excluded "
                "check is listed as not assessed.",
                policy=phrase,
                excluded=format_list(parts),
            ),
            tail,
        ]
    )


def routes_line(count: Any, *, shown: int | None = None) -> str:
    """The routes that carry a step the policy excluded, or ``""``.

    ``shown`` is how many of them the document prints, when it prints fewer
    than all (the LITE report caps its path listing); the sentence then says
    so instead of claiming every one is shown.
    """
    if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
        return ""
    if shown is not None and 0 <= shown < count:
        return join_sentences(
            [
                trn(
                    "{n} attack path includes a step the policy excluded.",
                    "{n} attack paths include a step the policy excluded.",
                    count,
                    n=format_int(count),
                ),
                trn(
                    "This document prints {n} of them with its own status and the excluded step "
                    "marked as not executed.",
                    "This document prints {n} of them, each with its own status and the excluded "
                    "step marked as not executed.",
                    shown,
                    n=format_int(shown),
                ),
            ]
        )
    return trn(
        "1 attack path includes a step the policy excluded. It is shown with its own "
        "status and the excluded step is marked as not executed.",
        "{n} attack paths include a step the policy excluded. They are shown with their "
        "own status and each excluded step is marked as not executed.",
        count,
        n=format_int(count),
    )


def refusal_line(refusals: Any) -> str:
    """The excluded techniques the run reached and did not run, or ``""``."""
    rows = [r for r in (refusals or ()) if isinstance(r, Mapping) and r.get("count")]
    if not rows:
        return ""
    total = sum(int(r.get("count") or 0) for r in rows)
    names = [str(r.get("title") or r.get("check_id")) for r in rows[:4]]
    if len(rows) > 4:
        rest = len(rows) - 4
        names.append(trn("{n} other", "{n} others", rest, n=format_int(rest)))
        named = tr("{names} and {others}", names=join_items(names[:-1]), others=names[-1])
    else:
        named = join_items(names)
    return tr(
        "During the run ADscan reached an excluded technique {times} and stopped each "
        "time without running it ({named}).",
        times=trn("{n} time", "{n} times", total, n=format_int(total)),
        named=named,
    )


def cleared_line(cleared: Any) -> str:
    """The operator removed the previous policy before this run, or ``""``."""
    if not isinstance(cleared, Mapping) or not cleared:
        return ""
    previous = cleared.get("previous") if isinstance(cleared.get("previous"), Mapping) else {}
    name = str(previous.get("name") or "").strip()
    when = str(cleared.get("cleared_at") or "").strip()[:10]
    if name and when:
        lead = tr("The scan policy '{name}' was removed by the operator on {date}", name=name, date=when)
    elif name:
        lead = tr("The scan policy '{name}' was removed by the operator", name=name)
    elif when:
        lead = tr("The previous scan policy was removed by the operator on {date}", date=when)
    else:
        lead = gettext("The previous scan policy was removed by the operator")
    return tr("{lead}, before this run. This run used the default policy instead.", lead=lead)


def never_executed_line(count: int) -> str:
    """The techniques ADscan never runs under any policy, or ``""``."""
    if count <= 0:
        return ""
    return trn(
        "ADscan never runs {n} further technique under any policy, because it treats them "
        "as unsafe for a live directory.",
        "ADscan never runs {n} further techniques under any policy, because it treats them "
        "as unsafe for a live directory.",
        count,
        n=format_int(count),
    )


def unknown_checks_line(count: int) -> str:
    """The checks the policy names that this version does not know, or ``""``."""
    if count <= 0:
        return ""
    return trn(
        "The policy names {n} check this version of ADscan does not know, so they had no effect.",
        "The policy names {n} checks this version of ADscan does not know, so they had no effect.",
        count,
        n=format_int(count),
    )


def operator_live_changes_line(changes: Any) -> str:
    """The checks the operator turned on during the run, or ``""``."""
    rows = [r for r in (changes or ()) if isinstance(r, Mapping) and r.get("title")]
    if not rows:
        return ""
    titles = [localized_check_title(str(r["title"]), str(r.get("check_id") or "")) for r in rows]
    return trn(
        "During the run the operator turned on a check that the scan policy kept off by "
        "default, when a route reached it: {checks}.",
        "During the run the operator turned on {n} checks that the scan policy kept off by "
        "default, when a route reached it: {checks}.",
        len(titles),
        n=format_int(len(titles)),
        checks=format_list(titles),
    )


# ── The policy safety summary (scan_policy.summary) ──────────────────────────

#: How each writing step's change is undone, in the order the sentence lists them.
_ENVIRONMENT_PHRASES: tuple[tuple[str, str], ...] = (
    ("reverted_auto", gettext_noop("{n} roll back automatically when possible")),
    ("reverted_at_exit", gettext_noop("{n} roll back at exit when possible")),
    ("reverted_when_permitted", gettext_noop("{n} roll back with the cleanup account")),
    ("manual_cleanup", gettext_noop("{n} need a manual cleanup step")),
    ("not_reversible", gettext_noop("{n} cannot be undone")),
)


def _environment_part(key: str, count: int) -> str:
    template = dict(_ENVIRONMENT_PHRASES)[key]
    # One English phrase for every count (the figure is a subject, "21 roll back"),
    # a plural form per language.
    return trn(template, template, count, n=format_int(count))


def _steps_and_checks(steps: int, vulns: int) -> str:
    parts: list[str] = []
    if steps:
        parts.append(trn("{n} attack step", "{n} attack steps", steps, n=format_int(steps)))
    if vulns:
        parts.append(trn("{n} vulnerability check", "{n} vulnerability checks", vulns, n=format_int(vulns)))
    return format_list(parts)


def safety_statement(summary: Mapping[str, Any]) -> str:
    """The client statement of a policy's safety summary, from its stored figures.

    ``summary`` is the block ``build_policy_safety_summary`` returns (or
    persists): the two groups' figures (``by_group``) and the undeclared
    counts. Returns ``""`` when the figures are missing (a block written before
    they were stored).
    """
    by_group = summary.get("by_group") if isinstance(summary.get("by_group"), Mapping) else None
    if not by_group:
        return ""
    steps_fig = by_group.get("attack_steps") if isinstance(by_group.get("attack_steps"), Mapping) else {}
    vulns_fig = by_group.get("vulnerabilities") if isinstance(by_group.get("vulnerabilities"), Mapping) else {}

    def figure(group: Mapping[str, Any], key: str) -> int:
        try:
            return int(group.get(key) or 0)
        except (TypeError, ValueError):
            return 0

    steps_total = int(summary.get("attack_steps_total") or figure(steps_fig, "total"))
    vulns_total = int(summary.get("vulnerability_checks_total") or figure(vulns_fig, "total"))
    sentences = [
        tr(
            "This policy runs {steps} and {checks}.",
            steps=trn(
                "{on} of {n} attack step",
                "{on} of {n} attack steps",
                steps_total,
                on=format_int(figure(steps_fig, "enabled")),
                n=format_int(steps_total),
            ),
            checks=trn(
                "{on} of {n} vulnerability check",
                "{on} of {n} vulnerability checks",
                vulns_total,
                on=format_int(figure(vulns_fig, "enabled")),
                n=format_int(vulns_total),
            ),
        )
    ]
    writes = {key: figure(steps_fig, key) for key, _ in _ENVIRONMENT_PHRASES}
    writes_total = sum(writes.values())
    if writes_total:
        parts = [_environment_part(key, count) for key, count in writes.items() if count]
        sentences.append(
            trn(
                "{n} of those attack steps writes to your environment, of which {how}.",
                "{n} of those attack steps write to your environment, of which {how}.",
                writes_total,
                n=format_int(writes_total),
                how=format_list(parts),
            )
        )
    else:
        sentences.append(gettext("Nothing it runs writes to your environment."))
    bounded_steps = figure(steps_fig, "password_attempts") - figure(steps_fig, "lockout_possible")
    bounded_vulns = figure(vulns_fig, "password_attempts") - figure(vulns_fig, "lockout_possible")
    if bounded_steps or bounded_vulns:
        sentences.append(
            trn(
                "{subject} sends password attempts limited by a lockout guard.",
                "{subject} send password attempts limited by a lockout guard.",
                bounded_steps + bounded_vulns,
                subject=_steps_and_checks(bounded_steps, bounded_vulns),
            )
        )
    possible_steps = figure(steps_fig, "lockout_possible")
    possible_vulns = figure(vulns_fig, "lockout_possible")
    if possible_steps or possible_vulns:
        sentences.append(
            trn(
                "{subject} sends password attempts that can count toward account lockout.",
                "{subject} send password attempts that can count toward account lockout.",
                possible_steps + possible_vulns,
                subject=_steps_and_checks(possible_steps, possible_vulns),
            )
        )
    if not (bounded_steps or bounded_vulns or possible_steps or possible_vulns):
        sentences.append(gettext("Nothing it runs sends password attempts that count toward lockout."))
    interfering_steps = figure(steps_fig, "interference")
    interfering_vulns = figure(vulns_fig, "interference")
    if interfering_steps or interfering_vulns:
        sentences.append(
            trn(
                "{subject} makes other systems authenticate to the scanner while it runs.",
                "{subject} make other systems authenticate to the scanner while it runs.",
                interfering_steps + interfering_vulns,
                subject=_steps_and_checks(interfering_steps, interfering_vulns),
            )
        )
    undeclared = summary.get("undeclared") if isinstance(summary.get("undeclared"), Mapping) else {}
    undeclared_any = max(
        figure(undeclared, "environment_change"),
        figure(undeclared, "lockout_risk"),
        figure(undeclared, "service_interference"),
    )
    if undeclared_any:
        sentences.append(
            trn(
                "{n} enabled check has safety details not declared yet.",
                "{n} enabled checks have safety details not declared yet.",
                undeclared_any,
                n=format_int(undeclared_any),
            )
        )
    return join_sentences(sentences)


# ── The password-attempt rule (scan_policy.policy) ───────────────────────────


def password_attempts_line(
    rules: Mapping[str, Any] | None, *, sends_password_attempts: bool | None = None
) -> str:
    """One sentence stating the password-attempt rule a run used, or ``""``.

    ``sends_password_attempts`` is whether any check the policy runs sends a
    password attempt. When it is ``False`` the rule is stated as conditional
    ("If you turn on a password-guessing check, it stops ..."): printed flat, it
    sat under "Nothing it runs sends password attempts" and read as a
    contradiction. ``None`` (not known) keeps the flat wording.
    """
    from adscan_core.scan_policy.policy import (  # noqa: PLC0415
        CONSERVATIVE_ASSUMED_THRESHOLD,
        UNKNOWN_THRESHOLD_ATTEMPT_ANYWAY,
    )

    if not isinstance(rules, Mapping) or not rules:
        return ""
    scoped = sends_password_attempts is False
    if rules.get("ignore_threshold"):
        if scoped:
            return gettext(
                "The scan policy is for a lab and ignores the account lockout threshold, "
                "so a password-guessing check, if you turn one on, may lock accounts."
            )
        return gettext(
            "The scan policy is for a lab and ignores the account lockout threshold, "
            "so password guessing may lock accounts."
        )
    margin = int(rules.get("reserve_margin") or 0)
    if margin > 0 and scoped:
        head = trn(
            "If you turn on a password-guessing check, it stops {n} attempt short of each "
            "account's lockout threshold.",
            "If you turn on a password-guessing check, it stops {n} attempts short of each "
            "account's lockout threshold.",
            margin,
            n=format_int(margin),
        )
    elif margin > 0:
        head = trn(
            "Password guessing stops {n} attempt short of each account's lockout threshold.",
            "Password guessing stops {n} attempts short of each account's lockout threshold.",
            margin,
            n=format_int(margin),
        )
    elif scoped:
        head = gettext(
            "If you turn on a password-guessing check, it may reach each account's lockout "
            "threshold, which the scan policy allows because it is for a lab."
        )
    else:
        head = gettext(
            "Password guessing may reach each account's lockout threshold, which the scan "
            "policy allows because it is for a lab."
        )
    if rules.get("unknown_threshold") == UNKNOWN_THRESHOLD_ATTEMPT_ANYWAY:
        tail = gettext(
            "Where the threshold cannot be read, the lab policy lets guessing go ahead "
            "without the one-attempt-per-hour limit."
        )
    else:
        tail = tr(
            "Where the threshold cannot be read, ADscan assumes a threshold of {n} and "
            "makes one attempt per account per hour.",
            n=format_int(CONSERVATIVE_ASSUMED_THRESHOLD),
        )
    return join_sentences([head, tail])


# ── What the run established about the cleanup account (scan_policy.revert_permission) ──


def revert_verdict_line(verdict: Any) -> str:
    """What the run established for one domain about the cleanup account, in one sentence.

    ``verdict`` is a ``RevertPermissionVerdict``.
    """
    from adscan_core.scan_policy.revert_permission import (  # noqa: PLC0415
        REASON_LACKS_RIGHT,
        REASON_NO_CLEANUP_ACCOUNT,
        REASON_OTHER_FOREST,
    )
    from adscan_core.scan_policy.revert_rights import STATE_PERMITTED  # noqa: PLC0415

    domain = verdict.domain or gettext("this domain")
    if verdict.principal:
        who = tr("the cleanup account {account}", account=verdict.principal)
    else:
        who = gettext("the cleanup account")
    if verdict.state == STATE_PERMITTED:
        made, reverted = verdict.changes_made, verdict.changes_reverted
        if made is None:
            # The run did not record what happened: claim nothing beyond the permission.
            return tr(
                "In {domain}, {who} was confirmed as an administrator, so the steps whose "
                "change only it can undo were allowed to run there.",
                domain=domain,
                who=who,
            )
        if made == 0:
            return tr(
                "In {domain}, {who} was confirmed as an administrator, so the steps whose "
                "change only it can undo were allowed to run there, but none of them made "
                "a change in this scan.",
                domain=domain,
                who=who,
            )
        if reverted is not None and reverted >= made:
            return tr(
                "In {domain}, {who} was confirmed as an administrator, so the steps whose "
                "change only it can undo were allowed to run there. They ran there and were "
                "reverted with it.",
                domain=domain,
                who=who,
            )
        return tr(
            "In {domain}, {who} was confirmed as an administrator, so the steps whose "
            "change only it can undo were allowed to run there. They ran there and made "
            "{changes}, of which {reverted}. The change ledger records the status of each.",
            domain=domain,
            who=who,
            changes=trn("{n} change", "{n} changes", made, n=format_int(made)),
            reverted=trn(
                "{n} is confirmed reverted",
                "{n} are confirmed reverted",
                reverted or 0,
                n=format_int(reverted or 0),
            ),
        )
    if verdict.reason == REASON_NO_CLEANUP_ACCOUNT:
        return tr(
            "In {domain}, no cleanup account was supplied, so the steps whose change only "
            "such an account can undo did not run there.",
            domain=domain,
        )
    if verdict.reason == REASON_OTHER_FOREST:
        return tr(
            "In {domain}, {who} belongs to another forest, and an administrator of one "
            "forest holds nothing across a forest trust, so the steps whose change only "
            "such an account can undo did not run there.",
            domain=domain,
            who=who,
        )
    if verdict.reason == REASON_LACKS_RIGHT:
        return tr(
            "In {domain}, {who} is not an administrator of the domain, so the steps whose "
            "change only such an account can undo did not run there.",
            domain=domain,
            who=who,
        )
    return tr(
        "In {domain}, ADscan could not confirm that {who} is an administrator of the "
        "domain, so the steps whose change only such an account can undo did not run there.",
        domain=domain,
        who=who,
    )


# ── Which checks hinge on the cleanup account (scan_policy.revert_permission) ──
# Policy-level sentences of the safety summary. A scan stores them in English
# (``english``); a render rebuilds them from the coverage block
# (:func:`localized_revert_permission_lines`).

#: Titles named in full before the rest are counted.
_NAMED_CHECKS = 4


def _check_names(titles: Iterable[str]) -> str:
    names = [localized_check_title(t) for t in titles]
    shown = join_items(names[:_NAMED_CHECKS])
    if len(names) <= _NAMED_CHECKS:
        return shown
    return tr("{names} and {n} more", names=shown, n=format_int(len(names) - _NAMED_CHECKS))


def revert_conditional_line(titles: Iterable[str]) -> str:
    """Checks on by default because the cleanup account can undo them, or ``""``."""
    names = list(titles or ())
    if not names:
        return ""
    return join_sentences(
        [
            trn(
                "{n} attack step is on by default because the cleanup account was confirmed "
                "before the scan, without changing anything, to be able to undo its change in "
                "every domain in scope ({checks}).",
                "{n} attack steps are on by default because the cleanup account was confirmed "
                "before the scan, without changing anything, to be able to undo their change in "
                "every domain in scope ({checks}).",
                len(names),
                n=format_int(len(names)),
                checks=_check_names(names),
            ),
            trn(
                "ADscan undoes it with that account and re-reads to confirm.",
                "ADscan undoes each change with that account and re-reads to confirm.",
                len(names),
            ),
        ]
    )


def revert_explicit_unrevertable_line(titles: Iterable[str]) -> str:
    """Checks the user turned on although no known account can undo them, or ``""``."""
    names = list(titles or ())
    if not names:
        return ""
    return join_sentences(
        [
            trn(
                "{n} attack step runs because the policy turns it on, although no account known "
                "before the scan can undo its change ({checks}).",
                "{n} attack steps run because the policy turns them on, although no account known "
                "before the scan can undo their change ({checks}).",
                len(names),
                n=format_int(len(names)),
                checks=_check_names(names),
            ),
            gettext("A change nobody undoes is listed in the report with the steps to remove it."),
        ]
    )


def revert_conditional_ca_line(titles: Iterable[str]) -> str:
    """Certificate-issuing checks included because a cleanup account was supplied, or ``""``."""
    names = list(titles or ())
    if not names:
        return ""
    return join_sentences(
        [
            trn(
                "{n} attack step that requests a certificate from your certification authority "
                "runs because a cleanup account was supplied ({checks}).",
                "{n} attack steps that request a certificate from your certification authority "
                "run because a cleanup account was supplied ({checks}).",
                len(names),
                n=format_int(len(names)),
                checks=_check_names(names),
            ),
            gettext(
                "Before requesting one, ADscan confirms on that CA, without changing anything, "
                "that the account can revoke it, then revokes it with that account and re-reads "
                "the CA database to confirm."
            ),
            trn(
                "Where it cannot confirm that, the step does not run.",
                "Where it cannot confirm that, those steps do not run.",
                len(names),
            ),
        ]
    )


#: The "Accounts and privileges" switches, by effect key
#: (``adscan_core.scan_policy.account_effects.ACCOUNT_EFFECTS``, drift-locked).
ACCOUNT_EFFECT_LABELS: dict[str, str] = {
    "create_local_admin": gettext_noop(
        "Create a local administrator on a computer that is not a domain controller"
    ),
    "create_tier0_account": gettext_noop("Create a temporary account with domain-level privilege"),
    "grant_tier0_to_existing_account": gettext_noop("Add an existing account to a protected (Tier 0) group"),
    "create_computer_account": gettext_noop("Create computer accounts"),
}

#: Why a switch is off, by its basis (``account_effects.BASIS_*``).
ACCOUNT_EFFECT_OFF_REASONS: dict[str, str] = {
    "explicit_off": gettext_noop("the policy turns it off"),
    "default_off": gettext_noop("this policy keeps it off"),
    "default_off_unrevertable": gettext_noop("no account known before the scan can undo the change"),
    "default_off_unrevertable_no_account": gettext_noop(
        "it is on by default only when the cleanup account you supply can undo it"
    ),
    "default_off_residue": gettext_noop(
        "removing the account from the group later would leave adminCount and the protected "
        "access list on it"
    ),
}


def _effect_label(effect: str, label: str) -> str:
    key = ACCOUNT_EFFECT_LABELS.get(str(effect or ""))
    return gettext(key) if key else str(label or "")


def account_effect_off_line(effect: str, label: str, reason: str) -> str:
    """One "Accounts and privileges" switch that is off, and why.

    ``reason`` is a key of :data:`ACCOUNT_EFFECT_OFF_REASONS`; an unknown one
    reads as "this policy keeps it off".
    """
    why = ACCOUNT_EFFECT_OFF_REASONS.get(str(reason or "")) or ACCOUNT_EFFECT_OFF_REASONS["default_off"]
    return tr('"{setting}" is off, because {reason}.', setting=_effect_label(effect, label), reason=gettext(why))


def account_effect_on_line(effect: str, label: str) -> str:
    """One switch the policy turns on although no known account can undo its change."""
    return join_sentences(
        [
            tr('"{setting}" is on because the policy turns it on.', setting=_effect_label(effect, label)),
            gettext("A change no account can undo is listed in the report with the steps to remove it."),
        ]
    )


# ── What a cleanup account must hold (scan_policy.cleanup_dependent) ─────────

#: Directory groups that grant a revert right, named as the directory names them.
_REVERT_ROLE_GROUPS: tuple[tuple[str, str], ...] = (
    ("domain_admins", "Domain Admins"),
    ("enterprise_admins", "Enterprise Admins"),
    ("administrators", "Administrators"),
)


def _either(items: Iterable[str]) -> str:
    values = list(dict.fromkeys(str(i) for i in items if str(i or "").strip()))
    if len(values) <= 1:
        return values[0] if values else ""
    return tr("{items} or {last}", items=join_items(values[:-1]), last=values[-1])


def revert_right_requirement(token: str) -> str:
    """What an account must hold to own the revert right ``token``, as an administrator grants it.

    A certification-authority right is the one CA permission, never domain
    administration; a forest right is Enterprise Admins of the forest root; a
    domain right is one of the administrative groups of the domain.
    """
    from adscan_core.scan_policy.revert_rights import SCOPE_CA, SCOPE_FOREST, revert_right  # noqa: PLC0415

    right = revert_right(token)
    if right is None:
        return gettext("the right to undo this change")
    if right.scope == SCOPE_CA:
        return tr(
            'the "{name}" permission on the certification authority that issued the certificate '
            "(it does not need to be a domain administrator)",
            name=right.console_name or right.label,
        )
    groups = _either(name for role, name in _REVERT_ROLE_GROUPS if role in right.granting_roles)
    if right.scope == SCOPE_FOREST:
        return tr("membership of {groups} of the forest root", groups=groups)
    return tr("membership of {groups} in the domain where the change is made", groups=groups)


def cleanup_cause_sentence(cause: str, needs: Iterable[tuple[str, Iterable[str]]]) -> str:
    """Why one check is left out for want of a cleanup account, one sentence.

    ``needs`` is ``(revert right token, domains where it was not confirmed)``
    for each right the run did not confirm; ``cause`` a ``CAUSE_*`` value.
    """
    items = [(str(token), tuple(str(w) for w in where or ())) for token, where in needs or ()]
    requirements = list(dict.fromkeys(revert_right_requirement(token) for token, _ in items))
    requirement = format_list(requirements) or gettext("the right to undo it")
    if cause == "no_cleanup_account":
        return tr(
            "Undoing its change needs a cleanup account with {requirement}, and none was supplied "
            "for this scan.",
            requirement=requirement,
        )
    if cause == "right_not_confirmed":
        where = format_list(sorted({w for _, ws in items for w in ws}))
        count = max(len(requirements), 1)
        if where:
            return trn(
                "Undoing its change needs a cleanup account with {requirement}, and the cleanup "
                "account supplied was not confirmed to hold it in {where}.",
                "Undoing its change needs a cleanup account with {requirement}, and the cleanup "
                "account supplied was not confirmed to hold them in {where}.",
                count,
                requirement=requirement,
                where=where,
            )
        return trn(
            "Undoing its change needs a cleanup account with {requirement}, and the cleanup "
            "account supplied was not confirmed to hold it.",
            "Undoing its change needs a cleanup account with {requirement}, and the cleanup "
            "account supplied was not confirmed to hold them.",
            count,
            requirement=requirement,
        )
    if cause == "not_yet_confirmed":
        return tr(
            "Undoing its change needs a cleanup account with {requirement}. Whether the account "
            "supplied holds it is confirmed, without changing anything, once the directory is read.",
            requirement=requirement,
        )
    return tr("It runs only when the scan has a cleanup account with {requirement}.", requirement=requirement)


def localized_cleanup_reason(stored: Any, check_id: str, cause: str, block: Mapping[str, Any]) -> str:
    """An excluded row's stored cleanup reason, rebuilt in the report language.

    Rebuilt from the check's entry in the block's ``cleanup_dependent`` view
    (its revert rights, the ones the run did not confirm and where); a row
    without one keeps the stored sentence.
    """
    view = block.get("cleanup_dependent") if isinstance(block.get("cleanup_dependent"), Mapping) else {}
    entry = next(
        (
            c
            for c in view.get("checks") or ()
            if isinstance(c, Mapping) and str(c.get("check_id") or "") == str(check_id or "")
        ),
        None,
    )
    if entry is None:
        return localized_stored_text(stored)
    missing = [str(t) for t in entry.get("missing_rights") or ()]
    rights = {str(r.get("token") or ""): r for r in entry.get("rights") or () if isinstance(r, Mapping)}
    needs = [(token, (rights.get(token) or {}).get("unconfirmed_in") or ()) for token in missing]
    return localized_stored_text(stored, lambda: cleanup_cause_sentence(cause, needs))


# ── Steps held back for want of a cleanup account (scan_policy.cleanup_dependent) ──


def _cleanup_subject(steps: int, others: int) -> str:
    """``18 attack steps`` / ``17 attack steps and 1 check``."""
    parts = []
    if steps:
        parts.append(trn("{n} attack step", "{n} attack steps", steps, n=format_int(steps)))
    if others:
        parts.append(trn("{n} check", "{n} checks", others, n=format_int(others)))
    return format_list(parts)


def _upper_first(text: str) -> str:
    return f"{text[:1].upper()}{text[1:]}"


def cleanup_dependent_headline(cause: str, *, steps: int, others: int, policy_name: str = "") -> str:
    """The sentence that opens every notice of this cause, or ``""``.

    ``steps`` and ``others`` count the held-back checks that are attack steps
    and the rest; ``cause`` is a ``cleanup_dependent.CAUSE_*`` value.
    """
    total = int(steps) + int(others)
    if total <= 0:
        return ""
    subject = _cleanup_subject(int(steps), int(others))
    under = tr(" under the scan policy '{name}'", name=policy_name) if policy_name else ""
    if cause == "no_cleanup_account":
        return trn(
            "No cleanup account is supplied for this scan, so {subject} whose change only such an "
            "account can undo does not run{under}.",
            "No cleanup account is supplied for this scan, so {subject} whose change only such an "
            "account can undo do not run{under}.",
            total,
            subject=subject,
            under=under,
        )
    if cause == "right_not_confirmed":
        return trn(
            "The cleanup account supplied was not confirmed to hold the rights that undo the change "
            "of {subject}, so it does not run{under}.",
            "The cleanup account supplied was not confirmed to hold the rights that undo the change "
            "of {subject}, so they do not run{under}.",
            total,
            subject=subject,
            under=under,
        )
    if cause == "not_yet_confirmed":
        return _upper_first(
            trn(
                "{subject} waits for the cleanup account to be confirmed. Once the directory is read, "
                "ADscan checks, without changing anything, whether the account can undo each change "
                "and runs only the steps it can.",
                "{subject} wait for the cleanup account to be confirmed. Once the directory is read, "
                "ADscan checks, without changing anything, whether the account can undo each change "
                "and runs only the steps it can.",
                total,
                subject=subject,
            )
        )
    return _upper_first(
        trn(
            "{subject} runs{under} only when the scan has a cleanup account confirmed to undo its "
            "change.",
            "{subject} run{under} only when the scan has a cleanup account confirmed to undo their "
            "change.",
            total,
            subject=subject,
            under=under,
        )
    )


def cleanup_dependent_summary_line(
    cause: str, *, steps: int, others: int, policy_name: str = "", titles: Iterable[str] = ()
) -> str:
    """The policy summary's sentence for these steps, naming every one, or ``""``."""
    headline = cleanup_dependent_headline(cause, steps=steps, others=others, policy_name=policy_name)
    if not headline:
        return ""
    names = [localized_check_title(t) for t in dict.fromkeys(str(t) for t in titles if str(t or "").strip())]
    return trn(
        "{headline} It is {names}.",
        "{headline} They are {names}.",
        int(steps) + int(others),
        headline=headline,
        names=format_list(names),
    )


def _cleanup_dependent_builder(block: Mapping[str, Any]) -> Callable[[], str] | None:
    """Rebuilds the stored summary sentence from the block's ``cleanup_dependent`` view."""
    view = block.get("cleanup_dependent") if isinstance(block.get("cleanup_dependent"), Mapping) else {}
    checks = [c for c in view.get("checks") or () if isinstance(c, Mapping)]
    if not view.get("present") or not checks:
        return None
    steps = sum(1 for c in checks if c.get("group") == "attack_steps")
    titles = [str(c.get("title") or c.get("check_id") or "") for c in checks]
    return lambda: cleanup_dependent_summary_line(
        str(view.get("cause") or ""),
        steps=steps,
        others=len(checks) - steps,
        policy_name=str(view.get("policy_name") or ""),
        titles=titles,
    )


_LEGACY_SINGULAR_CA = "1 attack step that request a certificate"
_CURRENT_SINGULAR_CA = "1 attack step that requests a certificate"


def localized_revert_permission_lines(stored: Iterable[Any], block: Mapping[str, Any]) -> list[str]:
    """The stored cleanup-account lines of a coverage block, in the report language.

    The lines carry check titles and counts, so a message lookup never finds
    them. Each is rebuilt from what the block records: the conditional check
    ids (split by whether their undo is a certificate revocation), the checks
    the policy turned on with no known undo, and the closed set of account
    switch sentences. A line nothing reproduces is kept as stored (a gap).
    """
    lines = [str(x).strip() for x in stored or () if str(x or "").strip()]
    if not lines or active_report_language() == SOURCE_LANGUAGE:
        return lines
    builders = _revert_line_builders(block)
    out: list[str] = []
    for line in lines:
        # Before 15.1.0 the singular certificate line read "1 attack step that
        # request a certificate"; read it as the current wording.
        current = line.replace(_LEGACY_SINGULAR_CA, _CURRENT_SINGULAR_CA, 1)
        with report_language_scope(SOURCE_LANGUAGE):
            match = next((build for build in builders if build() == current), None)
        out.append(match() if match is not None else localized_stored_text(line))
    return out


def _revert_line_builders(block: Mapping[str, Any]) -> list[Callable[[], str]]:
    from adscan_core.scan_policy.registry import load_registry  # noqa: PLC0415
    from adscan_core.scan_policy.revert_rights import SCOPE_CA, revert_right  # noqa: PLC0415

    section = block.get("revert_permission") if isinstance(block.get("revert_permission"), Mapping) else {}
    registry = load_registry()

    def titles(ids: Iterable[Any]) -> list[str]:
        checks = (registry.get(str(i)) for i in ids or ())
        return sorted((c.title or c.check_id) for c in checks if c is not None)

    def needs_ca_right(check_id: Any) -> bool:
        check = registry.get(str(check_id))
        return check is not None and any(
            (r := revert_right(token)) is not None and r.scope == SCOPE_CA for token in check.revert_rights
        )

    conditional = [str(i) for i in section.get("conditional") or ()]
    ca = [i for i in conditional if needs_ca_right(i)]
    plain = titles(i for i in conditional if i not in set(ca))
    ca_titles = titles(ca)
    explicit = titles(section.get("explicit_unrevertable") or ())
    cleanup_dependent = _cleanup_dependent_builder(block)
    builders: list[Callable[[], str]] = [
        *((cleanup_dependent,) if cleanup_dependent is not None else ()),
        lambda: revert_conditional_line(plain),
        lambda: revert_conditional_ca_line(ca_titles),
        lambda: revert_explicit_unrevertable_line(explicit),
    ]
    for effect in ACCOUNT_EFFECT_LABELS:
        builders.append(lambda effect=effect: account_effect_on_line(effect, ""))
        for reason in ACCOUNT_EFFECT_OFF_REASONS:
            builders.append(lambda effect=effect, reason=reason: account_effect_off_line(effect, "", reason))
    return builders


# ── Reading the stored chips and lines back in the report language ───────────

#: How every held-back write chip opens (:func:`held_back_write_label`).
_HELD_BACK_PREFIX = "Not executed, "
_HELD_BACK_LEGACY_UNTITLED = (
    "Not executed, a later step later in this route is excluded by the scan policy, so this "
    "change would lead nowhere"
)
_AWAITING_DETAIL = re.compile(r"^Mapped, awaiting approval: (?P<cause>.+)\.$")
_DECLINED_DETAIL = re.compile(r"^Not executed: the operator chose not to run it \((?P<detail>.+)\)\.$")


def step_chip(details: Mapping[str, Any], stored_label: str) -> str:
    """A not-run step's chip, stored in English, in the report language.

    The chips with a detail of their own (who declined and when, how long the
    approval waited) are rebuilt from the fields the annotation stored next to
    them; every fixed chip is looked up as a message. A label already in the
    active language passes through, and a label no table knows is kept as
    stored (recorded as a translation gap).
    """
    from adscan_core.reporting.i18n.runtime import is_translation  # noqa: PLC0415

    label = str(stored_label or "").strip()
    if not label or is_translation(label):
        return label
    reason = str(details.get("not_executed_reason") or "").strip().lower()
    held_back_title = details.get("scan_policy_held_back_title")
    if held_back_title is not None and label.startswith(_HELD_BACK_PREFIX):
        # A write held back by a later excluded step: rebuilt from the title
        # the annotation stored beside the label.
        title = str(held_back_title or "")
        return localized_stored_text(
            label,
            lambda: held_back_write_label(title),
            # The engine before 15.1.0 filled an unknown title with "a later step".
            legacy=lambda: () if title else (_HELD_BACK_LEGACY_UNTITLED,),
        )
    if reason == "operator_declined" and _DECLINED_DETAIL.match(label):
        by = str(details.get("declined_by") or "")
        at = str(details.get("declined_at") or "")
        return localized_stored_text(label, lambda: operator_declined_label(by, at))
    if reason == "operator_required" and _AWAITING_DETAIL.match(label) and label != MAP_ONLY_STEP_LABEL:
        from adscan_core.reporting.reach_claim import awaiting_approval_cause  # noqa: PLC0415

        try:
            wait = int(details.get("awaiting_timeout_seconds") or 0)
        except (TypeError, ValueError):
            wait = 0
        absent = str(details.get("awaiting_operator_absent_since") or "")
        if wait > 0 or absent:
            return localized_stored_text(
                label, lambda: awaiting_approval_label(awaiting_approval_cause(wait, absent))
            )
    return gettext(label)


__all__ = (
    "ACCOUNT_EFFECT_LABELS",
    "ACCOUNT_EFFECT_OFF_REASONS",
    "AWAITING_APPROVAL_NOT_ASKED_LABEL",
    "CHECK_TITLES",
    "CHECK_TITLE_VARIANTS",
    "account_effect_off_line",
    "account_effect_on_line",
    "localized_check_title",
    "localized_revert_permission_lines",
    "revert_conditional_ca_line",
    "revert_conditional_line",
    "revert_explicit_unrevertable_line",
    "DEFAULT_POLICY_HEADLINE",
    "DEFAULT_POLICY_STATEMENT",
    "DEPENDS_ON_AWAITING_APPROVAL_LABEL",
    "DEPENDS_ON_DECLINED_STEP_LABEL",
    "DEPENDS_ON_INCOMPLETE_STEP_LABEL",
    "DEPENDS_ON_POLICY_EXCLUDED_LABEL",
    "EXECUTION_LINES",
    "FAMILY_LABELS",
    "GROUP_LABELS",
    "MAP_ONLY_STATEMENT",
    "MAP_ONLY_STEP_LABEL",
    "NOT_RUN_IN_ASSESSMENT_LABEL",
    "OPERATOR_DECLINED_LABEL",
    "OUTCOME_LABELS",
    "POSTURE_PROBE_OFF_LINE",
    "SOURCE_LABELS",
    "awaiting_approval_label",
    "cleanup_unlock_line",
    "cleared_line",
    "coverage_statement",
    "dependency_excluded_label",
    "english",
    "execution_line",
    "family_label",
    "held_back_write_label",
    "group_label",
    "kind_label",
    "never_executed_line",
    "operator_declined_label",
    "operator_live_changes_line",
    "outcome_label",
    "password_attempts_line",
    "policy_unlock_line",
    "refusal_line",
    "revert_verdict_line",
    "route_unlock_line",
    "routes_line",
    "safety_statement",
    "source_label",
    "step_chip",
    "stored_route_unlock_line",
    "unknown_checks_line",
)
