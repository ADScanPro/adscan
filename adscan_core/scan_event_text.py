"""What text a relayed scan event may carry, and how Remove secrets removes it.

The platform's activity register (``scan_execution_events``, and the progress
rows beside it) is built from two sources. The engine's own structured events
carry text it AUTHORED, which the catalog doctrine already keeps client-safe.
Everything else is the engine's CONSOLE TRANSCRIPT, copied line by line: the
platform's event parser turns a terminal line into an ``activity`` row with that
line as its message. The console is where a credential appears in clear on
purpose, because the operator needs to read it, so a console-derived row carries
whatever the engine printed.

That is how a tried spray password reached the register. The console line is
marked (``mark_sensitive(value, "password")``), but the visible stream is
marker-stripped before it leaves the engine (``console_runtime``), so the
platform receives the value with no signal attached and no way to find it by
shape. The purge cannot find it either: its search is by VALUE, over the values
the workspace RECORDED, and a candidate the domain rejected is in no credential
store. A registered password in the same sentence came out redacted; the
rejected one stayed.

WHAT THIS MODULE DECIDES
------------------------
Modelled on :mod:`adscan_core.credential_ledger`, which already decided what is
kept about a password attempt: per account and epoch it holds a keyed
fingerprint of each candidate and the category of the pass, never the password,
because a rejected candidate is still real credential material about the
client's people (many failures are a user's previous password, or one character
from the current one). The register follows the same rule, in both directions:

* **It is never written.** A console-derived row produced while the engine is in
  a phase whose job is testing or harvesting candidates carries no text. The
  engine's own authored events still describe the phase (the spray's operation
  progress, each recovered credential, each attack step), so the register keeps
  its spine; one line says why the console output is absent.
* **What was written is removed structurally.** :func:`strip_event_row_text` is
  the row equivalent of
  :func:`adscan_core.workspace_secret_purge.strip_candidate_fingerprints`: it
  removes the value and keeps what the history needs, which for an event row is
  the kind of activity, its phase, its level and its time.

WHY THE BOUNDARY IS A PHASE AND NOT A VALUE
-------------------------------------------
A value-free rule is the only kind that can work here, and the phase is the only
value-free signal the platform has. :data:`CREDENTIAL_TEXT_PHASES` lists the
phases that TRY candidates or harvest candidate material, so their console text
is credential material by definition and the purge's value search structurally
cannot cover it. A secret a scan RECOVERS in another phase (a gMSA or LAPS read,
a dump) is recorded in the credential store, so the value search does reach it
everywhere. A new phase that tries candidates is added to the register in the
same change; when in doubt, add it.

Stdlib only: the platform's event relay, the purge and their tests import it.
"""

from __future__ import annotations

from typing import Any, Iterable, MutableMapping, Optional

#: Canonical ``adscan_internal.services.scan_phases`` ids whose console
#: transcript is credential material by definition: the phase tries candidate
#: passwords, or harvests candidate material to try. A candidate is in no
#: credential store, so no value search can remove it afterwards.
CREDENTIAL_TEXT_PHASES: frozenset[str] = frozenset(
    {
        # Timeroast, LDAP descriptions and the Group Policy Preferences reads:
        # candidate material harvested from the directory and then tried.
        "quick_credential_wins",
        # The observed case: every candidate sent to an account.
        "password_spraying",
        # Candidate material read out of file shares and then tried.
        "share_credential_hunt",
    }
)

#: Event types the platform SYNTHESIZES from the engine's console transcript
#: (``StructuredScanEventParser``). Their text is a terminal line, not text the
#: engine authored for a client to read.
CONSOLE_TEXT_EVENT_TYPES: frozenset[str] = frozenset(
    {"activity", "finding", "attack_path", "milestone"}
)

#: Console-derived types that carry a scan's forward motion as well as text.
#: Their text is replaced; the row itself is always kept so progress still moves.
CONSOLE_PROGRESS_EVENT_TYPES: frozenset[str] = frozenset({"phase", "progress"})

#: The free-text fields of a relayed event, in any of its shapes.
EVENT_TEXT_FIELDS: tuple[str, ...] = ("message", "title", "summary")

#: Detail keys that name WHAT was done, to WHOM and WHEN, never a candidate
#: value. Every other string in a row's details is removed by the purge, so a
#: key added later is removed by default rather than kept by default.
STRUCTURAL_DETAIL_KEYS: frozenset[str] = frozenset(
    {
        "account",
        "category",
        "created_at",
        "credential_type",
        "domain",
        "event_type",
        "host",
        "hostname",
        "kind",
        "level",
        "mode",
        "operation",
        "phase",
        "phase_label",
        "phase_order",
        "relation",
        "request_id",
        "resolution",
        "run_id",
        "scan_id",
        "scope",
        "service",
        "severity",
        "spray_type",
        "status",
        "target",
        "timestamp",
        "type",
        "user",
        "username",
        "verification_status",
        "widget_type",
    }
)

#: What the register says in place of a console line it does not record. Written
#: once per run of a credential-testing phase, so the absence is explained
#: rather than silent.
WITHHELD_TEXT = (
    "This phase tests candidate passwords, so its console output is not recorded."
)

#: What a purged row says in place of text that was recorded before the rule
#: above existed. The row keeps its kind, phase, level and time.
REMOVED_TEXT = "Text removed by Remove secrets. The activity and its time are kept."


def _event_type(event: Any) -> str:
    try:
        return str(event.get("type") or "").strip().lower()
    except AttributeError:
        return ""


def is_credential_text_phase(phase: object) -> bool:
    """Whether a phase's console transcript is credential material by definition."""
    if not isinstance(phase, str):
        return False
    return phase.strip().lower() in CREDENTIAL_TEXT_PHASES


def _replace_text_fields(target: MutableMapping[str, Any], replacement: str) -> int:
    changed = 0
    for field in EVENT_TEXT_FIELDS:
        if field in target and target[field] != replacement:
            target[field] = replacement
            changed += 1
    return changed


class ConsoleTextRelay:
    """Decides what the platform may relay from the engine's console transcript.

    One instance per run, held by the event parser. It keeps the last phase it
    withheld for, so a credential-testing phase contributes ONE explaining line
    to the register instead of a line per terminal line.
    """

    def __init__(self) -> None:
        self._explained_phase: Optional[str] = None

    def withhold(self, events: Iterable[MutableMapping[str, Any]], *, phase: object) -> list:
        """Return the events the platform may relay, text withheld where it must be.

        Outside a credential-testing phase every event passes through unchanged.
        Inside one:

        * a console-derived row (:data:`CONSOLE_TEXT_EVENT_TYPES`) is dropped.
          The first of the phase is replaced by one neutral ``activity`` row
          carrying :data:`WITHHELD_TEXT` (:func:`_explaining_row`), never by the
          row itself with its text swapped: that row may be a parsed finding or
          an error line, and its type, severity and target would then dress the
          explanation up as a finding;
        * a console-derived progress row keeps its numbers and loses its text;
        * an event the ENGINE authored passes through unchanged. Its text is
          client-safe by the catalog doctrine, and it is what keeps the register
          informative while the console output is withheld.
        """
        incoming = list(events)
        if not is_credential_text_phase(phase):
            self._explained_phase = None
            return incoming

        phase_key = str(phase).strip().lower()
        kept: list = []
        for event in incoming:
            event_type = _event_type(event)
            if _engine_authored(event) or _carries_structured_json(event):
                kept.append(event)
                continue
            if event_type in CONSOLE_PROGRESS_EVENT_TYPES:
                _replace_text_fields(event, WITHHELD_TEXT)
                kept.append(event)
                continue
            if event_type not in CONSOLE_TEXT_EVENT_TYPES:
                kept.append(event)
                continue
            if self._explained_phase == phase_key:
                continue
            self._explained_phase = phase_key
            kept.append(_explaining_row(event, phase_key))
        return kept


def _explaining_row(source: Any, phase_key: str) -> dict[str, Any]:
    """The one row that says why a credential-testing phase's console is absent.

    Built fresh, never derived from the console row it stands in for: only the
    scan id travels, plus the phase label and order when that row was tagged
    with the withholding phase itself (a count row tags itself with another
    phase, so its label would name the wrong one).
    """
    row: dict[str, Any] = {"type": "activity"}
    try:
        scan_id = source.get("scan_id")
        source_phase = str(source.get("phase") or "").strip().lower()
    except AttributeError:
        scan_id, source_phase = None, ""
    if scan_id:
        row["scan_id"] = scan_id
    row["phase"] = phase_key
    if source_phase == phase_key:
        for key in ("phase_label", "phase_order"):
            if key in source:
                row[key] = source[key]
    row["level"] = "info"
    row["category"] = "log"
    row["message"] = WITHHELD_TEXT
    return row


def _engine_authored(event: Any) -> bool:
    """Whether the engine emitted this event itself (not a scraped console line).

    The platform's parser recovers a structured event the engine wrote on the
    terminal instead of its own channel; such an event carries the engine's own
    authored text and keeps it.
    """
    try:
        return bool(event.get("_engine_authored"))
    except AttributeError:
        return False


def _carries_structured_json(event: Any) -> bool:
    """Whether the event's message is a structured event degraded into one line.

    The relay recovers such a line into the event the engine really emitted
    (``recover_embedded_structured_event``), so replacing its text would destroy
    the recovery. The payload it carries is the engine's own authored event.
    """
    try:
        message = event.get("message")
    except AttributeError:
        return False
    if not isinstance(message, str):
        return False
    text = message.strip()
    return text.startswith("{") and text.endswith("}")


def mark_engine_authored(event: MutableMapping[str, Any]) -> MutableMapping[str, Any]:
    """Mark one event as authored by the engine, so its text is never withheld."""
    event["_engine_authored"] = True
    return event


def strip_engine_authored_mark(event: MutableMapping[str, Any]) -> None:
    """Remove the internal provenance mark before an event is published or stored."""
    event.pop("_engine_authored", None)


def strip_event_row_text(row: MutableMapping[str, Any]) -> int:
    """Remove the free text of one persisted event row IN PLACE; return fields changed.

    The row equivalent of
    :func:`adscan_core.workspace_secret_purge.strip_candidate_fingerprints`:
    the value goes, what was done and when stays. Applies only to a row of a
    credential-testing phase (:data:`CREDENTIAL_TEXT_PHASES`), where the purge's
    value search structurally cannot find a candidate the domain rejected.

    ``row`` is a plain mapping of the row's columns, so the caller can be the
    platform's ORM row or a test with no database. ``message`` is replaced by
    :data:`REMOVED_TEXT`; in ``details`` every string that is not a declared
    structural key (:data:`STRUCTURAL_DETAIL_KEYS`) is replaced, and every
    non-string value is kept.
    """
    if not is_credential_text_phase(row.get("phase")):
        return 0
    changed = 0
    message = row.get("message")
    if isinstance(message, str) and message and message != REMOVED_TEXT:
        row["message"] = REMOVED_TEXT
        changed += 1
    details = row.get("details")
    if isinstance(details, dict):
        stripped, detail_changes = strip_detail_text(details)
        if detail_changes:
            row["details"] = stripped
            changed += detail_changes
    return changed


def strip_detail_text(details: dict) -> tuple[dict, int]:
    """Return a copy of ``details`` with every undeclared string removed, and the count.

    Recurses into nested mappings and lists, so a prompt the operator read
    inside a structured payload is removed with the rest. Non-string values are
    kept: they carry the counts and the identifiers the history needs.
    """
    changed = 0

    def _walk(value: Any, *, key: Optional[str]) -> Any:
        nonlocal changed
        if isinstance(value, dict):
            return {name: _walk(item, key=name) for name, item in value.items()}
        if isinstance(value, list):
            return [_walk(item, key=key) for item in value]
        if isinstance(value, str):
            if key in STRUCTURAL_DETAIL_KEYS or not value:
                return value
            if value == REMOVED_TEXT:
                return value
            changed += 1
            return REMOVED_TEXT
        return value

    result = _walk(details, key=None)
    return (result if isinstance(result, dict) else details), changed
