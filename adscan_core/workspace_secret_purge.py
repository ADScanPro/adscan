"""Remove every recovered secret from one workspace and keep its history.

An assessor runs the same client again months later and compares: which
findings closed, which attack paths still exist. That comparison needs the
findings, the attack graph, the engagement ledger and the reports. It does not
need the passwords, hashes, keys, tickets and certificates the assessment
recovered, and a laptop that keeps a year of them from many organizations is a
liability. This module removes them and leaves the history in place.

What one purge does, in order:

1. **Collects the recorded secrets** before touching anything: every value in the
   credential store of every domain (passwords, NT hashes, Kerberos keys, local
   credentials), the graph's retention sidecar, and the secret-class files that
   hold recovered values (dumps, cracked lists, harvested credentials).
2. **Clears the credential store** in ``variables.json`` (and the per-domain
   snapshot beside each domain): the credential, metadata, Kerberos key, ticket,
   service-ticket, local-credential and capability-ticket stores, and the
   domain-level and top-level password fields. The password-spraying history
   loses every password it tried, failed ones included (which no store holds,
   so the value search in step 4 could never find them); the accounts, times,
   counts and modes stay. The domain context (DCs, base DN,
   compromise state, the domain list) stays. With ``keep_starting_credential``
   the scan's own starting credential is kept, and nothing else.
3. **Deletes the secret-class files** named by the egress classification
   (:mod:`adscan_core.node_link.artifact_classes`, the one list of what a secret
   file is): tickets, keys, certificates, dumps, cracking files, loot, caches,
   the graph's retention sidecar and its fingerprint key, the operator history.
   Four exceptions are rewritten instead, because the history needs their
   other content: the two ``variables.json`` files (step 2), the per-user
   password-age table, whose name matches a secret rule but whose content holds
   no secret, and the credential testing ledger
   (``credential_ledger/ledger.json``), which loses every candidate fingerprint
   and keeps what was tried and when. The ledger's key and its recovered
   plaintexts (``credential_ledger/known_passwords.json``) are deleted. The
   engine's console transcripts written with secrets as references (the
   ``adscan*.log`` files beside a ``.transcript-format`` marker, in ``logs/``
   or ``logs/scans/<scan id>/``) are KEPT and scrubbed like any other text:
   they hold no secret in clear, and removing the values is what makes their
   references unresolvable (the purge also deletes the key they are made
   with). Every other log is emptied IN PLACE, so a session that still has the
   file open keeps writing to it: older logs and ``legacy/`` (written before
   the marker, may hold secrets in clear), the dev sanitizer trace, and
   ``console/<scan id>.log``, the raw terminal capture earlier platform scans
   wrote (no longer written), and its event trace.
4. **Scrubs everything that remains.** Every other file is searched for every
   recorded value. A JSON file has the value replaced inside its strings (the
   structure the report and the console read is unchanged); the attack graph
   also has any inline note secret turned into a reference; plain text has the
   value replaced; a binary file that holds one is deleted when no rule says the
   history needs it, and is reported otherwise. A ZIP container (an office
   document) is searched inside its members, where its text is compressed. The graph store
   (``domains/<domain>/graph_store/``) is a database, not a file to search: its
   stored documents (relationship notes, collection data, the runtime overlay)
   go through the same redaction and replacement, and the store then discards
   the freed bytes (:func:`adscan_core.graph_store.interface.scrub_graph_store`).
5. **Marks what was removed.** Every graph note that records a recovered secret
   gets ``secret_removed: true``, so a report rendered later says the value was
   removed instead of "held in the credential store".
6. **Records the purge** in ``purge_record.json`` and, when the workspace has an
   engagement ledger, in its metadata: when, by whom, from which surface, and
   the counts.

What it does NOT do, stated so nobody has to infer it:

* A report ADscan rendered (the kit under ``deliverables/``, the exposure and
  single-document reports at the workspace root: the places
  :mod:`adscan_core.rendered_reports` names) is never edited. It is listed in
  the result, and deleted only when the caller asks (``delete_deliverables``).
  A report is recognised by where its writer put it, never by its extension:
  a client document the assessment copied from a host (a spreadsheet under
  ``.../loot/``) is secret-class and deleted in step 3 with the other copies.
* A secret equal to an identifier the history needs (an account whose password
  is its own name) cannot be told apart from that name; it stays wherever the
  name appears, and the result counts how many such values there were.
* A secret shorter than :data:`MIN_SUBSTRING_SECRET_LENGTH` characters is
  replaced only where it is a whole value, never inside longer text, so a short
  password cannot destroy unrelated words. The result counts these too.
* Only values the workspace RECORDED can be searched for. A secret that never
  reached the store (a candidate typed at a prompt and rejected) is found only
  if it sits in a file the purge deletes or empties anyway.
* Copies outside the workspace (a report e-mailed, a file copied elsewhere) are
  out of reach.

Refused while a scan of the workspace is running: an execution workspace
(``.run_<name>_<scanid>``) that is still being written, or a lock held by
another run. Finished execution workspaces are full copies of the engagement,
so they are purged the same way, never deleted (a failed promotion leaves the
only intact copy there).

Stdlib only: the engine and the web backend call the same function.
"""

from __future__ import annotations

import copy
import io
import json
import os
import re
import zipfile
import zlib
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Optional

from adscan_core.credential_envelope import ENVELOPE_PREFIX
from adscan_core.credential_ledger import (
    LEDGER_DIRNAME as CREDENTIAL_LEDGER_DIRNAME,
    LEDGER_FILENAME as CREDENTIAL_LEDGER_FILENAME,
    KNOWN_PASSWORDS_FILENAME,
    iter_known_passwords,
    load_known_passwords,
    strip_candidate_fingerprints,
)
from adscan_core.credential_origins import NON_COMPROMISE_ORIGINS
from adscan_core.graph_secret_refs import (
    SECRET_NOTE_KEYS,
    SECRET_RECOVERED_KEY,
    SECRET_REFS_KEY,
    SECRET_REMOVED_KEY,
    GRAPH_SECRET_SIDECAR_FILENAME,
    read_secret_sidecar,
    redact_graph_secrets,
    redact_secrets_deep,
)
from adscan_core.graph_store.interface import (
    GRAPH_STORE_DIRNAME,
    GraphStoreError,
    scrub_graph_store,
)
from adscan_core.node_link.artifact_classes import ArtifactClass, classify
from adscan_core.rendered_reports import is_rendered_report, kit_output_roots
from adscan_core.scan_console_log import is_console_transcript
from adscan_core.spray_history import (
    SPRAY_HISTORY_BLANK_KEY,
    SPRAY_HISTORY_KEY,
    SPRAY_HISTORY_MARKER_KEYS,
    SPRAY_HISTORY_REMOVED_KEY,
)
from adscan_core.spray_history import spray_history_passwords as _history_passwords

#: What replaces a removed value inside a string. No brackets: a report string
#: can reach a Rich-rendered sink, where ``[...]`` is markup.
REMOVED_MARKER = "(removed)"
PURGE_RECORD_FILENAME = "purge_record.json"
PURGE_RECORD_SCHEMA = "adscan.secret_purge/1"
ENGAGEMENT_META_KEY = "secret_purges"
#: Below this length a value is replaced only where it is a whole string.
MIN_SUBSTRING_SECRET_LENGTH = 6
#: A file larger than this is not searched; the result names it.
MAX_SCAN_BYTES = 512 * 1024 * 1024
#: Bounds on searching inside a ZIP container (office documents): members read
#: and bytes inflated per file.
MAX_CONTAINER_MEMBERS = 4096
MAX_CONTAINER_INFLATED_BYTES = 256 * 1024 * 1024
_ZIP_MAGIC = b"PK\x03\x04"

#: What the web platform stores in place of a credential's dedup hash once the
#: secret is removed. The hash was an unsalted SHA-256 of the value, which a
#: dictionary reverses for a password, so it cannot stay. A later scan that
#: sees the same account again adopts its new hash without calling it rotated.
PURGED_CREDENTIAL_HASH_PREFIX = "purged:"

SURFACE_CLI = "cli"
SURFACE_WEB = "web"

#: Why a purge ran: an operator asked for it, or the workspace's retention
#: period for recovered secrets ended (the platform's scheduled removal).
TRIGGER_OPERATOR = "operator"
TRIGGER_RETENTION = "retention"
TRIGGERS = (TRIGGER_OPERATOR, TRIGGER_RETENTION)

#: Secret-classed by name, rewritten instead of deleted (see module docstring).
_SCRUB_NOT_DELETE = (
    "variables.json",
    "domains/*/variables.json",
    "domains/*/inventory/password_compliance.json",
    # The credential testing ledger: what was tried and when is history; its
    # candidate fingerprints are not (adscan_core.credential_ledger). Its key and
    # its recovered plaintexts are deleted like any other secret file.
    f"{CREDENTIAL_LEDGER_DIRNAME}/{CREDENTIAL_LEDGER_FILENAME}",
)
_VARIABLES_FILES = ("variables.json", "domains/*/variables.json")
#: Mirrors ``credential_harvest_store.HARVEST_ARTIFACT_FILENAME`` (adscan_core
#: cannot import adscan_internal); its ``secret`` is sealed on the appliance.
_HARVEST_FILENAME = "credential_harvest.json"
_LOG_PREFIX = "logs/"
_NEVER_TOUCH = (PURGE_RECORD_FILENAME, "engagement/engagement.sqlite*")
#: Files of a domain's graph store: purged through the store, never searched,
#: rewritten or deleted as files (deleting the store would delete the history).
_GRAPH_STORE_FILES = (f"domains/*/{GRAPH_STORE_DIRNAME}/*",)

#: Per-domain stores the purge empties.
_DOMAIN_STORES = (
    "credentials",
    "credentials_meta",
    "kerberos_keys",
    "kerberos_tickets",
    "service_tickets",
    "local_credentials",
    "capability_bearing_ccache",
    "rejected_secret_candidates",
    "compromised_credentials",
    "post_ex_credentials",
)
#: Per-domain scalar fields that hold a secret (or point at a ticket file).
_DOMAIN_SECRET_FIELDS = (
    "password",
    "hash",
    "nt_hash",
    "aes_key",
    "ccache",
    "ccache_path",
    "unauth_description_creds_preview",
)
#: Every key of a ``domains_data[<domain>]`` entry that holds a secret or a
#: credential store: what the purge empties, and what the graph build context
#: never takes in (``graph_build.api.GraphBuildContext``), since the graph is a
#: finding-class file and no recovered value is an input to it.
DOMAIN_SECRET_KEYS: frozenset[str] = frozenset(_DOMAIN_STORES) | frozenset(_DOMAIN_SECRET_FIELDS)
#: Workspace-level fields that hold the active session secret.
_TOP_SECRET_FIELDS = ("password", "hash", "nt_hash", "aes_key", "ccache_path")

#: The password-spraying history in ``variables.json`` (shape and reader:
#: :mod:`adscan_core.spray_history`). Every password ever tried is a dictionary
#: key, failed ones included, and a failed candidate is in no credential store,
#: so the value search below can never find it. The purge rewrites the history
#: structurally instead. Each account's tried passwords fold into
#: :data:`SPRAY_HISTORY_REMOVED_KEY`: the account, the times, the attempt count
#: and the modes stay (the lockout guard reads the last attempt per account, the
#: context pass reads the modes); only "this exact password was already tried"
#: goes with the values.

#: Keys whose value is a secret inside a secret-class JSON file.
_HARVEST_KEYS = frozenset(SECRET_NOTE_KEYS) | {
    "hash",
    "lm_hash",
    "aes128",
    "aes256",
    "aes_key",
    "des",
    "rc4",
    "value",
    "raw_value",
    "plaintext_password",
}
_KEY_MATERIAL_FIELDS = frozenset(
    {"nt_hash", "lm_hash", "aes128", "aes256", "aes128_key", "aes256_key", "aes_key", "des", "rc4",
     "password", "secret"}
)
#: Well-known constants, not secrets: the empty LM and NT hashes.
_NOT_SECRETS = frozenset({"aad3b435b51404eeaad3b435b51404ee", "31d6cfe0d16ae931b73c59d7e0c089c0"})
_HEX_RE = re.compile(r"^[0-9a-fA-F:]+$")
_PREVIEW_RE = re.compile(r"(?:→|->)\s*(.+?)\s*(?:\([^()]*\))?\s*$")


class PurgeRefused(RuntimeError):
    """The purge did not start; ``reason`` says why (nothing was touched)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class PurgeOptions:
    """Caller choices. The defaults remove the most."""

    #: Keep the credential the scan was started with (origin ``authenticated_scan``
    #: or ``user_provided``). Everything the assessment recovered still goes.
    keep_starting_credential: bool = False
    #: Delete the rendered deliverables too (they cannot be edited, only listed).
    delete_deliverables: bool = False
    #: The caller is the session that holds this workspace's lock (the REPL).
    allow_own_lock: bool = False
    #: Execution workspaces whose scan the caller's own records show as ended
    #: (the platform's database: a terminal status, or no scan row at all).
    #: Their quiet-period check shrinks from 30 minutes to
    #: :data:`adscan_core.execution_workspace.FINISHED_RUN_QUIET_SECONDS`: the record is the authoritative
    #: liveness signal, and the short window only covers a final write from an
    #: engine that just exited. Without a record (the CLI) the long window
    #: stays, because nothing else says the run ended.
    finished_execution_workspaces: frozenset[str] = frozenset()
    #: Execution workspaces whose run the caller's scan-liveness record shows
    #: ended: a terminal scan row AND no live process lease (the platform). For
    #: these the record decides with the workspace lock, and no file time is
    #: read: a scan steps the machine's clock to a domain controller and leaves
    #: files dated in the future, which kept the purge refused for an hour after
    #: every scan had ended (gate T4).
    ended_execution_workspaces: frozenset[str] = frozenset()
    #: What a caller's own pass could not remove (the platform's database
    #: rows), merged into :attr:`PurgeResult.remaining` and the record so a
    #: purge never reports nothing left while something is.
    external_remaining: tuple[dict[str, str], ...] = ()
    #: Why the purge ran (:data:`TRIGGERS`), written into the record so the
    #: workspace's history tells an automatic removal from a requested one.
    trigger: str = TRIGGER_OPERATOR
    #: For a retention removal, the period that ended (days).
    retention_days: Optional[int] = None


@dataclass
class RecordedSecrets:
    """The values the workspace recorded, and the ones the purge must keep."""

    values: set[str] = field(default_factory=set)
    kept: set[str] = field(default_factory=set)
    identifiers: set[str] = field(default_factory=set)


@dataclass
class PurgeResult:
    """What one purge did. Every path is workspace-relative."""

    workspace: str = ""
    files_deleted: list[str] = field(default_factory=list)
    files_rewritten: list[str] = field(default_factory=list)
    logs_cleared: list[str] = field(default_factory=list)
    store_entries_removed: int = 0
    kept_starting_credentials: int = 0
    secrets_removed: int = 0
    secrets_not_substituted: dict[str, int] = field(default_factory=dict)
    remaining: list[dict[str, str]] = field(default_factory=list)
    deliverables: list[str] = field(default_factory=list)
    deliverables_deleted: list[str] = field(default_factory=list)
    execution_workspaces_purged: list[str] = field(default_factory=list)
    #: ``{domain: [principal, ...]}`` whose stored credential was removed.
    removed_principals: dict[str, list[str]] = field(default_factory=dict)
    record: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ── matching ────────────────────────────────────────────────────────────────
#: A sealed credential (``adscan_core.credential_envelope``): prefix, hex key or
#: vault id, base64url body.
_ENVELOPE_RE = re.compile(re.escape(ENVELOPE_PREFIX) + r"[0-9a-f]{8,64}:[A-Za-z0-9_-]+")


@dataclass
class SecretMatcher:
    """Finds recorded secret values in text, longest value first."""

    long_pattern: Optional[re.Pattern[str]]
    short_values: frozenset[str]
    short_hex_values: frozenset[str]
    count: int
    skipped: dict[str, int]
    #: Remove every encrypted envelope as well. Off only for the credential
    #: store files, whose secret fields the store clearing already decides
    #: (and where a kept starting credential may itself be an envelope).
    envelopes: bool = True

    @classmethod
    def build(cls, values: Iterable[str], *, identifiers: Iterable[str]) -> "SecretMatcher":
        """Compile the matcher, leaving out values that would destroy history."""
        idents = {str(i).strip().casefold() for i in identifiers if str(i).strip()}
        skipped: dict[str, int] = {}
        long_values: list[str] = []
        short: set[str] = set()
        short_hex: set[str] = set()
        for raw in sorted({str(v) for v in values if v}):
            value = raw.strip()
            if not value or value.lower() in _NOT_SECRETS:
                continue
            if value.casefold() in idents:
                skipped["equals_an_identifier"] = skipped.get("equals_an_identifier", 0) + 1
                continue
            if len(value) >= MIN_SUBSTRING_SECRET_LENGTH:
                long_values.append(value)
            elif _HEX_RE.match(value):
                short_hex.add(value.lower())
            else:
                short.add(value)
        if short or short_hex:
            skipped["shorter_than_minimum_replaced_whole_only"] = len(short) + len(short_hex)
        pattern = None
        if long_values:
            parts = []
            for value in sorted(long_values, key=len, reverse=True):
                escaped = re.escape(value)
                parts.append(f"(?i:{escaped})" if _HEX_RE.match(value) else escaped)
            pattern = re.compile("|".join(parts))
        return cls(
            long_pattern=pattern,
            short_values=frozenset(short),
            short_hex_values=frozenset(short_hex),
            count=len(long_values) + len(short) + len(short_hex),
            skipped=skipped,
        )

    def sub(self, text: str) -> tuple[str, int]:
        """Return ``text`` with every recorded value replaced, and the count.

        An encrypted credential envelope (``enc:v1:...``) is replaced wherever it
        appears, recorded or not: by construction it is a stored secret, and the
        purge removes encrypted copies exactly as it removes clear ones.
        """
        envelope_hits = 0
        if self.envelopes:
            text, envelope_hits = _ENVELOPE_RE.subn(REMOVED_MARKER, text)
        stripped = text.strip()
        if stripped and (stripped in self.short_values or stripped.lower() in self.short_hex_values):
            return REMOVED_MARKER, 1 + envelope_hits
        if self.long_pattern is None:
            return text, envelope_hits
        new, hits = self.long_pattern.subn(REMOVED_MARKER, text)
        return new, hits + envelope_hits

    def search_bytes(self, data: bytes) -> bool:
        """Whether ``data`` holds a long recorded value or an envelope (UTF-8 or UTF-16LE).

        A ZIP container (an office document, an archive) is searched inside its
        members too: a spreadsheet keeps its cells compressed, so the value
        never appears in the file's own bytes.
        """
        if self._search_plain(data):
            return True
        return any(self._search_plain(member) for member in iter_container_members(data))

    def _search_plain(self, data: bytes) -> bool:
        text = data.decode("utf-8", errors="ignore")
        if self.envelopes and _ENVELOPE_RE.search(text):
            return True
        if self.long_pattern is None:
            return False
        if self.long_pattern.search(text):
            return True
        if b"\x00" in data:
            return bool(self.long_pattern.search(data.decode("utf-16-le", errors="ignore")))
        return False


def iter_container_members(data: bytes) -> Iterator[bytes]:
    """The members of ``data`` when it is a ZIP container, bounded; nothing otherwise.

    One level deep, at most :data:`MAX_CONTAINER_MEMBERS` members and
    :data:`MAX_CONTAINER_INFLATED_BYTES` inflated in total, so a crafted archive
    copied from a client host cannot exhaust memory. An encrypted, corrupt or
    unsupported member is skipped. Shared with the release-gate verifier
    (``scripts/secret_purge_check.py``), so both search the same bytes.
    """
    if not data.startswith(_ZIP_MAGIC):
        return
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError, EOFError):
        return
    budget = MAX_CONTAINER_INFLATED_BYTES
    with archive:
        for index, info in enumerate(archive.infolist()):
            if index >= MAX_CONTAINER_MEMBERS or budget <= 0:
                return
            if info.is_dir() or info.flag_bits & 0x1:
                continue
            try:
                with archive.open(info) as member:
                    chunk = member.read(budget)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, ValueError, OSError, EOFError, zlib.error):
                continue
            budget -= len(chunk)
            if chunk:
                yield chunk


def scrub_document(obj: Any, matcher: SecretMatcher) -> tuple[Any, int]:
    """Return ``obj`` with every recorded value removed from its strings and keys."""
    if isinstance(obj, str):
        return matcher.sub(obj)
    if isinstance(obj, Mapping):
        out: dict[Any, Any] = {}
        hits = 0
        for key, value in obj.items():
            new_key, key_hits = matcher.sub(key) if isinstance(key, str) else (key, 0)
            new_value, value_hits = scrub_document(value, matcher)
            out[new_key] = new_value
            hits += key_hits + value_hits
        return out, hits
    if isinstance(obj, list):
        items = [scrub_document(item, matcher) for item in obj]
        return [item for item, _ in items], sum(h for _, h in items)
    return obj, 0


def mark_removed_deep(obj: Any) -> int:
    """Set ``secret_removed`` on every mapping that records a recovered secret."""
    count = 0
    if isinstance(obj, dict):
        if SECRET_REFS_KEY in obj or obj.get(SECRET_RECOVERED_KEY) is True:
            if obj.get(SECRET_REMOVED_KEY) is not True:
                obj[SECRET_REMOVED_KEY] = True
                count += 1
        for value in obj.values():
            count += mark_removed_deep(value)
    elif isinstance(obj, list):
        for item in obj:
            count += mark_removed_deep(item)
    return count


# ── collection ──────────────────────────────────────────────────────────────
def _read_json(path: Path) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def _open_store_document(doc: Any) -> Any:
    """A workspace document with its sealed values opened (Enterprise appliance).

    The purge searches every other file for the values the store recorded, so it
    needs them in clear; a sealed value this process cannot open raises
    :class:`~adscan_core.workspace_sealing.WorkspaceSealedError`, which the purge
    turns into a refusal before anything is touched.
    """
    from adscan_core.workspace_sealing_document import is_sealed_document, open_variables

    return open_variables(doc) if is_sealed_document(doc) else doc


def _matches(relpath: str, patterns: Iterable[str]) -> bool:
    segments = relpath.split("/")
    for pattern in patterns:
        parts = pattern.split("/")
        if len(parts) == len(segments) and all(fnmatchcase(s, p) for s, p in zip(segments, parts)):
            return True
    return False


def _open_value(value: Any, context: str) -> Any:
    from adscan_core.workspace_sealing import open_value

    return open_value(value, context) if isinstance(value, str) else value


def _add(values: set[str], value: Any) -> None:
    if isinstance(value, str):
        text = value.strip()
        if text and not text.lower().endswith((".ccache", ".kirbi")):
            values.add(text)


def _harvest_leaves(obj: Any, values: set[str]) -> None:
    if isinstance(obj, Mapping):
        for value in obj.values():
            _harvest_leaves(value, values)
    elif isinstance(obj, list):
        for item in obj:
            _harvest_leaves(item, values)
    else:
        _add(values, obj)


def _harvest_keyed(obj: Any, values: set[str], keys: frozenset[str]) -> None:
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            if str(key).lower() in keys and isinstance(value, (str, int)) and not isinstance(value, bool):
                _add(values, str(value))
            elif str(key).lower() == "kerberos_keys" and isinstance(value, list):
                for pair in value:
                    if isinstance(pair, (list, tuple)) and len(pair) == 2:
                        _add(values, pair[1])
            else:
                _harvest_keyed(value, values, keys)
    elif isinstance(obj, list):
        for item in obj:
            _harvest_keyed(item, values, keys)


def _domain_entries(variables: Mapping[str, Any]) -> list[dict[str, Any]]:
    data = variables.get("domains_data")
    if not isinstance(data, Mapping):
        return []
    return [entry for entry in data.values() if isinstance(entry, dict)]


def _starting_users(entry: Mapping[str, Any]) -> set[str]:
    meta = entry.get("credentials_meta")
    if not isinstance(meta, Mapping):
        return set()
    return {
        str(user)
        for user, record in meta.items()
        if isinstance(record, Mapping)
        and str(record.get("credential_origin") or "").strip().lower() in NON_COMPROMISE_ORIGINS
    }


def _store_values(variables: Mapping[str, Any]) -> tuple[set[str], set[str]]:
    """Return ``(all secret values, the starting credentials' values)``."""
    values: set[str] = set()
    starting: set[str] = set()
    for key in _TOP_SECRET_FIELDS:
        _add(values, variables.get(key))
    for entry in _domain_entries(variables):
        starters = {u.casefold() for u in _starting_users(entry)}
        creds = entry.get("credentials")
        if isinstance(creds, Mapping):
            for user, secret in creds.items():
                _add(values, secret)
                if str(user).casefold() in starters:
                    _add(starting, secret)
        meta = entry.get("credentials_meta")
        if isinstance(meta, Mapping):
            for user, record in meta.items():
                bucket: set[str] = set()
                _harvest_keyed(record, bucket, _KEY_MATERIAL_FIELDS | {"aes128_key", "aes256_key"})
                values |= bucket
                if str(user).casefold() in starters:
                    starting |= bucket
        keys = entry.get("kerberos_keys")
        if isinstance(keys, Mapping):
            for user, record in keys.items():
                bucket = set()
                _harvest_keyed(record, bucket, _KEY_MATERIAL_FIELDS)
                values |= bucket
                if str(user).casefold() in starters:
                    starting |= bucket
        for store in ("local_credentials", "rejected_secret_candidates", "compromised_credentials",
                      "post_ex_credentials"):
            _harvest_leaves(entry.get(store), values)
        for key in ("password", "hash", "nt_hash", "aes_key"):
            _add(values, entry.get(key))
        if str(entry.get("username") or "").casefold() in starters:
            for key in ("password", "hash", "nt_hash", "aes_key"):
                _add(starting, entry.get(key))
        preview = entry.get("unauth_description_creds_preview")
        if isinstance(preview, str):
            for line in preview.splitlines():
                match = _PREVIEW_RE.search(line)
                if match:
                    _add(values, match.group(1))
    if isinstance(variables.get("username"), str):
        for entry in _domain_entries(variables):
            if variables["username"].casefold() in {u.casefold() for u in _starting_users(entry)}:
                for key in _TOP_SECRET_FIELDS:
                    _add(starting, variables.get(key))
    return values, starting


def _identifiers(root: Path, variables: Mapping[str, Any]) -> set[str]:
    idents: set[str] = set()
    for name in variables.get("domains") or []:
        _add(idents, name)
    for domain, entry in (variables.get("domains_data") or {}).items():
        _add(idents, domain)
        if not isinstance(entry, Mapping):
            continue
        for key in ("username", "netbios", "pdc_hostname", "dc_fqdn", "pdc_fqdn"):
            _add(idents, entry.get(key))
        for store in ("credentials", "credentials_meta", "kerberos_keys", "kerberos_tickets"):
            bucket = entry.get(store)
            if isinstance(bucket, Mapping):
                for user in bucket:
                    _add(idents, str(user))
                    _add(idents, str(user).rstrip("$"))
    _add(idents, variables.get("username"))
    for listing in ("enabled_users.txt", "users.txt", "enabled_computers.txt"):
        for path in [root / listing, *root.glob(f"domains/*/{listing}")]:
            try:
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()[:200000]:
                    _add(idents, line)
                    _add(idents, line.split(".", 1)[0])
            except OSError:
                continue
    return idents


def _secret_file_values(root: Path) -> set[str]:
    values: set[str] = set()
    for path in _walk(root):
        relpath = path.relative_to(root).as_posix()
        if classify(relpath) is not ArtifactClass.SECRET or _matches(relpath, _VARIABLES_FILES):
            continue
        if relpath.startswith(_LOG_PREFIX) or relpath.startswith("sealed/"):
            continue  # sealed copies are read opened, by _sealed_file_values
        name = path.name.lower()
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > 64 * 1024 * 1024:
            continue
        if relpath == f"{CREDENTIAL_LEDGER_DIRNAME}/{KNOWN_PASSWORDS_FILENAME}":
            values.update(iter_known_passwords(load_known_passwords(root)))
            continue
        if name == GRAPH_SECRET_SIDECAR_FILENAME:
            # Opened when sealed (adscan_core.workspace_sealing).
            for record in read_secret_sidecar(path).values():
                if isinstance(record, Mapping):
                    _add(values, record.get("value"))
        elif name == _HARVEST_FILENAME:
            payload = _read_json(path)
            for entry in (payload or {}).get("principals", []) if isinstance(payload, dict) else []:
                if isinstance(entry, Mapping):
                    _add(values, _open_value(entry.get("secret"), "ws-harvest"))
                    _harvest_keyed(entry, values, _HARVEST_KEYS - {"secret"})
        elif name.endswith(".json"):
            _harvest_keyed(_read_json(path), values, _HARVEST_KEYS)
        else:
            if not _is_recovery_text_name(name):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            _recovery_text_values(name, text, values)
    _sealed_file_values(root, values)
    return values


def _is_recovery_text_name(name: str) -> bool:
    return name.startswith(("hashes.", "cracked_", "nt_hashes_")) or name.endswith((".pot", ".potfile"))


def _recovery_text_values(name: str, text: str, values: set[str]) -> None:
    """Values a password-recovery working file holds, by its (lower-case) name."""
    if name.startswith("hashes."):
        # One captured hash (roasted ticket, AS-REP, NetNTLM) per line.
        for line in text.splitlines():
            _add(values, line)
    elif name.startswith(("cracked_", "nt_hashes_")) or name.endswith((".pot", ".potfile")):
        for line in text.splitlines():
            if ":" in line:
                _add(values, line.rsplit(":", 1)[1])


def _sealed_file_values(root: Path, values: set[str]) -> None:
    """The same values from the sealed copies (Enterprise workspace sealing, phase 2).

    On the appliance the recovery tools' working files exist on disk only as
    sealed copies; a purge that read the ciphertext would miss every password
    only the result cache holds. Raises ``WorkspaceSealedError`` (the purge
    then refuses) when a copy cannot be opened.
    """
    from adscan_core import workspace_sealed_files as sealed_files  # noqa: PLC0415

    for relative in sealed_files.iter_sealed_files(root):
        name = relative.rsplit("/", 1)[-1].lower()
        is_json = name.endswith(".json")
        if not is_json and not _is_recovery_text_name(name):
            # Still authenticated: a purge never proceeds past a copy it cannot open.
            sealed_files.verify_sealed_file(sealed_files.sealed_copy_path(root, relative), relative)
            continue
        data = sealed_files.read_sealed_file(root, relative, max_bytes=64 * 1024 * 1024)
        if data is None:
            continue
        text = data.decode("utf-8", errors="ignore")
        if is_json:
            try:
                _harvest_keyed(json.loads(text), values, _HARVEST_KEYS)
            except ValueError:
                continue
        else:
            _recovery_text_values(name, text, values)


def collect_recorded_secrets(
    workspace_dir: str | os.PathLike[str], *, keep_starting_credential: bool = False
) -> RecordedSecrets:
    """Every secret value one workspace recorded, read before anything changes."""
    root = Path(workspace_dir)
    recorded = RecordedSecrets()
    for relpath in ("variables.json", *[p.relative_to(root).as_posix() for p in root.glob("domains/*/variables.json")]):
        variables = _open_store_document(_read_json(root / relpath))
        if not isinstance(variables, dict):
            continue
        values, starting = _store_values(variables)
        recorded.values |= values
        if keep_starting_credential:
            recorded.kept |= starting
        if relpath == "variables.json":
            recorded.identifiers |= _identifiers(root, variables)
    recorded.values |= _secret_file_values(root)
    return recorded


# ── the spray history ──────────────────────────────────────────────────────
def spray_history_passwords(variables: Mapping[str, Any]) -> set[str]:
    """Every password a document's spray history still records (none after a purge)."""
    return _history_passwords(variables.get(SPRAY_HISTORY_KEY))


def strip_spray_history_passwords(variables: dict[str, Any]) -> int:
    """Remove every tried password from a document's spray history IN PLACE.

    Each account's per-password entries fold into one entry under
    :data:`SPRAY_HISTORY_REMOVED_KEY` that keeps the earliest and latest
    attempt, the attempt count, the modes and how many passwords were removed.
    A second purge folds into the same entry. Returns how many password entries
    were removed.
    """
    history = variables.get(SPRAY_HISTORY_KEY)
    if not isinstance(history, dict):
        return 0
    removed = 0
    for domain, accounts in list(history.items()):
        if not isinstance(accounts, dict):
            continue
        legacy = accounts.get("password")
        if isinstance(legacy, dict) and isinstance(legacy.get("passwords"), dict):
            # The older per-domain list: nothing per account to keep.
            removed += len(legacy["passwords"])
            history[domain] = {}
            continue
        for account, entries in list(accounts.items()):
            if not isinstance(entries, dict):
                accounts.pop(account, None)
                removed += 1
                continue
            secret_keys = [k for k in entries if k not in SPRAY_HISTORY_MARKER_KEYS]
            if not secret_keys:
                continue
            previous = entries.get(SPRAY_HISTORY_REMOVED_KEY)
            folded = [previous] if isinstance(previous, dict) else []
            folded += [entries.pop(k) for k in secret_keys]
            records = [r for r in folded if isinstance(r, dict)]
            firsts = [str(r["first_run"]) for r in records if r.get("first_run")]
            lasts = [str(r["last_run"]) for r in records if r.get("last_run")]
            modes: list[str] = []
            for record in records:
                for mode in record.get("modes") or []:
                    if isinstance(mode, str) and mode not in modes:
                        modes.append(mode)
            count = 0
            for record in records:
                try:
                    count += int(record.get("count") or 0)
                except (TypeError, ValueError):
                    continue
            prior_removed = 0
            if isinstance(previous, dict):
                try:
                    prior_removed = int(previous.get("passwords_removed") or 0)
                except (TypeError, ValueError):
                    prior_removed = 0
            entries[SPRAY_HISTORY_REMOVED_KEY] = {
                "first_run": min(firsts) if firsts else None,
                "last_run": max(lasts) if lasts else None,
                "count": count,
                "modes": modes,
                "passwords_removed": prior_removed + len(secret_keys),
            }
            removed += len(secret_keys)
    return removed


# ── the credential store ────────────────────────────────────────────────────
@dataclass
class StoreClearing:
    """What :func:`clear_credential_store` removed from one document."""

    entries_removed: int = 0
    starting_kept: int = 0
    #: ``{domain: [principal, ...]}`` whose credential (or key, ticket) was
    #: removed. Names only: a later re-test says a route it could not walk
    #: started from one of these.
    principals: dict[str, list[str]] = field(default_factory=dict)


def clear_credential_store(variables: dict[str, Any], *, keep_starting_credential: bool = False) -> StoreClearing:
    """Empty the credential stores of a ``variables.json`` document IN PLACE.

    The spray history loses every password it recorded
    (:func:`strip_spray_history_passwords`). The domain context (controllers,
    base DN, compromise state, the domain list) is left alone.
    """
    removed = 0
    kept = 0
    principals: dict[str, list[str]] = {}
    top_user = str(variables.get("username") or "")
    keep_top = False
    data = variables.get("domains_data")
    domain_items = [(str(d), e) for d, e in data.items() if isinstance(e, dict)] if isinstance(data, Mapping) else []
    for domain, entry in domain_items:
        names: set[str] = set()
        for store in ("credentials", "credentials_meta", "kerberos_keys", "kerberos_tickets",
                      "capability_bearing_ccache"):
            bucket = entry.get(store)
            if isinstance(bucket, Mapping):
                names.update(str(k) for k in bucket)
        starters = _starting_users(entry) if keep_starting_credential else set()
        folded = {u.casefold() for u in starters}
        if top_user and top_user.casefold() in folded:
            keep_top = True
        for store in _DOMAIN_STORES:
            bucket = entry.get(store)
            if isinstance(bucket, dict):
                keep = {k: v for k, v in bucket.items() if str(k).casefold() in folded
                        and store in ("credentials", "credentials_meta")}
                removed += len(bucket) - len(keep)
                kept += len(keep) if store == "credentials" else 0
                if keep:
                    entry[store] = keep
                else:
                    entry.pop(store, None)
            elif isinstance(bucket, list):
                removed += len(bucket)
                entry.pop(store, None)
            elif store in entry:
                entry.pop(store, None)
        keep_domain_login = str(entry.get("username") or "").casefold() in folded
        for key in _DOMAIN_SECRET_FIELDS:
            if key in entry and not (keep_domain_login and key in ("password", "hash", "nt_hash", "aes_key")):
                entry.pop(key, None)
                removed += 1
        removed_names = sorted(n for n in names if n.casefold() not in folded)
        if removed_names:
            principals[domain] = removed_names
    if not keep_top:
        for key in _TOP_SECRET_FIELDS:
            if variables.pop(key, None) is not None:
                removed += 1
    # Every password the spraying tried, failed ones included: none of them is
    # in a store above, so the value search could never find them.
    removed += strip_spray_history_passwords(variables)
    return StoreClearing(entries_removed=removed, starting_kept=kept, principals=principals)


# ── files ───────────────────────────────────────────────────────────────────
def _walk(root: Path) -> list[Path]:
    found: list[Path] = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        base = Path(current)
        for name in sorted(filenames):
            path = base / name
            if not path.is_symlink() and path.is_file():
                found.append(path)
    return found


def find_rendered_deliverables(workspace_dir: str | os.PathLike[str]) -> list[str]:
    """Reports ADscan rendered in a workspace (they cannot be edited, only removed).

    Decided by where their writers put them (:mod:`adscan_core.rendered_reports`),
    never by extension: a client document the assessment copied is not one.
    """
    root = Path(workspace_dir)
    kit_roots = kit_output_roots(root)
    return [
        relpath
        for relpath in (p.relative_to(root).as_posix() for p in _walk(root))
        if is_rendered_report(relpath, kit_roots=kit_roots)
    ]


def _json_indent(text: str) -> Optional[int]:
    lines = text.split("\n", 2)
    if len(lines) < 2:
        return None
    second = lines[1]
    return (len(second) - len(second.lstrip(" "))) or None


def _atomic_write(path: Path, text: str) -> None:
    mode = None
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        pass
    tmp = path.with_name(f".{path.name}.purge.{os.getpid()}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode or 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(tmp, path)


def _dump(obj: Any, original: str) -> str:
    return json.dumps(obj, indent=_json_indent(original), ensure_ascii=False)


def _is_graph_export(name: str) -> bool:
    """``attack_graph.json`` and the previous export a stopped build moved aside.

    A build stopped at the memory ceiling marks the export not current or moves
    it to ``attack_graph.previous.json`` (``graph_build.export.mark_export_incomplete``);
    that copy carries the same edge notes, so it gets the same graph redaction.
    """
    return name.startswith("attack_graph.json") or name.startswith("attack_graph.previous.json")


def _rewrite_json(
    path: Path, relpath: str, matcher: SecretMatcher, *, keep_starting: bool
) -> tuple[bool, StoreClearing]:
    """Returns ``(changed, what the store clearing removed)``; raises ValueError."""
    original = path.read_text(encoding="utf-8")
    doc = json.loads(original)
    sealed = _matches(relpath, _VARIABLES_FILES) and _is_sealed(doc)
    if sealed:
        doc = _open_store_document(doc)
    before = copy.deepcopy(doc)
    clearing = StoreClearing()
    if _matches(relpath, _VARIABLES_FILES) and isinstance(doc, dict):
        clearing = clear_credential_store(doc, keep_starting_credential=keep_starting)
        if relpath != "variables.json":
            for key in ("password", "hash", "nt_hash", "aes_key"):
                doc.pop(key, None)
    if relpath == f"{CREDENTIAL_LEDGER_DIRNAME}/{CREDENTIAL_LEDGER_FILENAME}":
        strip_candidate_fingerprints(doc)
    if _is_graph_export(path.name) and isinstance(doc, dict):
        redact_graph_secrets(doc)
    elif path.name.startswith("attack_paths_snapshot"):
        doc = redact_secrets_deep(doc)
    mark_removed_deep(doc)
    if _matches(relpath, _VARIABLES_FILES):
        # The store clearing above decided this file's secret fields.
        matcher = replace(matcher, envelopes=False)
    doc, _hits = scrub_document(doc, matcher)
    if doc == before:
        return False, clearing
    if sealed:
        # What the purge kept (the starting credential) stays sealed.
        from adscan_core.workspace_sealing import require_keyring
        from adscan_core.workspace_sealing_document import seal_variables

        doc = seal_variables(doc, require_keyring())
    _atomic_write(path, _dump(doc, original))
    return True, clearing


def _is_sealed(doc: Any) -> bool:
    from adscan_core.workspace_sealing_document import is_sealed_document

    return is_sealed_document(doc)


def _rewrite_text(path: Path, matcher: SecretMatcher) -> bool:
    original = path.read_text(encoding="utf-8")
    if path.suffix == ".jsonl":
        lines = []
        for line in original.splitlines(keepends=True):
            body = line.rstrip("\n")
            try:
                obj = json.loads(body)
            except ValueError:
                new, _ = matcher.sub(body)
            else:
                mark_removed_deep(obj)
                scrubbed, _ = scrub_document(obj, matcher)
                new = json.dumps(scrubbed, ensure_ascii=False)
            lines.append(new + ("\n" if line.endswith("\n") else ""))
        text = "".join(lines)
    else:
        text, _ = matcher.sub(original)
    if text == original:
        return False
    _atomic_write(path, text)
    return True


def _is_referenced_transcript(path: Path) -> bool:
    """A transcript file (or the format marker) of a referenced-format log directory.

    Detected, never guessed: the engine writes the marker into a directory
    before its first referenced write and moves older transcript files out to
    ``legacy/``, so every transcript-named file beside the marker was written
    with references. Everything else under ``logs/`` (``legacy/``, the
    sanitizer trace, logs of an engine older than the marker) may hold secrets
    in clear and is still emptied.
    """
    from adscan_core.scan_console_log import (  # noqa: PLC0415
        TRANSCRIPT_FORMAT_MARKER_FILENAME,
        holds_referenced_transcripts,
        is_transcript_file_name,
    )

    if path.name == TRANSCRIPT_FORMAT_MARKER_FILENAME:
        return True
    return is_transcript_file_name(path.name) and holds_referenced_transcripts(path.parent)


def _purge_tree(
    root: Path,
    matcher: SecretMatcher,
    options: PurgeOptions,
    result: PurgeResult,
    *,
    prefix: str = "",
) -> None:
    kit_roots = kit_output_roots(root)
    for path in _walk(root):
        relpath = path.relative_to(root).as_posix()
        shown = f"{prefix}{relpath}"
        if _matches(relpath, _NEVER_TOUCH) or relpath.startswith("engagement/engagement.sqlite"):
            continue
        if _matches(relpath, _GRAPH_STORE_FILES):
            continue  # purged through the store by _purge_graph_stores
        artifact_class = classify(relpath)
        try:
            if is_rendered_report(relpath, kit_roots=kit_roots):
                result.deliverables.append(shown)
                if options.delete_deliverables:
                    path.unlink()
                    result.deliverables_deleted.append(shown)
                continue
            referenced_transcript = relpath.startswith(_LOG_PREFIX) and _is_referenced_transcript(path)
            if referenced_transcript:
                # Written with secrets as references (adscan_core.secret_references):
                # no secret in clear, so it stays readable for the life of the
                # workspace. Removing the values below is what makes its
                # references unresolvable. It still goes through the scrub, in
                # case a value reached it unmarked.
                pass
            elif relpath.startswith(_LOG_PREFIX) or is_console_transcript(relpath):
                if path.stat().st_size:
                    os.truncate(path, 0)
                    result.logs_cleared.append(shown)
                continue
            if (
                artifact_class is ArtifactClass.SECRET
                and not referenced_transcript
                and not _matches(relpath, _SCRUB_NOT_DELETE)
            ):
                path.unlink()
                result.files_deleted.append(shown)
                continue
            size = path.stat().st_size
            if size > MAX_SCAN_BYTES:
                result.remaining.append({"path": shown, "reason": "too_large_to_search"})
                continue
            if path.suffix == ".json" or _is_graph_export(path.name):
                try:
                    changed, clearing = _rewrite_json(
                        path, relpath, matcher, keep_starting=options.keep_starting_credential
                    )
                except (ValueError, UnicodeDecodeError):
                    changed, clearing = None, StoreClearing()
                if changed is not None:
                    result.store_entries_removed += clearing.entries_removed
                    if relpath == "variables.json":
                        result.kept_starting_credentials += clearing.starting_kept
                        for domain, names in clearing.principals.items():
                            merged = set(result.removed_principals.get(domain, [])) | set(names)
                            result.removed_principals[domain] = sorted(merged)
                    if changed:
                        result.files_rewritten.append(shown)
                    continue
            data = path.read_bytes()
            if not matcher.search_bytes(data):
                continue
            try:
                data.decode("utf-8")
                is_text = b"\x00" not in data
            except UnicodeDecodeError:
                is_text = False
            if is_text:
                if _rewrite_text(path, matcher):
                    result.files_rewritten.append(shown)
                continue
            if artifact_class in (ArtifactClass.FINDING, ArtifactClass.EVIDENCE, ArtifactClass.SUMMARY):
                result.remaining.append({"path": shown, "reason": "binary_file_kept_for_history"})
            else:
                path.unlink()
                result.files_deleted.append(shown)
        except OSError as exc:
            result.remaining.append({"path": shown, "reason": f"unreadable: {exc.__class__.__name__}"})
    _prune_emptied_kerberos_dirs(root)
    _remove_sealed_file_leftovers(root)


def _remove_sealed_file_leftovers(root: Path) -> None:
    """Remove what sealing phase 2 leaves once its copies are deleted.

    The emptied ``sealed/`` directories, and the secret-directory links of an
    engine that died (they point into a memory directory that is gone; a live
    engine's link is left alone).
    """
    from adscan_core import workspace_sealed_files as sealed_files  # noqa: PLC0415

    for current, _dirnames, _filenames in os.walk(root / sealed_files.SEALED_DIRNAME, topdown=False):
        try:
            os.rmdir(current)
        except OSError:
            continue
    for relative in sealed_files.secret_dirs(root):
        link = root / relative
        if link.is_symlink() and not link.exists():
            try:
                link.unlink()
            except OSError:
                continue


def _prune_emptied_kerberos_dirs(root: Path) -> None:
    """Remove the directories under ``domains/*/kerberos/`` the purge left empty.

    ``tickets/``, ``key_list/`` and ``rodc_golden_tickets/`` hold only secret
    files; once those are deleted the directory names nothing but the fact that
    tickets were minted. Every writer recreates its directory on demand.
    """
    for kerberos in sorted(root.glob("domains/*/kerberos")):
        if not kerberos.is_dir():
            continue
        subdirs = sorted((p for p in kerberos.rglob("*") if p.is_dir()), key=lambda p: len(p.parts), reverse=True)
        for directory in subdirs:
            try:
                directory.rmdir()  # only succeeds when empty
            except OSError:
                continue


def _graph_store_transform(matcher: SecretMatcher):
    """What the purge does to one document stored in a graph store."""

    def transform(doc: Any) -> Any:
        if isinstance(doc, (dict, list)):
            doc = redact_secrets_deep(doc)
            mark_removed_deep(doc)
        scrubbed, _hits = scrub_document(doc, matcher)
        return scrubbed

    return transform


def _purge_graph_stores(root: Path, matcher: SecretMatcher, result: PurgeResult, *, prefix: str = "") -> None:
    """Purge every domain's graph store under ``root`` through the store itself."""
    domains = root / "domains"
    if not domains.is_dir():
        return
    transform = _graph_store_transform(matcher)
    for domain_dir in sorted(p for p in domains.iterdir() if p.is_dir()):
        shown = f"{prefix}domains/{domain_dir.name}/{GRAPH_STORE_DIRNAME}"
        try:
            if scrub_graph_store(domain_dir, transform):
                result.files_rewritten.append(shown)
        except GraphStoreError as exc:
            result.remaining.append({"path": shown, "reason": f"graph_store_unavailable: {exc.__class__.__name__}"})
        except OSError as exc:
            result.remaining.append({"path": shown, "reason": f"unreadable: {exc.__class__.__name__}"})


# ── refusal ─────────────────────────────────────────────────────────────────
def _running_scan_reason(
    workspace_name: str,
    workspaces_dir: Optional[Path],
    *,
    allow_own_lock: bool,
    finished: frozenset[str] = frozenset(),
    ended: frozenset[str] = frozenset(),
) -> tuple[Optional[str], list[Any]]:
    from adscan_core.execution_workspace import (  # noqa: PLC0415
        FINISHED_RUN_QUIET_SECONDS,
        execution_workspace_is_quiescent,
        execution_workspaces_for,
    )
    from adscan_core.workspace_locks import workspace_lock_is_held  # noqa: PLC0415

    if not allow_own_lock:
        try:
            if workspace_lock_is_held(workspace_name):
                return "a scan or session is using this workspace", []
        except Exception:  # noqa: BLE001 - an unreadable lock is not a licence to proceed
            return "the workspace lock could not be read", []
    if workspaces_dir:
        from adscan_core.engagement_history_lock import (  # noqa: PLC0415
            engagement_history_holder,
        )

        # A scan or re-check writing the history (a platform scan holds it from
        # the copy of the ledger to the promotion, whose snapshot would put the
        # secrets back).
        if engagement_history_holder(workspaces_dir / workspace_name) is not None:
            return "a scan or re-check of this workspace is running", []
    entries = execution_workspaces_for(workspaces_dir, workspace_name) if workspaces_dir else []
    for entry in entries:
        if entry.name in ended:
            quiescent = execution_workspace_is_quiescent(entry, run_ended=True)
        elif entry.name in finished:
            quiescent = execution_workspace_is_quiescent(
                entry, quiet_seconds=FINISHED_RUN_QUIET_SECONDS
            )
        else:
            quiescent = execution_workspace_is_quiescent(entry)
        if not quiescent:
            return "a scan of this workspace is still running", []
    return None, entries


# ── record ──────────────────────────────────────────────────────────────────
def read_purge_records(workspace_dir: str | os.PathLike[str]) -> list[dict[str, Any]]:
    """The purges recorded for a workspace, oldest first (empty when none)."""
    payload = _read_json(Path(workspace_dir) / PURGE_RECORD_FILENAME)
    if isinstance(payload, dict) and isinstance(payload.get("purges"), list):
        return [p for p in payload["purges"] if isinstance(p, dict)]
    return []


def _write_record(root: Path, record: dict[str, Any]) -> None:
    records = read_purge_records(root) + [record]
    _atomic_write(
        root / PURGE_RECORD_FILENAME,
        json.dumps({"schema": PURGE_RECORD_SCHEMA, "purges": records}, indent=2, ensure_ascii=False),
    )


def _write_engagement_meta(root: Path, record: dict[str, Any]) -> bool:
    from adscan_core.engagement.store import open_store, store_path  # noqa: PLC0415

    path = store_path(root)
    if not Path(path).exists():
        return False
    store = open_store(path)
    try:
        current = store.get_meta(ENGAGEMENT_META_KEY)
        try:
            history = json.loads(current) if current else []
        except ValueError:
            history = []
        if not isinstance(history, list):
            history = []
        history.append(record)
        store.set_meta(ENGAGEMENT_META_KEY, json.dumps(history, sort_keys=True))
    finally:
        store.close()
    return True


def removed_credential_principals(workspace_dir: str | os.PathLike[str]) -> dict[str, set[str]]:
    """``{domain (lower-case): {principal (case-folded), ...}}`` every purge removed.

    A re-test reads this to say why it could not walk a route: the credential
    the route started from was removed on purpose, not refused by the client.
    """
    out: dict[str, set[str]] = {}
    for record in read_purge_records(workspace_dir):
        principals = record.get("removed_principals")
        if not isinstance(principals, Mapping):
            continue
        for domain, names in principals.items():
            if isinstance(names, list):
                out.setdefault(str(domain).lower(), set()).update(str(n).casefold() for n in names)
    return out


# ── entry point ─────────────────────────────────────────────────────────────
def _stop_password_recovery(*roots: Path) -> None:
    """End the open password-recovery jobs whose hash lists the purge removed.

    The vault (``recovery_vault/``) is secret-class and deleted above; a job
    left open would be picked up with nothing to crack. It ends ``stopped``
    with the reason ``secrets_removed``, never ``exhausted``.
    """
    from adscan_core.password_recovery_store import RecoveryStore  # noqa: PLC0415

    for root in roots:
        try:
            RecoveryStore(root).stop_open_jobs("secrets_removed")
        except OSError:
            continue


def purge_workspace_secrets(
    workspace_dir: str | os.PathLike[str],
    *,
    operator: str,
    surface: str,
    options: Optional[PurgeOptions] = None,
    workspaces_dir: Optional[str | os.PathLike[str]] = None,
    extra_secrets: Iterable[str] = (),
) -> PurgeResult:
    """Remove every recorded secret from one workspace; see the module docstring.

    Args:
        workspace_dir: The logical workspace directory.
        operator: Who asked, as it will be recorded (never empty).
        surface: :data:`SURFACE_CLI` or :data:`SURFACE_WEB`.
        options: What to keep and what else to remove.
        workspaces_dir: Where the workspace's execution workspaces live
            (defaults to the workspace's parent directory).
        extra_secrets: Values the caller holds that the workspace may not
            (the web passes none today; kept for a caller that does).

    Raises:
        PurgeRefused: a scan is running, or no operator was given.
    """
    options = options or PurgeOptions()
    root = Path(workspace_dir)
    if not str(operator or "").strip():
        raise PurgeRefused("no operator name was given")
    if not root.is_dir():
        raise PurgeRefused("the workspace does not exist")
    parent = Path(workspaces_dir) if workspaces_dir else root.parent
    reason, executions = _running_scan_reason(
        root.name,
        parent,
        allow_own_lock=options.allow_own_lock,
        finished=frozenset(options.finished_execution_workspaces),
        ended=frozenset(options.ended_execution_workspaces),
    )
    if reason:
        raise PurgeRefused(reason)

    from adscan_core.workspace_sealing import WorkspaceSealedError

    try:
        recorded = collect_recorded_secrets(root, keep_starting_credential=options.keep_starting_credential)
        for entry in executions:
            extra = collect_recorded_secrets(entry.path, keep_starting_credential=options.keep_starting_credential)
            recorded.values |= extra.values
            recorded.kept |= extra.kept
    except WorkspaceSealedError as exc:
        # Nothing touched yet: a purge that cannot read the sealed values would
        # leave clear copies of them elsewhere while reporting success.
        raise PurgeRefused(
            "the workspace's recovered credentials are encrypted and this process "
            f"holds no key to read them ({exc.reason})"
        ) from exc
    recorded.values |= {str(v) for v in extra_secrets if v}
    matcher = SecretMatcher.build(recorded.values - recorded.kept, identifiers=recorded.identifiers)

    result = PurgeResult(workspace=root.name)
    result.secrets_removed = matcher.count
    result.secrets_not_substituted = dict(matcher.skipped)
    _purge_graph_stores(root, matcher, result)
    _purge_tree(root, matcher, options, result)
    for entry in executions:
        _purge_graph_stores(entry.path, matcher, result, prefix=f"{entry.name}/")
        _purge_tree(entry.path, matcher, options, result, prefix=f"{entry.name}/")
        result.execution_workspaces_purged.append(entry.name)
    _stop_password_recovery(root, *(entry.path for entry in executions))

    result.remaining.extend(dict(item) for item in options.external_remaining)
    record = {
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        # The host's wall clock; ADscan may have stepped it to a DC during an
        # earlier scan, so it is not claimed to be any verified frame.
        "at_frame": "unverified",
        "by": str(operator).strip(),
        "surface": surface,
        "trigger": options.trigger if options.trigger in TRIGGERS else TRIGGER_OPERATOR,
        "kept_starting_credential": bool(options.keep_starting_credential),
        "files_deleted": len(result.files_deleted),
        "files_rewritten": len(result.files_rewritten),
        "logs_cleared": len(result.logs_cleared),
        "store_entries_removed": result.store_entries_removed,
        "secrets_removed": result.secrets_removed,
        "secrets_not_substituted": dict(result.secrets_not_substituted),
        "deliverables_listed": len(result.deliverables),
        "deliverables_deleted": len(result.deliverables_deleted),
        "execution_workspaces_purged": len(result.execution_workspaces_purged),
        "remaining": len(result.remaining),
        "removed_principals": {d: list(n) for d, n in result.removed_principals.items()},
    }
    if options.trigger == TRIGGER_RETENTION and options.retention_days:
        record["retention_days"] = int(options.retention_days)
    _write_record(root, record)
    try:
        record["engagement_ledger"] = _write_engagement_meta(root, record)
    except Exception:  # noqa: BLE001 - the workspace record above is the primary one
        record["engagement_ledger"] = False
    result.record = record
    return result


__all__ = [
    "DOMAIN_SECRET_KEYS",
    "ENGAGEMENT_META_KEY",
    "MIN_SUBSTRING_SECRET_LENGTH",
    "PURGED_CREDENTIAL_HASH_PREFIX",
    "PURGE_RECORD_FILENAME",
    "REMOVED_MARKER",
    "SPRAY_HISTORY_BLANK_KEY",
    "SPRAY_HISTORY_KEY",
    "SPRAY_HISTORY_REMOVED_KEY",
    "SURFACE_CLI",
    "SURFACE_WEB",
    "TRIGGERS",
    "TRIGGER_OPERATOR",
    "TRIGGER_RETENTION",
    "PurgeOptions",
    "PurgeRefused",
    "PurgeResult",
    "RecordedSecrets",
    "SecretMatcher",
    "StoreClearing",
    "clear_credential_store",
    "mark_removed_deep",
    "removed_credential_principals",
    "collect_recorded_secrets",
    "find_rendered_deliverables",
    "iter_container_members",
    "purge_workspace_secrets",
    "read_purge_records",
    "scrub_document",
    "spray_history_passwords",
    "strip_spray_history_passwords",
]
