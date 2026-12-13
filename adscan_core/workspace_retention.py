"""What a workspace accumulates ACROSS scans, decided once.

A workspace holds two kinds of things. The SNAPSHOT is what one scan produced
(the domains, the attack graph, the technical report, the inventories) and the
next scan replaces it. The HISTORY is what the engagement accumulates over all
of its scans, and no scan may remove it:

* ``engagement/``: the engagement ledger, the audit trail of every run and
  recheck (new, fixed, reopened, not re-checked, with dates and parentage).
* ``runs/``: one evidence folder per run, named by the ledger.
* ``deliverables/``: every document rendered for the client (kits, progress
  reports); the platform keeps one database row per document holding its path.
* ``console/``: the live-console transcript of each scan launched from the
  Enterprise console, one file per scan id, which a viewer replays long after
  the run ended (:mod:`adscan_core.scan_console_log`).
* ``scope.json`` and its sidecars: the client's decision about what the
  assessment may touch, the write lock, the block a platform run started from,
  and any copy set aside as unreadable.
* ``purge_record.json``: when recovered secrets were removed, by whom, and the
  counts; the proof a data-removal request was honoured.
* ``.graph_secret_fingerprint.key``: the key that makes secret fingerprints
  comparable across the runs of one engagement (a new key per scan reads every
  recovered secret as a different one).
* ``.adscan_history``: the operator's command history.
* ``branding/``: the assessed client's logo for the report cover, owned by
  this workspace alone (:mod:`adscan_internal.services.client_logo`).
* ``environment_changes.json``: the change ledger. A scan of the workspace
  starts from the changes an earlier, interrupted session left unsettled
  (the platform carries only those into the run), so its start can undo them
  (:mod:`adscan_internal.services.interrupted_change_recovery`).
* ``.environment_changes.session.lock``: held by the live session of the
  workspace for its whole process; removing it under a holder would make a
  running scan read as interrupted.
* ``credential_ledger/``: what each password was tested with, per password
  epoch (:mod:`adscan_core.credential_ledger`), so a re-scan skips what cannot
  have changed and re-tests what can.

Two writers remove a snapshot and both obey this module, so they cannot drift
again. They did on 2026-11-15 (release gate R50 and R51): the engine's clear
kept the scope record but not the ledger, promotion kept the ledger but not the
purge record, so a second scan of a workspace lost its history and the record
of a secret purge.

* The engine's workspace clear (``PentestShell.do_clear_all``), which ``ci``
  runs on every non-resume start and an operator runs as ``clear_all``.
* The platform runner's promotion of an execution workspace into the logical
  one (``appliance/runner/adscan_runner/workspace.py``). The runner imports the
  standard library only, so it keeps a mirror of these names, each with the
  rule it applies at promotion; ``tests/unit/core/test_workspace_retention.py``
  fails when the two disagree.

An entry here is never removed by a scan: deleting the workspace is then the
only way it goes, which is the end-of-engagement procedure. Stdlib only,
constants only.
"""

from __future__ import annotations

#: The engagement ledger directory (``adscan_core.engagement.store.STORE_DIRNAME``).
ENGAGEMENT_LEDGER_DIRNAME = "engagement"
#: The per-run evidence folders
#: (``adscan_internal.services.engagement.run_folder.RUNS_DIRNAME``).
RUN_FOLDERS_DIRNAME = "runs"
#: Every document rendered for the client from this workspace.
DELIVERABLES_DIRNAME = "deliverables"
#: One live-console transcript per platform scan
#: (``adscan_core.scan_console_log.CONSOLE_DIRNAME``).
SCAN_CONSOLE_DIRNAME = "console"
#: The engagement scope record and its sidecars
#: (``adscan_core.reporting.engagement_scope.SCOPE_FILENAME`` / ``SCOPE_LOCK_FILENAME``).
SCOPE_RECORD_FILENAME = "scope.json"
SCOPE_RECORD_LOCK_FILENAME = "scope.json.lock"
SCOPE_CARRIED_FILENAME = "scope.json.carried"
SCOPE_UNREADABLE_PREFIX = "scope.json.unreadable-"
#: The secret-purge record (``adscan_core.workspace_secret_purge.PURGE_RECORD_FILENAME``).
PURGE_RECORD_FILENAME = "purge_record.json"
#: The secret-fingerprint key (``adscan_core.graph_secret_refs.GRAPH_SECRET_KEY_FILENAME``).
SECRET_FINGERPRINT_KEY_FILENAME = ".graph_secret_fingerprint.key"
#: The operator's command history.
COMMAND_HISTORY_FILENAME = ".adscan_history"
#: The lock that admits one writer of the engagement history at a time
#: (``adscan_core.engagement_history_lock``). Never removed while a workspace
#: lives: removing a held lock file lets a second writer lock a new file.
ENGAGEMENT_HISTORY_LOCK_FILENAME = ".engagement_history.lock"
#: The assessed client's logo (``adscan_internal.services.client_logo.CLIENT_LOGO_DIRNAME``).
CLIENT_LOGO_DIRNAME = "branding"
#: The credential testing ledger (``adscan_core.credential_ledger.LEDGER_DIRNAME``).
CREDENTIAL_LEDGER_DIRNAME = "credential_ledger"
#: The password recovery job store (``adscan_core.password_recovery_store``):
#: metadata, and the secret-class vault beside it.
PASSWORD_RECOVERY_DIRNAME = "password_recovery"
RECOVERY_VAULT_DIRNAME = "recovery_vault"
#: The environment change ledger (``environment_change_ledger._LEDGER_FILENAME``).
ENVIRONMENT_CHANGES_FILENAME = "environment_changes.json"
#: Its live-session lock (``adscan_core.reporting.interrupted_changes.SESSION_LOCK_NAME``).
ENVIRONMENT_CHANGES_SESSION_LOCK_FILENAME = ".environment_changes.session.lock"

#: Top-level workspace entries no scan removes, with the reason each is kept.
ACCUMULATED_ACROSS_SCANS: dict[str, str] = {
    ENGAGEMENT_LEDGER_DIRNAME: "the engagement ledger: the audit trail of every run and recheck",
    RUN_FOLDERS_DIRNAME: "one evidence folder per run, named by the ledger",
    DELIVERABLES_DIRNAME: "every document handed to the client, referenced by path",
    SCAN_CONSOLE_DIRNAME: "one live-console transcript per scan, replayed by the console",
    SCOPE_RECORD_FILENAME: "the client's decision about what the assessment may touch",
    SCOPE_RECORD_LOCK_FILENAME: "the scope record's write lock",
    SCOPE_CARRIED_FILENAME: "the scope block a platform run started from",
    PURGE_RECORD_FILENAME: "when recovered secrets were removed, by whom, and the counts",
    SECRET_FINGERPRINT_KEY_FILENAME: "keeps secret fingerprints comparable across runs",
    COMMAND_HISTORY_FILENAME: "the operator's command history",
    ENGAGEMENT_HISTORY_LOCK_FILENAME: "admits one writer of the engagement history at a time",
    CLIENT_LOGO_DIRNAME: "the assessed client's logo: set once per workspace, never shared with another",
    CREDENTIAL_LEDGER_DIRNAME: "what each password was tested with, so a re-scan skips what cannot have changed",
    PASSWORD_RECOVERY_DIRNAME: (
        "the password recovery jobs: what is left to recover and how far each got, "
        "resumed by the next run"
    ),
    RECOVERY_VAULT_DIRNAME: (
        "the hashes password recovery works on and the recoveries not applied yet "
        "(secret-class, removed by Remove secrets)"
    ),
    ENVIRONMENT_CHANGES_FILENAME: (
        "the changes ADscan made in the environment: an interrupted session's unsettled "
        "ones are undone at the next start"
    ),
    ENVIRONMENT_CHANGES_SESSION_LOCK_FILENAME: (
        "held by the live session; removing it would show a running scan as interrupted"
    ),
}

#: Entries inside a top-level directory a scan otherwise replaces, kept with
#: the reason (relative paths). The runner mirrors them in its own
#: ``ACCUMULATED_NESTED`` with the promotion rule.
ACCUMULATED_NESTED: dict[str, str] = {
    "logs/scans": (
        "one engine console transcript per platform scan (logs/scans/<scan id>/), "
        "shown by the platform's console"
    ),
    "sealed/recovery_vault": (
        "the sealed copies of the password recovery vault on the appliance: the hashes "
        "of jobs not finished and recoveries not applied yet"
    ),
}

#: Name prefixes of top-level entries no scan removes, with the reason.
ACCUMULATED_PREFIXES: dict[str, str] = {
    SCOPE_UNREADABLE_PREFIX: "a scope record set aside as unreadable: evidence of the client's decision",
}


def accumulates_across_scans(name: str) -> bool:
    """Whether the top-level workspace entry ``name`` survives every scan."""
    if name in ACCUMULATED_ACROSS_SCANS:
        return True
    return any(name.startswith(prefix) for prefix in ACCUMULATED_PREFIXES)


__all__ = [
    "ACCUMULATED_ACROSS_SCANS",
    "ACCUMULATED_NESTED",
    "ACCUMULATED_PREFIXES",
    "COMMAND_HISTORY_FILENAME",
    "CLIENT_LOGO_DIRNAME",
    "CREDENTIAL_LEDGER_DIRNAME",
    "ENVIRONMENT_CHANGES_FILENAME",
    "ENVIRONMENT_CHANGES_SESSION_LOCK_FILENAME",
    "DELIVERABLES_DIRNAME",
    "ENGAGEMENT_HISTORY_LOCK_FILENAME",
    "ENGAGEMENT_LEDGER_DIRNAME",
    "PASSWORD_RECOVERY_DIRNAME",
    "PURGE_RECORD_FILENAME",
    "RECOVERY_VAULT_DIRNAME",
    "RUN_FOLDERS_DIRNAME",
    "SCAN_CONSOLE_DIRNAME",
    "SCOPE_CARRIED_FILENAME",
    "SCOPE_RECORD_FILENAME",
    "SCOPE_RECORD_LOCK_FILENAME",
    "SCOPE_UNREADABLE_PREFIX",
    "SECRET_FINGERPRINT_KEY_FILENAME",
    "accumulates_across_scans",
]
