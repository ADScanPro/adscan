"""What a PowerShell cmdlet name looks like, decided once.

Two consumers need the answer and used to guess it differently:

* the i18n guard (``adscan_core.reporting.i18n.extract``) copies every cmdlet a
  sentence names into its translation verbatim, and anchored on the approved
  verbs, but read "Read-Only" as a cmdlet, so a Spanish report had to keep
  "Read-Only Domain Controller" in English;
* the cleanup runbook splitter (``adscan_core.reporting.cleanup_remediation``)
  treated any ``Word-Word`` at the start of a line as a command, so the sentence
  "Resource-based constrained delegation was configured on HOST..." rendered
  inside a terminal block.

A cmdlet is ``<Verb>-<Noun>``: an approved verb (``Get-Verb``) or one of the
handful of core cmdlets whose verb predates the list (``Where-Object``,
``ForEach-Object``, ``Sort-Object``, ``Tee-Object``), then a noun that starts
with a capital. English compounds whose second half is an adjective a verb can
precede ("Read-Only", "Write-Once") are words, not cmdlets.
"""

from __future__ import annotations

__all__ = ["CMDLET_PATTERN", "POWERSHELL_VERBS"]

#: PowerShell's approved verbs (``Get-Verb``) plus the core cmdlets' verbs that
#: predate the list. Order is irrelevant; the pattern below alternates them.
POWERSHELL_VERBS: tuple[str, ...] = (
    "Add", "Approve", "Assert", "Backup", "Block", "Build", "Checkpoint", "Clear", "Close", "Compare",
    "Complete", "Compress", "Confirm", "Connect", "Convert", "ConvertFrom", "ConvertTo", "Copy", "Debug",
    "Deny", "Deploy", "Disable", "Disconnect", "Dismount", "Edit", "Enable", "Enter", "Exit", "Expand",
    "Export", "Find", "ForEach", "Format", "Get", "Grant", "Group", "Hide", "Import", "Initialize",
    "Install", "Invoke", "Join", "Limit", "Lock", "Measure", "Merge", "Mount", "Move", "New", "Open",
    "Optimize", "Out", "Ping", "Pop", "Protect", "Publish", "Push", "Read", "Receive", "Redo", "Register",
    "Remove", "Rename", "Repair", "Request", "Reset", "Resize", "Resolve", "Restart", "Restore", "Resume",
    "Revoke", "Save", "Search", "Select", "Send", "Set", "Show", "Skip", "Sort", "Split", "Start", "Step",
    "Stop", "Submit", "Suspend", "Switch", "Sync", "Tee", "Test", "Trace", "Unblock", "Undo", "Uninstall",
    "Unlock", "Unprotect", "Unpublish", "Unregister", "Update", "Use", "Wait", "Watch", "Where", "Write",
)

#: Second halves that turn a verb into an ordinary English compound.
_COMPOUND_NOUNS: tuple[str, ...] = ("Only", "Once", "Write")

#: A cmdlet name, case-sensitive, as a regex fragment (no anchors, no groups
#: that capture). Wrap it in ``\b`` where a word boundary is wanted.
CMDLET_PATTERN: str = (
    "(?:" + "|".join(sorted(POWERSHELL_VERBS, key=len, reverse=True)) + ")"
    "-(?!(?:" + "|".join(_COMPOUND_NOUNS) + r")\b)[A-Z][A-Za-z]+"
)
