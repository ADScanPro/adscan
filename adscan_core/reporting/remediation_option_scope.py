"""Remediation options that apply only to one kind of controlled object.

A grouped finding (``excessive_cross_tier_rights``) collects control rights over
users, groups, computers and Group Policy objects alike. Most of its runbook is
object-agnostic (read the ACL, remove the ACE), but a Group Policy object has
its own native tooling and its own fallback (unlink it, or security-filter it
away from domain controllers), which is noise on a finding that names no GPO.

A ``remediation_options`` entry declares the object kind it applies to with
:data:`TARGET_KIND_KEY`. :func:`filter_target_kind_scoped_options` keeps it only
when the finding (or the step) actually controls an object of that kind, and
strips the marker either way, so no renderer ever sees authoring metadata. An
unknown set of kinds drops every scoped option: a seam that cannot say what the
finding controls shows the object-agnostic runbook, never a GPO procedure on a
finding about a user.

Two markers go the other way, for content written for the common case that is
wrong on some kinds of object. They drop an entry only when the kinds are KNOWN
and every one of them rules it out, so a seam that cannot say what the finding
controls keeps it, as before:

* :data:`NOT_FOR_TARGET_KINDS_KEY` (an option or a command): a list of kinds
  that have their own procedure. The account-agnostic ACE removal is replaced
  by the Group Policy procedure when every controlled object is a GPO.
* :data:`ACCOUNT_TARGETS_KEY` (an option or a command): content that reads an
  attribute only an account carries (``adminCount``, a ``sAMAccountName``). It
  is dropped when no controlled object is a user, group or computer: a Group
  Policy object, an OU, a container, a template or the domain object has
  neither, and a command filtering on one fails when pasted.

Import-light (stdlib, plus the adscan_core role SSOT imported lazily), so the
LITE runtime and the web backend share it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: The key a ``remediation_options`` entry carries to name the target kind it
#: applies to (the graph node ``kind``, compared case-insensitively).
TARGET_KIND_KEY = "applies_to_target_kind"
#: The graph node kind of a Group Policy object.
TARGET_KIND_GPO = "gpo"
#: The key an option or a command carries to name the kinds it does NOT apply
#: to (a list, compared case-insensitively).
NOT_FOR_TARGET_KINDS_KEY = "not_for_target_kinds"
#: The key an option or a command carries when it only makes sense on an
#: account (it reads ``adminCount``, filters on ``sAMAccountName``).
ACCOUNT_TARGETS_KEY = "applies_to_account_targets"
#: The kinds that are accounts: they carry a ``sAMAccountName`` and an
#: ``adminCount``. Lower-cased graph node kinds and affected-asset types agree
#: on these three.
ACCOUNT_TARGET_KINDS: frozenset[str] = frozenset({"user", "group", "computer"})
#: The command lists inside an option a command-level marker is read from.
_COMMAND_FIELDS: tuple[str, ...] = ("commands", "validation_commands")
#: Every authoring marker this module resolves and strips.
_MARKERS: tuple[str, ...] = (TARGET_KIND_KEY, NOT_FOR_TARGET_KINDS_KEY, ACCOUNT_TARGETS_KEY)

__all__ = (
    "ACCOUNT_TARGETS_KEY",
    "ACCOUNT_TARGET_KINDS",
    "NOT_FOR_TARGET_KINDS_KEY",
    "TARGET_KIND_GPO",
    "TARGET_KIND_KEY",
    "filter_target_kind_scoped_options",
    "finding_target_kinds",
    "step_target_kinds",
)


def _norm(kind: Any) -> str:
    return str(kind or "").strip().lower()


def finding_target_kinds(details: Any) -> frozenset[str]:
    """The kinds of the objects a finding controls.

    Read from the ``target_kind`` the finding sync stamps on an edge entry (a
    Group Policy object), and from the type of every object the affected-asset
    role SSOT (:mod:`adscan_core.reporting.affected_asset_roles`) puts on the
    exposed side (``user``, ``group``, ``computer``, ``gpo``, ``domain`` ...),
    so the answer is the graph's, never a guess from a label.
    """
    if not isinstance(details, Mapping):
        return frozenset()
    kinds: set[str] = set()
    scopes = [details]
    inner = details.get("details")
    if isinstance(inner, Mapping):
        scopes.append(inner)
    for scope in scopes:
        edges = scope.get("attack_graph_edges")
        if isinstance(edges, list):
            for edge in edges:
                if isinstance(edge, Mapping):
                    kind = _norm(edge.get("target_kind"))
                    if kind:
                        kinds.add(kind)
    from adscan_core.reporting.affected_asset_roles import (  # noqa: PLC0415
        ROLE_TARGET,
        entity_role,
        stamped_entities,
    )

    for entity in stamped_entities(details):
        if entity_role(entity) != ROLE_TARGET:
            continue
        kind = _norm(entity.get("type"))
        if kind:
            kinds.add(kind)
    return frozenset(kinds)


def step_target_kinds(details: Any) -> frozenset[str]:
    """The kind of ONE step's target (``target_kind`` stamped from the graph node)."""
    if not isinstance(details, Mapping):
        return frozenset()
    kind = _norm(details.get("target_kind"))
    return frozenset({kind}) if kind else frozenset()


def _excluded_by_kinds(entry: Mapping[str, Any], known: frozenset[str]) -> bool:
    """Whether a ``not_for`` / account-only marker rules ``entry`` out.

    Only a KNOWN set of kinds can rule an entry out: when nothing says what the
    finding controls, the entry stays, as it always did.
    """
    if not known:
        return False
    excluded = entry.get(NOT_FOR_TARGET_KINDS_KEY)
    if isinstance(excluded, str):
        excluded = (excluded,)
    if isinstance(excluded, (list, tuple, set, frozenset)):
        excluded_kinds = frozenset(_norm(k) for k in excluded if _norm(k))
        if excluded_kinds and known <= excluded_kinds:
            return True
    if entry.get(ACCOUNT_TARGETS_KEY) and not (known & ACCOUNT_TARGET_KINDS):
        return True
    return False


def _strip_markers(entry: Mapping[str, Any]) -> dict[str, Any]:
    stripped = dict(entry)
    for marker in _MARKERS:
        stripped.pop(marker, None)
    return stripped


def _filter_commands(option: dict[str, Any], known: frozenset[str]) -> dict[str, Any]:
    """``option`` with the commands its markers rule out removed, markers stripped."""
    for field_name in _COMMAND_FIELDS:
        items = option.get(field_name)
        if not isinstance(items, (list, tuple)):
            continue
        kept = [
            _strip_markers(item) if isinstance(item, Mapping) else item
            for item in items
            if not (isinstance(item, Mapping) and _excluded_by_kinds(item, known))
        ]
        option[field_name] = tuple(kept) if isinstance(items, tuple) else kept
    return option


def filter_target_kind_scoped_options(
    options: Any, target_kinds: Iterable[str] | None
) -> Any:
    """``options`` without the entries scoped away from what the finding controls.

    An option scoped to a kind (:data:`TARGET_KIND_KEY`) is kept only when the
    finding controls an object of that kind; ``target_kinds=None`` (the seam
    does not know) drops it. An option or a command marked
    :data:`NOT_FOR_TARGET_KINDS_KEY` or :data:`ACCOUNT_TARGETS_KEY` is dropped
    only when the kinds are known and every one rules it out. Every marker is
    stripped from what is kept. Returns the value unchanged when it is not a
    list of options.
    """
    if not isinstance(options, (list, tuple)):
        return options
    known = frozenset(_norm(k) for k in (target_kinds or ()) if _norm(k))
    kept: list[Any] = []
    for option in options:
        if not isinstance(option, Mapping):
            kept.append(option)
            continue
        if TARGET_KIND_KEY in option and _norm(option.get(TARGET_KIND_KEY)) not in known:
            continue
        if _excluded_by_kinds(option, known):
            continue
        kept.append(_filter_commands(_strip_markers(option), known))
    return tuple(kept) if isinstance(options, tuple) else kept
