"""The object rows of the remediation configure screen, folded from its instances.

Design: ``docs/superpowers/specs/2026-11-30-remediation-configure-screen-design.md``
(§ 2 "Grouping by family", § 3.2, § 3.3, § 5). The engine stamps the configure
view per INSTANCE (one step of the listing: who holds what over what). The client
decides per OBJECT: the object the chosen method acts on, with the principals
whose grant goes nested beneath it. This module is the ONE fold from instances to
object rows, and the one mapping from the client's choices to a plan request:

* the engine calls :func:`fold_finding_rows` when it stamps the view
  (``adscan_internal.pro.services.remediation_configure``);
* the web backend calls :func:`with_object_rows` when it serves a view stamped
  before the rows existed, so an older scan opens on the same screen;
* :func:`constraints_for_choices` is the reference of the screen's own mapping
  (``adscan_web/frontend/lib/remediation-configure.ts``, ``buildPlanRequest``).

It holds no planner logic and derives no figure: no simulation, no route count,
no lever catalog. Everything it reads was stamped by the engine. Stdlib only, so
the web backend (which never imports the engine) can use it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

#: The choice that keeps an object as accepted risk (the screen's own token).
ACCEPT_RISK = "accept_risk"

#: How a domain-wide change relates to one object row (§ 3.3).
COVERAGE_REMOVED = "removed"
COVERAGE_PARTIAL = "partial"

#: What a method does to the step (the lever's strength, as stamped).
STRENGTH_REMOVES = "removes"
STRENGTH_RAISES_BAR = "raises_bar"

_EFFORT_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2, "very_high": 3}

#: The noun a finding's rows are counted in, by the type of the row's object.
_NOUN_BY_TYPE: dict[str, tuple[str, str]] = {
    "user": ("account", "accounts"),
    "computer": ("host", "hosts"),
    "group": ("group", "groups"),
    "template": ("template", "templates"),
    "ca": ("certification authority", "certification authorities"),
    "gpo": ("Group Policy object", "Group Policy objects"),
    "ou": ("organizational unit", "organizational units"),
    "container": ("container", "containers"),
    "domain": ("domain", "domains"),
    "share": ("share", "shares"),
    "artifact": ("file", "files"),
}
_NOUN_DEFAULT: tuple[str, str] = ("object", "objects")


def joined(labels: Iterable[str]) -> str:
    """A short list of object names for one line ("A, B and 3 more")."""
    names = [str(n) for n in labels if n]
    if len(names) <= 3:
        return ", ".join(names)
    return f"{', '.join(names[:3])} and {len(names) - 3} more"


def change_sentence(title: str, where: str = "", source: str = "") -> str:
    """One line naming a change and where it is made.

    The one composition every surface uses to name a change with its objects
    (the plan's list of alternatives, the method titles of the configure screen):
    the method's sentence, then whose grant goes and the object it is made on.
    """
    title = str(title or "").rstrip(".")
    where = str(where or "")
    source = str(source or "")
    if title and where and source:
        return f"{title} ({source}, on {where})"
    if title and (where or source):
        return f"{title} ({where or source})"
    return title or where


def _entity_key(entity: Mapping[str, Any]) -> str:
    return (
        str(entity.get("object_id") or "")
        or f"{entity.get('type') or ''}:{entity.get('label') or ''}"
    )


def _add_entities(
    bucket: list[dict[str, Any]], entities: Iterable[Mapping[str, Any]]
) -> None:
    seen = {_entity_key(e) for e in bucket}
    for entity in entities:
        if not isinstance(entity, Mapping):
            continue
        key = _entity_key(entity)
        if key not in seen:
            seen.add(key)
            bucket.append(dict(entity))


def _instance_key(instance: Mapping[str, Any]) -> str:
    return str(instance.get("instance_key") or instance.get("node_id") or "")



def _instance_methods(instance: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The closing methods of an instance; from its action map on a view without them."""
    methods = [m for m in (instance.get("methods") or ()) if isinstance(m, Mapping)]
    if methods:
        return methods
    actions = (
        instance.get("actions") if isinstance(instance.get("actions"), Mapping) else {}
    )
    return [
        {"lever_id": str(lid), "action_id": str(aid), "objects": [], "trustees": []}
        for lid, aid in actions.items()
    ]


def _options(finding: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    method = finding.get("method") if isinstance(finding.get("method"), Mapping) else {}
    return {
        str(o.get("lever_id")): o
        for o in (method.get("options") or ())
        if isinstance(o, Mapping) and o.get("lever_id")
    }


def fold_finding_rows(
    finding: Mapping[str, Any], *, domain: str = ""
) -> list[dict[str, Any]]:
    """The object rows of one finding: one row per object the method acts on.

    The row anchor is the object the finding's leading method acts on for each
    instance (``methods[].objects``, the lever's declared ``acts_on_role``); two
    instances on the same anchor are ONE row, and the principals whose grant goes
    (``methods[].trustees``) are nested beneath it. A row carries the closing
    methods the client picks ONE of (``closes``), the mitigations that stack
    (``mitigations``, never a choice of the select) and the method it opens on
    (``recommended_lever_id``, among ``closes`` only).
    """
    options = _options(finding)
    order = list(options)
    method_block = (
        finding.get("method") if isinstance(finding.get("method"), Mapping) else {}
    )
    finding_default = str(method_block.get("default_lever_id") or "")
    instances = [i for i in (finding.get("instances") or ()) if isinstance(i, Mapping)]

    # Finding-wide facts of each closing lever: how many instances offer it, and
    # whether it is the remediation the finding's report leads with.
    coverage: dict[str, int] = {}
    primary: dict[str, bool] = {}
    effort: dict[str, int] = {}
    titles: dict[str, str] = {
        lid: str(o.get("title") or "") for lid, o in options.items()
    }
    for instance in instances:
        for method in _instance_methods(instance):
            lid = str(method.get("lever_id") or "")
            if not lid:
                continue
            if lid not in order:
                order.append(lid)
            coverage[lid] = coverage.get(lid, 0) + 1
            if "primary" in method:
                primary[lid] = primary.get(lid, False) or bool(method.get("primary"))
            effort[lid] = _EFFORT_RANK.get(
                str(method.get("effort") or "").strip().lower(), 1
            )
            if method.get("title"):
                titles[lid] = str(method["title"])
    if not primary and finding_default:
        # A view stamped before the per-method flag: the finding's own default.
        primary[finding_default] = True

    def _rank(
        lever_ids: Iterable[str], offered_by_all: Mapping[str, bool] | None = None
    ) -> list[str]:
        return sorted(
            lever_ids,
            key=lambda lid: (
                0 if (offered_by_all or {}).get(lid, True) else 1,
                -coverage.get(lid, 0) if offered_by_all is None else 0,
                0 if primary.get(lid) else 1,
                effort.get(lid, 1),
                order.index(lid) if lid in order else len(order),
            ),
        )

    finding_rank = _rank(coverage)

    rows: dict[str, dict[str, Any]] = {}
    row_instances: dict[str, list[Mapping[str, Any]]] = {}
    for instance in instances:
        methods = {str(m.get("lever_id")): m for m in _instance_methods(instance)}
        mitigations = [
            m for m in (instance.get("mitigations") or ()) if isinstance(m, Mapping)
        ]
        # Every object the leading method acts on is a row: one step can rest on
        # several objects (two certificate templates that give the same
        # enrollment step), and a fix made on only the first leaves the step
        # open through the others. The same action then sits under each row, and
        # ``link_shared_changes`` says choosing it on one makes it on the others.
        anchors: list[Mapping[str, Any]] = []
        for lid in finding_rank:
            objects = (methods.get(lid) or {}).get("objects") or ()
            if objects:
                anchors = [o for o in objects if isinstance(o, Mapping)]
                break
        if not anchors:
            for mitigation in mitigations:
                if mitigation.get("objects"):
                    anchors = [o for o in mitigation["objects"] if isinstance(o, Mapping)]
                    break
        if not anchors:
            # No object named (a view stamped before methods carried them).
            # The object a method changes comes ONLY from the finding's role
            # derivation; an endpoint of the step's edge is not it (the target
            # of an enrollment step is the group the certificate impersonates,
            # the object to change is the template or the authority). No row.
            continue
        placed: set[str] = set()
        for anchor in anchors:
            key = _entity_key(anchor)
            if key in placed:
                continue
            placed.add(key)
            row = rows.get(key)
            if row is None:
                row = {
                    "row_key": key,
                    "object_id": str(anchor.get("object_id") or ""),
                    "entity": dict(anchor),
                }
                rows[key] = row
                row_instances[key] = []
            row_instances[key].append(instance)

    finding_key = str(finding.get("finding_key") or "")
    out: list[dict[str, Any]] = []
    for key, row in rows.items():
        members = row_instances[key]
        anchor_key = _entity_key(row["entity"])
        closing_ids: list[str] = []
        for instance in members:
            for method in _instance_methods(instance):
                lid = str(method.get("lever_id") or "")
                if lid and lid not in closing_ids:
                    closing_ids.append(lid)
        offered_by_all = {
            lid: all(
                lid in {str(m.get("lever_id")) for m in _instance_methods(i)}
                for i in members
            )
            for lid in closing_ids
        }
        ranked = _rank(closing_ids, offered_by_all)

        def _best_alternative(instance: Mapping[str, Any]) -> str:
            mine = {
                str(m.get("lever_id")): str(m.get("action_id") or "")
                for m in _instance_methods(instance)
            }
            for lid in ranked:
                if mine.get(lid):
                    return mine[lid]
            return ""

        closes: list[dict[str, Any]] = []
        trustees_all: list[dict[str, Any]] = []
        for lid in ranked:
            action_ids: list[str] = []
            fallback: list[str] = []
            objects: list[dict[str, Any]] = []
            trustees: list[dict[str, Any]] = []
            side_effect = ""
            acts_on = ""
            #: Which instance each action of this method removes (the "keep some"
            #: mapping: an instance the client keeps blocks its own action).
            instance_actions: dict[str, str] = {}
            for instance in members:
                entry = next(
                    (
                        m
                        for m in _instance_methods(instance)
                        if str(m.get("lever_id")) == lid
                    ),
                    None,
                )
                if entry is None:
                    # This instance does not offer the method: it keeps its own
                    # best one, so choosing the method never leaves it unplanned.
                    alternative = _best_alternative(instance)
                    if alternative and alternative not in fallback:
                        fallback.append(alternative)
                    continue
                action_id = str(entry.get("action_id") or "")
                if action_id and action_id not in action_ids:
                    action_ids.append(action_id)
                if action_id and _instance_key(instance):
                    instance_actions[_instance_key(instance)] = action_id
                acts_on = acts_on or str(entry.get("acts_on") or "")
                _add_entities(objects, entry.get("objects") or ())
                _add_entities(trustees, entry.get("trustees") or ())
                side_effect = side_effect or str(entry.get("side_effect") or "")
            _add_entities(trustees_all, trustees)
            option = options.get(lid) or {}
            on_anchor = (
                any(_entity_key(o) == anchor_key for o in objects) or not objects
            )
            where = (
                str(row["entity"].get("label") or "")
                if on_anchor
                else joined(o.get("label") for o in objects)
            )
            closes.append(
                {
                    "lever_id": lid,
                    "title": titles.get(lid, ""),
                    "object_title": change_sentence(
                        titles.get(lid, ""),
                        where,
                        joined(t.get("label") for t in trustees),
                    ),
                    "action_ids": action_ids,
                    "fallback_action_ids": [a for a in fallback if a not in action_ids],
                    "affects_objects": int(option.get("affects_objects") or 0),
                    "side_effect": side_effect,
                    "primary": bool(primary.get(lid)),
                    "covers": [],
                    "acts_on": acts_on,
                    # The instances this method removes, the edits it takes (one
                    # per action), and which action removes each instance.
                    "removes_instance_keys": list(instance_actions),
                    "edit_count": len(action_ids),
                    "instance_action_ids": instance_actions,
                }
            )

        mitigation_rows: dict[str, dict[str, Any]] = {}
        for instance in members:
            for entry in instance.get("mitigations") or ():
                if not isinstance(entry, Mapping):
                    continue
                lid = str(entry.get("lever_id") or "")
                if not lid:
                    continue
                item = mitigation_rows.get(lid)
                if item is None:
                    item = {
                        "lever_id": lid,
                        "title": str(entry.get("title") or titles.get(lid, "")),
                        "action_ids": [],
                        "methods_cut": str(entry.get("methods_cut") or ""),
                        "limitation": str(entry.get("limitation") or ""),
                        "already_in_effect": True,
                        "already_in_effect_note": str(
                            entry.get("already_in_effect_note") or ""
                        ),
                        "mooted_by_close": bool(closes),
                        "hardens_instance_keys": [],
                        "_objects": [],
                    }
                    mitigation_rows[lid] = item
                action_id = str(entry.get("action_id") or "")
                if action_id and action_id not in item["action_ids"]:
                    item["action_ids"].append(action_id)
                key_ = _instance_key(instance)
                if key_ and key_ not in item["hardens_instance_keys"]:
                    item["hardens_instance_keys"].append(key_)
                # In place only when it is on every step the row folds.
                item["already_in_effect"] = item["already_in_effect"] and bool(
                    entry.get("already_in_effect")
                )
                _add_entities(item["_objects"], entry.get("objects") or ())
        mitigations: list[dict[str, Any]] = []
        for item in mitigation_rows.values():
            objects = item.pop("_objects")
            on_anchor = (
                any(_entity_key(o) == anchor_key for o in objects) or not objects
            )
            where = (
                str(row["entity"].get("label") or "")
                if on_anchor
                else joined(o.get("label") for o in objects)
            )
            item["object_title"] = change_sentence(item["title"], where)
            # With no change that closes the step, hardening is what the row
            # opens on; beside a closing method it is the client's own addition.
            item["default_ticked"] = not closes and not item["already_in_effect"]
            mitigations.append(item)

        # Who can exploit it: the principals whose grant a method removes, else
        # the sources of the steps the row folds (never the row's own object).
        nested = list(trustees_all)
        if not nested:
            _add_entities(
                nested,
                (
                    i.get("source")
                    for i in members
                    if isinstance(i.get("source"), Mapping)
                    and _entity_key(i["source"]) != anchor_key
                ),
            )
        # The objects the steps the row folds reach, other than its own.
        targets: list[dict[str, Any]] = []
        _add_entities(
            targets,
            (
                i.get("target")
                for i in members
                if isinstance(i.get("target"), Mapping) and _entity_key(i["target"]) != anchor_key
            ),
        )
        gaps: list[dict[str, Any]] = []
        for instance in members:
            for gap in instance.get("gaps") or ():
                if isinstance(gap, Mapping) and dict(gap) not in gaps:
                    gaps.append(dict(gap))
        row.update(
            {
                "row_id": f"{finding_key}|{key}",
                "nested": nested,
                "targets": targets,
                "instance_keys": [_instance_key(i) for i in members],
                # True when a step this object is decided on enters Tier 0; None
                # on a view stamped before the engine said.
                "tier0_entry": (
                    any(bool(i.get("tier0_entry")) for i in members)
                    if any("tier0_entry" in i for i in members)
                    else None
                ),
                "closes": closes,
                "mitigations": mitigations,
                "recommended_lever_id": closes[0]["lever_id"] if closes else "",
                **_change_and_variants(row["entity"], closes, members),
                "covered_by": [],
                "gaps": gaps,
            }
        )
        out.append(row)
    out.sort(key=lambda r: (str(r["entity"].get("label") or "").lower(), r["row_key"]))
    return out


def _per_instance(method: Mapping[str, Any]) -> bool:
    """Whether a method makes one edit per instance (so an instance can be kept)."""
    mapping = method.get("instance_action_ids") or {}
    actions = list(mapping.values())
    return len(actions) >= 2 and len(set(actions)) == len(actions)


def _change_and_variants(
    entity: Mapping[str, Any],
    closes: Sequence[Mapping[str, Any]],
    members: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """The row's change (its recommended method on its object) and the "keep some" data.

    ``change`` is the object the recommended method touches, the role it plays in
    the finding (``acts_on``, from the lever's declaration), its edits and the
    instances it removes; ``None`` when no method closes the row. A method that
    makes one edit per instance lets the client keep some instances: those are
    ``keepable_instances``, and the other such methods are ``variants``.
    """
    if not closes:
        return {"change": None, "keepable_instances": [], "variants": []}
    recommended = closes[0]
    change = {
        "object": dict(entity),
        "acts_on": str(recommended.get("acts_on") or ""),
        "edit_count": int(recommended.get("edit_count") or 0),
        "covers_instance_keys": list(recommended.get("removes_instance_keys") or ()),
    }
    per_instance = [m for m in closes if _per_instance(m)]
    keepable: list[dict[str, str]] = []
    if per_instance:
        for instance in members:
            key = _instance_key(instance)
            if key and all(key != k["instance_key"] for k in keepable):
                keepable.append({"instance_key": key, "label": str(instance.get("label") or "")})
    variants = [
        {
            "lever_id": str(m.get("lever_id") or ""),
            "title": str(m.get("title") or ""),
            "edit_count": int(m.get("edit_count") or 0),
            "covers_instance_keys": list(m.get("removes_instance_keys") or ()),
            "when": "keep_some",
        }
        for m in per_instance
        if m is not recommended
    ]
    return {"change": change, "keepable_instances": keepable, "variants": variants}


def link_primary_locations(findings: Sequence[Mapping[str, Any]]) -> None:
    """Mark the rows that repeat an object another finding already configures.

    One object can be a row of several findings (an account that is both
    kerberoastable and a delegation holder). Its change is configured in the
    first finding that lists it (the view's order); every later occurrence
    carries ``primary_location`` (that finding and row), and the first carries
    ``None``. In place.
    """
    first: dict[str, dict[str, str]] = {}
    for finding in findings:
        for row in finding.get("objects") or ():
            key = str(row.get("object_id") or row.get("row_key") or "")
            if not key:
                row["primary_location"] = None
                continue
            seen = first.get(key)
            if seen is None:
                first[key] = {
                    "finding_key": str(finding.get("finding_key") or ""),
                    "row_id": str(row.get("row_id") or ""),
                }
                row["primary_location"] = None
            else:
                row["primary_location"] = dict(seen)


def no_target_fix(block: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Targets several rows reach with no change on the target itself (case "many to one").

    Each entry is a target object two or more rows of the finding act on as
    their source, when no closing method of the finding changes the target: the
    client fixes each row separately. Data only; the surface words the line.
    """
    groups: dict[str, dict[str, Any]] = {}
    target_methods = False
    for row in block.get("objects") or ():
        closes = row.get("closes") or ()
        if any(str(m.get("acts_on") or "") == "target" for m in closes):
            target_methods = True
        change = row.get("change") or {}
        if str(change.get("acts_on") or "") != "source":
            continue
        for target in row.get("targets") or ():
            key = str(target.get("object_id") or target.get("label") or "")
            if not key:
                continue
            group = groups.setdefault(key, {"target": dict(target), "row_ids": []})
            if row.get("row_id") not in group["row_ids"]:
                group["row_ids"].append(row.get("row_id"))
    if target_methods:
        return []
    return [g for g in groups.values() if len(g["row_ids"]) >= 2]


def noun_for_type(kind: str) -> dict[str, str]:
    """The noun an object type is counted in (``{"one", "other"}``)."""
    one, other = _NOUN_BY_TYPE.get(str(kind or ""), _NOUN_DEFAULT)
    return {"one": one, "other": other}


def object_noun(rows: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    """The noun a finding's rows are counted in ("7 accounts", "2 templates")."""
    counts: dict[str, int] = {}
    for row in rows:
        entity = row.get("entity") if isinstance(row.get("entity"), Mapping) else {}
        kind = str(entity.get("type") or "")
        counts[kind] = counts.get(kind, 0) + 1
    if len(counts) == 1:
        one, other = _NOUN_BY_TYPE.get(next(iter(counts)), _NOUN_DEFAULT)
    else:
        one, other = _NOUN_DEFAULT
    return {"one": one, "other": other}


def link_shared_changes(findings: Sequence[Mapping[str, Any]]) -> None:
    """Fill each closing method's ``covers``: the other rows the same change closes.

    One action can be a method of several rows (stop publishing a template that
    two findings rest on; one certification authority setting): choosing it on
    one row makes the same change on the others. In place.
    """
    owners: dict[str, list[tuple[str, str, str]]] = {}
    for finding in findings:
        for row in finding.get("objects") or ():
            for method in row.get("closes") or ():
                for action_id in method.get("action_ids") or ():
                    owners.setdefault(str(action_id), []).append(
                        (
                            str(finding.get("finding_key") or ""),
                            str(row.get("row_key") or ""),
                            str(row.get("row_id") or ""),
                        )
                    )
    for finding in findings:
        for row in finding.get("objects") or ():
            for method in row.get("closes") or ():
                covers: list[dict[str, str]] = []
                for action_id in method.get("action_ids") or ():
                    for finding_key, row_key, row_id in owners.get(str(action_id), ()):
                        entry = {
                            "finding_key": finding_key,
                            "object_id": row_key,
                            "row_id": row_id,
                        }
                        if row_id != row.get("row_id") and entry not in covers:
                            covers.append(entry)
                method["covers"] = covers


def _distinct_labels(findings: list[dict[str, Any]]) -> None:
    """Two sections never share a title: a repeated one says which step it is."""
    by_label: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        by_label.setdefault(str(finding.get("label") or ""), []).append(finding)
    for label, group in by_label.items():
        if len(group) < 2 or not label:
            continue
        for finding in group:
            step = next(
                (
                    str(i.get("step_label") or "")
                    for i in (finding.get("instances") or ())
                    if isinstance(i, Mapping) and i.get("step_label")
                ),
                "",
            ) or str(finding.get("technique") or finding.get("finding_key") or "")
            if step:
                finding["label"] = f"{label} · {step}"


def finding_names_its_objects(finding: Mapping[str, Any]) -> bool:
    """Whether every decidable instance of a finding names the object a method changes.

    True for a view the engine stamped with the role derivation's objects on its
    methods. False for an older one, whose instances carry only the step's two
    endpoints: a row folded from those would show the wrong object.
    """
    decidable = False
    for instance in finding.get("instances") or ():
        if not isinstance(instance, Mapping):
            continue
        methods = _instance_methods(instance)
        mitigations = [m for m in (instance.get("mitigations") or ()) if isinstance(m, Mapping)]
        if not methods and not mitigations:
            continue
        decidable = True
        if not any(m.get("objects") for m in [*methods, *mitigations]):
            return False
    return decidable or not (finding.get("instances") or ())


def with_object_rows(view: Mapping[str, Any], *, domain: str = "") -> dict[str, Any]:
    """``view`` with every finding carrying its object rows (idempotent).

    A view the engine stamped with rows is returned as it is. A view stamped
    before them gets the same rows from the same fold ONLY when its methods name
    the objects they change; otherwise the finding gets no row and the view says
    ``objects_unavailable`` (the screen asks for a new scan; it never shows an
    object taken from an endpoint of the step). What a folded view lacks: no coverage by a domain-wide change (it needs the engine) and no
    finding outside the routes to the domain is told apart.
    """
    out = dict(view)
    findings: list[dict[str, Any]] = []
    folded = False
    for finding in view.get("findings") or ():
        if not isinstance(finding, Mapping):
            continue
        item = dict(finding)
        if not isinstance(item.get("objects"), list) and not finding_names_its_objects(item):
            # Stamped before a method named the object it changes: there is
            # nothing to fold a row from, and no object is invented.
            item["objects"] = []
            item["object_count"] = 0
            item["object_noun"] = object_noun([])
            item["mitigation_only"] = False
            out["objects_unavailable"] = True
        if not isinstance(item.get("objects"), list):
            rows = fold_finding_rows(item, domain=domain)
            item["objects"] = rows
            item["object_count"] = len(rows)
            item["object_noun"] = object_noun(rows)
            item["mitigation_only"] = bool(rows) and not any(r["closes"] for r in rows)
            folded = True
        findings.append(item)
    if folded:
        link_shared_changes(findings)
        link_primary_locations(findings)
        for finding in findings:
            finding["no_target_fix"] = no_target_fix(finding)
        _distinct_labels(findings)
    out["findings"] = findings
    return out


# --------------------------------------------------------------------------- #
# From the client's choices to the plan request
# --------------------------------------------------------------------------- #


def row_status(
    row: Mapping[str, Any],
    choice: str = "",
    hardened: Iterable[str] | None = None,
    domain_wide_off: Iterable[str] = (),
) -> str:
    """What the selection means for one row: ``covered``, ``fixed``, ``hardened`` or ``kept``.

    A hardened object is never ``fixed``: its finding stays open (§ 3.2).
    """
    off = set(domain_wide_off)
    if any(
        c.get("coverage") == COVERAGE_REMOVED and str(c.get("change_id")) not in off
        for c in row.get("covered_by") or ()
    ):
        return "covered"
    closes = row.get("closes") or ()
    chosen = str(choice or row.get("recommended_lever_id") or "")
    if closes and chosen != ACCEPT_RISK:
        return "fixed"
    ticked = set(hardened) if hardened is not None else _default_hardened(row)
    return "hardened" if ticked & _tickable(row) else "kept"


def _tickable(row: Mapping[str, Any]) -> set[str]:
    return {
        str(m.get("lever_id"))
        for m in row.get("mitigations") or ()
        if not m.get("already_in_effect")
    }


def _default_hardened(row: Mapping[str, Any]) -> set[str]:
    return {
        str(m.get("lever_id"))
        for m in row.get("mitigations") or ()
        if m.get("default_ticked")
    }


def constraints_for_choices(
    view: Mapping[str, Any],
    choices: Mapping[str, str] | None = None,
    *,
    hardened: Mapping[str, Iterable[str]] | None = None,
    domain_wide_off: Iterable[str] = (),
    reasons: Mapping[str, str] | None = None,
    domain: str = "",
    kept_instance_keys: Iterable[str] = (),
) -> dict[str, Any]:
    """The plan constraints of a selection (the reference of ``buildPlanRequest``).

    ``choices`` maps a row id to a closing method of that row or ``accept_risk``;
    a row not named takes its recommended method. ``hardened`` maps a row id to
    the mitigations ticked on it (default: the ones the row opens ticked).
    ``domain_wide_off`` names the domain-wide changes the client does not apply
    (``change_id``); ``reasons`` the client's own note for a row they keep.

    Choices are PERMISSIONS, never orders: ``applicable_action_ids`` are the
    changes the client can make and ``cannot_change`` the ones they cannot; the
    plan picks the smallest set inside them. A mitigation is neither: it travels
    in ``mitigation_action_ids`` and closes nothing. A value a row does not offer
    is an error, so no object is left with a method that does not apply to it.

    ``kept_instance_keys`` names the instances the client marked "must stay"
    inside a change (a delegation target that has to remain): the action that
    removes each of them is excluded, whichever method it belongs to, and every
    other instance of the row keeps an edit of its own (the chosen method's
    when it makes one per instance, else the first method that does).
    """
    choices = choices or {}
    kept = {str(k) for k in kept_instance_keys if k}
    kept_seen: set[str] = set()
    hardened = hardened or {}
    reasons = reasons or {}
    off = {str(c) for c in domain_wide_off}
    excluded: set[str] = set()
    applicable: set[str] = set()
    mitigations: set[str] = set()
    accepted: list[dict[str, Any]] = []
    for finding in with_object_rows(view, domain=domain).get("findings") or ():
        for row in finding.get("objects") or ():
            row_id = str(row.get("row_id") or "")
            closes = [m for m in row.get("closes") or () if isinstance(m, Mapping)]
            every = {
                str(a)
                for m in closes
                for a in (*m.get("action_ids", ()), *m.get("fallback_action_ids", ()))
            }
            covers = [
                c
                for c in row.get("covered_by") or ()
                if str(c.get("change_id")) not in off
            ]
            chosen = str(choices.get(row_id) or row.get("recommended_lever_id") or "")
            status = row_status(row, chosen, hardened.get(row_id), off)
            allowed: set[str] = set()
            if status == "covered":
                for cover in covers:
                    if cover.get("coverage") == COVERAGE_REMOVED:
                        allowed.update(str(a) for a in cover.get("action_ids") or ())
            elif status == "fixed":
                method = next(
                    (m for m in closes if str(m.get("lever_id")) == chosen), None
                )
                if method is None:
                    raise ValueError(
                        f"the method {chosen!r} does not apply to {row_id!r}"
                    )
                allowed.update(
                    str(a)
                    for a in (
                        *method.get("action_ids", ()),
                        *method.get("fallback_action_ids", ()),
                    )
                )
                kept_here = [
                    str(k) for k in row.get("instance_keys") or () if str(k) in kept
                ]
                if kept_here:
                    kept_seen.update(kept_here)
                    _keep_instances(allowed, closes, method, set(kept_here), row)
                # A domain-wide change the client applies also acts here.
                for cover in covers:
                    allowed.update(str(a) for a in cover.get("action_ids") or ())
            else:
                ticked = (
                    set(hardened[row_id])
                    if row_id in hardened
                    else _default_hardened(row)
                )
                for mitigation in row.get("mitigations") or ():
                    if str(mitigation.get("lever_id")) in ticked and not mitigation.get(
                        "already_in_effect"
                    ):
                        mitigations.update(
                            str(a) for a in mitigation.get("action_ids") or ()
                        )
                if closes:
                    entity = (
                        row.get("entity")
                        if isinstance(row.get("entity"), Mapping)
                        else {}
                    )
                    record: dict[str, Any] = {
                        "scope": "object",
                        "id": str(row.get("object_id") or row.get("row_key") or ""),
                        "finding_key": str(finding.get("finding_key") or ""),
                        "label": str(entity.get("label") or ""),
                        "action_ids": sorted(every),
                    }
                    note = str(reasons.get(row_id) or "").strip()
                    if note:
                        record["reason"] = note
                    accepted.append(record)
            applicable |= allowed
            excluded |= every - allowed
    out: dict[str, Any] = {
        "cannot_change": sorted(excluded - applicable),
        "applicable_action_ids": sorted(applicable),
        "mitigation_action_ids": sorted(mitigations),
        "accepted_risk": sorted(accepted, key=lambda a: (a["finding_key"], a["id"])),
    }
    if kept_seen:
        out["kept_instance_keys"] = sorted(kept_seen)
    return out


def _keep_instances(
    allowed: set[str],
    closes: Sequence[Mapping[str, Any]],
    chosen: Mapping[str, Any],
    kept: set[str],
    row: Mapping[str, Any],
) -> None:
    """Drop every action that removes a kept instance; give the others an edit each. In place."""
    blocked = {
        str(action)
        for method in closes
        for key, action in (method.get("instance_action_ids") or {}).items()
        if str(key) in kept
    }
    allowed.difference_update(blocked)
    ordered = [chosen, *(m for m in closes if m is not chosen)]
    for key in row.get("instance_keys") or ():
        key = str(key)
        if key in kept:
            continue
        if any(
            str((m.get("instance_action_ids") or {}).get(key) or "") in allowed
            for m in closes
        ):
            continue
        for method in ordered:
            action = str((method.get("instance_action_ids") or {}).get(key) or "")
            if action and action not in blocked:
                allowed.add(action)
                break


__all__ = (
    "ACCEPT_RISK",
    "COVERAGE_PARTIAL",
    "COVERAGE_REMOVED",
    "STRENGTH_RAISES_BAR",
    "STRENGTH_REMOVES",
    "change_sentence",
    "constraints_for_choices",
    "fold_finding_rows",
    "joined",
    "link_primary_locations",
    "link_shared_changes",
    "no_target_fix",
    "noun_for_type",
    "object_noun",
    "row_status",
    "with_object_rows",
)
