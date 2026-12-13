"""Single source of truth for how coverage is PRESENTED: technique families and states.

The coverage-matrix PDF (``scripts/export_coverage_matrix.py``) and the public
site (``adscan-site/data/technique_count.json``, written by
``scripts/sync_technique_count.py``) both show the catalog's techniques grouped
by family and coloured by what ADscan does with each one. Before this module the
labels, the support_kind -> state map, the state order and the state colours
lived only in the matrix script, so the site could either copy them (and drift)
or not show them. Both surfaces now read them from here.

Design notes:
- **No imports beyond the standard library's typing.** The site sync reads this
  module from the RELEASED commit in a child process, and the matrix loads it
  from a script; neither should pull the catalog or anything heavier.
- The counts (what a family holds, how many techniques are in each state) are
  NOT here: they come from the catalog through ``coverage_stats``. This module
  only says how a family or a state is named, ordered and coloured.
- ``FAMILY_LABELS`` is the reader-facing label of the matrix (Spanish canonical,
  English translation). It is a different register from
  ``coverage_stats.CATEGORY_LABELS`` (the English labels of ``COVERAGE.md`` and
  the inventory's ``category_label``), which stays as it is.
"""

from __future__ import annotations

from typing import Any

#: Languages every label is written in. Spanish is the canonical text.
LANGS: tuple[str, ...] = ("es", "en")

# ── Technique families ─────────────────────────────────────────────────────
#: Catalog ``category`` -> label, per language. A category absent here (today
#: ``collection``, ``execution`` and ``trust``) is not an error: it is shown with
#: its title-cased key (:func:`family_label`) and placed after the listed ones
#: (:func:`ordered_families`), exactly as the matrix has always done.
FAMILY_LABELS: dict[str, dict[str, str]] = {
    "es": {
        "adcs": "ADCS (Servicios de certificados)",
        "acl_ace": "ACL / ACE (permisos sobre objetos)",
        "credential_access": "Acceso a credenciales",
        "privilege": "Escalada de privilegios",
        "lateral_movement": "Movimiento lateral",
        "entry_vector": "Vectores de entrada",
        "cve": "CVEs de Active Directory",
        "delegation": "Delegación Kerberos",
        "kerberos": "Kerberos",
        "coercion": "Coerción de autenticación",
        "ntlm_relay": "NTLM relay",
        "ntlm": "NTLM",
    },
    "en": {
        "adcs": "ADCS (Certificate Services)",
        "acl_ace": "ACL / ACE (object permissions)",
        "credential_access": "Credential access",
        "privilege": "Privilege escalation",
        "lateral_movement": "Lateral movement",
        "entry_vector": "Entry vectors",
        "cve": "Active Directory CVEs",
        "delegation": "Kerberos delegation",
        "kerberos": "Kerberos",
        "coercion": "Authentication coercion",
        "ntlm_relay": "NTLM relay",
        "ntlm": "NTLM",
    },
}

#: Display order of the families (most board-relevant first).
FAMILY_ORDER: tuple[str, ...] = (
    "adcs", "acl_ace", "privilege", "credential_access", "kerberos",
    "delegation", "lateral_movement", "coercion", "ntlm_relay", "ntlm",
    "entry_vector", "cve",
)


def family_label(category: str, lang: str) -> str:
    """Reader-facing label of a family; the title-cased key when it has none."""
    return FAMILY_LABELS[lang].get(category, category.replace("_", " ").title())


def family_has_label(category: str) -> bool:
    """True when the family has a written label in every language."""
    return all(category in FAMILY_LABELS[lang] for lang in LANGS)


def ordered_families(categories: Any) -> list[str]:
    """Order the given categories as the matrix shows them.

    ``FAMILY_ORDER`` first (only those present), then any other category in the
    order it was given. Pass the categories in catalog order so the tail is
    stable across surfaces.
    """
    present = list(dict.fromkeys(categories))
    ordered = [c for c in FAMILY_ORDER if c in present]
    ordered.extend(c for c in present if c not in ordered)
    return ordered


# ── What ADscan does with a technique: four states ─────────────────────────
#: Keyed by the catalog's ``support_kind``, whose meaning is
#: ``coverage_stats.SUPPORT_KIND_LABELS``: "supported" is executed end to end,
#: "unsupported" is detected and mapped, "context" is a condition observed and
#: chained into an attack path, "policy_blocked" is detected and never run for
#: safety. A support_kind this map does not know is an error for every surface
#: (:func:`state_for_support_kind`): say what it means before it is shown.
SUPPORT_KIND_STATE: dict[str, str] = {
    "supported": "executed",
    "unsupported": "detected",
    "context": "observed",
    "policy_blocked": "never",
}
STATE_ORDER: tuple[str, ...] = ("executed", "detected", "observed", "never")
STATE_LABELS: dict[str, dict[str, str]] = {
    "es": {
        "executed": "Ejecutada", "detected": "Solo detectada",
        "observed": "Pivote observado", "never": "No se ejecuta nunca",
    },
    "en": {
        "executed": "Executed", "detected": "Detected only",
        "observed": "Observed pivot", "never": "Never runs",
    },
}
#: Validated with the dataviz skill's palette checker against the matrix page
#: colour (#faf7f2): lightness band, chroma floor, CVD and normal-vision
#: separation all pass in this order. Two fall under 3:1 against that page, so
#: every use also carries a printed label (the matrix prints the legend and a
#: per-row icon + name). A surface on another background re-checks contrast.
STATE_COLORS: dict[str, str] = {
    "executed": "#00819b",
    "detected": "#46b5c2",
    "observed": "#8a76c9",
    "never": "#c98500",
}
#: The background the colours were validated against.
STATE_COLORS_VALIDATED_ON = "#faf7f2"


class UnknownSupportKindError(ValueError):
    """A catalog ``support_kind`` with no state: it cannot be shown honestly."""


def state_for_support_kind(support_kind: str) -> str:
    """The state of a technique, from its catalog ``support_kind``."""
    try:
        return SUPPORT_KIND_STATE[support_kind]
    except KeyError:
        raise UnknownSupportKindError(
            f"support_kind {support_kind!r} has no state in SUPPORT_KIND_STATE "
            "(adscan_internal/services/coverage_families.py): say what it means "
            "for the reader before the matrix or the site can show it"
        ) from None


def export_families(categories: Any) -> list[dict[str, Any]]:
    """The families of ``categories`` in matrix order, with both labels.

    ``labelled`` is False for a family shown with its title-cased key, so a
    consumer can tell a written label from the fallback.
    """
    return [
        {
            "id": category,
            "order": index,
            "labels": {lang: family_label(category, lang) for lang in LANGS},
            "labelled": family_has_label(category),
        }
        for index, category in enumerate(ordered_families(categories))
    ]


def export_states() -> list[dict[str, Any]]:
    """The four states in display order, with labels, colour and support kinds."""
    return [
        {
            "id": state,
            "order": index,
            "labels": {lang: STATE_LABELS[lang][state] for lang in LANGS},
            "color": STATE_COLORS[state],
            "support_kinds": [k for k, s in SUPPORT_KIND_STATE.items() if s == state],
        }
        for index, state in enumerate(STATE_ORDER)
    ]
