"""Defects a client can read in a rendered deliverable's text, found after the render.

Every client PDF goes through the shared render engine
(``adscan_internal.services.report_engines``), and the text it lays out is the
last place a template defect can still be caught. Two of those defects have
reached paid reports: an attack-step sentence printing ``{source}`` and
``{target}`` unsubstituted, and a remediation command printing the catalog's
canonical ``<TRUSTEE>`` token. Each was fixed at its own source, and nothing
stopped the next one. This module is the net under all of them: it reads the
words the client will read and names what should never be there.

What it looks for, and why each pattern is safe against the legitimate text a
report carries:

* ``template_field`` (``{source}``, ``{target_dn}``): a Python format field the
  renderer never filled. A PowerShell ``${trustee}`` or ``@{name}`` is preceded
  by ``$`` / ``@`` and is a variable, not a defect, so a field is only one that
  is not preceded by a word character, ``$`` or ``@``. A GUID such as a GPO's
  ``{31b2f340-016d-...}`` carries digits and hyphens and never matches. A
  leftover Jinja ``{{`` / ``{%`` counts too.
* ``canonical_token`` (``<TRUSTEE>``, ``<DOMAIN-DN>``): the catalog's internal
  contract with the personalizer. A command degrades an unresolved token to an
  obvious lower-snake fill-in (``<unauthorised_trustee>``,
  ``adscan_core.reporting.remediation_tokens``), and that fill-in is a
  legitimate question to the reader, as is ``<password>`` or any other value the
  scan cannot know (the verification model's ``unfilled``). Only the UPPER-case
  canonical form is a defect.
* ``environment_token`` (``<domain>``): the assessed domain, which every
  scan-bound document knows. A generic usage document (the cheat sheet, whose
  commands read ``posture show <domain>``) declares itself with
  :data:`USAGE_SYNTAX_META` and is exempt from this one kind.
* ``em_dash``: an em-dash between two words, the prose tell the writing rules
  forbid. A table's lone "—" for an empty cell is not between words and is not
  matched.
* A legitimate uppercase angle literal is not a token. The ``altSecurityIdentities``
  mapping syntax is written ``X509:<I>issuer<S>subject`` (``<S>``, ``<I>``,
  ``<SR>``, ``<SKI>``, ``<RFC822>``, ``<PN>``, ``<SHA1-PUKEY>``), and a command that
  lists or matches those mappings carries the literals verbatim, even inside a
  regex. Such a literal is exempt only when ``X509:`` precedes it on the same
  stretch of text, so a stray ``<S>`` elsewhere is still reported.

The text also carries the client's own data (file names, descriptions), which
can legitimately contain any of these shapes. That is why the engine declares
what it finds to the operator rather than refusing the deliverable, and only a
strict run (the release gate, a lab validation) refuses on a ``template_field``.
Stdlib only, so every tier and the web backend can import it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

__all__ = [
    "HARD_DEFECT_KINDS",
    "TextDefect",
    "USAGE_SYNTAX_META",
    "declares_usage_syntax",
    "find_rendered_text_defects",
    "summarize_defects",
]

#: ``<meta name="adscan-text-check" content="usage-syntax">`` in a document's
#: HTML says its commands are generic usage syntax with ``<domain>``-style
#: arguments the reader supplies, not a scan's personalised runbook.
USAGE_SYNTAX_META = "adscan-text-check"
_USAGE_SYNTAX_VALUE = "usage-syntax"

KIND_TEMPLATE_FIELD = "template_field"
KIND_CANONICAL_TOKEN = "canonical_token"
KIND_ENVIRONMENT_TOKEN = "environment_token"
KIND_EM_DASH = "em_dash"

#: Kinds that are never legitimate output of a template, whatever the data.
HARD_DEFECT_KINDS: frozenset[str] = frozenset({KIND_TEMPLATE_FIELD})

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (KIND_TEMPLATE_FIELD, re.compile(r"(?<![\w$@])\{[a-z][a-z0-9_]*\}")),
    (KIND_TEMPLATE_FIELD, re.compile(r"\{\{ |\{% ")),
    (KIND_CANONICAL_TOKEN, re.compile(r"<[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*>")),
    (KIND_ENVIRONMENT_TOKEN, re.compile(r"<domain>")),
    (KIND_EM_DASH, re.compile(r"\w[  ]?—[  ]?\w")),
)

#: Literals of the altSecurityIdentities mapping syntax (``X509:<I>..<S>..``).
_X509_MAPPING_LITERALS: frozenset[str] = frozenset(
    {"<S>", "<I>", "<SR>", "<SKI>", "<RFC822>", "<PN>", "<SHA1-PUKEY>"}
)
_X509_LOOKBACK = 100


def _is_x509_mapping_literal(text: str, start: int, token: str) -> bool:
    """Whether *token* is part of an ``X509:`` mapping string, not a placeholder."""
    if token not in _X509_MAPPING_LITERALS:
        return False
    window = text[max(0, start - _X509_LOOKBACK) : start]
    return "X509:" in window.replace("\n", " ")


_META_PATTERN = re.compile(
    r"<meta\s+[^>]*name=[\"']" + re.escape(USAGE_SYNTAX_META) + r"[\"'][^>]*content=[\"']"
    + re.escape(_USAGE_SYNTAX_VALUE) + r"[\"']",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class TextDefect:
    """One defect found in rendered text."""

    kind: str
    token: str
    context: str

    @property
    def is_hard(self) -> bool:
        """Whether no legitimate data can produce this shape."""
        return self.kind in HARD_DEFECT_KINDS


def declares_usage_syntax(html: str) -> bool:
    """Return whether *html* declares itself a usage-syntax document."""
    return bool(_META_PATTERN.search(html or ""))


def find_rendered_text_defects(
    text: str, *, usage_syntax: bool = False
) -> list[TextDefect]:
    """Return every defect in *text*, in reading order.

    Args:
        text: The text a client reads (a PDF's extracted text layer).
        usage_syntax: The document declared generic usage syntax, so a
            ``<domain>`` argument is expected and not reported.

    Returns:
        The defects, each with ~60 characters of surrounding context.
    """
    found: list[tuple[int, TextDefect]] = []
    for kind, pattern in _PATTERNS:
        if usage_syntax and kind == KIND_ENVIRONMENT_TOKEN:
            continue
        for match in pattern.finditer(text or ""):
            start, end = match.span()
            if kind == KIND_CANONICAL_TOKEN and _is_x509_mapping_literal(text, start, match.group(0)):
                continue
            context = " ".join(text[max(0, start - 30) : end + 30].split())
            found.append((start, TextDefect(kind=kind, token=match.group(0), context=context)))
    found.sort(key=lambda item: item[0])
    return [defect for _, defect in found]


def summarize_defects(defects: list[TextDefect], *, limit: int = 3) -> list[str]:
    """One operator line per kind: the count and the first few contexts."""
    by_kind: dict[str, list[TextDefect]] = {}
    for defect in defects:
        by_kind.setdefault(defect.kind, []).append(defect)
    lines: list[str] = []
    for kind, items in by_kind.items():
        samples = "; ".join(f"...{item.context}..." for item in items[:limit])
        lines.append(f"{kind} x{len(items)}: {samples}")
    return lines
