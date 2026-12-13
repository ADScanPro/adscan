"""Extractors the report-language guards are built on.

Each function answers one structural question about a template, a Python
module or a translated string, so the guards under ``tests/unit/i18n/`` stay a
few lines each:

* which messages a template or module asks to be translated
  (:func:`template_messages`, :func:`python_messages`);
* which client-visible text is NOT wrapped for translation
  (:func:`untranslated_text_nodes`, :func:`bare_prose_literals`);
* which English-only grammar is baked into code (:func:`english_grammar_constructs`);
* what a translation must carry over verbatim from its English
  (:func:`placeholder_set`, :func:`markup_tags`, :func:`verbatim_identifiers`).

The "is this prose" tests are heuristics on purpose (three or more words of
letters for Python, two or more capitalised words for a literal inside a Jinja
tag); a false positive is resolved by wrapping the string or by a reasoned
``NOT_CLIENT_FACING`` entry, never by loosening a rule for one file.

Needs Jinja2 (templates); everything else is standard library.
"""

from __future__ import annotations

import ast
import re
from html.parser import HTMLParser
from pathlib import Path

import jinja2

from adscan_core.reporting.powershell_names import CMDLET_PATTERN

_TRANSLATION_CALLS = frozenset(
    {"_", "gettext", "ngettext", "pgettext", "npgettext", "tr", "trn", "gettext_noop", "pgettext_noop"}
)
_LOG_ATTRS = frozenset({"debug", "info", "warning", "warn", "error", "exception", "critical", "log"})
_LOGGER_NAMES = frozenset({"logging", "logger", "log", "LOGGER", "_logger", "_log", "_LOGGER", "telemetry"})
_WORD = re.compile(r"^\(?[A-Za-z][A-Za-z'’]*[.,;:!?)]*$")
_LETTER_WORD = re.compile(r"[^\W\d_]{2,}")


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------

_JINJA_COMMENT = re.compile(r"\{#.*?#\}", re.DOTALL)
_TRANS_BLOCK = re.compile(r"\{%-?\s*trans\b.*?%\}.*?\{%-?\s*endtrans\s*-?%\}", re.DOTALL)
_JINJA_TAG = re.compile(r"\{\{.*?\}\}|\{%.*?%\}", re.DOTALL)
_WRAPPED_CALL = re.compile(
    r"\b(?:_|gettext|ngettext|pgettext|npgettext)\s*\((?:[^()\"']|\"[^\"]*\"|'[^']*')*\)", re.DOTALL
)
_STRING_LITERAL = re.compile(r"\"([^\"]*)\"|'([^']*)'")
_VOID_ELEMENTS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)


def _is_tag_prose(literal: str) -> bool:
    words = [w for w in literal.split() if _WORD.match(w)]
    return len(words) >= 2 and literal.lstrip()[:1].isupper()


class _TextCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, bool]] = []
        self.found: list[str] = []

    def _verbatim(self) -> bool:
        return any(skip for _, skip in self.stack)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _VOID_ELEMENTS:
            return
        verbatim = tag in ("script", "style") or dict(attrs).get("translate") == "no"
        self.stack.append((tag, verbatim))

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                return

    def handle_data(self, data: str) -> None:
        if self._verbatim():
            return
        text = " ".join(data.split())
        if text and _LETTER_WORD.search(text):
            self.found.append(text)


def untranslated_text_nodes(source: str) -> list[str]:
    """Visible text of a template that no ``{% trans %}`` or ``_()`` wraps.

    Text inside a ``translate="no"`` element, ``<script>``, ``<style>`` and
    comments is skipped. A text node keeps its words and drops its Jinja
    expressions (``Total: {{ n }} routes`` reports ``Total: routes``). A string
    literal inside a Jinja tag counts when it reads as a label or a sentence.
    """
    text = _TRANS_BLOCK.sub("", _JINJA_COMMENT.sub("", source))
    literals: list[str] = []
    for tag in _JINJA_TAG.findall(text):
        for match in _STRING_LITERAL.finditer(_WRAPPED_CALL.sub("", tag)):
            literal = match.group(1) if match.group(1) is not None else match.group(2)
            if _is_tag_prose(literal):
                literals.append(literal)
    collector = _TextCollector()
    collector.feed(_JINJA_TAG.sub("", text))
    collector.close()
    return [*collector.found, *literals]


def template_messages(source: str) -> set[str]:
    """Every message key a template asks for (``context\\x04message`` for contexts).

    Parsed with the trimmed policy :func:`~.jinja.install_report_i18n` sets, so
    a ``{% trans %}`` block spanning lines yields the key the renderer looks up
    (whitespace runs collapsed), not the raw block with its indentation.
    """
    env = jinja2.Environment(extensions=["jinja2.ext.i18n"])
    env.policies["ext.i18n.trimmed"] = True
    messages: set[str] = set()
    # The i18n extension adds extract_translations to the environment at runtime.
    for _lineno, funcname, message in env.extract_translations(source):  # pylint: disable=no-member
        parts = message if isinstance(message, tuple) else (message,)
        if funcname in ("pgettext", "npgettext"):
            if len(parts) >= 2 and parts[0] and parts[1]:
                messages.add(f"{parts[0]}\x04{parts[1]}")
        elif parts and parts[0]:
            messages.add(parts[0])
    return messages


#: How a message is looked up: one string (``gettext``) or a form per count (``ngettext``).
SINGULAR = "singular"
PLURAL = "plural"


def template_message_kinds(source: str) -> dict[str, frozenset[str]]:
    """Every message key a template asks for, with how it is looked up.

    A ``{% trans %}`` block with ``{% pluralize %}`` is a plural lookup; any
    other block, ``_()`` or ``pgettext()`` is a singular one. The table entry
    must have the matching shape: a singular lookup of a plural mapping falls
    back to English, and so does a plural lookup of a plain string.
    """
    env = jinja2.Environment(extensions=["jinja2.ext.i18n"])
    env.policies["ext.i18n.trimmed"] = True
    kinds: dict[str, set[str]] = {}
    for _lineno, funcname, message in env.extract_translations(source):  # pylint: disable=no-member
        parts = message if isinstance(message, tuple) else (message,)
        if funcname in ("pgettext", "npgettext"):
            key = f"{parts[0]}\x04{parts[1]}" if len(parts) >= 2 and parts[0] and parts[1] else ""
        else:
            key = parts[0] if parts and parts[0] else ""
        if key:
            kinds.setdefault(key, set()).add(PLURAL if funcname in ("ngettext", "npgettext") else SINGULAR)
    return {key: frozenset(value) for key, value in kinds.items()}


# ---------------------------------------------------------------------------
# Python modules
# ---------------------------------------------------------------------------


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _const_str(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def python_messages(path: Path) -> set[str]:
    """Every message key a module passes to a translation call.

    The ``*_noop`` markers count: they declare a message held in a module-level
    table, translated later by the function that reads the table.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"))
    messages: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        name = _call_name(node)
        if name in ("_", "gettext", "tr", "ngettext", "trn", "gettext_noop"):
            first = _const_str(node.args[0])
            if first:
                messages.add(first)
        elif name in ("pgettext", "npgettext", "pgettext_noop") and len(node.args) >= 2:
            context, message = _const_str(node.args[0]), _const_str(node.args[1])
            if context and message:
                messages.add(f"{context}\x04{message}")
    return messages


def python_message_kinds(path: Path) -> dict[str, frozenset[str]]:
    """Every message key a module passes to a translation call, with how it is looked up.

    ``ngettext``, ``trn`` and ``npgettext`` are plural lookups; ``_``,
    ``gettext``, ``tr`` and ``pgettext`` are singular (see
    :func:`template_message_kinds`). A ``*_noop`` marker records no lookup: the
    function that reads its table decides, and may count it (``trn(template,
    template, n)``).
    """
    tree = ast.parse(path.read_text(encoding="utf-8"))
    kinds: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        name = _call_name(node)
        key = ""
        if name in ("_", "gettext", "tr", "ngettext", "trn"):
            key = _const_str(node.args[0]) or ""
        elif name in ("pgettext", "npgettext") and len(node.args) >= 2:
            context, message = _const_str(node.args[0]), _const_str(node.args[1])
            key = f"{context}\x04{message}" if context and message else ""
        if key:
            kinds.setdefault(key, set()).add(PLURAL if name in ("ngettext", "trn", "npgettext") else SINGULAR)
    return {key: frozenset(value) for key, value in kinds.items()}


def _is_excluded_call(node: ast.Call) -> bool:
    name = _call_name(node)
    if name in _TRANSLATION_CALLS or name == "print" or name.startswith("print_"):
        return True
    func = node.func
    if isinstance(func, ast.Attribute):
        owner = func.value
        if isinstance(owner, ast.Name) and owner.id in _LOGGER_NAMES:
            return True
        if isinstance(owner, ast.Name) and owner.id == "re":
            return True
        if func.attr in _LOG_ATTRS and isinstance(owner, ast.Name) and "log" in owner.id.lower():
            return True
    return False


def _excluded_nodes(tree: ast.AST) -> set[int]:
    """ids of nodes whose string literals are never client prose."""
    excluded: set[int] = set()
    for node in ast.walk(tree):
        roots: list[ast.AST] = []
        if isinstance(node, ast.Call) and _is_excluded_call(node):
            roots = [*node.args, *(kw.value for kw in node.keywords)]
        elif isinstance(node, ast.Raise) and node.exc is not None:
            roots = [node.exc]
        elif isinstance(node, ast.Assert) and node.msg is not None:
            roots = [node.msg]
        elif isinstance(node, ast.Expr) and isinstance(node.value, (ast.Constant, ast.JoinedStr)):
            roots = [node.value]  # docstrings and bare string statements
        elif isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
            roots = [node.value]
        for root in roots:
            excluded.update(id(sub) for sub in ast.walk(root))
    return excluded


def _literal_text(node: ast.AST) -> str | None:
    if isinstance(node, ast.JoinedStr):
        return "".join(
            part.value if isinstance(part, ast.Constant) and isinstance(part.value, str) else "{}"
            for part in node.values
        )
    return _const_str(node)


def _is_prose(text: str) -> bool:
    return sum(1 for word in text.split() if _WORD.match(word)) >= 3


def bare_prose_literals(path: Path) -> list[tuple[int, str]]:
    """``(line, text)`` of every prose literal not wrapped for translation.

    Prose is three or more words of letters. Docstrings, logging and
    ``print_*`` calls, exception and assertion messages, regular expressions
    and translation calls are not client copy and are skipped. An f-string is
    one literal, its expressions shown as ``{}``.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"))
    excluded = _excluded_nodes(tree)
    inside_fstring = {id(part) for node in ast.walk(tree) if isinstance(node, ast.JoinedStr) for part in node.values}
    found: list[tuple[int, int, str]] = []
    for node in ast.walk(tree):
        if id(node) in excluded or id(node) in inside_fstring:
            continue
        text = _literal_text(node)
        if text and _is_prose(text):
            found.append((node.lineno, node.col_offset, text))
    return [(line, text) for line, _col, text in sorted(found)]


_PLURAL_SUFFIX_PAIRS = frozenset({("s", ""), ("", "s"), ("es", ""), ("", "es"), ("ies", "y"), ("y", "ies")})


def english_grammar_constructs(path: Path) -> list[tuple[int, str]]:
    """``(line, kind)`` for English-only grammar in code that builds client text.

    Kinds: ``plural-suffix`` (``"s" if n != 1 else ""``), ``strftime`` (dates
    must go through ``format_date``), ``title-case`` (``.title()`` capitalises
    by English rules; author the capitalisation in the message instead).
    """
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[tuple[int, int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.IfExp):
            pair = (_const_str(node.body), _const_str(node.orelse))
            if pair in _PLURAL_SUFFIX_PAIRS:
                found.append((node.lineno, node.col_offset, "plural-suffix"))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "strftime":
                found.append((node.lineno, node.col_offset, "strftime"))
            elif node.func.attr == "title" and not node.args:
                found.append((node.lineno, node.col_offset, "title-case"))
    return [(line, kind) for line, _col, kind in sorted(found)]


# ---------------------------------------------------------------------------
# Translated strings: what must survive verbatim
# ---------------------------------------------------------------------------

#: HTML elements a translated string may carry; ``<strong>`` is markup, never a
#: placeholder. Every other ``<lowercase>`` is a fill-in a command or sentence
#: names (``<account>``, ``<password>``): a translator who renders it as
#: ``<cuenta>`` breaks the personalizer that fills it, so it is protected like
#: ``<ACCOUNT>`` and ``<service_host>``.
_HTML_ELEMENTS = (
    "a|abbr|b|br|code|del|div|em|h[1-6]|hr|i|img|ins|kbd|li|mark|ol|p|pre|q|s|samp|small|span"
    "|strong|sub|sup|table|tbody|td|tfoot|th|thead|tr|u|ul|var"
)
_ANGLE_TOKEN = re.compile(
    rf"<([A-Z][A-Z0-9_-]*|(?!(?:{_HTML_ELEMENTS})>)[a-z][a-z0-9]*(?:[_-][a-z0-9]+)*)>"
)
_FORMAT_FIELD = re.compile(r"(?<!\{)\{([A-Za-z_][A-Za-z0-9_]*)(?:![rsa])?(?::[^{}]*)?\}(?!\})")
_PERCENT_FIELD = re.compile(r"%\(([A-Za-z_]\w*)\)[sd]")
_JINJA_VAR = re.compile(r"\{\{\s*([A-Za-z_][\w.]*)\s*\}\}")
_MARKUP_TAG = re.compile(r"</?[a-z][a-z0-9]*(?=[\s/>])[^>]*>")
_VERBATIM_PATTERNS = (
    re.compile(r"`[^`]+`"),
    re.compile(r"\bmsDS-[A-Za-z0-9-]+"),
    re.compile(r"\bms-[A-Za-z]+(?:-[A-Za-z0-9]+)+"),
    re.compile(r"\b[a-z]+(?:[A-Z][a-z0-9]*)+\b"),
    # A cmdlet (``Get-ADUser``), never an English compound ("Lower-Tier",
    # "Read-Only"): the SSOT anchors on the approved verbs.
    re.compile(rf"\b{CMDLET_PATTERN}\b"),
    re.compile(r"\b\d{4,}\b"),
    re.compile(r"\bT\d{4}(?:\.\d{3})?\b"),
    re.compile(r"\bCVE-\d{4}-\d+\b"),
    re.compile(r"\bKB\d+\b"),
    # A registry path runs to the next space, but the sentence's own punctuation
    # is not part of it: "...\\Secrets, and" in English and "...\\Secrets，並" in
    # Chinese name the same key. The path stops before full-width punctuation and
    # drops a trailing comma, full stop, semicolon, colon or closing bracket.
    re.compile(r"\bHK(?:LM|CU|CR|U)\\[^\s，。、；：）」]+?(?=[,.;:)]*(?:[\s，。、；：）」]|$))"),
    re.compile(r"\bS-1-[\d-]+"),
)


def placeholder_set(text: str) -> frozenset[str]:
    """The placeholders a string carries: ``<TOKEN>``, ``{name}``, ``%(name)s``, ``{{ var }}``."""
    found = {f"<{m}>" for m in _ANGLE_TOKEN.findall(text)}
    found |= {f"{{{m}}}" for m in _FORMAT_FIELD.findall(text)}
    found |= {m.group(0) for m in _PERCENT_FIELD.finditer(text)}
    found |= {f"{{{{{m}}}}}" for m in _JINJA_VAR.findall(text)}
    return frozenset(found)


def markup_tags(text: str) -> tuple[str, ...]:
    """The HTML tags a string carries, as a sorted multiset."""
    return tuple(sorted(" ".join(tag.split()) for tag in _MARKUP_TAG.findall(text)))


#: English compounds that start with an approved PowerShell verb and are not
#: cmdlets ("a Read-Only Domain Controller", "a Certificate Request-Agent"). A
#: translation renders their meaning, so they are not copied verbatim.
_VERB_SHAPED_ENGLISH = frozenset({"Read-Only", "Request-Agent"})


def verbatim_identifiers(text: str) -> frozenset[str]:
    """Identifiers a translation must copy exactly: code spans, AD attributes,
    cmdlets, event and KB numbers, ATT&CK and CVE ids, registry paths, SIDs."""
    found: set[str] = set()
    for pattern in _VERBATIM_PATTERNS:
        found.update(pattern.findall(text))
    return frozenset(found - _VERB_SHAPED_ENGLISH)
