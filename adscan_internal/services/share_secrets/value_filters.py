"""CredSweeper's value filters, ported one class at a time (design spec §3.5).

A rule of the ruleset lists the filters CredSweeper ran on its candidates. Each class
here reproduces one of them exactly, verdict for verdict, and is locked by a test
that runs the original filter on the same inputs (``tests/unit/share_secrets/
test_value_filters_parity.py``, CredSweeper being a dev/test oracle only). A class
not ported yet keeps the candidate: the engine can only report more than the
filters would, never less.

A filter never drops in silence: the analyzer counts each candidate a filter set
aside under ``filter:<class>`` in :attr:`AnalysisReport.exclusions`.

The structural exclusions below the ports are the engine's own, for values that are
provably not a typed secret whatever rule extracted them (a template slot, a
reference to a variable): each is counted under its reason the same way.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

__all__ = [
    "PORTED_FILTERS",
    "ValueContext",
    "context_from_match",
    "excluding_filter",
    "expand_filters",
    "structural_exclusion",
]

_QUOTATION_MARKS = ('"', "'", "`")


@dataclass(frozen=True)
class ValueContext:
    """The parts of a match a value filter reads (CredSweeper's ``LineData`` subset)."""

    value: str
    line: str
    wrap: str | None = None
    value_leftquote: str | None = None
    value_rightquote: str | None = None
    file_type: str = ""


def _group(match: re.Match[str] | None, name: str) -> str | None:
    if match is None:
        return None
    try:
        return match.group(name)
    except IndexError:  # the pattern has no group of that name
        return None


def context_from_match(value: str, line: str, match: re.Match[str] | None, file_type: str = "") -> ValueContext:
    """The filter context of one extracted value, read from the pattern's named groups."""
    return ValueContext(
        value=value,
        line=line,
        wrap=_group(match, "wrap"),
        value_leftquote=_group(match, "value_leftquote"),
        value_rightquote=_group(match, "value_rightquote"),
        file_type=file_type,
    )


def is_well_quoted_value(ctx: ValueContext) -> bool:
    """``LineData.is_well_quoted_value``: the value was quoted, or wraps to the next line."""
    left, right, value, line = ctx.value_leftquote, ctx.value_rightquote, ctx.value, ctx.line
    if left and right:
        if left == right:
            return True
        if len(left) == 1:
            leftquote = left
        else:
            leftquote = left[-1]
            if leftquote not in _QUOTATION_MARKS:
                leftquote = ""
        if len(right) == 1:
            rightquote = right
        else:
            for mark in right:
                if mark in _QUOTATION_MARKS:
                    rightquote = mark
                    break
            else:
                rightquote = ""
        return bool(leftquote) and (
            bool(rightquote) and leftquote == rightquote or right == "\\" and line[-1:] == "\\"
        )
    if left:
        return (
            (right == "\\" or value[-1:] == "\\") and line[-1:] == "\\"
            or ctx.file_type == ".php"
            or left.count('"') == 3
            or left.count("'") == 3
        )
    return False


def _combine(patterns: Sequence[str]) -> re.Pattern[str]:
    # CredSweeper's ``Util.get_regex_combine_or``: ``(?:a)|(?:b)|...``, matched from the start.
    return re.compile("|".join(f"(?:{p})" for p in patterns), flags=re.IGNORECASE)


# ValueAllowlistCheck (credsweeper 1.18.3 filters/value_allowlist_check.py)
_ALLOWED = _combine(
    [
        r"ENC\(.*\)",
        r"ENC\[.*\]",
        r"\$\{(\*|[0-9]+|[a-z_].*)\}",
        r"\$[0-9]+(\s|$)",
        r"\$\$[a-z_]+(\^%[0-9a-z_]+)?",
        r"#\{.+\}",
        r"\{\{.+\}\}",
        r".*@@@hl@@@(암호|비번|PW|PASS)@@@endhl@@@",
    ]
)
_ALLOWED_QUOTED = _combine(
    [
        r"\$[a-z_][0-9a-z_]+((::|->|\.)[a-z_]|\[|$)",
        r"\$\([^)]+\)",
        r".*\*\*\*",
    ]
)
_ALLOWED_UNQUOTED = _combine(
    [
        r"[~a-z0-9_]+((\.|->)[a-z0-9_]+)+\(.*$",
        r"\$[a-z_][0-9a-z_]+((::|->|\.)[a-z_]|\[|$)",
        r"\$\([.0-9a-z_-]+",
        r".*\*\*\*\*\*",
    ]
)


def value_allowlist_check(ctx: ValueContext) -> bool:
    """True when the value is an encrypted marker, an interpolation, or masked."""
    if is_well_quoted_value(ctx):
        return bool(_ALLOWED.match(ctx.value) or _ALLOWED_QUOTED.match(ctx.value))
    value = ctx.wrap + ctx.value if ctx.wrap else ctx.value
    return bool(_ALLOWED.match(value) or _ALLOWED_UNQUOTED.match(value))


# ValueBlocklistCheck (credsweeper 1.18.3 filters/value_blocklist_check.py)
_NOT_ALLOWED = ("true", "false", "null", "none", "bearer", "string", "value", "undefined", "uuid")


def value_blocklist_check(ctx: ValueContext) -> bool:
    """True when a literal such as ``false`` or ``null`` makes up 70% or more of the value."""
    value = ctx.value.lower()
    if not value:
        return False
    return any(word in value and len(word) / len(value) >= 0.7 for word in _NOT_ALLOWED)


# ValueDictionaryKeywordCheck (credsweeper 1.18.3 filters/value_dictionary_keyword_check.py)
def _keywords_by_length() -> tuple[str, ...]:
    from adscan_internal.services.share_secrets._keyword_checklist import KEYWORDS  # noqa: PLC0415

    # ``list.sort(key=len, reverse=True)`` is stable: equal lengths keep file order.
    return tuple(sorted(KEYWORDS, key=len, reverse=True))


_KEYWORDS_BY_LENGTH: list[tuple[str, ...]] = []


def value_dictionary_keyword_check(ctx: ValueContext) -> bool:
    """True when dictionary words make up more than a third of the value."""
    if not _KEYWORDS_BY_LENGTH:
        _KEYWORDS_BY_LENGTH.append(_keywords_by_length())
    lowered = ctx.value.lower()
    if not lowered:
        return False
    for keyword in _KEYWORDS_BY_LENGTH[0]:
        if keyword in lowered:
            lowered = lowered.replace(keyword, "\x7f" * len(keyword))
            if lowered.count("\x7f") / len(lowered) > 0.33:
                return True
    return False


#: Ported filter classes by the name the ruleset lists them under.
PORTED_FILTERS: dict[str, Callable[[ValueContext], bool]] = {
    "ValueAllowlistCheck": value_allowlist_check,
    "ValueBlocklistCheck": value_blocklist_check,
    "ValueDictionaryKeywordCheck": value_dictionary_keyword_check,
}

#: Ported filters applied only to a value the judge does not rate ``high``. A word
#: from CredSweeper's keyword list inside ``Verano2024!`` or ``Estate2022$`` is how
#: people build passwords, so this filter alone would drop real ones (one planted
#: secret on the small corpus); it sets aside only what the judge doubts too.
JUDGE_GATED_FILTERS = frozenset({"ValueDictionaryKeywordCheck"})

#: CredSweeper's filter groups (credsweeper 1.18.3 filters/group/), member names
#: only; a member not ported keeps the candidate like any other unported filter.
_KEYWORD_GROUP = (
    "ValueAllowlistCheck",
    "ValueArrayDictionaryCheck",
    "ValueBlocklistCheck",
    "ValueCamelCaseCheck",
    "ValueFilePathCheck",
    "ValueHexNumberCheck",
    "ValueLastWordCheck",
    "ValueMethodCheck",
    "ValueSimilarityCheck",
    "ValueStringTypeCheck",
    "ValueTokenCheck",
)
FILTER_GROUPS: dict[str, tuple[str, ...]] = {
    "GeneralKeyword": (*_KEYWORD_GROUP, "ValueDictionaryKeywordCheck", "ValueSealedSecretCheck"),
    "PasswordKeyword": (
        *_KEYWORD_GROUP,
        "ValueLengthCheck",
        "LineGitBinaryCheck",
        "LineUUEPartCheck",
        "ValueSealedSecretCheck",
        "ValueSplitKeywordCheck",
    ),
    "UrlCredentialsGroup": (
        "ValueAllowlistCheck",
        "ValueArrayDictionaryCheck",
        "ValueBlocklistCheck",
        "ValueCamelCaseCheck",
        "ValueFilePathCheck",
        "ValueLastWordCheck",
        "ValueMethodCheck",
        "ValueStringTypeCheck",
        "ValueNotAllowedPatternCheck",
        "ValueTokenCheck",
        "ValueLengthCheck",
        "ValuePatternCheck",
    ),
    "GeneralPattern": ("LineSpecificKeyCheck", "ValuePatternCheck"),
    "TokenPattern": ("ValueMorphemesCheck", "ValueNumberCheck", "ValueCamelCaseCheck", "ValuePatternCheck"),
}


def expand_filters(filters: Sequence[str]) -> tuple[str, ...]:
    """The rule's filter classes, with a group name replaced by its members."""
    out: list[str] = []
    for name in filters:
        out.extend(FILTER_GROUPS.get(name, (name,)))
    return tuple(out)


def excluding_filter(filters: Sequence[str], ctx: ValueContext, *, band: str | None = None) -> str | None:
    """The first ported filter of ``filters`` that sets the value aside, else ``None``.

    ``band`` is the judge's band for the value; a judge-gated filter does not apply
    to a value rated ``high``.
    """
    for name in expand_filters(filters):
        check = PORTED_FILTERS.get(name)
        if check is None:
            continue
        if name in JUDGE_GATED_FILTERS and band == "high":
            continue
        if check(ctx):
            return name
    return None


# --------------------------------------------------------------------------- structural exclusions

#: ``<password>``, ``<your password here>``, ``[PASSWORD]``: a slot left for a person to fill.
_TEMPLATE_SLOT = re.compile(r"^(?:<[^<>\d]{1,40}>|\[[A-Za-z _-]{3,40}\])$")
#: ``%PASSWORD%`` (cmd), ``$env:PASSWORD`` (PowerShell), ``${DB_PASS}``, ``$(DB_PASS)``:
#: a reference to where the secret is kept, not the secret.
_VARIABLE_REFERENCE = re.compile(
    r"^(?:%[A-Za-z_][A-Za-z0-9_]*%|\$env:[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_.:-]*\}"
    r"|\$\([A-Za-z_][A-Za-z0-9_.-]*\))$"
)

#: ``********``, ``••••``: the value was masked before it was written down.
_MASKED = re.compile(r"^[*\u2022\u25cf]{4,}$")
#: ``cache.size``, ``app.session_timeout``: a dotted name of lower-case words.
_DOTTED_NAME = re.compile(r"^[a-z_]+(?:\.[a-z_]+)+$")
#: ``key=cache.size``: a bare ``key`` label names a lookup key, not a secret,
#: when what follows it is a dotted name.
_BARE_KEY_LABEL = re.compile(r"(?:^|[\s;,{(\[])[\"']?key[\"']?\s*[:=]\s*[\"']?(?P<value>[^\s\"']+)", re.IGNORECASE)
#: A bare GUID with no credential label in front of it (the GUID rule): an identifier.
_GUID = re.compile(r"^\{?[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}?$")
#: Rules that report a value by its shape alone, with no credential label.
UNLABELLED_GUID_RULES = frozenset({"UUID"})

EXCLUSION_TEMPLATE_SLOT = "template_slot"
EXCLUSION_VARIABLE_REFERENCE = "variable_reference"
EXCLUSION_MASKED = "masked_value"
EXCLUSION_LOOKUP_KEY = "lookup_key_name"
EXCLUSION_UNLABELLED_GUID = "unlabelled_guid"
EXCLUSION_NATIVE_PROSE = "native_script_prose"
EXCLUSION_PASSWORD_METADATA = "password_metadata_field"
EXCLUSION_NAME_SERVICE_SOURCES = "name_service_sources"

#: A label that names a fact ABOUT a password, not the password: ``PasswordLastSet``,
#: ``pwdLastSet``, ``PasswordNeverExpires``, ``password_policy.min_length``.
_PASSWORD_METADATA_LABEL = re.compile(
    r"(?:pass(?:word|wd)?|pwd)[\s_.-]*(?:last[\s_.-]*set|never[\s_.-]*expires|expir\w*|age|history|length|"
    r"policy|not[\s_.-]*required|required|changed|complexity|count|settings|min\w*|max\w*)",
    re.IGNORECASE,
)
#: ``passwd: files systemd`` (nsswitch.conf): the sources the system looks accounts up in.
_NAME_SERVICE_LINE = re.compile(r"^\s*(?:passwd|shadow|group|gshadow)\s*:\s*(?P<sources>.+)$", re.IGNORECASE)
_NAME_SERVICE_SOURCES = frozenset(
    {"files", "systemd", "sss", "ldap", "nis", "nisplus", "compat", "winbind", "db", "dns", "altfiles", "cache",
     "extrausers", "mymachines", "resolve", "myhostname", "usrfiles"}
)
#: The ``[STATUS=action]`` words of an nsswitch line.
_NAME_SERVICE_ACTIONS = frozenset({"notfound", "success", "unavail", "tryagain", "return", "continue", "merge"})


_ASCII_DIGIT_OR_SYMBOL = re.compile(r"[0-9!#$%&*+/=?@^_~|\\-]")


def _is_native_prose(text: str) -> bool:
    # The directory-locale registry's rule (the one the previous pipeline used): a
    # value holding Han, Kana or Hangul, or made only of letters of a registered
    # non-Latin script, is the sentence around a secret, not the secret. Narrowed
    # here: a value that also carries an ASCII digit or symbol (``ラョズざ2021``,
    # ``Corpﾄ2022$``) is the shape of a chosen password typed through an input
    # method, so it is kept and the judge grades it. The previous pipeline dropped
    # those (measured on the share corpus: 16 planted passwords lost on the small
    # corpus, none of them a decoy).
    if _ASCII_DIGIT_OR_SYMBOL.search(text):
        return False
    from adscan_core.directory_locale import vocabulary  # noqa: PLC0415

    return vocabulary().value_is_prose(text)


def _names_service_sources(line: str) -> bool:
    match = _NAME_SERVICE_LINE.match(line or "")
    if match is None:
        return False
    tokens = [t for t in re.split(r"[\s\[\]=!]+", match.group("sources").strip()) if t]
    return bool(tokens) and all(t.lower() in _NAME_SERVICE_SOURCES or t.lower() in _NAME_SERVICE_ACTIONS for t in tokens)


def structural_exclusion(
    value: str, *, line: str = "", rule_name: str = "", variable: str | None = None
) -> str | None:
    """Why ``value`` is provably no typed secret, or ``None`` when it may be one.

    Narrow on purpose: a GUID or a dotted name after a password label is kept (a
    generated password can be a GUID); only the shapes that cannot hold a secret a
    person typed, or that no credential label introduces, are set aside.
    """
    text = value.strip()
    if _TEMPLATE_SLOT.match(text):
        return EXCLUSION_TEMPLATE_SLOT
    if _VARIABLE_REFERENCE.match(text):
        return EXCLUSION_VARIABLE_REFERENCE
    if _MASKED.match(text):
        return EXCLUSION_MASKED
    if rule_name in UNLABELLED_GUID_RULES and _GUID.match(text):
        return EXCLUSION_UNLABELLED_GUID
    if _is_native_prose(text):
        return EXCLUSION_NATIVE_PROSE
    if variable and _PASSWORD_METADATA_LABEL.search(variable):
        return EXCLUSION_PASSWORD_METADATA
    if line and _names_service_sources(line):
        return EXCLUSION_NAME_SERVICE_SOURCES
    if line and _DOTTED_NAME.match(text):
        for match in _BARE_KEY_LABEL.finditer(line):
            if match.group("value") == text:
                return EXCLUSION_LOOKUP_KEY
    return None
