"""Turn CredSweeper ``Candidate`` objects into ADscan's grouped findings.

The one place a CredSweeper result becomes a credential VALUE. Both scan seams
(the path scan in ``credsweeper_service`` and the in-memory byte scan in
``credsweeper_library_service``) call :func:`normalize_credsweeper_candidates`;
neither walks ``line_data_list`` itself.

Why it exists: a CredSweeper rule may carry several patterns, and every pattern
that matched adds a ``LineData`` to the candidate. Only ONE of them is the
secret. ``ID_PAIR_PASSWD_PAIR`` matches ``account: svc_app password: <secret>``
and returns the password (its first pattern) AND the account name (its second
pattern). Treating every ``LineData`` as a credential value turned the account
name into a password candidate, and it was then sprayed against every domain
account. The same holds for the vendor's ``multi`` rules (``AWS Multi`` returns
the key id beside the secret key).

So each multi-pattern rule declares, in :data:`PAIRED_RULE_SECRET_PATTERN`,
which of its patterns carries the secret; the others are context about the
secret (the account it belongs to, the key id it pairs with) and never become a
value. The account named by a pair is still recovered for the report: the
principal-attribution SSOT (``extract_adjacent_principal``) reads it from the
finding's own line. A rule with several patterns that is missing from the map
keeps only its first pattern's match (CredSweeper's primary), and
``tests/unit/services/test_credsweeper_paired_findings.py`` fails until it is
declared, so a vendor upgrade cannot add a pair rule silently.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from adscan_internal.services.credential_label_engine import trim_value_delimiters

__all__ = [
    "PAIRED_RULE_SECRET_PATTERN",
    "GroupedFindings",
    "normalize_credsweeper_candidates",
    "secret_line_data",
]

GroupedFindings = Dict[str, List[Tuple[str, Optional[float], str, int, str]]]

#: Rule name -> index (into the rule's ``values``) of the pattern whose match is
#: the secret. Every rule with more than one pattern, in the vendor ruleset and
#: in ``custom_config.yaml``, is listed here; the structural test reads both
#: rule files to keep it complete.
PAIRED_RULE_SECRET_PATTERN: dict[str, int] = {
    # type: pattern with two values. Pattern 0 is the password, pattern 1 the
    # account it belongs to (id, login, account, user...).
    "ID_PAIR_PASSWD_PAIR": 0,
    # type: multi. Pattern 0 is the public identifier, pattern 1 the secret.
    "AWS Multi": 1,  # access key id -> secret access key
    "Alibaba Multi": 1,  # access key id -> access key secret
    "Google Multi": 1,  # OAuth client id -> client secret
    "Twilio Multi": 1,  # account SID -> auth token
    "JWK": 1,  # "kty" member -> private key material ("d" / "k")
}

#: Below this length a match is a fragment, never a secret worth reporting.
_MIN_VALUE_LENGTH = 3


def _pattern_index(candidate: Any, line_data: Any, position: int) -> int:
    """The index of the rule pattern ``line_data`` matched, else its position."""
    patterns = list(getattr(candidate, "patterns", None) or [])
    pattern = getattr(line_data, "pattern", None)
    if pattern is not None:
        for index, candidate_pattern in enumerate(patterns):
            if candidate_pattern is pattern:
                return index
        for index, candidate_pattern in enumerate(patterns):
            if getattr(candidate_pattern, "pattern", None) == getattr(pattern, "pattern", object()):
                return index
    return position


def secret_line_data(candidate: Any) -> list[Any]:
    """The ``LineData`` of ``candidate`` that carry its secret.

    A single-pattern rule returns all its matches (each is a secret). A
    multi-pattern rule returns only the matches of the pattern declared as the
    secret in :data:`PAIRED_RULE_SECRET_PATTERN` (the first pattern when the
    rule is not declared): the other patterns are context, never a value.
    """
    line_data_list = list(getattr(candidate, "line_data_list", None) or [])
    if len(line_data_list) <= 1:
        return line_data_list
    patterns = list(getattr(candidate, "patterns", None) or [])
    rule_name = str(getattr(candidate, "rule_name", "") or "")
    if len(patterns) <= 1 and rule_name not in PAIRED_RULE_SECRET_PATTERN:
        return line_data_list
    secret_index = PAIRED_RULE_SECRET_PATTERN.get(rule_name, 0)
    return [
        line_data
        for position, line_data in enumerate(line_data_list)
        if _pattern_index(candidate, line_data, position) == secret_index
    ]


def normalize_credsweeper_candidates(
    candidates: list[Any],
    *,
    drop_ml_none: bool,
) -> GroupedFindings:
    """Group CredSweeper candidates by rule into ``(value, ml, line, num, path)``.

    Only the secret of each candidate becomes a value (:func:`secret_line_data`).
    In East Asian text the value runs into the sentence around it
    (``Qz7!kLm2Rx9，請登入後變更``), so the value is cut at the first sentence
    delimiter. Duplicates of ``(rule, value, line, path)`` are kept once.
    """
    findings: GroupedFindings = {}
    seen_credentials: set[Tuple[str, str, int, str]] = set()

    for candidate in candidates:
        rule_name = str(getattr(candidate, "rule_name", "") or "")
        ml_probability = getattr(candidate, "ml_probability", None)
        if drop_ml_none and ml_probability is None:
            continue
        try:
            if ml_probability is not None:
                ml_probability = float(ml_probability)
        except (TypeError, ValueError):
            ml_probability = None
        findings.setdefault(rule_name, [])

        for line_data in secret_line_data(candidate):
            value = trim_value_delimiters(str(getattr(line_data, "value", "") or ""))
            context_line = str(getattr(line_data, "line", "") or "")
            file_path = str(getattr(line_data, "path", "") or "")
            try:
                line_num = int(getattr(line_data, "line_num", 0) or 0)
            except (TypeError, ValueError):
                line_num = 0
            if not value or len(value) < _MIN_VALUE_LENGTH:
                continue
            dedup_key = (rule_name, value, line_num, file_path)
            if dedup_key in seen_credentials:
                continue
            seen_credentials.add(dedup_key)
            findings[rule_name].append((value, ml_probability, context_line, line_num, file_path))
    return findings
