"""Single source of truth for "does this directory attribute disclose a secret?".

Three producers ask that question about the same data — the authenticated LDAP
description sweep (``cli/ldap.py``, finding ``ldap_user_description_password_leak``),
the unauthenticated LDAP/SAMR enrichment sweep
(``services/unauth_enrichment_service.py``, feeding ``user_description_credential_leak``
and the operator's "N sensitive" counter), and any future consumer. They used to
carry two independent copies of one bare-substring regex::

    (?i)password|pwd|pass|secret|cred|key|p@ss|p4ss

which reported a leaked credential on every Active Directory domain in
existence: ``key`` matches inside ``Key Distribution Center Service Account``,
the description Windows itself writes on ``krbtgt``. The finding reached the
client report as a MEDIUM with remediation "rotate those accounts' passwords" —
on krbtgt that invalidates every Kerberos ticket in the domain.

The rule this module implements
-------------------------------

A value discloses a credential when one of these holds:

1. **The attribute is a password attribute.** ``userPassword`` and
   ``unixUserPassword`` exist to hold a password; any non-empty readable value
   is a disclosure and no keyword is required. (The old blob-keyword rule
   missed these unless the password itself happened to contain the letters
   "pass" — a leaked plaintext password going unreported.)

2. **A credential keyword AND an accompanying value.** A free-text attribute
   (``description`` / ``info`` / ``comment``) must contain both a keyword from
   :data:`_KEYWORD_PATTERNS` *and* evidence that a secret travels with it:
   either an explicit assignment (``Password : Heartsbane``, ``pwd=Summer24``,
   ``password is aRt$Lp#7t*VQ!3``) or a high-entropy token anywhere in the
   value. A keyword on its own is prose, not a leak — "user must change
   password at next logon" discloses nothing.

Token choices, and what was dropped
-----------------------------------

Word boundaries alone do not save every token, so each one was judged on
whether it can still carry signal once anchored:

* ``key`` — **dropped as a standalone token.** ``\\bkey\\b`` still matches the
  krbtgt description word-for-word, and otherwise matches "Key Account
  Manager", "low-key", "keyholder". It survives only in the compound forms
  that genuinely name a secret (``API key``, ``SSH key``, ``private key``,
  ``pre-shared key``…), which no stock Windows description contains.
* ``pass`` — **dropped as a standalone token.** Unanchored it matched
  "bypass", "passive", "compass"; anchored it matches the ordinary English
  word ("building pass", "season pass"). Every credential spelling it was
  meant to catch is covered by the ``passw`` prefix (password, passwords,
  passwd, Passwort, Passw0rd) plus the explicit leet spellings.
* ``cred`` — **narrowed to ``credential(s)``.** Bare ``cred`` matched "credit",
  "Credit Control", "credo".
* ``secret`` — **kept, but anchored on both sides.** A left-anchored ``secret``
  matches "Secretary" and "Secretaría", which are common job titles in a
  description field.
* ``password`` / ``pwd`` / ``p@ss`` / ``p4ss`` — **kept.** ``password`` becomes
  the ``passw`` prefix so it still covers suffixed spellings; the leet forms
  are listed explicitly so that plain ``pass`` cannot slip back in through a
  character class.

Localisation
------------

Both halves of this detector are locale-aware, because a Spanish or German
domain is not a rounding error:

* The non-English words for "password" come from the directory-locale
  registry (``adscan_core/directory_locale/locales/``), one data module per
  language: ``contraseña``, ``Kennwort``, ``wachtwoord``, ``senha``,
  ``mot de passe``, ``hasło``, ``lösenord``, ``salasana``, ``密碼``/``密码``,
  ``パスワード``, ``비밀번호``, ``пароль``, ``كلمة المرور``, ``पासवर्ड`` and the rest.
  This module holds none itself; a new language is a data module, not an edit
  here. Deliberately absent in every language: the words meaning *key*
  (``clave``, ``clé``, ``Schlüssel``, ``金鑰``) — those appear verbatim in the
  localised krbtgt description, which is the exact false positive this module
  exists to kill.
* The registry also supplies the full-width separators (``：``/``＝``), the
  connectors that join a label to its value (``為``, ``は``, ``는``, ``ist``,
  ``هي``), each label's word boundaries (German compounds join on the left,
  Chinese needs none), and the scripts' rules: Python's ``\b`` treats a Han
  character as a word character, so every Latin keyword is bounded by a
  script-aware boundary instead (``管理員pwd:X`` used to be missed). A value
  stops at the first letter of a script that runs into Latin text, so
  ``密碼是否過期`` is prose, not a leak; a value made only of letters of
  another registered script (``пароль: истекает``) is prose too; and the
  invisible bidirectional marks of right-to-left text are removed first.
* Built-in accounts are recognised by **RID**, never by description text. The
  krbtgt description is localised in every install; its RID is 502 everywhere.
  ``Administrator`` (500) and ``Guest`` (501) can also be renamed by policy, so
  matching their name would fail on precisely the hardened domains that matter.
  On a built-in account, prose plus an assignment is not enough — only a
  high-entropy token is, because the operating system authors those strings and
  never writes a credential into one.

None of this suppresses the real finding. A password written into any
account's description — including a built-in's — still fires, and the two true
positives this detector was built against (``Just in case I forget my password
is aRt$Lp#7t*VQ!3``; ``Samwell Tarly (Password : Heartsbane)``) both still
report.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Mapping

from adscan_core.directory_locale import registry_generation, vocabulary

__all__ = [
    "CredentialDisclosure",
    "PASSWORD_ATTRIBUTES",
    "detect_credential_disclosure",
    "is_builtin_principal",
    "is_non_loginable_principal",
    "rid_from_sid",
    "scan_attribute_values",
]


#: LDAP attributes whose whole purpose is to hold a password. A readable
#: non-empty value in one of these is a disclosure on its own.
PASSWORD_ATTRIBUTES: frozenset[str] = frozenset(
    {"userpassword", "unixuserpassword", "ms-mcs-admpwd", "mcsadmpwd"}
)

#: Highest RID reserved for built-in principals. Windows starts issuing RIDs to
#: real objects at 1000; everything below is created by the operating system
#: (500 Administrator, 501 Guest, 502 krbtgt, 503 DefaultAccount,
#: 504 WDAGUtilityAccount, 512+ the built-in groups).
_BUILTIN_RID_CEILING = 1000

#: Built-in accounts whose sAMAccountName Windows never localises or renames,
#: used only when no SID is available to read a RID from.
_BUILTIN_NAMES: frozenset[str] = frozenset(
    {"krbtgt", "defaultaccount", "wdagutilityaccount"}
)

# ---------------------------------------------------------------------------
# Keyword vocabulary
# ---------------------------------------------------------------------------

#: English keywords. ``{L}`` / ``{R}`` are word boundaries that also hold next
#: to a letter of a script that runs into Latin text (``管理員pwd:X``,
#: "administrator pwd", has no ``\b`` before ``pwd`` because Python counts a Han
#: character as a word character). Every other language comes from the
#: directory-locale registry: this module holds no word of its own outside
#: English (``adscan_core/directory_locale/locales/``).
_ENGLISH_KEYWORD_PATTERNS: tuple[str, ...] = (
    # password / passwords / passwd / Passwort / Passw0rd / passwörter
    r"{L}passw",
    r"{L}pass[\s\-_]?phrase{R}",
    r"{L}pwd(?:s)?{R}",
    r"{L}pw{R}",
    # Explicit leet spellings. Listed literally rather than as a character
    # class so that plain "pass" can never re-enter through the back door.
    r"{L}p@ss",
    r"{L}p4ss",
    r"{L}pa\$\$",
    r"{L}p@\$\$",
    r"{L}pa55",
    r"{L}p4\$\$",
    # Anchored on the right so "Secretary" / "Secretaría" do not match.
    r"{L}secrets?{R}",
    r"{L}credentials?{R}",
    # "key" only in the compounds that actually name a secret.
    r"{L}(?:api|ssh|gpg|pgp|secret|private|access|licen[sc]e|master|recovery|"
    r"pre[\s\-]?shared|shared)[\s\-_]?keys?{R}",
    r"{L}keypass{R}",
)

#: English words joining a label to its value in a sentence. The registry adds
#: each language's own (``es``, ``ist``, ``هي``) and the particles that attach
#: to the label (``為``, ``は``, ``는``).
_ENGLISH_CONNECTORS: tuple[str, ...] = ("is", "are")

#: The English keyword words, so a keyword cannot serve as its own evidence.
#: Every registered label (and each long word of a multi-word label) joins
#: them from the registry.
_ENGLISH_BARE_WORDS: frozenset[str] = frozenset(
    {
        "credential", "credentials", "key", "keys", "pass", "passphrase",
        "passwd", "password", "passwords", "pw", "pwd", "pwds", "secret",
        "secrets",
    }
)


@dataclass(frozen=True)
class _Patterns:
    """The detector's patterns compiled for one set of directory locales."""

    keyword_re: "re.Pattern[str]"
    assignment_re: "re.Pattern[str]"
    token_split_re: "re.Pattern[str]"
    bare_words: frozenset[str]
    value_trim: str
    token_trim: str


@lru_cache(maxsize=4)
def _patterns_for(generation: int) -> _Patterns:
    """Compile the detector for the registry generation (the cache key)."""
    del generation
    vocab = vocabulary()
    english = tuple(
        pattern.replace("{L}", vocab.left_boundary).replace("{R}", vocab.right_boundary)
        for pattern in _ENGLISH_KEYWORD_PATTERNS
    )
    # Every registered word for "password", each with the boundaries its
    # script and its data call for. Account words are deliberately NOT
    # keywords, for the same reason ``username`` is not one in English: naming
    # an account discloses no secret.
    keywords = "|".join(part for part in (*english, vocab.password_pattern) if part)
    marks = vocab.assignment_mark_class
    spaced = "|".join(
        re.escape(word) for word in (*_ENGLISH_CONNECTORS, *vocab.spaced_connectors)
    )
    glued = vocab.glued_connector_pattern
    # Separators an operator actually types between the label and the secret.
    # A bare hyphen is only accepted when surrounded by whitespace, so
    # "Password-Reset-Portal" is not read as an assignment. A glued connector
    # (預設密碼為P@ssw0rd) joins with or without spaces.
    separator = (
        rf"(?:\s*(?:[{marks}]+|->|=>|\|)\s*|\s*/\s*|\s+(?:{spaced})\s*[:=]?\s+"
        + (rf"|\s*(?:{glued})\s*[{marks}]?\s*" if glued else "")
        + r"|\s+[-\u2013\u2014]\s+)"
    )
    # A value ends at whitespace, and also at the first letter of a script that
    # runs into Latin text or a punctuation mark of the sentence around it:
    # ``密碼：Qz7!kLm2Rx9，請登入後變更`` yields ``Qz7!kLm2Rx9``. A secret is
    # typed on an ASCII layout in practice, and this is what stops
    # ``密碼是否過期`` ("whether the password expires") from reading ``否過期``
    # as a value.
    value = rf"(?P<value>[^\s{vocab.value_stop_class}]+)"
    assignment = "(?:" + keywords + r")\w*?" + separator + value
    token_split = (
        rf"[\s,;|{vocab.value_stop_class}"
        + "".join(re.escape(char) for char in vocab.equals_marks)
        + "]+"
    )
    return _Patterns(
        keyword_re=re.compile(keywords, re.IGNORECASE | re.UNICODE),
        assignment_re=re.compile(assignment, re.IGNORECASE | re.UNICODE),
        token_split_re=re.compile(token_split),
        bare_words=_ENGLISH_BARE_WORDS | vocab.bare_words,
        value_trim=_ASCII_VALUE_TRIM + vocab.value_delimiters + vocab.opening_delimiters,
        # A token also loses the assignment mark glued to it: "Password:" is
        # the keyword, not a secret-shaped token ("Password: expires" used to
        # fire on the colon alone).
        token_trim=_ASCII_VALUE_TRIM
        + vocab.value_delimiters
        + vocab.opening_delimiters
        + ":="
        + vocab.colon_marks
        + vocab.equals_marks,
    )


def _patterns() -> _Patterns:
    return _patterns_for(registry_generation())


#: Words that commonly follow "password:" in prose without being a secret.
#: Deliberately absent: "default", "changeme", "welcome" and friends — those
#: are real passwords far more often than they are filler, and a miss here
#: costs a reported credential.
_NON_SECRET_VALUES: frozenset[str] = frozenset(
    {
        "above", "and", "as", "ask", "at", "below", "blank", "change", "changed",
        "chg", "disabled", "empty", "enabled", "expire", "expired", "expires",
        "expiry", "for", "from", "has", "in", "is", "manager", "must", "n/a",
        "na", "need", "needed", "needs", "never", "next", "no", "none", "not",
        "ok", "on", "pending", "policy", "portal", "protected", "rerequired",
        "require", "required", "requirement", "reset", "resets", "rotate",
        "rotated", "rotation", "same", "see", "self", "service", "set", "tbd",
        "the", "this", "to", "todo", "unknown", "unset", "until", "user",
        "vault", "was", "will", "with", "yes",
    }
)

#: Trimmed from both ends of a candidate value before it is judged. The
#: registry adds each language's sentence punctuation (full-width comma,
#: corner brackets, the Arabic comma, the Devanagari danda).
_ASCII_VALUE_TRIM = " \t\"'`()[]{}<>,;.!?*\u00ab\u00bb\u201c\u201d"

_HIGH_ENTROPY_BLOB_RE = re.compile(r"\A[A-Za-z0-9+/=_\-]{16,}\Z")


def _is_bare_keyword(token: str) -> bool:
    """Return ``True`` when the token is the keyword word and nothing more.

    Matching is on the WHOLE token, never a substring: ``P@ssw0rd`` and
    ``Password123`` are among the most common passwords an admin writes into a
    description, and rejecting any value that merely contains "pass" would drop
    exactly those.
    """
    patterns = _patterns()
    return token.strip(patterns.value_trim).casefold() in patterns.bare_words


@dataclass(frozen=True)
class CredentialDisclosure:
    """One attribute value judged to disclose a credential.

    Attributes:
        field: The attribute the value came from (``description``,
            ``userPassword``, ...).
        value: The attribute value, verbatim.
        reason: Why it was reported — ``password_attribute`` (the attribute is
            a password field), ``assignment`` (a keyword followed by a value),
            or ``secret_token`` (a keyword plus a high-entropy token).
        keyword: The keyword that matched, empty for ``password_attribute``.
    """

    field: str
    value: str
    reason: str
    keyword: str = ""


def rid_from_sid(sid: str | None) -> int | None:
    """Return the trailing RID of a SID string, or ``None`` when unreadable."""
    if not sid:
        return None
    try:
        return int(str(sid).strip().rstrip("/").rsplit("-", 1)[-1])
    except (ValueError, IndexError):
        return None


def is_builtin_principal(
    *, samaccountname: str = "", object_sid: str = "", rid: int | None = None
) -> bool:
    """Return ``True`` when the principal is created by Windows, not an admin.

    Identity is taken from the RID whenever one is available — ``Administrator``
    (500) and ``Guest`` (501) are renameable by policy and were localised in
    older installs, so their names are not a reliable key. The name list is a
    fallback for callers that have no SID, and holds only the names Windows
    never localises.
    """
    effective_rid = rid if rid is not None else rid_from_sid(object_sid)
    if effective_rid is not None:
        return effective_rid < _BUILTIN_RID_CEILING
    return str(samaccountname or "").strip().lower() in _BUILTIN_NAMES


#: sAMAccountName of the primary KDC service account (RID 502) and the per-RODC
#: KDC accounts (``krbtgt_<numeric-tag>``), matched case-insensitively. These
#: exist ONLY so the KDC can encrypt/decrypt tickets; they are disabled for
#: interactive/network logon by design and always answer an AS-REQ with
#: ``KDC_ERR_CLIENT_REVOKED``, so a TGT-logon verification can never pass for
#: them even when the secret is valid by construction (e.g. recovered via a
#: successful DRSUAPI replication).
_RODC_KRBTGT_RE = re.compile(r"\Akrbtgt(?:_\d+)?\Z", re.IGNORECASE)


def is_non_loginable_principal(samaccountname: str | None) -> bool:
    """Return ``True`` when the principal can never pass a TGT-logon check.

    Covers the accounts whose secret is legitimate but for which an AS-REQ is
    guaranteed to be refused, so credential VERIFICATION must be skipped and the
    secret trusted by construction:

    - ``krbtgt`` — the KDC service account (RID 502), disabled for logon.
    - ``krbtgt_<digits>`` — the per-RODC KDC accounts, likewise non-loginable.
    - Machine accounts (``<host>$``) — computer accounts do not perform an
      interactive/network AS-REQ the way a user does; ADscan already skips hash
      CRACKING for them, and their secret is trusted by construction when it is
      recovered from replication or the SAM.

    Note this is NARROWER than :func:`is_builtin_principal`: the built-in
    ``Administrator`` (RID 500) and ``Guest`` (RID 501) ARE loginable and must
    still be verified — do not use the built-in predicate to gate verification.

    Args:
        samaccountname: The account's sAMAccountName (with or without a trailing
            ``$`` for machine accounts); ``None``/empty returns ``False``.

    Returns:
        ``True`` when a TGT-logon verification is pointless and must be skipped.
    """
    name = str(samaccountname or "").strip()
    if not name:
        return False
    if name.endswith("$"):
        return True
    return bool(_RODC_KRBTGT_RE.match(name))


def _character_classes(token: str) -> int:
    """Return how many of lower / upper / digit / symbol the token spans."""
    classes = 0
    if any(c.islower() for c in token):
        classes += 1
    if any(c.isupper() for c in token):
        classes += 1
    if any(c.isdigit() for c in token):
        classes += 1
    if any(not c.isalnum() for c in token):
        classes += 1
    return classes


def looks_like_secret_token(token: str) -> bool:
    """Return ``True`` when the token has the shape of a real secret.

    Deliberately conservative: this is the ONLY evidence accepted on a built-in
    account, and the only evidence accepted when the keyword and the value are
    not adjacent. An ordinary capitalised word ("Heartsbane") does not qualify
    here — it qualifies through the assignment form instead, where the
    surrounding ``Password :`` supplies the missing signal.
    """
    token = token.strip(_patterns().value_trim)
    if len(token) < 6:
        return False
    if _is_bare_keyword(token):
        return False
    classes = _character_classes(token)
    if len(token) >= 6 and classes >= 3:
        return True
    if (
        len(token) >= 10
        and any(c.isdigit() for c in token)
        and any(c.isupper() for c in token)
    ):
        return True
    return bool(
        len(token) >= 16
        and _HIGH_ENTROPY_BLOB_RE.match(token)
        and any(c.isdigit() for c in token)
    )


def _find_secret_token(text: str) -> str:
    """Return the first secret-shaped token in the text, or ``""``.

    Tokens split on whitespace and ASCII list punctuation, and also on a letter
    of a script that runs into Latin text and on sentence punctuation, so
    ``預設密碼為P@ssw0rd`` yields ``P@ssw0rd`` rather than one token glued to the
    Chinese around it.
    """
    patterns = _patterns()
    for raw in patterns.token_split_re.split(text):
        token = raw.strip(patterns.token_trim)
        if token and looks_like_secret_token(token):
            return token
    return ""


def _find_assignment_value(text: str) -> str:
    """Return the value a keyword assigns in the text, or ``""``.

    ``Samwell Tarly (Password : Heartsbane)`` yields ``Heartsbane``;
    ``Password Reset Portal`` yields nothing, because no separator stands
    between the keyword and the following word.
    """
    patterns = _patterns()
    for match in patterns.assignment_re.finditer(text):
        value = (match.group("value") or "").strip(patterns.value_trim)
        if len(value) < 4:
            continue
        if value.lower() in _NON_SECRET_VALUES:
            continue
        if _is_bare_keyword(value):
            continue
        # A word in the estate's own script (``пароль: истекает``, "expires")
        # is prose, never a secret typed on a keyboard.
        if vocabulary().value_is_prose(value):
            continue
        return value
    return ""


def detect_credential_disclosure(
    field: str, value: str, *, builtin: bool = False
) -> CredentialDisclosure | None:
    """Judge one attribute value. Returns ``None`` when nothing is disclosed.

    Args:
        field: The attribute name the value came from.
        value: The attribute value.
        builtin: ``True`` when the owning principal is a Windows built-in (see
            :func:`is_builtin_principal`). Raises the bar to a high-entropy
            token, because a stock description is written by the operating
            system and its wording differs per install language.
    """
    text = str(value or "").strip()
    if not text:
        return None

    if str(field or "").strip().lower().replace("_", "-") in PASSWORD_ATTRIBUTES:
        return CredentialDisclosure(field=field, value=text, reason="password_attribute")

    # Right-to-left text wraps a Latin password in invisible bidirectional
    # marks; they are never part of the secret.
    scan_text = vocabulary().strip_ignorable(text)
    keyword_match = _patterns().keyword_re.search(scan_text)
    if not keyword_match:
        return None
    keyword = keyword_match.group(0)

    token = _find_secret_token(scan_text)
    if token:
        return CredentialDisclosure(
            field=field, value=text, reason="secret_token", keyword=keyword
        )
    if builtin:
        return None
    if _find_assignment_value(scan_text):
        return CredentialDisclosure(
            field=field, value=text, reason="assignment", keyword=keyword
        )
    return None


def scan_attribute_values(
    fields: Mapping[str, str], *, builtin: bool = False
) -> list[CredentialDisclosure]:
    """Judge every attribute of one principal, in the order given."""
    disclosures: list[CredentialDisclosure] = []
    for field_name, raw in fields.items():
        hit = detect_credential_disclosure(field_name, raw, builtin=builtin)
        if hit is not None:
            disclosures.append(hit)
    return disclosures
