"""Client-targeted custom wordlist / variation builder — modular, reusable core.

This service turns data ADscan already persists (domain FQDN + NetBIOS, company,
OU/city tokens, sAMAccountNames, ``description``/``info`` free-text, computer
``dNSHostName``, per-object ``whenCreated``) into a small, client-tuned candidate
list. The dominant real-world AD password shape is
``Capital + client-word + date/number [+ symbol]``; popular lists (rockyou,
hashmob) carry the mangling half but never the *client-word* half. That half is
derivable from the environment, and this module derives it.

One core generator, two use cases:

* **Offline crack** (kerberoast / AS-REP / NTLM) — no lockout cost, recall is the
  only objective. ``for_crack`` writes ``base.txt`` (un-mangled seed words for a
  hashcat rule file to mangle) + ``literal.txt`` (pre-expanded calendar forms a
  rule engine cannot synthesize because it does not know the *client* year/word).
* **Online spray** — ``for_spray`` returns the mined base-word set to feed the
  EXISTING spray plan builders (``build_variation_spray_plan`` /
  ``build_adaptive_year_spray_plan``), which keep their lockout + policy filtering.

Design boundaries (do NOT reinvent — this module wraps, it does not fork):

* Mangling (case / year suffix / symbol / leet) is owned by
  :func:`adscan_internal.services.password_variation_generator.generate_variations`.
  This module produces the *seed words* it mangles, never a second mangler.
* Year token parse / replace / epoch->year math is owned by
  :mod:`adscan_internal.services.password_year_variant_service`. The whenCreated
  date-seed logic here reuses that SSOT, never a second year parser.
* Per-user spray targeting + policy/lockout filtering stays in the spray plan
  services. This module only feeds base words in.

whenCreated is a **SEED, never a FILTER** for the offline crack list (spec §10):
offline cracking has no lockout cost and hashcat rejects non-matching candidates
for free, so the correct bias is recall — add likely dates (creation band + recent
band), never remove candidates. Policy/date filtering stays in the spray path only,
where the lockout cost is real.

The CORE (``mine_base_words`` / ``seed_dates_for`` / ``build_generation_spec`` /
``render_literal_lines``) is pure: no I/O, no network, no ``datetime.now()`` — the
current year is injected so L1 tests are deterministic. The adapters
(``for_crack`` / ``for_spray``) and the workspace loader are the only I/O.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
from typing import Any, Iterable, Iterator, Literal, Sequence
import unicodedata

# The wordlist path layout is shared with the workspace delete (CLI, platform
# and its worker), which cannot import this module, so it lives in adscan_core.
from adscan_core.graph_file_reader import inventory_dir_in
from adscan_core.custom_wordlist_paths import custom_wordlist_dir
from adscan_core.inventory_stream import iter_inventory_records

# LOCALE_PACKS is served lazily by the package's module __getattr__, which
# pylint cannot see.
from adscan_core.password_locales import (  # pylint: disable=no-name-in-module
    LOCALE_PACKS,
    romanize_pair,
    base_pack,
    calendar_tokens,
    keyboard_crack_candidates,
    keyboard_phrase_words,
    licensed_passwords,
    licensed_spray_passwords,
    resolve_packs,
)
from adscan_core.password_locales.calendar_words import ascii_fold, calendar_seed_words

from adscan_core.password_context.org_context import org_observations
from adscan_core.password_context.ranking import rank_candidates
from adscan_core.password_context.service_vocabulary import service_words

from adscan_internal.services.password_year_variant_service import (
    epoch_seconds_to_year,
)


# ---------------------------------------------------------------------------
# Constants — the always-on baseline word model (spec §5, layer 1 + 3)
# ---------------------------------------------------------------------------
#
# These are module-level so the pure core is self-contained and L1-testable
# without file I/O. The static asset files (assets/wordlists/custom/*.txt) and
# richer localization packs referenced in the spec are a LATER PR concern; this
# constant is the single source of truth for the baseline until then.

# Layer 1 — universally common corporate passwords (un-mangled seed words; the
# rule engine / generate_variations adds case/digit/symbol/leet).
BASELINE_WORDS: tuple[str, ...] = (
    "welcome",
    "password",
    "passw0rd",
    "changeme",
    "letmein",
    "company",
    "admin",
    "secret",
    "temp",
    "login",
)

# Seasons and months: English from the base pack, plus each locale pack's own
# (spec §5, layer 3). The packs are data in ``adscan_core.password_locales``;
# which ones a domain gets is decided by the environment language profile
# (``environment_language_profile``, through ``password_locale_selection``).
SEASONS_EN: tuple[str, ...] = tuple(
    ascii_fold(word).lower() for entry in base_pack().seasons for word in entry
)
SEASONS_ES: tuple[str, ...] = LOCALE_PACKS["es"].season_words

# Keyboard walks — never carry a year, so they are seed words only.
KEYBOARD_WALKS: tuple[str, ...] = (
    "qwerty",
    "qwertyuiop",
    "1qaz2wsx",
    "zaq12wsx",
    "asdfgh",
    "1q2w3e4r",
    "qazwsx",
)

# Each locale pack's seed words, keyed by pack code. Derived from the registry
# so a pack is declared once.
LOCALIZATION_PACKS: dict[str, tuple[str, ...]] = {
    code: pack.seed_words for code, pack in LOCALE_PACKS.items()
}

# Client-word provenances that name the organisation itself. Their
# calendar-era forms with a separator (``moe@115``) are the corporate shape
# worth pre-expanding; every other seed word only gets the plain form.
_ORG_PROVENANCES: frozenset[str] = frozenset({"domain", "netbios", "company", "extra"})
# How many of the most recent band years get the separator forms.
_ORG_FORM_RECENT_YEARS = 3
# How many organisation words lead the spray shortlist with calendar-era forms.
_SPRAY_ORG_WORDS = 3

# Months (calendar concatenation fodder — English + Spanish).
_MONTHS: tuple[str, ...] = (
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
    "enero",
    "febrero",
    "marzo",
    "abril",
    "mayo",
    "junio",
    "julio",
    "agosto",
    "septiembre",
    "octubre",
    "noviembre",
    "diciembre",
)

# TLD-like final domain labels to drop when deriving a company word from an FQDN.
_DOMAIN_TLD_LABELS: frozenset[str] = frozenset(
    {
        "local",
        "lan",
        "corp",
        "internal",
        "intranet",
        "ad",
        "com",
        "net",
        "org",
        "edu",
        "gov",
        "io",
        "co",
    }
)

# Stopwords dropped from description/info free-text (English + Spanish, plus
# generic AD-admin boilerplate). Kept small on purpose — the mining cap and the
# free-text priority floor keep noise bounded without an aggressive stoplist.
_STOPWORDS: frozenset[str] = frozenset(
    {
        # English
        "the", "and", "for", "with", "this", "that", "from", "user", "account",
        "service", "group", "member", "please", "not", "use", "used", "all",
        "new", "old", "test", "default", "created", "disabled", "enabled",
        "managed", "built", "role", "team", "office", "email", "mail", "phone",
        "contact", "manager", "admin", "administrator",
        # Spanish
        "cuenta", "usuario", "grupo", "servicio", "para", "con", "del", "las",
        "los", "una", "por", "que", "creado", "correo", "telefono",
    }
)

# Provenance ranks — env-structural beats operator-explicit beats free-text
# (spec §4 guardrail). Lower rank = kept first when the mined set is capped.
# The context-aware sources (spec 2026-11-18 §11.3 A) slot in by how directly
# they name the organisation and its sites: the mail domain names the org like
# the AD domain does; the site a user sits in and the services an account runs
# are high-signal; the postal code and share names sit lowest.
_PROVENANCE_RANK: dict[str, int] = {
    "domain": 0,
    "netbios": 1,
    "mail_domain": 2,
    "company": 2,
    "site_city": 3,
    "site_office": 3,
    "service": 3,
    "ou_city": 3,
    "site_street": 4,
    "site_region": 4,
    "env_hostname": 4,
    "org_group": 5,
    "org_department": 5,
    "site_country": 5,
    "extra": 5,
    "org_title": 6,
    "samaccount": 6,
    "env_description": 7,
    "share_name": 7,
    "site_postcode": 8,
}
_DEFAULT_PROVENANCE_RANK = 9

Provenance = Literal[
    "domain",
    "netbios",
    "mail_domain",
    "company",
    "site_city",
    "site_office",
    "service",
    "ou_city",
    "site_street",
    "site_region",
    "env_hostname",
    "org_group",
    "org_department",
    "site_country",
    "extra",
    "org_title",
    "samaccount",
    "env_description",
    "share_name",
    "site_postcode",
]

# Guardrails.
_MAX_BASE_WORDS = 400
_MIN_TOKEN_LEN = 3
_MIN_YEAR = 1995  # matches password_variation_plan_service._year_from_iso floor
_DEFAULT_YEAR_SWEEP_BACK = 12
_CREATION_BAND_BACK = 1  # years below whenCreated to include (around/before)


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BaseWord:
    """One mined seed word with provenance.

    Attributes:
        word: Normalized (lowercased, accent-stripped, alpha) seed word.
        provenance: Where it came from — drives priority ordering and the
            sidecar provenance report.
        priority: Stable rank; lower is tried/kept first.
    """

    word: str
    provenance: Provenance
    priority: int


@dataclass(frozen=True)
class BaseWordSet:
    """Result of :func:`mine_base_words`.

    Attributes:
        base_words: Ordered, deduped, capped seed words (rules/mangling fodder).
        literals: Full-password-shaped tokens found verbatim in ``description`` /
            ``info`` (e.g. an onboarding password written in a comment). These are
            direct crack candidates — they are NOT re-mangled.
    """

    base_words: tuple[BaseWord, ...] = ()
    literals: tuple[str, ...] = ()

    def words(self) -> tuple[str, ...]:
        """Return just the seed word strings in priority order."""
        return tuple(bw.word for bw in self.base_words)


@dataclass(frozen=True)
class WordlistContext:
    """Inputs to the generator — everything is optional and degrades gracefully.

    v1 ships on existing collector fields (spec §11); missing fields are handled
    without error.

    Attributes:
        domain: Target domain FQDN (e.g. ``essos.local``).
        netbios: NetBIOS short name if known; otherwise derived from ``domain``.
        company: Company/brand word (operator-provided or from ``domains_data``).
        objects: Persisted inventory records (users.json / computers.json
            ``records`` entries) — each a dict with ``samaccountname``,
            ``distinguished_name`` and a ``properties`` sub-dict carrying
            ``whencreated`` / ``description`` / ``info_field`` / ``dnshostname``.
        operator_words: Extra base words the operator supplied (prompt UX is a
            later PR — passed in for now).
        language_packs: Localization pack codes to fold into the baseline
            (e.g. ``("es",)``).
        current_year: Injected current year — keeps the pure core deterministic.
    """

    domain: str = ""
    netbios: str = ""
    company: str = ""
    #: A re-iterable of records: a tuple (tests, a caller's own records) or the
    #: streaming :class:`InventoryRecords` view, which is never materialized.
    objects: Iterable[dict[str, Any]] = ()
    operator_words: tuple[str, ...] = ()
    language_packs: tuple[str, ...] = ()
    current_year: int = 0


@dataclass(frozen=True)
class GenerationSpec:
    """Assembled candidate model (spec §5).

    Attributes:
        seed_words: Un-mangled layer 1-3 words (baseline + client + localization)
            written to ``base.txt`` for a rule engine / ``generate_variations`` to
            mangle (case / digit / symbol / leet).
        literal_lines: Pre-expanded calendar/concat forms + verbatim mined
            literals written to ``literal.txt``. Only forms a rule engine cannot
            synthesize (the *client* year/word) are pre-expanded here.
        dates: The global date band seeded from whenCreated + the recent band.
    """

    seed_words: tuple[str, ...] = ()
    literal_lines: tuple[str, ...] = ()
    dates: tuple[int, ...] = ()


@dataclass(frozen=True)
class LayerFlags:
    """Which of the 3 word-model layers are folded into the spec (spec §5)."""

    baseline: bool = True
    client: bool = True
    localization: bool = True
    pre_expand_calendar: bool = True


@dataclass(frozen=True)
class CrackWordlistArtifact:
    """Paths + counts returned by :func:`for_crack`.

    Attributes:
        base_path: ``base.txt`` — un-mangled seed words (rule fodder).
        literal_path: ``literal.txt`` — pre-expanded calendar/concat + literals.
        sidecar_path: ``<name>_sources.json`` — provenance + counts.
        base_count: Number of seed words written.
        literal_count: Number of literal lines written.
        domain: Target domain the artifact was built for.
    """

    base_path: Path
    literal_path: Path
    sidecar_path: Path
    base_count: int
    literal_count: int
    domain: str


# ---------------------------------------------------------------------------
# Normalization helpers (pure)
# ---------------------------------------------------------------------------
#
# A token from directory data (a name, a description word, an OU, the company)
# is normalized into one OR TWO forms, never silently dropped:
#
# * the **original form** — NFC-composed, lower-cased, with everything but
#   letters (and digits, for seed words) removed, in WHATEVER script it was
#   written: ``王小明`` stays ``王小明``, ``garcía`` stays ``garcía``. This is
#   the form a non-Latin password (``王小明2026``, an OU word in Chinese) needs
#   to be a candidate at all.
# * the **ASCII-folded form** — NFKD, accent-stripped, kept only when it exists
#   AND differs from the original (``garcía`` -> ``garcia``). It is what keeps
#   ``García`` reaching ``Garcia``; a token with no ASCII representation (Han,
#   Cyrillic, Arabic, Greek) simply has no folded form and keeps only its
#   original, it is never discarded for lacking one.
#
# Case variants (upper/cap/leet) are added downstream by the mangler and are a
# no-op on a script without case (Han), where ``str.upper()`` returns the input
# and the mangler's own dedup collapses the duplicate.

# CJK ideographs carry a whole word in one or two characters, so a two-character
# Han/Hiragana/Katakana/Hangul token is as meaningful as a longer Latin one and
# must clear the length floor that is calibrated for Latin.
_IDEOGRAPH_MIN_TOKEN_LEN = 2
# Cap one token's length so an un-segmentable run of CJK free-text (no spaces to
# split on) cannot bloat the list with one enormous candidate.
_MAX_TOKEN_LEN = 32


def _is_ideographic(ch: str) -> bool:
    """Whether ``ch`` is a CJK ideograph or a Japanese/Korean syllable."""
    return (
        "㐀" <= ch <= "鿿"  # CJK Unified (incl. Ext A)
        or "豈" <= ch <= "﫿"  # CJK Compatibility Ideographs
        or "぀" <= ch <= "ヿ"  # Hiragana + Katakana
        or "가" <= ch <= "힣"  # Hangul syllables
        or "\U00020000" <= ch <= "\U0003ffff"  # CJK Unified Ext B and beyond
    )


def _min_len_for(form: str) -> int:
    """The length floor ``form`` must clear (lower for dense CJK scripts)."""
    return _IDEOGRAPH_MIN_TOKEN_LEN if any(_is_ideographic(ch) for ch in form) else _MIN_TOKEN_LEN


def _ascii_fold(text: str, *, allow_digits: bool) -> str:
    """NFKD accent-stripped, ``[a-z]`` (or ``[a-z0-9]``) only — ``""`` with no ASCII."""
    folded = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^a-z0-9]" if allow_digits else r"[^a-z]", "", folded)


def _nfc_keep(text: str, *, allow_digits: bool) -> str:
    """NFC-composed, keeping letters of any script (and digits when asked)."""
    out: list[str] = []
    for ch in unicodedata.normalize("NFC", text):
        category = unicodedata.category(ch)
        if category.startswith("L") or (allow_digits and category.startswith("N")):
            out.append(ch)
    return "".join(out)


def _token_forms(value: str, *, allow_digits: bool) -> tuple[str, ...]:
    """The 1-2 normalized forms of ``value`` — original first, ASCII fold second.

    Returns the original (NFC, any script) and, when distinct and non-empty, the
    ASCII-folded form. Each is filtered by the script-aware length floor and the
    max-length cap. A token in a non-Latin script keeps only its original form;
    it is NEVER dropped for having no ASCII representation.

    Args:
        value: Raw token.
        allow_digits: Keep digits (seed words) or strip them (environment tokens).

    Returns:
        Ordered, deduped normalized forms (possibly empty).
    """
    text = str(value or "").strip().lower()
    if not text:
        return ()
    out: list[str] = []
    for form in (_nfc_keep(text, allow_digits=allow_digits), _ascii_fold(text, allow_digits=allow_digits)):
        if not form or len(form) > _MAX_TOKEN_LEN or len(form) < _min_len_for(form):
            continue
        if form not in out:
            out.append(form)
    return tuple(out)


def _normalize_token(value: str) -> str:
    """The primary (original-script) alpha form of ``value``, or ``""``.

    Single-value convenience over :func:`_token_forms`; the miners offer EVERY
    form, this returns only the first for the few callers that need one string.
    """
    forms = _token_forms(value, allow_digits=False)
    return forms[0] if forms else ""


def _normalize_seed(value: str) -> str:
    """The primary (original-script) alphanumeric form of a seed word, or ``""``.

    Unlike :func:`_normalize_token` (alpha-only, environment tokens), seed words
    legitimately carry digits (``passw0rd``, ``1qaz2wsx``, ``passw0rd2026``), so
    this keeps them. Idempotent: a form it already produced maps to itself.
    """
    forms = _token_forms(value, allow_digits=True)
    return forms[0] if forms else ""


def _split_free_text(value: str) -> list[str]:
    """Tokenize free-text (description/info) on non-word boundaries, any script.

    Splits on Unicode non-word runs (so Han, Cyrillic, Arabic and Greek letters
    stay together, not only Latin), then expands each chunk into its normalized
    forms.

    Args:
        value: Raw free-text field.

    Returns:
        Normalized alpha tokens (original + folded forms) that clear the length
        floor and are not stopwords, in appearance order (deduped).
    """
    raw = str(value or "")
    if not raw:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for chunk in re.split(r"[\W_]+", raw, flags=re.UNICODE):
        for token in _token_forms(chunk, allow_digits=False):
            if token in _STOPWORDS or token in seen:
                continue
            seen.add(token)
            out.append(token)
    return out


def _looks_like_password(value: str) -> bool:
    """Heuristic: does a raw token look like a full password (not a base word)?

    A base word is mangled by rules; a full password is a direct candidate. We
    treat a token as a full password when it is >= 6 chars and mixes character
    classes (letters + digits, or contains a symbol) — the AD-complexity shape.

    Args:
        value: Raw token from description/info.

    Returns:
        ``True`` when the token should be a direct literal candidate.
    """
    token = str(value or "").strip()
    if len(token) < 6:
        return False
    has_alpha = any(c.isalpha() for c in token)
    has_digit = any(c.isdigit() for c in token)
    has_symbol = any(not c.isalnum() for c in token)
    return has_alpha and (has_digit or has_symbol)


def _company_words_from_domain(domain: str) -> list[str]:
    """Derive company/brand seed words from a domain FQDN.

    ``essos.local`` -> ``["essos"]``; multi-label domains keep every non-TLD
    alpha label (e.g. ``ad.contoso.com`` -> ``["contoso"]``).

    Args:
        domain: Domain FQDN.

    Returns:
        Normalized company/brand words (deduped, appearance order).
    """
    words: list[str] = []
    seen: set[str] = set()
    for label in str(domain or "").split("."):
        for norm in _token_forms(label, allow_digits=False):
            if norm in _DOMAIN_TLD_LABELS or norm in seen:
                continue
            seen.add(norm)
            words.append(norm)
    return words


def _ou_city_tokens_from_dn(distinguished_name: str) -> list[str]:
    """Extract OU/city-looking alpha tokens from a distinguishedName.

    ``OU=Barcelona,OU=Users,DC=essos,DC=local`` -> ``["barcelona", "users"]``
    (``DC=`` components are dropped — they are the domain, already mined).

    Args:
        distinguished_name: Object DN.

    Returns:
        Normalized OU tokens (deduped, appearance order).
    """
    dn = str(distinguished_name or "")
    if not dn:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for match in re.finditer(r"OU=([^,]+)", dn, flags=re.IGNORECASE):
        for token in _token_forms(match.group(1), allow_digits=False):
            if token in _STOPWORDS or token in seen:
                continue
            seen.add(token)
            out.append(token)
    return out


def _hostname_prefix_token(dnshostname: str) -> str:
    """Return the normalized alpha prefix of a ``dNSHostName``.

    ``dc01.essos.local`` -> ``dc``; the numeric suffix and domain are dropped.

    Args:
        dnshostname: Computer dNSHostName.

    Returns:
        Normalized alpha host prefix, or ``""``.
    """
    host = str(dnshostname or "").split(".")[0]
    # Strip trailing digits (site/index codes) so ``web03`` -> ``web``.
    host = re.sub(r"\d+$", "", host)
    return _normalize_token(host)


# ---------------------------------------------------------------------------
# whenCreated -> year (reuses password_year_variant_service for epoch values)
# ---------------------------------------------------------------------------


def when_created_to_year(value: object) -> int | None:
    """Resolve a four-digit year from a persisted ``whenCreated`` value.

    Handles the three shapes the collector may persist:

    * LDAP generalizedTime string ``"20220115000000.0Z"`` -> ``2022``.
    * ISO-ish string ``"2022-01-15..."`` -> ``2022``.
    * Epoch-second int/str -> delegated to
      :func:`password_year_variant_service.epoch_seconds_to_year` (single source
      of epoch->year math).

    Args:
        value: Raw ``whencreated`` property value.

    Returns:
        A plausible year in ``[_MIN_YEAR, 9999]``, else ``None``.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None

    # Pure digit run that is not a 4-digit year prefix -> treat as epoch seconds.
    if text.isdigit() and not re.match(r"^(19|20)\d{2}", text):
        return epoch_seconds_to_year(text)

    match = re.match(r"^(19|20)\d{2}", text)
    if match:
        year = int(match.group(0))
        if year >= _MIN_YEAR:
            return year
        return None

    return epoch_seconds_to_year(text)


# ---------------------------------------------------------------------------
# CORE — date seeding (spec §6)
# ---------------------------------------------------------------------------


def seed_dates_for(
    when_created_year: int | None,
    current_year: int,
    *,
    year_sweep_back: int = _DEFAULT_YEAR_SWEEP_BACK,
    creation_band_back: int = _CREATION_BAND_BACK,
    min_year: int = _MIN_YEAR,
) -> list[int]:
    """Seed a candidate year band for one object (spec §6, §10).

    Two independent seed sources, unioned:

    * **Creation band** — ``[when_created_year - creation_band_back ..
      when_created_year]``. Onboarding passwords are set at or just before
      account creation, so the creation contribution is bounded ABOVE by the
      creation year: it never seeds a year *after* creation. This is the
      "around/before, not after" rule.
    * **Recent band** — ``[current_year - year_sweep_back .. current_year]``.
      Passwords rotate forward, so recent years are always plausible regardless
      of when the account was created. This is a distinct seed, not a violation
      of the creation-band rule.

    whenCreated is used as a SEED, never a FILTER (spec §10): for the offline
    crack list the correct bias is recall — we ADD likely dates, we never remove
    candidates. Callers do not exclude anything based on the returned band.

    Args:
        when_created_year: Account creation year, or ``None`` when unknown.
        current_year: Injected current year (never ``datetime.now()``).
        year_sweep_back: Depth of the recent band. Pass the value from
            ``password_variation_plan_service.compute_dynamic_year_sweep_back``
            to key it on real legacy-cohort data.
        creation_band_back: Years below ``when_created_year`` to include.
        min_year: Sanity floor (AD timestamps before this are bogus).

    Returns:
        Sorted, deduped years clamped to ``[min_year, current_year]``.
    """
    years: set[int] = set()

    # Recent band — forward rotation.
    sweep = max(0, int(year_sweep_back))
    for year in range(current_year - sweep, current_year + 1):
        years.add(year)

    # Creation band — around/before creation only (never after).
    if when_created_year is not None:
        back = max(0, int(creation_band_back))
        for year in range(when_created_year - back, when_created_year + 1):
            years.add(year)

    return sorted(y for y in years if min_year <= y <= current_year)


def global_date_band(
    objects: Iterable[dict[str, Any]],
    current_year: int,
    *,
    year_sweep_back: int = _DEFAULT_YEAR_SWEEP_BACK,
) -> list[int]:
    """Union each object's :func:`seed_dates_for` band into one global band.

    hashcat runs a single ``-a 0`` wordlist for all hashes, so per-user year
    targeting is not expressible; the crack list uses the union of every
    object's band (spec §6). The per-user precision stays in the spray path's
    ``build_adaptive_year_spray_plan``.

    Args:
        objects: Persisted inventory records.
        current_year: Injected current year.
        year_sweep_back: Recent-band depth passed through to ``seed_dates_for``.

    Returns:
        Sorted, deduped global year band.
    """
    band: set[int] = set()
    saw_object = False
    for record in objects:
        saw_object = True
        props = record.get("properties") if isinstance(record, dict) else None
        wc_year = None
        if isinstance(props, dict):
            wc_year = when_created_to_year(props.get("whencreated"))
        band.update(
            seed_dates_for(wc_year, current_year, year_sweep_back=year_sweep_back)
        )
    if not saw_object:
        # No inventory -> still seed the recent band so calendar concat works.
        band.update(
            seed_dates_for(None, current_year, year_sweep_back=year_sweep_back)
        )
    return sorted(band)


# ---------------------------------------------------------------------------
# CORE — base-word mining (spec §4)
# ---------------------------------------------------------------------------


def _derive_netbios(context: WordlistContext) -> str:
    """Resolve a NetBIOS word — explicit if provided, else the FQDN first label."""
    explicit = _normalize_token(context.netbios)
    if explicit:
        return explicit
    first_label = str(context.domain or "").split(".")[0]
    return _normalize_token(first_label)


def mine_base_words(context: WordlistContext) -> BaseWordSet:
    """Mine provenance-tagged base words from persisted environment data (spec §4).

    Deterministic: the same context always yields the same ordered set. All words
    are normalized (lowercase, NFKD accent-stripped, alpha-only), deduped, and
    capped at ``_MAX_BASE_WORDS`` with a stable priority order
    (env-structural > operator-explicit > free-text).

    Args:
        context: Populated :class:`WordlistContext`. Missing fields are skipped
            gracefully.

    Returns:
        A :class:`BaseWordSet` with ordered base words and any verbatim literal
        password candidates found in description/info.
    """
    # Collect (word, provenance) with first-seen provenance winning so a token
    # mined from a high-rank source is never demoted by a later low-rank hit,
    # and a per-form frequency so a token seen in many objects (an OU on 300
    # accounts) is ranked above a one-off within its provenance class.
    best_provenance: dict[str, Provenance] = {}
    frequency: Counter[str] = Counter()

    def _offer(word: str, provenance: Provenance) -> None:
        # Offer EVERY normalized form (original script + ASCII fold), so a
        # non-Latin token is a candidate and an accented one keeps both spellings.
        for norm in _token_forms(word, allow_digits=False):
            frequency[norm] += 1
            current = best_provenance.get(norm)
            if current is None or _rank(provenance) < _rank(current):
                best_provenance[norm] = provenance

    # Env-structural (zero prompts, always on).
    for word in _company_words_from_domain(context.domain):
        _offer(word, "domain")
    netbios = _derive_netbios(context)
    if netbios:
        _offer(netbios, "netbios")
    if context.company:
        _offer(context.company, "company")

    literals: list[str] = []
    literals_seen: set[str] = set()

    for record in context.objects:
        if not isinstance(record, dict):
            continue
        sam = record.get("samaccountname") or ""
        # Skip machine accounts — their sAMAccountName ends with ``$`` and the
        # host prefix is mined from dNSHostName instead.
        if sam and not str(sam).endswith("$"):
            _offer(str(sam), "samaccount")

        dn = record.get("distinguished_name") or record.get("distinguishedname") or ""
        for token in _ou_city_tokens_from_dn(str(dn)):
            _offer(token, "ou_city")

        props = record.get("properties")
        if not isinstance(props, dict):
            continue

        host_prefix = _hostname_prefix_token(str(props.get("dnshostname") or ""))
        if host_prefix:
            _offer(host_prefix, "env_hostname")

        # Context-aware org sources (spec 2026-11-18 §11.3 A): the site a user
        # sits in, the business they are in, the services an account runs, its
        # groups and its mail domain. ``org_observations`` maps each directory
        # field to its provenance; ``_offer`` applies the miner's own
        # normalization (every script form), so this reuses the one normalizer
        # rather than the single-form one ``org_observations`` would apply.
        for raw_token, provenance in org_observations(
            record, normalize=lambda value: value, service_words=service_words
        ):
            _offer(raw_token, provenance)  # type: ignore[arg-type]

        for field_name in ("description", "info_field", "info"):
            raw = props.get(field_name)
            if not raw:
                continue
            raw_str = str(raw)
            # A description that carries a verbatim password -> direct literal.
            for chunk in re.split(r"\s+", raw_str.strip()):
                if _looks_like_password(chunk) and chunk not in literals_seen:
                    literals_seen.add(chunk)
                    literals.append(chunk)
            for token in _split_free_text(raw_str):
                _offer(token, "env_description")

    # Operator-provided extras.
    for word in context.operator_words:
        _offer(word, "extra")

    # Rank by provenance quota, then frequency, then word, and cap. Under the cap
    # every word is kept in rank-class order (each class taking all its words,
    # frequency first); over the cap the per-provenance quota keeps every class a
    # share, so on a large estate host prefixes never starve the description and
    # account words out of the list (spec 2026-11-18 §11.2).
    observations = [
        (word, provenance, frequency[word])
        for word, provenance in best_provenance.items()
    ]
    if len(observations) <= _MAX_BASE_WORDS:
        quotas: dict[str, int] | None = {
            provenance: _MAX_BASE_WORDS for _, provenance in best_provenance.items()
        }
    else:
        quotas = None
    ranked = rank_candidates(
        observations,
        provenance_rank=_PROVENANCE_RANK,
        default_rank=_DEFAULT_PROVENANCE_RANK,
        cap=_MAX_BASE_WORDS,
        quotas=quotas,
    )
    base_words = tuple(
        BaseWord(word=r.word, provenance=r.provenance, priority=r.priority)  # type: ignore[arg-type]
        for r in ranked
    )
    return BaseWordSet(base_words=base_words, literals=tuple(literals))


def _rank(provenance: str) -> int:
    """Return the priority rank for a provenance (lower = kept first)."""
    return _PROVENANCE_RANK.get(provenance, _DEFAULT_PROVENANCE_RANK)


# ---------------------------------------------------------------------------
# CORE — the 3-layer word model + generation spec (spec §5)
# ---------------------------------------------------------------------------


def _ordered_packs(language_packs: Sequence[str]) -> list[Any]:
    """The packs of ``language_packs`` in the order given (the profile's, largest share first)."""
    out: list[Any] = []
    for code in language_packs or ():
        for pack in resolve_packs([code]):
            if pack not in out:
                out.append(pack)
    return out


def _baseline_seed_words(language_packs: Sequence[str]) -> list[str]:
    """Assemble layer 1 (baseline) + layer 3 (localization) seed words.

    Each language's month and season names are seed words too (``maerz``,
    ``herbst``), so rule mangling reaches ``Herbst2026!`` without a table here.
    """
    words: list[str] = []
    words.extend(BASELINE_WORDS)
    words.extend(SEASONS_EN)
    words.extend(KEYBOARD_WALKS)
    words.extend(calendar_seed_words(base_pack()))
    for pack in _ordered_packs(language_packs):
        words.extend(pack.season_words)
        words.extend(calendar_seed_words(pack))
        words.extend(pack.seed_words)
    return words


def _pack_literal_passwords(language_packs: Sequence[str]) -> list[str]:
    """Each pack's verbatim candidates: published passwords and keyboard-mapped phrases.

    The keyboard phrases come with their policy-symbol forms
    (``keyboard_crack_candidates``): the CPU rule rung has no symbol append, so
    ``ji32k7au4a83!`` is written here rather than left to the rules.
    """
    packs = resolve_packs(language_packs)
    out: list[str] = []
    for pack in packs:
        out.extend(pack.literal_passwords)
    out.extend(keyboard_crack_candidates(packs))
    # The published, licensed lists come last: the pack's own candidates and the
    # client's words keep priority inside the line budget of the tier.
    out.extend(licensed_passwords(packs))
    return out


def _era_tokens(language_packs: Sequence[str], year: int) -> tuple[str, ...]:
    """The packs' non-Gregorian written forms of ``year`` (``("115",)`` for ROC)."""
    return calendar_tokens(resolve_packs(language_packs), year)


def _org_words(base_words: BaseWordSet) -> list[str]:
    """Client words that name the organisation, highest provenance first."""
    return [bw.word for bw in base_words.base_words if bw.provenance in _ORG_PROVENANCES]


def build_generation_spec(
    base_words: BaseWordSet,
    dates: Sequence[int],
    *,
    language_packs: Sequence[str] = (),
    flags: LayerFlags | None = None,
) -> GenerationSpec:
    """Assemble the 3-layer model into a :class:`GenerationSpec` (spec §5).

    Pre-expand vs leave-to-rules (owner directive — keeps keyspace small):

    * **Pre-expand** (into ``literal_lines``): ONLY calendar concatenation
      ``<word><year>`` and ``<season><year>``, because a rule engine cannot
      synthesize the *client* year. Plus any verbatim mined literals.
    * **Leave to rules** (``seed_words`` only): case toggling, digit suffixes,
      symbol suffixes, leet — ``generate_variations`` /
      ``OneRuleToRuleThemStill`` already cover these at scale; pre-expanding them
      would explode the list for no recall gain.

    Args:
        base_words: Mined client base words (layer 2).
        dates: The global date band (from :func:`global_date_band`).
        language_packs: Localization codes for the baseline/season layers.
        flags: Which layers to include. Defaults to all-on.

    Returns:
        A deterministic :class:`GenerationSpec`.
    """
    flags = flags or LayerFlags()

    seed_words: list[str] = []
    seen: set[str] = set()

    def _add_seed(word: str) -> None:
        for norm in _token_forms(word, allow_digits=True):
            if norm in seen:
                continue
            seen.add(norm)
            seed_words.append(norm)

    if flags.baseline or flags.localization:
        for word in _baseline_seed_words(language_packs):
            _add_seed(word)
    if flags.localization:
        # The packs' keyboard phrases written in their own script (``密碼``,
        # ``台北``): the same phrase typed with the input method ON. Crack-only
        # seed words (this spec feeds the offline list, never the spray
        # shortlist), so the rules and the calendar expansion decorate them
        # like any other word.
        for word in keyboard_phrase_words(resolve_packs(language_packs)):
            _add_seed(word)
    if flags.client:
        for bw in base_words.base_words:
            _add_seed(bw.word)

    date_tuple = tuple(sorted({int(d) for d in dates}))

    literal_lines: list[str] = []
    literals_seen: set[str] = set()

    def _add_literal(line: str) -> None:
        value = str(line or "").strip()
        if value and value not in literals_seen:
            literals_seen.add(value)
            literal_lines.append(value)

    # Verbatim mined literals (onboarding passwords in comments) are direct
    # candidates and are NOT re-mangled.
    for literal in base_words.literals:
        _add_literal(literal)

    # Locale packs' verbatim candidates (published per-country passwords and
    # keyboard-mapped phrases). Their keyboard symbols (``;``, ``/``) are part of the
    # password, so they never pass through the alphanumeric seed normalizer.
    if flags.localization:
        for literal in _pack_literal_passwords(language_packs):
            _add_literal(literal)

    # Calendar concatenation — the one thing rules cannot synthesize.
    if flags.pre_expand_calendar and date_tuple:
        for word in seed_words:
            for year in date_tuple:
                _add_literal(f"{word}{year}")
                _add_literal(f"{word}{str(year)[2:]}")

        # Calendar-era forms (the ROC calendar dates Taiwanese forms 115 for
        # 2026): a rule engine can no more invent that number than the client's
        # Gregorian year. Every seed word gets the plain form; the words that
        # name the organisation also get the separator form (``moe@115``), for
        # the most recent years only, which keeps the list small.
        if flags.localization:
            era_tokens = [t for y in date_tuple for t in _era_tokens(language_packs, y)]
            for word in seed_words:
                for token in era_tokens:
                    _add_literal(f"{word}{token}")
            recent = [
                t
                for y in date_tuple[-_ORG_FORM_RECENT_YEARS:]
                for t in _era_tokens(language_packs, y)
            ]
            for word in _org_words(base_words) if flags.client else ():
                norm = _normalize_seed(word)
                if len(norm) < _MIN_TOKEN_LEN:
                    continue
                for token in recent:
                    _add_literal(f"{norm}@{token}")

    return GenerationSpec(
        seed_words=tuple(seed_words),
        literal_lines=tuple(literal_lines),
        dates=date_tuple,
    )


def render_literal_lines(spec: GenerationSpec) -> list[str]:
    """Return the sorted, deduped literal candidate lines (deterministic).

    Args:
        spec: A built :class:`GenerationSpec`.

    Returns:
        Sorted unique ``literal.txt`` lines.
    """
    return sorted(set(spec.literal_lines))


def render_base_lines(spec: GenerationSpec) -> list[str]:
    """Return the sorted, deduped seed word lines for ``base.txt``.

    Args:
        spec: A built :class:`GenerationSpec`.

    Returns:
        Sorted unique seed words (rule/mangling fodder).
    """
    return sorted(set(word for word in spec.seed_words if word))


# ---------------------------------------------------------------------------
# CORE — top-level generator
# ---------------------------------------------------------------------------


def generate(
    context: WordlistContext,
    *,
    year_sweep_back: int = _DEFAULT_YEAR_SWEEP_BACK,
    flags: LayerFlags | None = None,
) -> GenerationSpec:
    """Run the full pure core: mine -> seed dates -> assemble the spec.

    Args:
        context: Populated :class:`WordlistContext` (``current_year`` injected).
        year_sweep_back: Recent-band depth for the date seed.
        flags: Layer selection.

    Returns:
        The assembled :class:`GenerationSpec`.
    """
    base_words = mine_base_words(context)
    dates = global_date_band(
        context.objects, context.current_year, year_sweep_back=year_sweep_back
    )
    return build_generation_spec(
        base_words,
        dates,
        language_packs=context.language_packs,
        flags=flags,
    )


# ---------------------------------------------------------------------------
# CORE — per-account candidates and context attribution (spec 2026-11-18 §11.5)
# ---------------------------------------------------------------------------

#: Seed words per account (§11.5): with OneRule that is a few million
#: candidates, a fraction of a second per salted hash on a GPU.
_ACCOUNT_WORD_CAP = 60

#: Provenance of an account's own identifiers (``employeeID`` /
#: ``employeeNumber``). Founder decision 2026-11-18: read in memory for the
#: owning account's own CRACK list only; never sprayed, never persisted, never
#: logged, never in a report or telemetry. ``AccountWord`` marks these words
#: crack-only and masks them in its repr.
ACCOUNT_IDENTIFIER_PROVENANCE = "own_identifier"

#: Provenance of the parts of an account's own name (display name, given name,
#: surname and their romanizations).
_ACCOUNT_NAME_PROVENANCE = "account_name"

#: The coarse context class a recovered password is credited to, per mined
#: provenance. The client report counts recoveries by these classes, never by
#: word or account (spec §11.1: which class of context cracked what).
CONTEXT_CLASS_BY_PROVENANCE: dict[str, str] = {
    "site_city": "site",
    "site_office": "site",
    "site_street": "site",
    "site_region": "site",
    "site_country": "site",
    "site_postcode": "site",
    "ou_city": "site",
    "service": "service",
    "samaccount": "account",
    _ACCOUNT_NAME_PROVENANCE: "account",
    ACCOUNT_IDENTIFIER_PROVENANCE: "account_identifier",
    "domain": "organisation",
    "netbios": "organisation",
    "mail_domain": "organisation",
    "company": "organisation",
    "org_department": "organisation",
    "org_title": "organisation",
    "org_group": "organisation",
    "env_description": "organisation",
    "env_hostname": "organisation",
    "share_name": "organisation",
    "extra": "operator",
    "culture": "culture",
}

#: Every class a recovery can be credited to, in report order. ``other`` is a
#: password a context tier recovered that holds none of the mined words (a
#: language-pack literal, a keyboard phrase, a baseline word).
CONTEXT_CLASSES: tuple[str, ...] = (
    "service",
    "site",
    "organisation",
    "account",
    "account_identifier",
    "culture",
    "operator",
    "other",
)

_DELEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


@dataclass(frozen=True)
class AccountWord:
    """One per-account seed word.

    ``spray_eligible`` is ``False`` for an account's own identifiers: they reach
    that account's crack list only. The repr never shows such a word, so a debug
    line or a traceback cannot carry it.
    """

    word: str
    provenance: str
    spray_eligible: bool = True

    def __repr__(self) -> str:
        shown = self.word if self.spray_eligible else "<withheld>"
        return f"AccountWord(word={shown!r}, provenance={self.provenance!r})"


@dataclass(frozen=True)
class AccountWordSet:
    """The seed words and years for ONE account's own crack list (§11.5)."""

    account: str
    words: tuple[AccountWord, ...] = ()
    years: tuple[int, ...] = ()

    def crack_words(self) -> tuple[str, ...]:
        """Every seed word, in priority order: the account's own crack list."""
        return tuple(w.word for w in self.words)

    def spray_words(self) -> tuple[str, ...]:
        """The words a spray may use: never the account's own identifiers."""
        return tuple(w.word for w in self.words if w.spray_eligible)

    def provenances(self) -> tuple[tuple[str, str], ...]:
        """``(word, provenance)`` pairs, for crediting a recovery to its class."""
        return tuple((w.word, w.provenance) for w in self.words)


def _filetime_year(value: object) -> int | None:
    """The year of a Windows FILETIME (``pwdLastSet``), or ``None``."""
    try:
        ticks = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    if ticks <= 0:
        return None
    return epoch_seconds_to_year(ticks / 10_000_000 - 11_644_473_600)


def _name_part_tokens(value: object) -> list[str]:
    return [chunk for chunk in re.split(r"[\W_\d]+", str(value or ""), flags=re.UNICODE) if chunk]


def mine_account_words(
    record: dict[str, Any],
    *,
    org_words: Sequence[BaseWord] = (),
    current_year: int,
    account_identifiers: Sequence[str] = (),
    cap: int = _ACCOUNT_WORD_CAP,
) -> AccountWordSet:
    """The seed words one account's own crack list leads with (spec §11.5).

    Pure. Order: the account's own service words, its name parts (with their
    romanizations), its own identifiers, its group, department, title and
    company words, its site words, its mail domain, then the organisation's
    words. The years are its creation and password-change band plus the recent
    band, for calendar forms.

    Args:
        record: The account's inventory record.
        org_words: The org-wide mined words (:func:`mine_base_words`), appended
            after the account's own.
        current_year: Injected current year.
        account_identifiers: ``employeeID`` / ``employeeNumber`` values, held in
            memory by the caller and never read from the workspace. Crack-only.
        cap: Maximum seed words.

    Returns:
        The account's :class:`AccountWordSet`.
    """
    props = record.get("properties") if isinstance(record, dict) else None
    props = props if isinstance(props, dict) else {}
    sam = str(record.get("samaccountname") or "") if isinstance(record, dict) else ""
    words: list[AccountWord] = []
    seen: set[str] = set()

    def _add(raw: str, provenance: str, *, spray_eligible: bool = True, digits: bool = False) -> None:
        for form in _token_forms(raw, allow_digits=digits):
            if form in seen or len(words) >= cap:
                continue
            seen.add(form)
            words.append(AccountWord(form, provenance, spray_eligible))

    observations = list(
        org_observations(record, normalize=lambda value: value, service_words=service_words)
        if isinstance(record, dict)
        else ()
    )
    for word in service_words(account_name=sam, description=str(props.get("description") or "")):
        _add(word, "service")
    for raw, provenance in observations:
        if provenance == "service":
            _add(raw, provenance)
    for token in _name_part_tokens(sam):
        _add(token, "samaccount")
    for field_name in ("displayname", "givenname", "sn"):
        for token in _name_part_tokens(props.get(field_name)):
            _add(token, _ACCOUNT_NAME_PROVENANCE)
    for romanized in romanize_pair(props.get("givenname") or "", props.get("sn") or ""):
        for part in (romanized.surname, *romanized.given, "".join(romanized.given)):
            _add(part, _ACCOUNT_NAME_PROVENANCE)
    for identifier in account_identifiers or ():
        _add(str(identifier or ""), ACCOUNT_IDENTIFIER_PROVENANCE, spray_eligible=False, digits=True)
    for wanted in (("org_group", "org_department", "org_title", "company"), ("site_",), ("mail_domain",)):
        for raw, provenance in observations:
            if provenance.startswith(wanted) or provenance in wanted:
                _add(raw, provenance)
    for base_word in org_words or ():
        _add(base_word.word, base_word.provenance)

    years: set[int] = set(
        seed_dates_for(when_created_to_year(props.get("whencreated")), current_year)
    )
    changed = _filetime_year(props.get("pwdlastset"))
    if changed is not None and changed <= current_year:
        years.add(changed)
    return AccountWordSet(account=sam, words=tuple(words), years=tuple(sorted(years)))


def account_candidate_lines(word_set: AccountWordSet) -> tuple[str, ...]:
    """The crack candidates for one account: its words plus their calendar forms.

    The per-account C1 list (spec §11.5/§11.7): every seed word, then the
    ``<word><year>`` and ``<word><yy>`` calendar concatenations a rule engine
    cannot synthesize (the account's own creation / password-change / recent
    years). Deterministic, deduped, order-stable (priority order first, then the
    calendar forms). An empty word set yields ``()``.
    """
    lines: list[str] = []
    seen: set[str] = set()

    def _add(value: str) -> None:
        text = str(value or "").strip()
        if text and text not in seen:
            seen.add(text)
            lines.append(text)

    for word in word_set.crack_words():
        _add(word)
    for word in word_set.crack_words():
        for year in word_set.years:
            _add(f"{word}{year}")
            _add(f"{word}{str(year)[2:]}")
    return tuple(lines)


def attribute_context_password(password: str, sources: Iterable[tuple[str, str]]) -> str:
    """The context class a recovered password is credited to.

    The password's word-bearing BASE decides it: the analyzer
    (:func:`adscan_core.password_patterns.analyze`) strips the predictable
    scaffolding (a year, a month or season word, a trailing symbol, a keyboard
    walk) and the longest mined word the remaining base contains (after case
    folding, accent folding and undoing the common character substitutions:
    ``Jir4`` holds ``jira``) decides it; ties go to the higher-signal
    provenance. A password a context tier recovered that holds none of the words
    is ``other``.

    Stripping the scaffolding first is what stops a generic pattern like
    ``Summer2025`` or ``Welcome2024`` being falsely credited to the client's
    context because a short mined word happens to sit inside its calendar part.

    Args:
        password: The recovered plaintext. Used only here, never stored.
        sources: ``(word, provenance)`` pairs the context lists were built from.

    Returns:
        One of :data:`CONTEXT_CLASSES`.
    """
    from adscan_core.password_patterns import PieceKind, analyze  # noqa: PLC0415

    analysis = analyze(str(password or ""))
    base = "".join(
        piece.text
        for piece in analysis.pieces
        if piece.kind
        not in (
            PieceKind.YEAR,
            PieceKind.MONTH,
            PieceKind.SEASON,
            PieceKind.SYMBOL,
            PieceKind.KEYBOARD_WALK,
        )
    )
    lowered = base.lower()
    if not lowered:
        return "other"
    forms = {lowered, lowered.translate(_DELEET), ascii_fold(lowered), ascii_fold(lowered).translate(_DELEET)}
    best: tuple[int, int, str] | None = None
    for word, provenance in sources or ():
        token = str(word or "").lower()
        if len(token) < 2 or not any(token in form for form in forms):
            continue
        key = (-len(token), _rank(provenance), provenance)
        if best is None or key < best:
            best = key
    if best is None:
        return "other"
    return CONTEXT_CLASS_BY_PROVENANCE.get(best[2], "other")


def read_targeted_sources(domain: str, *, output_dir: Path | None = None) -> tuple[tuple[str, str], ...]:
    """The ``(word, provenance)`` pairs the domain's targeted list was mined from.

    Read from the list's own sidecar, so a credit names the source the list that
    ran was actually built from. Empty when the list was never built.
    """
    target_dir = output_dir or custom_wordlist_dir(domain)
    sidecar = target_dir / f"{_TARGETED_STEM}_sources.json"
    try:
        payload = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ()
    out: list[tuple[str, str]] = []
    for entry in payload.get("base_words") or ():
        if isinstance(entry, dict) and entry.get("word"):
            out.append((str(entry["word"]), str(entry.get("provenance") or "")))
    return tuple(out)


# ---------------------------------------------------------------------------
# I/O — output directory + workspace inventory loader (thin)
# ---------------------------------------------------------------------------


def inventory_source_paths(workspace_dir: str | Path, domain: str) -> list[Path]:
    """The inventory files the generator reads for ``domain``, in read order.

    The authenticated collector exports ``domains/<domain>/inventory/users.json``
    and ``computers.json`` (``records`` envelope). A workspace without them
    falls back to the domain directory's own ``users.json``: the older
    ``records`` envelope, or the unauthenticated user list (a JSON array).
    """
    domain_dir = Path(workspace_dir) / "domains" / domain
    inventory_dir = inventory_dir_in(domain_dir)
    paths: list[Path] = []
    for filename in ("users.json", "computers.json"):
        modern = inventory_dir / filename
        legacy = domain_dir / filename
        if modern.is_file():
            paths.append(modern)
        elif legacy.is_file():
            paths.append(legacy)
    return paths


def _record_from_unauth_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Shape an unauthenticated user-list entry like an inventory record."""
    return {
        "samaccountname": entry.get("samaccountname") or "",
        "distinguished_name": entry.get("distinguished_name") or "",
        "properties": {
            "description": entry.get("description") or "",
            "displayname": entry.get("full_name") or "",
        },
    }


def _is_bare_array(path: Path) -> bool:
    """Whether ``path`` holds a top-level JSON array (the unauthenticated user list)."""
    try:
        with open(path, encoding="utf-8") as handle:
            head = handle.read(4096)
    except OSError:
        return False
    stripped = head.lstrip()
    return stripped.startswith("[")


class InventoryRecords:
    """A re-iterable, streaming view of one domain's inventory records.

    Each iteration re-reads the inventory files through the chunked SSOT reader
    (:func:`adscan_core.inventory_stream.iter_inventory_records`) and yields one
    record at a time, so nothing holds every record of the estate at once
    (CLAUDE.md § Memory must not scale with what the client controls). The miner
    and the language profile each iterate it; neither materializes it.
    Unauthenticated user-list entries (a bare JSON array) are shaped like
    inventory records.
    """

    def __init__(self, paths: Sequence[Path] = ()) -> None:
        self._paths = tuple(paths)

    @property
    def paths(self) -> tuple[Path, ...]:
        """The files this view streams, in read order."""
        return self._paths

    def __iter__(self) -> Iterator[dict[str, Any]]:
        for path in self._paths:
            bare = _is_bare_array(path)
            for entry in iter_inventory_records(path):
                yield _record_from_unauth_entry(entry) if bare else entry

    def __bool__(self) -> bool:
        # Truthiness never counts: counting streams every file.
        return bool(self._paths)

    def __len__(self) -> int:
        # Streams once to count; only a fallback caller needs it.
        return sum(1 for _ in self)


def inventory_records(
    workspace_dir: str | Path,
    domain: str,
    *,
    max_bytes: int | None = None,
) -> InventoryRecords:
    """The streaming view of a domain's persisted user + computer inventory.

    The one way the engine reads the inventory for candidate mining: every
    consumer (the miner, the language profile, the spray shortlist) iterates
    the returned view and keeps only what it uses. Best-effort: an absent
    inventory yields an empty view.

    Args:
        workspace_dir: Workspace root directory.
        domain: Target domain.
        max_bytes: Skip the inventory when its files together exceed this many
            bytes. The unattended build sets it, which bounds the TIME a very
            large directory costs to mine; the candidates then come from the
            domain name, the NetBIOS name, the company and the locale packs.

    Returns:
        An :class:`InventoryRecords` view (empty when over budget or absent).
    """
    from adscan_core.rich_output import print_info_debug

    paths = inventory_source_paths(workspace_dir, domain)
    if max_bytes is not None:
        try:
            total = sum(path.stat().st_size for path in paths)
        except OSError:
            total = 0
        if total > max_bytes:
            print_info_debug(
                f"custom-wordlist: inventory for {domain} is {total} bytes, over the "
                f"{max_bytes}-byte budget; mining the domain words only."
            )
            return InventoryRecords(())
    return InventoryRecords(paths)


# ---------------------------------------------------------------------------
# ADAPTERS (thin) — spec §3
# ---------------------------------------------------------------------------


def for_crack(
    context: WordlistContext,
    *,
    domain: str | None = None,
    output_dir: Path | None = None,
    year_sweep_back: int = _DEFAULT_YEAR_SWEEP_BACK,
    flags: LayerFlags | None = None,
    output_stem: str = "custom",
) -> CrackWordlistArtifact:
    """Offline-crack adapter: write ``base.txt`` + ``literal.txt`` + sidecar.

    No lockout logic (offline cracking has no lockout cost). The rules-ladder
    selection (``-r`` file, ``--runtime`` bound) is a LATER PR (spec §7); this
    adapter only produces the wordlists a rule engine will consume.

    Args:
        context: Populated :class:`WordlistContext`.
        domain: Target domain (defaults to ``context.domain``).
        output_dir: Directory to write into (defaults to the per-domain custom
            wordlist dir under ``~/.adscan``).
        year_sweep_back: Recent-band depth for the date seed.
        flags: Layer selection.
        output_stem: Base name for the sidecar (``<stem>_sources.json``).

    Returns:
        A :class:`CrackWordlistArtifact` with the written paths and counts.
    """
    resolved_domain = domain or context.domain or "unknown"
    base_word_set = mine_base_words(context)
    dates = global_date_band(
        context.objects, context.current_year, year_sweep_back=year_sweep_back
    )
    spec = build_generation_spec(
        base_word_set,
        dates,
        language_packs=context.language_packs,
        flags=flags,
    )

    target_dir = output_dir or custom_wordlist_dir(resolved_domain)
    target_dir.mkdir(parents=True, exist_ok=True)

    base_lines = render_base_lines(spec)
    literal_lines = render_literal_lines(spec)

    base_path = target_dir / "base.txt"
    literal_path = target_dir / "literal.txt"
    base_path.write_text("\n".join(base_lines) + ("\n" if base_lines else ""), encoding="utf-8")
    literal_path.write_text(
        "\n".join(literal_lines) + ("\n" if literal_lines else ""), encoding="utf-8"
    )

    provenance_counts: dict[str, int] = {}
    for bw in base_word_set.base_words:
        provenance_counts[bw.provenance] = provenance_counts.get(bw.provenance, 0) + 1

    sidecar_path = target_dir / f"{output_stem}_sources.json"
    sidecar_payload = {
        "domain": resolved_domain,
        "current_year": context.current_year,
        "date_band": list(spec.dates),
        "base_word_count": len(base_lines),
        "literal_count": len(literal_lines),
        "mined_literal_count": len(base_word_set.literals),
        "provenance_counts": provenance_counts,
        "language_packs": [pack.code for pack in resolve_packs(context.language_packs)],
        "base_words": [asdict(bw) for bw in base_word_set.base_words],
        "outputs": {
            "base": base_path.name,
            "literal": literal_path.name,
        },
    }
    sidecar_path.write_text(
        json.dumps(sidecar_payload, indent=2, sort_keys=True), encoding="utf-8"
    )

    return CrackWordlistArtifact(
        base_path=base_path,
        literal_path=literal_path,
        sidecar_path=sidecar_path,
        base_count=len(base_lines),
        literal_count=len(literal_lines),
        domain=resolved_domain,
    )


def for_spray(
    context: WordlistContext,
    *,
    include_baseline: bool = True,
) -> list[str]:
    """Online-spray adapter: return mined base words for the spray plan builders.

    This does NOT mangle or filter — the EXISTING
    ``build_variation_spray_plan`` / ``build_adaptive_year_spray_plan`` own
    mangling, per-user year targeting, and lockout + policy filtering (spec §8,
    §10). This adapter only supplies the base words those builders never had.

    Args:
        context: Populated :class:`WordlistContext`.
        include_baseline: When ``True``, prepend the always-on baseline words so
            a spray with zero mined words still has a floor.

    Returns:
        Ordered, deduped base-word strings (mangling fodder for the spray path).
    """
    mined = mine_base_words(context)
    out: list[str] = []
    seen: set[str] = set()

    def _push(word: str) -> None:
        for norm in _token_forms(word, allow_digits=True):
            if norm not in seen:
                seen.add(norm)
                out.append(norm)

    # A pack with a calendar era leads with the organisation's own words dated
    # in it (``Moe@115`` on the ROC calendar): the shape a corporate password
    # takes there, so the likeliest pick sits at the top of the operator's
    # shortlist. These are whole passwords, kept as written. A pick is still one
    # spray, one attempt per eligible account, through the lockout-aware
    # executor.
    for candidate in _era_spray_passwords(mined, context):
        if candidate not in seen:
            seen.add(candidate)
            out.append(candidate)

    # Client base words first — they are the highest-signal spray seeds.
    for bw in mined.base_words:
        _push(bw.word)
    if include_baseline:
        for word in _baseline_seed_words(context.language_packs):
            _push(word)
    # The head of each active language's licensed list closes the shortlist, as
    # whole passwords, in published order. They only fill the operator's choice:
    # a pick is one spray, so no attempt is added.
    for candidate in licensed_spray_passwords(resolve_packs(context.language_packs)):
        if candidate not in seen:
            seen.add(candidate)
            out.append(candidate)
    return out


def _era_spray_passwords(mined: BaseWordSet, context: WordlistContext) -> list[str]:
    """``Org@<era year>`` and ``Org<era year>`` for this year and last."""
    if not context.current_year:
        return []
    tokens = [
        token
        for year in (context.current_year, context.current_year - 1)
        for token in _era_tokens(context.language_packs, year)
    ]
    if not tokens:
        return []
    out: list[str] = []
    for word in _org_words(mined)[:_SPRAY_ORG_WORDS]:
        norm = _normalize_seed(word)
        if len(norm) < _MIN_TOKEN_LEN:
            continue
        for token in tokens:
            for candidate in (f"{norm.capitalize()}@{token}", f"{norm.capitalize()}{token}"):
                if candidate not in out:
                    out.append(candidate)
    return out


def build_context_from_workspace(
    *,
    workspace_dir: str | Path,
    domain: str,
    domain_data: dict[str, Any] | None = None,
    current_year: int | None = None,
    language_packs: Sequence[str] = (),
    objects: Sequence[dict[str, Any]] | None = None,
) -> WordlistContext:
    """Assemble a :class:`WordlistContext` from a workspace + ``domains_data``.

    Single source of truth for turning on-disk inventory (users/computers) plus
    the domain's ``netbios`` / ``company`` fields into the generator input, so
    every adapter (crack, spray) builds the context the same way instead of
    inlining the recipe. Degrades gracefully: a missing/unreadable inventory
    yields an empty ``objects`` tuple (the generator still emits the baseline +
    company/netbios seeds).

    Args:
        workspace_dir: Container workspace root (host or container path).
        domain: Target domain FQDN.
        domain_data: The ``domains_data[domain]`` mapping (for netbios/company);
            ``None`` → treated as empty.
        current_year: Injected year for determinism; ``None`` → current UTC year.
        language_packs: Locale pack codes the domain's candidates include
            (decided by ``password_locale_selection``).
        objects: Inventory records the caller already loaded; read from the
            workspace when omitted.

    Returns:
        A populated :class:`WordlistContext`.
    """
    from datetime import datetime, timezone

    data = domain_data or {}
    if objects is None:
        try:
            objects = inventory_records(workspace_dir, domain)
        except Exception:  # noqa: BLE001 — a missing inventory must never abort mining
            objects = ()
    return WordlistContext(
        domain=str(domain or "").strip(),
        netbios=str(data.get("netbios") or "").strip(),
        company=str(data.get("company") or "").strip(),
        # The streaming view passes through as is (re-iterable, never
        # materialized); any other iterable is frozen into a tuple.
        objects=objects if isinstance(objects, InventoryRecords) and objects else tuple(objects),
        language_packs=tuple(language_packs or ()),
        current_year=current_year or datetime.now(timezone.utc).year,
    )


def build_context_spray_combos(
    *,
    workspace_dir: str | Path,
    domain: str,
    users: Sequence[str],
    current_year: int | None = None,
) -> list[tuple[str, str]]:
    """One context spray candidate per account (spec 2026-11-18 §11.8).

    Each account gets EXACTLY ONE combo: its highest-priority spray word (its
    service word for a service account, else its name / site / organisation word,
    through :func:`mine_account_words`, never its own identifiers) plus the year
    of its ``pwdLastSet`` (or the current year when it never changed). Context
    REORDERS and personalises; it never adds an attempt, so the result is never
    longer than ``users`` and an account with no mineable word is simply omitted
    (it is sprayed by another pass, not with an empty password).

    The inventory is streamed and only the wanted accounts' records are kept, so
    the memory is bounded by the number of accounts sprayed, not the estate.

    Args:
        workspace_dir: Workspace root directory.
        domain: Target domain.
        users: The eligible accounts for THIS pass (the caller re-reads the
            eligibility SSOT before each pass and passes its result here).
        current_year: Injected year for determinism; defaults to the UTC year.

    Returns:
        ``(user, password)`` combos, at most one per account, deterministic.
    """
    from datetime import datetime, timezone

    year_now = current_year or datetime.now(timezone.utc).year
    wanted = {str(u).strip().lower(): str(u) for u in users if str(u).strip()}
    if not wanted:
        return []
    records: dict[str, dict[str, Any]] = {}
    try:
        for record in inventory_records(workspace_dir, domain):
            sam = str(record.get("samaccountname") or "").strip().lower()
            if sam in wanted and sam not in records:
                records[sam] = record
                if len(records) >= len(wanted):
                    break
    except Exception:  # noqa: BLE001 — a missing inventory still sprays current-year words
        records = {}

    combos: list[tuple[str, str]] = []
    for key, display in wanted.items():
        record = records.get(key) or {"samaccountname": display}
        word_set = mine_account_words(record, current_year=year_now)
        spray = word_set.spray_words()
        if not spray:
            continue
        props = record.get("properties") if isinstance(record.get("properties"), dict) else {}
        year = _filetime_year(props.get("pwdlastset"))
        if year is None or year > year_now:
            year = year_now
        combos.append((display, f"{spray[0]}{year}"))
    return combos


def build_spray_candidates(
    *,
    workspace_dir: str | Path,
    domain: str,
    domain_data: dict[str, Any] | None = None,
    include_baseline: bool = True,
    language_packs: Sequence[str] = (),
    objects: Sequence[dict[str, Any]] | None = None,
) -> list[str]:
    """Online-spray adapter with workspace-side context assembly.

    Convenience over :func:`build_context_from_workspace` + :func:`for_spray`:
    returns the ordered, deduped mined base words a spray flow offers as
    additional seed passwords. Each returned word is sprayed through the
    EXISTING lockout- and policy-aware plan builders unchanged — this adapter
    only supplies the seeds, it never mangles, filters, or multiplies attempts.

    Args:
        workspace_dir: Container workspace root.
        domain: Target domain FQDN.
        domain_data: ``domains_data[domain]`` mapping (netbios/company).
        include_baseline: Prepend the always-on baseline floor words.
        language_packs: Locale pack codes (their words and, for a pack on the
            calendar era, the organisation's era-dated forms first).
        objects: Inventory records the caller already loaded.

    Returns:
        Ordered, deduped base-word strings (empty when nothing mined).
    """
    context = build_context_from_workspace(
        workspace_dir=workspace_dir,
        domain=domain,
        domain_data=domain_data,
        language_packs=language_packs,
        objects=objects,
    )
    return for_spray(context, include_baseline=include_baseline)


# ---------------------------------------------------------------------------
# The targeted crack list (custom_targeted.txt): one builder for the
# interactive pick and the unattended crack path
# ---------------------------------------------------------------------------

#: The single wordlist file the crack tiers read (base + literal merged).
TARGETED_WORDLIST_NAME = "custom_targeted.txt"
_TARGETED_STEM = "custom_targeted"

#: Inventory budget for the unattended build. Above it the build mines the
#: domain words and the locale packs only, so a very large directory never
#: costs an unbounded amount of memory to produce a list capped at a few
#: hundred seed words anyway.
UNATTENDED_INVENTORY_MAX_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class TargetedWordlistResult:
    """What :func:`build_targeted_crack_wordlist` wrote."""

    path: Path
    base_count: int
    literal_count: int
    combined_count: int
    date_band: tuple[int, ...]
    language_packs: tuple[str, ...]


def build_targeted_crack_wordlist(
    *,
    workspace_dir: str | Path,
    domain: str,
    domain_data: dict[str, Any] | None = None,
    language_packs: Sequence[str] = (),
    objects: Sequence[dict[str, Any]] | None = None,
    current_year: int | None = None,
    output_dir: Path | None = None,
) -> TargetedWordlistResult | None:
    """Build ``custom_targeted.txt``: the mined seeds and literals, merged.

    hashcat and John both read one wordlist per tier, so the seed words (rule
    fodder) and the pre-expanded literals are merged into one de-duplicated,
    order-stable file. The locale packs reach both crackers through this file,
    never through a cracker-specific rule file.

    Returns:
        The result, or ``None`` when nothing could be written.
    """
    context = build_context_from_workspace(
        workspace_dir=workspace_dir,
        domain=domain,
        domain_data=domain_data,
        current_year=current_year,
        language_packs=language_packs,
        objects=objects,
    )
    artifact = for_crack(
        context, domain=context.domain or domain, output_dir=output_dir,
        output_stem=_TARGETED_STEM,
    )
    seen: set[str] = set()
    combined: list[str] = []
    for source in (artifact.base_path, artifact.literal_path):
        try:
            content = source.read_text(encoding="utf-8")
        except OSError:
            continue
        for line in content.splitlines():
            token = line.strip()
            if token and token not in seen:
                seen.add(token)
                combined.append(token)
    if not combined:
        return None
    combined_path = artifact.base_path.parent / TARGETED_WORDLIST_NAME
    combined_path.write_text("\n".join(combined) + "\n", encoding="utf-8")
    band = tuple(global_date_band(context.objects, context.current_year))
    return TargetedWordlistResult(
        path=combined_path,
        base_count=artifact.base_count,
        literal_count=artifact.literal_count,
        combined_count=len(combined),
        date_band=band,
        language_packs=tuple(pack.code for pack in resolve_packs(language_packs)),
    )


def targeted_wordlist_is_current(
    *,
    workspace_dir: str | Path,
    domain: str,
    language_packs: Sequence[str],
    output_dir: Path | None = None,
) -> bool:
    """Whether the existing targeted list matches the packs and the inventory.

    Stale when it is missing, was built for other packs, or is older than an
    inventory file it mines.
    """
    target_dir = output_dir or custom_wordlist_dir(domain)
    combined = target_dir / TARGETED_WORDLIST_NAME
    sidecar = target_dir / f"{_TARGETED_STEM}_sources.json"
    if not combined.is_file() or not sidecar.is_file():
        return False
    try:
        payload = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    wanted = sorted(pack.code for pack in resolve_packs(language_packs))
    if sorted(payload.get("language_packs") or []) != wanted:
        return False
    try:
        built_at = combined.stat().st_mtime
        return all(
            path.stat().st_mtime <= built_at
            for path in inventory_source_paths(workspace_dir, domain)
        )
    except OSError:
        return False


__all__ = [
    "BASELINE_WORDS",
    "KEYBOARD_WALKS",
    "LOCALIZATION_PACKS",
    "SEASONS_EN",
    "SEASONS_ES",
    "ACCOUNT_IDENTIFIER_PROVENANCE",
    "AccountWord",
    "AccountWordSet",
    "BaseWord",
    "CONTEXT_CLASSES",
    "CONTEXT_CLASS_BY_PROVENANCE",
    "BaseWordSet",
    "CrackWordlistArtifact",
    "GenerationSpec",
    "LayerFlags",
    "TARGETED_WORDLIST_NAME",
    "TargetedWordlistResult",
    "UNATTENDED_INVENTORY_MAX_BYTES",
    "WordlistContext",
    "attribute_context_password",
    "build_generation_spec",
    "build_targeted_crack_wordlist",
    "inventory_source_paths",
    "targeted_wordlist_is_current",
    "custom_wordlist_dir",
    "for_crack",
    "for_spray",
    "generate",
    "global_date_band",
    "InventoryRecords",
    "inventory_records",
    "mine_account_words",
    "mine_base_words",
    "read_targeted_sources",
    "render_base_lines",
    "render_literal_lines",
    "seed_dates_for",
    "when_created_to_year",
]
