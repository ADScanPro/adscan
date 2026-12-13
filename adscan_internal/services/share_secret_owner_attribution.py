"""Attribute a share-found secret to the account it most likely belongs to.

When ADscan recovers a password from a file on a share, spraying it blindly
across every account spends lockout budget and makes noise for a credential
that usually belongs to ONE account the file itself points at. This module is
the single source of truth for "whose password is this?" given only the file
and the directory, and for trying that one account first before any spray.

The attribution is a ranked list of *hints*, each carrying its source. In
confidence order (spec ``2026-12-09-share-secret-engine-design.md`` §4.2b, with
the file-name and service-account sources added by the founder):

1. a username the file NAMES next to the secret (``user=``, ``login:``, an
   email/UPN, ``DOMAIN\\name``, a localized account label) — the strongest signal;
2. the file's profile path (``\\Users\\<name>\\``, a home-folder share);
3. the file (and parent-folder) NAME (``pass_jdoe.txt``,
   ``contraseña yeray.martin.txt``, ``john-doe-credentials.docx``);
4. the file's NTFS owner, when the collector already recorded it;
5. a service account the path tokens / the value's de-leeted stem point at
   (``mssql_service.txt`` → ``svc_mssql`` / an ``MSSQLSvc`` SPN holder) —
   lower confidence than a person, still tried before a blind spray.

Every hint is resolved against the directory through an injected resolver: a
name that is not an account in the population is not a hint. The resolver,
never a name's shape, decides whether a token is an account — a group or a
machine account named like a user never becomes an owner.

The module is dependency-light and pure: the directory resolver, the lockout
guard and the sign-in seam are all injected by the caller, so the ranking and
the one-attempt-then-fallback logic are unit-testable with fabricated data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional

from adscan_internal.services.secret_recovery_service import (
    extract_adjacent_principal,
)

__all__ = [
    "OwnerHint",
    "OwnerHintSource",
    "NonDomainSecret",
    "ShareOwnerTargetingResult",
    "attribute_owner_hints",
    "build_account_resolver",
    "build_spn_service_resolver",
    "classify_non_domain_secret",
    "filename_owner_candidates",
    "profile_path_owner",
    "run_targeted_owner_signin",
    "target_share_secret_owners",
]


class OwnerHintSource(str, Enum):
    """Where an owner hint came from, in descending confidence order."""

    CONTEXT_USERNAME = "context_username"
    PROFILE_PATH = "profile_path"
    FILE_NAME = "file_name"
    NTFS_OWNER = "ntfs_owner"
    SERVICE_ACCOUNT = "service_account"


#: Rank of each source (lower = more confident). The ordering is the contract:
#: a context username outranks the profile path, which outranks the file name,
#: which outranks the NTFS owner, which outranks a service-account guess.
_SOURCE_RANK: dict[OwnerHintSource, int] = {
    OwnerHintSource.CONTEXT_USERNAME: 0,
    OwnerHintSource.PROFILE_PATH: 1,
    OwnerHintSource.FILE_NAME: 2,
    OwnerHintSource.NTFS_OWNER: 3,
    OwnerHintSource.SERVICE_ACCOUNT: 4,
}


@dataclass(frozen=True)
class OwnerHint:
    """One candidate owner of a share-found secret, with its source.

    ``username`` is the canonical account the resolver returned (so it exists in
    the directory population), never a raw token from the file.
    """

    username: str
    source: OwnerHintSource


# Resolve a raw name to a canonical account that EXISTS in the population, or None.
AccountResolver = Callable[[str], Optional[str]]
# Resolve a bag of lowercase tokens to a canonical service account, or None.
ServiceAccountResolver = Callable[[list[str]], Optional[str]]


# ---------------------------------------------------------------------------
# Account resolver (directory existence + population membership)
# ---------------------------------------------------------------------------


def _normalize_for_match(name: str) -> str:
    """Casefold and strip the separators AD treats as noise in a login."""
    return re.sub(r"[._\-]", "", str(name or "")).strip().casefold()


def build_account_resolver(accounts: "set[str] | frozenset[str]") -> AccountResolver:
    """Return a resolver over a fixed account population (bare sAMAccountNames).

    A candidate resolves when it equals an account casefold-exactly, or when it
    matches one with the separators AD ignores collapsed (``a-smith`` ↔
    ``a.smith`` ↔ ``asmith``). The canonical population spelling is returned so
    callers persist one stable name. A ``DOMAIN\\`` / ``domain/`` qualifier is
    stripped first.

    The caller builds this over the account-population SSOT so a group, a
    machine account or a gMSA named like a user never resolves — directory data,
    not the name's shape, decides.
    """
    exact: dict[str, str] = {}
    collapsed: dict[str, str] = {}
    for account in accounts or ():
        text = str(account or "").strip()
        if not text:
            continue
        exact.setdefault(text.casefold(), text)
        collapsed.setdefault(_normalize_for_match(text), text)

    def _resolve(raw: Optional[str]) -> Optional[str]:
        text = str(raw or "").strip()
        if not text:
            return None
        text = text.split("\\")[-1].split("/")[-1].strip()
        if "@" in text:
            # A UPN (``jdoe@corp.example``) names the account by its local part.
            text = text.split("@", 1)[0].strip()
        if not text:
            return None
        hit = exact.get(text.casefold())
        if hit is not None:
            return hit
        return collapsed.get(_normalize_for_match(text))

    return _resolve


def build_spn_service_resolver(
    nodes: "list[dict]",
    *,
    population: "set[str] | frozenset[str]",
) -> ServiceAccountResolver:
    """Resolve service tokens to the account whose SPN service class / host matches.

    Each graph node's ``serviceprincipalnames`` (``MSSQLSvc/db01.corp.example:1433``,
    ``HTTP/web01``) contributes two token kinds: the service class with a trailing
    ``svc`` stripped (``mssqlsvc`` → ``mssql``, ``http`` → ``http``) and the short
    host (``db01``). A token the caller passes that equals either resolves to the
    SPN's holder, but ONLY when that holder is in ``population`` (an enabled,
    non-managed account) — a stale or machine account is never an owner hint.
    """
    pop = {str(a or "").casefold() for a in population or ()}
    index: dict[str, str] = {}
    for node in nodes or ():
        raw_name = str(node.get("name") or node.get("label_name") or "").strip()
        props = node.get("properties") or {}
        name = str(props.get("samaccountname") or raw_name).strip()
        # Realm-strip so a node keyed ``svc_mssql@corp.example`` matches the
        # realm-stripped population key ``svc_mssql``.
        key = name.split("\\")[-1].split("/")[-1].strip()
        if "@" in key:
            key = key.split("@", 1)[0].strip()
        if not key or key.casefold() not in pop:
            continue
        spns = props.get("serviceprincipalnames") or props.get("serviceprincipalname") or []
        if isinstance(spns, str):
            spns = [spns]
        for spn in spns:
            spn_text = str(spn or "").strip()
            if "/" not in spn_text:
                continue
            service_class, _, remainder = spn_text.partition("/")
            klass = service_class.strip().casefold()
            if klass.endswith("svc"):
                klass = klass[:-3]
            if klass:
                index.setdefault(klass, key)
            host = remainder.split("/")[0].split(":")[0].strip().casefold()
            short_host = host.split(".")[0]
            if short_host:
                index.setdefault(short_host, key)

    def _resolve(tokens: list[str]) -> Optional[str]:
        for tok in tokens:
            hit = index.get(str(tok or "").casefold())
            if hit:
                return hit
        return None

    return _resolve


# ---------------------------------------------------------------------------
# Path-derived hints (pure)
# ---------------------------------------------------------------------------

def profile_path_owner(file_path: Optional[str]) -> Optional[str]:
    """Return the account named by a ``\\Users\\<name>\\`` profile segment, or None.

    A domain-joined profile directory is named ``user.DOMAIN``; the trailing
    ``.DOMAIN`` (all-caps NetBIOS label) is stripped so the sAMAccountName
    surfaces. Returns ``None`` when the path has no profile segment.
    """
    text = str(file_path or "")
    if not text:
        return None
    # Search a normalised copy that always ends in a separator so the terminal
    # segment is matched too (``...\\Users\\jdoe`` with no trailing slash).
    norm = re.sub(r"[\\/]+", "/", text) + "/"
    m = re.search(r"(?i)/users/([^/]+)/", norm)
    if not m:
        return None
    name = m.group(1).strip()
    # Strip a trailing ``.DOMAIN`` profile qualifier (``emily.oscars.CICADA``):
    # the last dotted component, when it is an all-caps NetBIOS-shaped label.
    parts = name.split(".")
    if len(parts) >= 3 and parts[-1].isupper() and re.fullmatch(r"[A-Z0-9-]+", parts[-1]):
        name = ".".join(parts[:-1])
    return name or None


_TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")
# Credential-ish filename words that are never an account name.
_FILENAME_STOP_WORDS = frozenset(
    {
        "pass",
        "password",
        "passwords",
        "pwd",
        "pw",
        "creds",
        "cred",
        "credential",
        "credentials",
        "login",
        "logins",
        "secret",
        "secrets",
        "account",
        "accounts",
        "user",
        "users",
        "txt",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "csv",
        "ini",
        "cfg",
        "config",
        "bak",
        "old",
        "copy",
        "final",
        "new",
    }
)


def _name_tokens(stem: str) -> list[str]:
    """Split a filename/folder stem into lowercase alphabetic name tokens."""
    raw = [t for t in _TOKEN_SPLIT_RE.split(stem) if t]
    tokens: list[str] = []
    for tok in raw:
        low = tok.casefold()
        if low in _FILENAME_STOP_WORDS:
            continue
        if not re.fullmatch(r"[A-Za-z]{2,}", tok):
            # Keep only alphabetic tokens of length >= 2 as name parts; a digit
            # run (``2024``) or a 1-char token is not a name component.
            continue
        tokens.append(low)
    return tokens


def filename_owner_candidates(
    file_path: Optional[str],
    *,
    preferred_pattern_keys: "frozenset[str] | set[str] | None" = None,
) -> list[str]:
    """Return ordered owner candidate strings from the file and its parent folder.

    The filename and the immediate parent folder name are tokenised on
    separators, case and digits; stop words (``pass``, ``creds``, extensions)
    are dropped. Each surviving token is a candidate, and each adjacent pair of
    name tokens is expanded through the username-pattern SSOT
    (:func:`adscan_core.username_patterns.build_username_pattern_candidates`:
    ``first.last``, ``firstlast``, ``flast``, ``last.first``, romanized forms…)
    — the ONE place name forms are generated, never a second copy.

    ``preferred_pattern_keys`` is the domain's detected username format(s). It
    RANKS, it does not restrict: every supported pattern is still generated (a
    share written years ago may use an older convention), but a candidate from
    the domain's current format is offered before one that matches only another
    pattern, so the caller's first-match resolution prefers it. Order is
    first-seen within each priority band; the caller resolves each against the
    population and keeps the first that exists.
    """
    from adscan_core.username_patterns import (  # noqa: PLC0415
        build_username_pattern_candidates,
    )

    text = str(file_path or "")
    if not text:
        return []
    norm = re.sub(r"[\\/]+", "/", text).strip("/")
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return []
    segments: list[str] = []
    # File stem (name without the final extension) + the parent folder name.
    filename = parts[-1]
    stem = filename.rsplit(".", 1)[0] if "." in filename else filename
    segments.append(stem)
    if len(parts) >= 2:
        segments.append(parts[-2])

    preferred_keys = {str(k).strip() for k in (preferred_pattern_keys or ()) if str(k).strip()}
    # Three priority bands: literal matches (a login-shaped segment, then single
    # tokens), then composed forms from the domain's own format, then composed
    # forms from every other pattern.
    literal: list[str] = []
    preferred: list[str] = []
    rest: list[str] = []
    seen: set[str] = set()

    def _add(bucket: list[str], value: str) -> None:
        key = str(value or "").casefold()
        if key and key not in seen:
            seen.add(key)
            bucket.append(key)

    for segment in segments:
        # Offer the raw segment when it is already login-shaped (``a.smith``): a
        # token recombination cannot rebuild a one-letter first name.
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9._\-]{2,}", segment):
            _add(literal, segment)
        tokens = _name_tokens(segment)
        for tok in tokens:
            _add(literal, tok)
        for i in range(len(tokens) - 1):
            pair = f"{tokens[i]} {tokens[i + 1]}"
            try:
                by_pattern = build_username_pattern_candidates(pair)
            except Exception:  # noqa: BLE001 - name-form generation is best-effort
                by_pattern = {}
            for pattern_key, candidate in by_pattern.items():
                _add(preferred if pattern_key in preferred_keys else rest, candidate)
    return [*literal, *preferred, *rest]


# ---------------------------------------------------------------------------
# Ranked attribution
# ---------------------------------------------------------------------------


def attribute_owner_hints(
    *,
    file_text: Optional[str],
    context_line: Optional[str],
    secret: Optional[str],
    secret_line: Optional[int],
    file_path: Optional[str],
    ntfs_owner: Optional[str],
    account_resolver: AccountResolver,
    service_account_resolver: Optional[ServiceAccountResolver] = None,
    preferred_pattern_keys: "frozenset[str] | set[str] | None" = None,
) -> list[OwnerHint]:
    """Return the ranked owner hints for one share-found secret.

    Pure: every directory lookup is the injected ``account_resolver`` (and the
    optional ``service_account_resolver``). A candidate becomes a hint only when
    the resolver returns a canonical account for it. When the same account comes
    from two sources the highest-confidence source is kept. The result is sorted
    by source confidence.
    """
    found: dict[str, OwnerHint] = {}

    def _record(canonical: Optional[str], source: OwnerHintSource) -> None:
        """Record an ALREADY-canonical account, keeping the strongest source."""
        if not canonical:
            return
        existing = found.get(canonical)
        if existing is None or _SOURCE_RANK[source] < _SOURCE_RANK[existing.source]:
            found[canonical] = OwnerHint(canonical, source)

    def _offer(raw: Optional[str], source: OwnerHintSource) -> None:
        """Resolve a raw name against the directory, then record it."""
        if raw:
            _record(account_resolver(raw), source)

    # 1. Username named next to the secret (file text, then the detector's line).
    context_owner = extract_adjacent_principal(
        str(file_text or ""), secret=secret, secret_line=secret_line
    )
    if not context_owner and context_line:
        context_owner = extract_adjacent_principal(str(context_line), secret=secret)
    _offer(context_owner, OwnerHintSource.CONTEXT_USERNAME)

    # 2. Profile path.
    _offer(profile_path_owner(file_path), OwnerHintSource.PROFILE_PATH)

    # 3. File / parent-folder name (name forms from the username-pattern SSOT,
    # the domain's own format ranked first).
    for candidate in filename_owner_candidates(
        file_path, preferred_pattern_keys=preferred_pattern_keys
    ):
        canonical = account_resolver(candidate)
        if canonical:
            _record(canonical, OwnerHintSource.FILE_NAME)
            break

    # 4. NTFS owner recorded by the collector.
    _offer(ntfs_owner, OwnerHintSource.NTFS_OWNER)

    # 5. Service account from path tokens + the value's de-leeted stem. The
    # service resolver already returns a canonical directory account, so it is
    # recorded directly, not re-resolved through the person resolver.
    if service_account_resolver is not None:
        tokens = _service_match_tokens(file_path, secret)
        _record(service_account_resolver(tokens), OwnerHintSource.SERVICE_ACCOUNT)

    return sorted(found.values(), key=lambda hint: _SOURCE_RANK[hint.source])


_LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def _service_match_tokens(file_path: Optional[str], secret: Optional[str]) -> list[str]:
    """Tokens a service-account resolver matches: path name tokens + value stem.

    The value's de-leeted alphabetic stem (``mssqls3rvice2024!`` → ``mssqlservice``
    → ``mssql``, ``service``) lets a password whose body names its own service
    reach a ``MSSQLSvc`` holder, the founder's ``mssql_service.txt`` case.
    """
    tokens: list[str] = []
    seen: set[str] = set()

    def _add(value: str) -> None:
        low = value.casefold()
        if low and low not in seen:
            seen.add(low)
            tokens.append(low)

    norm = re.sub(r"[\\/]+", "/", str(file_path or "")).strip("/")
    for segment in [p for p in norm.split("/") if p][-2:]:
        for tok in _name_tokens(segment):
            _add(tok)
    # De-leet the value and split its alphabetic runs.
    deleeted = str(secret or "").translate(_LEET_MAP)
    for run in re.findall(r"[A-Za-z]{3,}", deleeted):
        _add(run)
    return tokens


# ---------------------------------------------------------------------------
# Non-domain secret classification (report-only unless a precise target exists)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NonDomainSecret:
    """A secret whose owner is not a domain principal.

    ``kind`` is the service family (``mssql``, ``ftp``, ``web``, ``api``,
    ``backup``). ``login`` and ``target_host`` are set when the context names
    them (a SQL connection string). Such a secret is recorded with its type and
    hint and is NEVER sprayed against the domain; only a SQL login against a
    collected MSSQL instance is ever tried, and only there.
    """

    kind: str
    login: Optional[str] = None
    target_host: Optional[str] = None


_SQL_SERVER_RE = re.compile(
    r"(?i)(?:server|data\s*source)\s*=\s*([^;,\s]+)"
)
_SQL_USER_RE = re.compile(r"(?i)(?:user\s*id|uid|user)\s*=\s*([^;,\s]+)")
_FTP_URL_RE = re.compile(r"(?i)\bftp://([^:/\s]+):[^@/\s]+@")


_INTEGRATED_SECURITY_RE = re.compile(
    r"(?i)\bintegrated\s*security\s*=\s*([^;]+)"
)
_TRUSTED_CONNECTION_RE = re.compile(r"(?i)\btrusted_connection\s*=\s*([^;]+)")
_FALSE_WORDS = frozenset({"false", "no", "0"})


def _windows_auth_connection(text: str) -> bool:
    """True when a connection string authenticates with Windows (a domain account)."""
    for pattern in (_INTEGRATED_SECURITY_RE, _TRUSTED_CONNECTION_RE):
        match = pattern.search(text)
        if match and match.group(1).strip().casefold() not in _FALSE_WORDS:
            return True
    return False


def classify_non_domain_secret(context: Optional[str]) -> Optional[NonDomainSecret]:
    """Classify the context around a secret as a non-domain credential, or None.

    Recognises a SQL connection string (``Server=``/``Data Source=`` with a
    ``User Id=``), an ``ftp://user:pass@host`` URL, and bare ``sa`` SQL logins.
    Pure and conservative: anything it does not recognise returns ``None`` and
    the secret stays a normal (domain) candidate.
    """
    text = str(context or "")
    if not text:
        return None
    server = _SQL_SERVER_RE.search(text)
    if server and re.search(r"(?i)(password|pwd)\s*=", text):
        if _windows_auth_connection(text):
            # Windows authentication: the secret belongs to a DOMAIN account and
            # stays in the domain path (targeted first, then spray).
            return None
        user = _SQL_USER_RE.search(text)
        login = user.group(1).strip() if user else None
        if login and ("\\" in login or "@" in login):
            # ``DOMAIN\name`` or a UPN is a domain principal, not a SQL login.
            return None
        host = server.group(1).strip()
        # ``host\instance`` and ``host,port`` reduce to the host for matching.
        host = re.split(r"[\\,]", host)[0].strip() or host
        return NonDomainSecret(kind="mssql", login=login, target_host=host)
    ftp = _FTP_URL_RE.search(text)
    if ftp:
        return NonDomainSecret(kind="ftp", login=ftp.group(1).strip() or None)
    return None


# ---------------------------------------------------------------------------
# Targeted single-account sign-in (one attempt, then fallback to spray)
# ---------------------------------------------------------------------------


def run_targeted_owner_signin(
    *,
    secret: str,
    hints: list[OwnerHint],
    headroom: Callable[[str], Optional[int]],
    signin: Callable[[str, str], bool],
) -> Optional[OwnerHint]:
    """Try the secret against its most likely owner, once, through the guard.

    ``headroom(owner)`` returns the account's remaining safe failure budget
    (``None`` = unknown / unbounded); when it is ``0`` the sign-in is withheld
    and NOTHING is sent, so the lockout guard is honoured before the wire.
    ``signin(owner, secret)`` performs the real sign-in through the existing
    seam and returns whether it authenticated.

    Only the TOP hint is tried — exactly one targeted attempt. On success the
    proving hint is returned (the caller stores the credential and drops the
    secret from the blind spray). On failure, or when the guard withholds it,
    ``None`` is returned and the caller falls back to the normal spray, which
    re-checks the guard under its own eligibility rules. The caller never sets
    ``live_counter_checked_by_caller`` — only the spray SSOT may.
    """
    if not secret or not hints:
        return None
    top = hints[0]
    budget = headroom(top.username)
    if budget is not None and budget <= 0:
        return None
    if signin(top.username, secret):
        return top
    return None


def run_targeted_sql_signin(
    *,
    secret: str,
    nd: "NonDomainSecret",
    signin: Callable[[str, str, str], bool],
) -> bool:
    """Try a SQL-login secret once against its named MSSQL host, through the seam.

    Only a ``mssql`` non-domain secret that NAMES its target host is tried, and
    only there: the secret is never fanned out across hosts, and a non-mssql
    non-domain secret (an FTP URL, a plain API key) is never signed in with. The
    ``signin(login, secret, target_host)`` seam resolves the host to an
    already-collected MSSQL instance and runs ONE SQL-auth attempt through the
    per-account-per-host lockout guard; it returns ``False`` when the host is not
    a collected instance, so nothing is attempted off-target.
    """
    if not secret or nd is None or nd.kind != "mssql" or not nd.target_host:
        return False
    return bool(signin(nd.login or "", secret, nd.target_host))


# ---------------------------------------------------------------------------
# Orchestrator: plan and run the targeting for a batch of share findings
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ShareOwnerTargetingResult:
    """Outcome of targeting a batch of share-found secrets.

    Attributes:
        confirmed: ``value.casefold()`` → the hint a targeted sign-in proved.
            The caller stores the credential (origin ``passwordinshare`` →
            EXPOSED) and drops the value from the blind spray.
        hints: ``value.casefold()`` → the ranked owner hints, for the finding's
            "owner suggested by <source>" text whether or not a sign-in ran.
        non_domain: ``value.casefold()`` → a non-domain classification. Such a
            value is recorded with its type and is never sprayed at the domain.
        sql_confirmed: ``value.casefold()`` → a non-domain SQL secret a targeted
            one-shot SQL-auth against its collected MSSQL instance proved. The
            caller stores it as a local MSSQL credential (origin
            ``passwordinshare``).
    """

    confirmed: dict[str, OwnerHint]
    hints: dict[str, list[OwnerHint]]
    non_domain: dict[str, "NonDomainSecret"]
    sql_confirmed: dict[str, "NonDomainSecret"] = field(default_factory=dict)


def target_share_secret_owners(
    grouped_findings: dict,
    *,
    account_resolver: AccountResolver,
    file_reader: Callable[[str], str],
    is_plausible: Callable[[str], bool],
    policy_allows_signin: bool,
    headroom: Callable[[str], Optional[int]],
    signin: Callable[[str, str], bool],
    service_account_resolver: Optional[ServiceAccountResolver] = None,
    ntfs_owner_for: Optional[Callable[[str], Optional[str]]] = None,
    prefetch_headroom: Optional[Callable[[list[str]], None]] = None,
    sql_signin: Optional[Callable[[str, str, str], bool]] = None,
    preferred_pattern_keys: "frozenset[str] | set[str] | None" = None,
) -> ShareOwnerTargetingResult:
    """Attribute and (when the policy allows) targetedly verify a batch of secrets.

    ``grouped_findings`` is the credential pipeline's shape
    ``{rule: [(value, score, context_line, line_num, file_path), ...]}``. Pure
    given its injected directory resolver, file reader, plausibility predicate,
    lockout-headroom reader and sign-in seam, so the whole plan is unit-testable.

    Per distinct value (first occurrence wins; the same value in several files is
    tried once): the context is classified; a non-domain secret (a SQL
    connection string, an FTP URL) is recorded and never tried against the
    domain. Otherwise the ranked owner hints are computed and, when the policy
    allows the sign-in and the value is password-shaped, the top hint is tried
    once through the guard. A proven hint is recorded in ``confirmed``.
    """
    confirmed: dict[str, OwnerHint] = {}
    hints: dict[str, list[OwnerHint]] = {}
    non_domain: dict[str, NonDomainSecret] = {}
    sql_confirmed: dict[str, NonDomainSecret] = {}
    seen: set[str] = set()
    file_text_cache: dict[str, str] = {}
    _value_by_key: dict[str, str] = {}

    def _read(path: str) -> str:
        if path not in file_text_cache:
            file_text_cache[path] = file_reader(path) or ""
        return file_text_cache[path]

    for _rule, entries in (grouped_findings or {}).items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, (tuple, list)) or len(entry) < 5:
                continue
            value = str(entry[0] or "").strip()
            if not value:
                continue
            key = value.casefold()
            if key in seen:
                continue
            seen.add(key)
            _value_by_key[key] = value
            context_line = str(entry[2] or "")
            line_num = entry[3] if isinstance(entry[3], int) else None
            file_path = str(entry[4] or "").strip()
            file_text = _read(file_path) if file_path else ""

            nd = classify_non_domain_secret(context_line) or classify_non_domain_secret(
                file_text
            )
            if nd is not None:
                non_domain[key] = nd
                continue

            ntfs_owner = ntfs_owner_for(file_path) if ntfs_owner_for else None
            value_hints = attribute_owner_hints(
                file_text=file_text,
                context_line=context_line,
                secret=value,
                secret_line=line_num,
                file_path=file_path,
                ntfs_owner=ntfs_owner,
                account_resolver=account_resolver,
                service_account_resolver=service_account_resolver,
                preferred_pattern_keys=preferred_pattern_keys,
            )
            if value_hints:
                hints[key] = value_hints

    # One live-headroom read for every account about to be tried, before any
    # sign-in (mirrors the DPAPI verifier) — so the guard's budget is known up
    # front and never re-read per account.
    if policy_allows_signin and prefetch_headroom is not None and hints:
        prefetch_headroom(
            sorted({value_hints[0].username for value_hints in hints.values()})
        )

    if policy_allows_signin:
        for key, value_hints in hints.items():
            value = _value_by_key.get(key, "")
            if not value or not is_plausible(value):
                continue
            proven = run_targeted_owner_signin(
                secret=value,
                hints=value_hints,
                headroom=headroom,
                signin=signin,
            )
            if proven is not None:
                confirmed[key] = proven

    # A non-domain SQL login that NAMES its host gets ONE targeted SQL-auth
    # attempt against its collected MSSQL instance (through the seam's
    # per-account-per-host guard). Never fanned out, never tried at the domain.
    if policy_allows_signin and sql_signin is not None:
        for key, nd in non_domain.items():
            value = _value_by_key.get(key, "")
            if not value or not is_plausible(value):
                continue
            if run_targeted_sql_signin(secret=value, nd=nd, signin=sql_signin):
                sql_confirmed[key] = nd

    return ShareOwnerTargetingResult(
        confirmed=confirmed,
        hints=hints,
        non_domain=non_domain,
        sql_confirmed=sql_confirmed,
    )
