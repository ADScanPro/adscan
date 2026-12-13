"""Canonical credential-provenance origin slugs and their display labels.

Single source of truth for the machine-readable ``credential_origin`` value
persisted into ``credentials_meta[user]["credential_origin"]`` (see
:func:`adscan_internal.services.credentials.privilege_role.set_credential_origin`)
and the human-readable "via X" label rendered in the ``creds show`` Provenance
column.

Two design rules:

1. **Slug alignment with the attack-step catalog.** Where a provenance origin
   corresponds to an offensive technique that also exists as an
   ``attack_step_catalog`` entry, the *canonical* origin slug EQUALS that
   catalog join key (``kerberoasting``, ``asreproasting``, ``dcsync``,
   ``adcsesc1``..``adcsesc17``, ``passwordinshare``, ``allowedtoact``, ...).
   That makes ``credential → attack step → KB`` a single join. Legacy slugs
   that predate this rule are kept as aliases so already-persisted workspaces
   still render correctly.

2. **Exact-match lookup, never substring.** The previous label map matched by
   substring in dict-insertion order, so ``adcsesc1`` matched
   ``adcsesc10``..``adcsesc17`` and mislabeled them. Resolution here normalizes
   the slug (lowercase, strip, collapse ``-``/``_``) and looks it up by EXACT
   key. Unmapped slugs degrade to a title-cased rendering of the slug, never to
   "unknown".
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from adscan_core.credential_origins import origin_declared_secret_kind
from adscan_internal.services.attack_relation_labels import format_relation_label

# ---------------------------------------------------------------------------
# Canonical origin slugs aligned with attack_step_catalog join keys.
# ---------------------------------------------------------------------------
# These EQUAL the catalog entry keys so provenance and the attack step share a
# single join key. New code should prefer these slugs.
ORIGIN_KERBEROAST = "kerberoasting"
ORIGIN_ASREPROAST = "asreproasting"
ORIGIN_TIMEROAST = "timeroasting"
ORIGIN_DCSYNC = "dcsync"
ORIGIN_PASSWORD_IN_SHARES = "passwordinshares"
ORIGIN_ALLOWED_TO_ACT = "allowedtoact"
ORIGIN_FORCE_CHANGE_PASSWORD = "force_change_password"
ORIGIN_USER_DESCRIPTION = "user_description"
ORIGIN_GPP_CPASSWORD = "gpp_cpassword"
ORIGIN_GPP_AUTOLOGON = "gpp_autologon"
ORIGIN_PASSWORD_IN_KEEPASS = "passwordinkeepass"
ORIGIN_BROWSER_CREDENTIAL_STORE = "browser_credential_store"
ORIGIN_PRINTNIGHTMARE = "printnightmare"
ORIGIN_ZEROLOGON = "zerologon"
#: Captured-and-cracked network authentication (LLMNR/NBT-NS/mDNS poisoning
#: followed by an offline crack of the captured challenge/response).
ORIGIN_NTLMV2_CAPTURE_CRACK = "poisoncapturentlmv2crack"
ORIGIN_NTLMV1_CAPTURE_CRACK = "crackntlmv1"

# Dump / offline / host-local origins.
ORIGIN_NTDS = "ntds"
ORIGIN_SAM_DUMP = "sam_dump"
ORIGIN_SECRETSDUMP = "secretsdump"
ORIGIN_LSASS_DUMP = "lsass_dump"
ORIGIN_LSA_SECRETS = "lsa_secrets"
ORIGIN_DPAPI = "dpapi"
# Offline transform of material ADscan ALREADY held: the stored NT hash is
# resolved to its plaintext without any further interaction with the target
# environment. This is a DERIVED acquisition (see CredentialAcquisition) — it
# never earns a "recovered via" claim of its own; the executed technique that
# produced the hash keeps that credit.
ORIGIN_OFFLINE_CRACK = "offline_crack"

# Account / ticket / credential-material origins.
ORIGIN_MACHINE_ACCOUNT = "machine_account"
ORIGIN_GMSA = "gmsa"
ORIGIN_READ_LAPS = "readlapspassword"
ORIGIN_SYNC_LAPS = "synclapspassword"
ORIGIN_RODC_KEY_LIST = "rodc_key_list"
ORIGIN_SHADOW_CREDENTIALS = "shadow_credentials"
ORIGIN_BACKUP_OPERATORS = "backup_operators"
ORIGIN_WRITE_LOGON_SCRIPT = "writelogonscript"
# Spray origins, differentiated by spray TYPE. The canonical slugs equal the
# matching attack_step_catalog join keys (normalized) so provenance and the
# entry-vector attack step share one join: ``passwordspray`` / ``useraspass`` /
# ``blankpassword`` / ``computerpre2k``. ORIGIN_SPRAY stays as the generic
# fallback for any spray path whose specific mode is not determinable, and
# ORIGIN_CREDENTIAL_REUSE covers SAM->domain / owned-password reuse.
ORIGIN_SPRAY = "spray"
ORIGIN_PASSWORD_SPRAY = "passwordspray"
ORIGIN_USERNAME_AS_PASSWORD = "useraspass"
ORIGIN_BLANK_PASSWORD = "blankpassword"
ORIGIN_COMPUTER_PRE2K = "computerpre2k"
ORIGIN_CREDENTIAL_REUSE = "credential_reuse"
ORIGIN_LOCAL_CRED_RETRY = "local_cred_retry"
ORIGIN_CREDENTIAL_RECOVERY = "credential_recovery"
# A password an EARLIER assessment of this workspace recovered, unchanged since
# (same password epoch), tried and verified against the domain in THIS
# assessment instead of being cracked again (spec
# 2026-12-09-password-recovery-service.md section 5.3 rule 1). The sign-in
# through the lockout guard is what proves it is still live, so the material is
# PROVEN; it still shows the password is weak, so it counts as reused-still-weak
# in every figure and NEVER as recovered by a crack pass of this assessment.
ORIGIN_EARLIER_RECOVERY = "earlier_recovery"
ORIGIN_WINRM_SESSION = "winrm_creds"
ORIGIN_RDP_SESSION = "rdp_creds"
ORIGIN_MSSQL_CREDS = "mssql_creds"

# Non-compromise origins (self-introduced — see
# session_compromise_state_service.NON_COMPROMISE_ORIGINS).
ORIGIN_AUTHENTICATED_SCAN = "authenticated_scan"
ORIGIN_USER_PROVIDED = "user_provided"
ORIGIN_MANUAL = "manual"
# The credential of an account ADscan itself created during the assessment
# (adscan_core.credential_origins). Never a client credential.
ORIGIN_ADSCAN_PROVISIONED = "adscan_provisioned"


def _normalize_origin(origin: str) -> str:
    """Return the canonical lookup form of a raw origin slug.

    Lowercases, strips surrounding whitespace, and collapses ``-`` and ``_``
    separators so ``ADCS-ESC1`` / ``adcs_esc1`` / ``adcsesc1`` all map to one
    key. This is the SAME normalization the attack-step catalog applies to its
    relation keys.
    """
    return str(origin or "").strip().lower().replace("-", "").replace("_", "")


# Method-identity aliases: distinct origin tokens that name the SAME acquisition
# method. ``passwordspray`` is the attack-step catalog join key; ``spraying`` and
# the generic ``spray`` are the slugs the spray flow and the share-verification
# path record for the identical action. Collapsing them means one spray
# acquisition is counted as ONE route, never two "independent" routes for a
# single acquisition. This is METHOD-identity only: it never merges two
# genuinely different methods that recovered the same secret — a password found
# in a share AND later confirmed by spraying stays two honest routes (the share
# and the spray), because those slugs are not aliases of each other. Keyed in
# normalized form.
_ORIGIN_METHOD_ALIASES: dict[str, str] = {
    "spraying": ORIGIN_PASSWORD_SPRAY,
    "spray": ORIGIN_PASSWORD_SPRAY,
}


def _canonical_origin_slug(origin: str) -> str:
    """Resolve an origin slug to its canonical method token (alias-aware).

    Returns the canonical slug when the input is a known method alias (e.g.
    ``spraying`` -> ``passwordspray``), otherwise the input unchanged. Used as
    the de-duplication identity in :func:`build_method_set` so the same method
    recorded under two tokens is one route.
    """
    text = str(origin or "").strip()
    if not text:
        return text
    canonical = _ORIGIN_METHOD_ALIASES.get(_normalize_origin(text))
    return canonical if canonical else text


def normalize_origin_slug(origin: Any) -> str:
    """The comparison form of an origin slug: canonical method, separators dropped.

    The one form a consumer outside this module compares an origin in, so
    ``ADCS-ESC1``, ``adcs_esc1``, ``spraying`` and ``spray`` each land on one
    key. Build any set of origins you intend to match against through this, or
    a slug carrying ``_`` will never equal its normalized constant.
    """
    return _normalize_origin(_canonical_origin_slug(str(origin or "")))


# ---------------------------------------------------------------------------
# Per-ESC display labels (ESC1..ESC17), built once.
# ---------------------------------------------------------------------------
_ESC_PRETTY: dict[str, str] = {
    "adcsesc1": "ADCS ESC1",
    "adcsesc2": "ADCS ESC2",
    "adcsesc3": "ADCS ESC3",
    "adcsesc4": "ADCS ESC4",
    "adcsesc5": "ADCS ESC5",
    "adcsesc6": "ADCS ESC6",
    "adcsesc7": "ADCS ESC7",
    "adcsesc8": "ADCS ESC8",
    "adcsesc9": "ADCS ESC9",
    "adcsesc10": "ADCS ESC10",
    "adcsesc11": "ADCS ESC11",
    "adcsesc12": "ADCS ESC12",
    "adcsesc13": "ADCS ESC13",
    "adcsesc14": "ADCS ESC14",
    "adcsesc15": "ADCS ESC15",
    "adcsesc16": "ADCS ESC16",
    "adcsesc17": "ADCS ESC17",
}


# ---------------------------------------------------------------------------
# EXACT-match origin slug → display label map.
# ---------------------------------------------------------------------------
# Keys are stored in NORMALIZED form (see _normalize_origin). Both canonical
# slugs and legacy aliases are present so already-persisted workspaces render.
_ORIGIN_LABELS: dict[str, str] = {
    # Roasting.
    "kerberoasting": "kerberoast",
    "kerberoast": "kerberoast",
    "asreproasting": "AS-REP roast",
    "asreproast": "AS-REP roast",
    "asrep": "AS-REP roast",
    "timeroasting": "timeroast",
    "timeroast": "timeroast",
    # Replication / sync.
    "dcsync": "DCSync",
    # LAPS / gMSA.
    "readlapspassword": "LAPS read",
    "synclapspassword": "LAPS sync",
    "gmsa": "gMSA",
    # GPP.
    "gpppassword": "GPP cpassword",
    "gppcpassword": "GPP cpassword",
    "gppautologon": "GPP autologon",
    "autologon": "autologon",
    # ACL-driven.
    "userdescription": "user description",
    "forcechangepassword": "ForceChangePassword",
    "shadowcredentials": "shadow credentials",
    "writelogonscript": "WriteLogonScript",
    "backupoperators": "Backup Operators",
    "allowedtoact": "AllowedToAct (RBCD)",
    # Dumps / offline. The `dump*` / `getchanges*` / `readgmsapassword` keys are
    # attack-graph RELATION tokens: an origin derived from the executing attack
    # step arrives in that form, and these curated entries keep the client
    # deliverable saying "LSASS dump" rather than the raw BloodHound edge name.
    "ntds": "NTDS dump",
    "samdump": "SAM dump",
    "dumplsass": "LSASS dump",
    "dumplsa": "LSA secrets",
    "dumpdpapi": "DPAPI",
    "readgmsapassword": "gMSA",
    "getchanges": "DCSync",
    "getchangesall": "DCSync",
    "getchangesinfilteredset": "DCSync",
    "kerberoskeylist": "RODC key list",
    "hasshadowcredentials": "shadow credentials",
    "addkeycredentiallink": "shadow credentials",
    "hassession": "session credential harvest",
    "scheduledtask": "session credential harvest",
    "localadminpassreuse": "password reuse",
    "domainpassreuse": "password reuse",
    "localcredtodomainreuse": "local→domain reuse",
    "xpcmdshell": "database command execution",
    # Vendor-neutral: names the activity, never the cracking tool or service.
    "offlinecrack": "offline password crack",
    # Vendor-neutral: this label flows verbatim into the client PDF report's
    # credential-provenance table, so it must not name the offensive tool.
    "secretsdump": "credential dump",
    "lsassdump": "LSASS dump",
    "lsasecrets": "LSA secrets",
    "dpapi": "DPAPI",
    "rodckeylist": "RODC key list",
    # Account / ticket material.
    "machineaccount": "machine account",
    "relayrbcdmintedmachineaccount": "RBCD machine account",
    # Spray / reuse — differentiated by spray type. Canonical slugs equal the
    # catalog join keys (passwordspray / useraspass / blankpassword /
    # computerpre2k); "spray" / "passwordspray" both render "password spray".
    "spray": "password spray",
    "passwordspray": "password spray",
    "useraspass": "username-as-password spray",
    "usernameaspassword": "username-as-password spray",
    "blankpassword": "blank-password spray",
    "computerpre2k": "pre-2k computer (hostname as password)",
    "pre2k": "pre-2k computer (hostname as password)",
    "credentialreuse": "password reuse",
    "localcredretry": "local→domain reuse",
    "credentialrecovery": "credential recovery",
    "earlierrecovery": "password reuse (recovered in an earlier assessment)",
    # Shares / files.
    "passwordinshares": "password in share",
    "passwordinshare": "password in share",
    "passwordinfile": "password in file",
    "passwordinkeepass": "password in KeePass database",
    "browsercredentialstore": "browser credential store",
    # Captured network authentication, resolved offline. Vendor-neutral: names
    # the activity, never the capture or cracking tool.
    "poisoncapturentlmv2crack": "captured NTLMv2 authentication, cracked offline",
    "crackntlmv1": "captured NTLMv1 authentication, cracked offline",
    # Session-derived.
    "winrmcreds": "WinRM session",
    "rdpcreds": "RDP session",
    "mssqlcreds": "MSSQL credential",
    "mssqlseimpersonate": "MSSQL SeImpersonate",
    # Self-introduced (non-compromise).
    "authenticatedscan": "authenticated scan",
    "userprovided": "user-provided",
    "manual": "manual save",
    "adscanprovisioned": "account created by ADscan",
}
# Merge per-ESC labels (already normalized keys).
_ORIGIN_LABELS.update(_ESC_PRETTY)


# ---------------------------------------------------------------------------
# Mass full-directory extraction origins.
# ---------------------------------------------------------------------------
# These acquisitions yield EVERY principal's credential in one act once the
# domain has fallen: a directory-wide DRSUAPI replication (DCSync), an NTDS.dit
# extraction, or a full secretsdump. After full domain compromise, "every
# account's hash via DCSync" is ONE fact, not one finding per account — so the
# report collapses these rows into a single summary line instead of flooding the
# deliverable with a per-account table (see
# ``credential_provenance_databinding.partition_compromised_credentials``).
#
# Kept as a named constant here, in the origin SSOT, so no consumer hardcodes
# the slugs. The DCSync-family relation tokens (``getchanges*``) are included
# because an origin DERIVED from the executing attack step arrives as the
# attack-graph relation key (see :func:`origin_slug_for_relation`), not as the
# canonical ``dcsync`` slug — all name the same directory-wide replication.
_FULL_DIRECTORY_EXTRACTION_ORIGINS: frozenset[str] = frozenset(
    _normalize_origin(origin)
    for origin in (
        ORIGIN_DCSYNC,
        ORIGIN_NTDS,
        ORIGIN_SECRETSDUMP,
        "getchanges",
        "getchangesall",
        "getchangesinfilteredset",
    )
)


def is_full_directory_extraction_origin(origin: Any) -> bool:
    """Return True when an origin is a mass full-directory credential extraction.

    A directory-wide DRSUAPI replication (DCSync), an NTDS.dit extraction, or a
    full secretsdump recovers every principal's secret in a single act once the
    domain has fallen. The report partitions these from targeted, pre-compromise
    techniques and collapses them into one summary line rather than one row per
    account. Normalizes the slug first (alias-aware), so ``ADCS``-style casing,
    the ``dcsync`` slug, and the ``getchanges`` relation token all resolve.

    Args:
        origin: Raw machine-readable origin slug (the row's ``method`` value).

    Returns:
        ``True`` iff the origin belongs to
        :data:`_FULL_DIRECTORY_EXTRACTION_ORIGINS`.
    """
    return _normalize_origin(origin) in _FULL_DIRECTORY_EXTRACTION_ORIGINS


def origin_display_label(origin: str) -> str:
    """Return the human-readable "via X" label for a raw origin slug.

    EXACT-match keyed (after normalization) — ``adcsesc1`` and ``adcsesc10``
    resolve to distinct labels. Unmapped slugs degrade to a title-cased
    rendering of the slug (never "unknown"), so a brand-new technique that
    forgets to register a label still shows something meaningful.

    Args:
        origin: Raw machine-readable origin slug as persisted in
            ``credentials_meta[user]["credential_origin"]``.

    Returns:
        Display label such as ``"DCSync"``, ``"ADCS ESC1"``, or a title-cased
        fallback. Empty input returns ``""`` (caller decides the neutral
        marker).
    """
    raw = str(origin or "").strip()
    if not raw:
        return ""
    normalized = _normalize_origin(raw)
    label = _ORIGIN_LABELS.get(normalized)
    if label is not None:
        return label
    # Second lookup: the slug may be an attack-graph RELATION token, because an
    # origin derived from the executing attack step IS the catalog join key (see
    # `origin_slug_for_relation`). Route those through the shared relation-label
    # vocabulary rather than re-declaring a second casing map here — that is the
    # SSOT the report and the web already render, so a relation added tomorrow
    # gets a correctly-cased label for free instead of the title-case fallback
    # turning ``genericall`` into "Genericall" inside a client PDF.
    relation_key = raw.lower()
    relation_label = format_relation_label(relation_key)
    if relation_label and relation_label != relation_key:
        return relation_label
    # Fallback: title-case the original slug with separators turned into spaces.
    pretty = raw.replace("_", " ").replace("-", " ").strip()
    return pretty.title() if pretty else raw


# Client-safe label for a blank / anonymous logon credential. The built-in
# Guest (and the anonymous session) authenticate with an EMPTY password, never a
# recovered secret, so the credential TYPE is not "Password" — it is a blank /
# anonymous logon with no secret at all. This is the ONE label both the
# compromised-credentials provenance table (the credential-type column) and the
# post-compromise containment obligations ("disable it, there is no password to
# rotate") describe it with, so the two paid surfaces can never disagree on what
# the same credential is.
BLANK_ANONYMOUS_LOGON_LABEL = "Blank / anonymous logon (no secret)"


def is_blank_anonymous_credential(origin: Any) -> bool:
    """Return True when a compromised credential is a blank / anonymous logon.

    The built-in Guest and the anonymous session authenticate with an EMPTY
    password rather than a recovered secret; their credential-origin slug is
    :data:`ORIGIN_BLANK_PASSWORD` (``blankpassword``). Deriving this fact here
    ONCE lets the provenance table label the credential TYPE honestly (a blank /
    anonymous logon, never "Password") AND the containment obligations tell the
    client to DISABLE the account rather than rotate a password that does not
    exist — both consuming the same source of truth, so they never contradict
    each other.

    Args:
        origin: The raw ``credentials_meta[<user>]["credential_origin"]`` slug.

    Returns:
        ``True`` iff the origin is the blank-password acquisition.
    """
    return _normalize_origin(origin) == _normalize_origin(ORIGIN_BLANK_PASSWORD)


def origin_slug_for_relation(relation: str) -> str:
    """Return the canonical credential-origin slug for an attack-graph relation.

    The origin vocabulary is deliberately aligned with the attack-step catalog
    join keys (rule 1 in the module docstring), so "which technique produced
    this credential" and "which attack step ran" are the SAME token. This helper
    is the one place that conversion happens: it routes the relation through the
    catalog's own :func:`~adscan_internal.services.attack_step_catalog.normalize_relation`
    (alias-aware, so a BloodHound alias resolves to its canonical key) instead
    of an ad-hoc ``.lower()`` that would mint a slug the catalog cannot join on.

    Args:
        relation: Raw attack-graph relation label, e.g. ``"ADCSESC1"``,
            ``"DCSync"``, ``"ReadLAPSPassword"``.

    Returns:
        The canonical origin slug (``"adcsesc1"``, ``"dcsync"``,
        ``"readlapspassword"``), or ``""`` when the relation is empty.
    """
    raw = str(relation or "").strip()
    if not raw:
        return ""
    try:
        from adscan_internal.services.attack_step_catalog import (  # noqa: PLC0415
            normalize_relation,
        )
    except Exception:  # noqa: BLE001 — catalog import must never break a capture
        return raw.lower()
    return normalize_relation(raw) or raw.lower()


# ---------------------------------------------------------------------------
# Acquisition class — did ADscan ACT to obtain this credential?
# ---------------------------------------------------------------------------


class CredentialAcquisition(str, Enum):
    """How a recorded origin came to hold this credential.

    The distinction governs what the client deliverable is allowed to claim.
    Only :attr:`EXECUTED` may ever be presented as "recovered via <method>":
    it asserts that ADscan ran that technique against the environment and that
    run produced the secret. Presenting a derived acquisition the same way
    would credit ADscan with an attack it never performed.
    """

    #: ADscan ran a technique against the target environment and THAT run
    #: produced the secret — a certificate enrolment plus PKINIT, a
    #: replication request, an LSASS read, an authenticating spray. The act
    #: is observable from the defender's side.
    EXECUTED = "executed"

    #: No new act against the environment produced this credential. Either an
    #: offline transform of material already held (resolving a stored hash to
    #: its plaintext), or a re-attribution / re-observation of a secret some
    #: other technique had already recovered.
    DERIVED = "derived"


#: Origins whose acquisition is DERIVED by construction. Deliberately small and
#: evidence-based: an origin belongs here only when the code path provably
#: performs no network act against the target that yields the secret.
#:
#: * ``offline_crack`` — the stored NT hash is resolved to its plaintext by an
#:   offline lookup; nothing is sent to the domain.
#: * ``credential_recovery`` — the USER_NOT_FOUND recovery flow re-points a
#:   secret ADscan ALREADY held at the account that actually owns it. The
#:   secret was produced by whichever technique originally recovered it; this
#:   origin only fixes the pointer.
#:
#: Everything else defaults to EXECUTED. Note in particular that credential
#: REUSE is executed, not derived: those paths authenticate the known secret
#: against the domain before persisting a hit, so the (principal, secret)
#: binding is proven by an act against the environment.
DERIVED_ORIGINS: frozenset[str] = frozenset(
    {
        _normalize_origin(ORIGIN_OFFLINE_CRACK),
        _normalize_origin(ORIGIN_CREDENTIAL_RECOVERY),
    }
)


def classify_origin_acquisition(origin: str) -> CredentialAcquisition:
    """Return the acquisition class for a raw origin slug.

    Args:
        origin: Raw machine-readable origin slug.

    Returns:
        :attr:`CredentialAcquisition.DERIVED` for the offline-transform and
        re-attribution origins in :data:`DERIVED_ORIGINS`;
        :attr:`CredentialAcquisition.EXECUTED` otherwise.
    """
    if _normalize_origin(origin) in DERIVED_ORIGINS:
        return CredentialAcquisition.DERIVED
    return CredentialAcquisition.EXECUTED


class CredentialProvenanceStrength(str, Enum):
    """How strong the evidence is that a stored secret is genuine material.

    Orthogonal to :class:`CredentialAcquisition`, which answers "did ADscan act
    against the environment". This answers "do we know this string is real key
    material for this principal", which is what governs whether a later failed
    verification is allowed to destroy it.
    """

    #: Read out of an authoritative secret store (directory replication, a
    #: registry/LSASS/NTDS read, a LAPS/gMSA attribute) or proven by an act that
    #: can only succeed with the real secret (an authenticating spray, an
    #: offline crack validated against the captured material). A later rejection
    #: of a DIFFERENT secret, or a rejection explained by rotation, lockout or
    #: policy, is not evidence against it.
    PROVEN = "proven"

    #: A string observed in content and not yet proven to be anyone's password:
    #: a directory ``description`` field, a GPP blob, a file on a share, a
    #: browser store. Useful as a spray candidate; never treated as held key
    #: material.
    CANDIDATE = "candidate"

    #: Nothing recorded, or an origin that is neither (an operator-supplied
    #: secret, a session harvest). Treated as the neutral middle.
    UNKNOWN = "unknown"


#: Origins whose secret is PROVEN material by construction. Deliberately
#: evidence-based, mirroring :data:`DERIVED_ORIGINS`: an origin belongs here
#: only when the code path either reads the secret from an authoritative store
#: or validates it before persisting.
PROVEN_PROVENANCE_ORIGINS: frozenset[str] = frozenset(
    _normalize_origin(origin)
    for origin in (
        # Directory replication / database extraction.
        ORIGIN_DCSYNC,
        ORIGIN_NTDS,
        ORIGIN_SECRETSDUMP,
        "getchanges",
        "getchangesall",
        "getchangesinfilteredset",
        # Host secret stores.
        ORIGIN_SAM_DUMP,
        ORIGIN_LSASS_DUMP,
        ORIGIN_LSA_SECRETS,
        ORIGIN_DPAPI,
        "dumplsass",
        "dumplsa",
        "dumpdpapi",
        ORIGIN_BACKUP_OPERATORS,
        # Directory attributes that hold the secret itself.
        ORIGIN_GMSA,
        "readgmsapassword",
        ORIGIN_READ_LAPS,
        ORIGIN_SYNC_LAPS,
        ORIGIN_RODC_KEY_LIST,
        "kerberoskeylist",
        ORIGIN_MACHINE_ACCOUNT,
        # Validated offline resolution of captured material.
        ORIGIN_KERBEROAST,
        ORIGIN_ASREPROAST,
        ORIGIN_TIMEROAST,
        ORIGIN_OFFLINE_CRACK,
        ORIGIN_NTLMV2_CAPTURE_CRACK,
        ORIGIN_NTLMV1_CAPTURE_CRACK,
        # Authenticating acts: the secret is only persisted after it worked.
        ORIGIN_SPRAY,
        ORIGIN_PASSWORD_SPRAY,
        ORIGIN_USERNAME_AS_PASSWORD,
        ORIGIN_BLANK_PASSWORD,
        ORIGIN_COMPUTER_PRE2K,
        ORIGIN_CREDENTIAL_REUSE,
        ORIGIN_LOCAL_CRED_RETRY,
        # Verified by a sign-in through the lockout guard before it is stored.
        ORIGIN_EARLIER_RECOVERY,
    )
)

#: Origins whose secret is a scraped CANDIDATE: observed in content, never yet
#: proven against the domain. A rejection of one of these is honest evidence
#: that THAT string is not that principal's password, so it may be removed as
#: that principal's credential (and is demoted to a spray candidate instead of
#: being discarded).
CANDIDATE_PROVENANCE_ORIGINS: frozenset[str] = frozenset(
    _normalize_origin(origin)
    for origin in (
        ORIGIN_USER_DESCRIPTION,
        "userdescription",
        ORIGIN_GPP_CPASSWORD,
        ORIGIN_GPP_AUTOLOGON,
        "gpppassword",
        "autologon",
        ORIGIN_PASSWORD_IN_SHARES,
        "passwordinshare",
        "passwordinfile",
        ORIGIN_PASSWORD_IN_KEEPASS,
        ORIGIN_BROWSER_CREDENTIAL_STORE,
    )
)


def classify_origin_provenance_strength(origin: str) -> CredentialProvenanceStrength:
    """Return the provenance strength for a raw origin slug.

    Args:
        origin: Raw machine-readable origin slug.

    Returns:
        :attr:`CredentialProvenanceStrength.PROVEN` for material read from an
        authoritative store or validated by an act that needs the real secret;
        :attr:`CredentialProvenanceStrength.CANDIDATE` for a scraped string;
        :attr:`CredentialProvenanceStrength.UNKNOWN` for anything else,
        including an empty slug.
    """
    normalized = _normalize_origin(origin)
    if not normalized:
        return CredentialProvenanceStrength.UNKNOWN
    if normalized in PROVEN_PROVENANCE_ORIGINS:
        return CredentialProvenanceStrength.PROVEN
    if normalized in CANDIDATE_PROVENANCE_ORIGINS:
        return CredentialProvenanceStrength.CANDIDATE
    return CredentialProvenanceStrength.UNKNOWN


def rank_provenance_strength(strength: Any) -> int:
    """Return a comparable rank for a provenance strength (higher is stronger).

    ``PROVEN`` (2) outranks ``UNKNOWN`` (1) outranks ``CANDIDATE`` (0). Accepts
    the enum, its string value, or anything unrecognised (treated as
    ``UNKNOWN``) so persisted workspaces and legacy callers compare safely.
    """
    text = getattr(strength, "value", strength)
    normalized = str(text or "").strip().lower()
    if normalized == CredentialProvenanceStrength.PROVEN.value:
        return 2
    if normalized == CredentialProvenanceStrength.CANDIDATE.value:
        return 0
    return 1


#: Client label of each recorded secret kind (``credentials_meta`` ``secret_kind``
#: and the ``origins[].secret_kind`` an acquisition recorded). The secret VALUE is
#: never part of this vocabulary.
SECRET_KIND_LABELS: dict[str, str] = {
    "password": "Cleartext",
    "plaintext": "Cleartext",
    "nt_hash": "NT hash",
    "aes256_key": "Kerberos AES key",
    "aes128_key": "Kerberos AES key",
    "aes_key": "Kerberos AES key",
    "ccache_path": "Kerberos ticket",
    "ccache": "Kerberos ticket",
    "blank": BLANK_ANONYMOUS_LOGON_LABEL,
}

#: Strength of a held secret for "strongest secret held": cleartext opens every
#: protocol, a hash or key every one that takes it, a ticket one service window.
_SECRET_KIND_RANK: dict[str, int] = {
    "password": 4,
    "plaintext": 4,
    "nt_hash": 3,
    "aes256_key": 3,
    "aes128_key": 3,
    "aes_key": 3,
    "ccache_path": 2,
    "ccache": 2,
    "blank": 1,
}


def secret_kind_label(kind: Any) -> str:
    """The client label of a recorded secret kind, ``""`` when none was recorded."""
    text = str(getattr(kind, "value", kind) or "").strip().lower()
    return SECRET_KIND_LABELS.get(text, "")


def strongest_secret_kind(kinds: Any) -> str:
    """The strongest recorded kind among ``kinds`` (``""`` when none is known)."""
    best, best_rank = "", 0
    for kind in kinds or ():
        text = str(getattr(kind, "value", kind) or "").strip().lower()
        rank = _SECRET_KIND_RANK.get(text, 0)
        if rank > best_rank:
            best, best_rank = text, rank
    return best


def build_method_set(primary_origin: str, recorded_origins: Any) -> list[dict[str, Any]]:
    """Return the ordered, de-duplicated method set for one credential.

    Every acquisition the credential store recorded becomes one entry, in
    first-seen order with the PRIMARY origin first so the existing single-method
    rendering stays stable. Each entry carries the client-safe label and the
    acquisition class, so a consumer can present executed routes as "recovered
    via" and still show a derived one for completeness.

    Each entry also carries what that route yielded and when: ``at`` (the first
    time the route recorded an acquisition, ``""`` when none was timed),
    ``secret_kinds`` (one ``{kind, label, at}`` per distinct kind the route
    yielded, first-seen order; a route that yielded a hash and later the
    cleartext lists both) and ``verified`` (any of its acquisitions was
    verified). The route identity is unchanged (the slug), so the set of routes
    every consumer counts is the same as before.

    Layer 1 of the reporting split (``CLAUDE.md`` § "Dual-tier reporting"): this
    is shared DERIVATION, so the ``creds show`` Provenance column, the PRO PDF
    and the web platform all read the same routes off the same store. The web
    backend imports this function (it lives outside the ``credentials`` package
    for that reason); it keeps no copy.

    Args:
        primary_origin: ``credentials_meta[user]["credential_origin"]``.
        recorded_origins: ``credentials_meta[user]["origins"]`` — the
            append-only acquisition list. Absent on workspaces written before
            the list existed, in which case the primary origin is the whole set.

    Returns:
        List of ``{method, method_label, acquisition, at, secret_kinds,
        verified}`` dicts. Empty when no origin was ever recorded.
    """
    ordered: list[str] = []
    acquisitions: dict[str, str] = {}
    first_at: dict[str, str] = {}
    kinds: dict[str, dict[str, str]] = {}
    verified: dict[str, bool] = {}

    def _remember(slug: Any, acquisition: Any, entry: dict[str, Any] | None = None) -> None:
        # Canonicalize method aliases first, so the same acquisition recorded
        # under two tokens (``spraying`` and ``passwordspray``) collapses to one
        # route instead of reading as two independent executed routes.
        text = _canonical_origin_slug(slug)
        if not text:
            return
        key = text.lower()
        resolved = str(acquisition or "").strip().lower()
        if resolved not in {
            CredentialAcquisition.EXECUTED.value,
            CredentialAcquisition.DERIVED.value,
        }:
            resolved = classify_origin_acquisition(text).value
        if key not in acquisitions:
            ordered.append(text)
            acquisitions[key] = resolved
            kinds[key] = {}
            verified[key] = False
        elif resolved == CredentialAcquisition.EXECUTED.value:
            # An executed acquisition outranks a derived one for the same slug.
            acquisitions[key] = resolved
        if not entry:
            return
        at = str(entry.get("at") or "").strip()
        if at and (not first_at.get(key) or at < first_at[key]):
            first_at[key] = at
        kind = origin_declared_secret_kind(entry)
        if kind and kind not in kinds[key]:
            kinds[key][kind] = at
        if entry.get("verified") is True:
            verified[key] = True

    _remember(primary_origin, None)
    if isinstance(recorded_origins, list):
        for entry in recorded_origins:
            if isinstance(entry, dict):
                _remember(entry.get("origin"), entry.get("acquisition"), entry)

    return [
        {
            "method": slug,
            "method_label": origin_display_label(slug),
            "acquisition": acquisitions[slug.lower()],
            "at": first_at.get(slug.lower(), ""),
            "secret_kinds": [
                {"kind": kind, "label": secret_kind_label(kind), "at": at}
                for kind, at in kinds[slug.lower()].items()
            ],
            "verified": verified[slug.lower()],
        }
        for slug in ordered
    ]
