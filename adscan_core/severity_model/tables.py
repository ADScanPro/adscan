"""The published tables of the per-instance AD severity model (SSOT).

Every constant the model multiplies, every band threshold and every band rule
lives here and nowhere else (spec
``docs/superpowers/specs/2026-12-07-per-instance-ad-severity-model.md`` section 3).
The severity annex, the audit tool and the public calculator export render these
tables; nobody retypes them. :func:`tables_digest` fingerprints all of them so a
change is visible to the audit baseline and the site parity test.

Stdlib only: the engine, the web backend, the report renderers and the static
site export import it.
"""

from __future__ import annotations

import hashlib
import json
from enum import Enum

from adscan_core.severity_model.exploitability import (
    EFFORT_TO_EXPLOITABILITY,
    RELATION_EXPLOITABILITY,
)

#: Model version stamped next to every grade (``adscan_severity_model``) and
#: carried in the vector prefix. Bump the minor for a table value change, the
#: major for a change in the shape of the facts or the rules.
MODEL_VERSION = "1.2"

#: Vector prefix: ADscan severity vector and its major. A rule change that makes
#: the same vector grade differently bumps it; the previous major's tables stay
#: readable in ``archive_tables`` (``ads1`` = model 1.1, never released;
#: ``ads2`` = model 1.2, the first published).
VECTOR_PREFIX = "ads2"


class Jump(str, Enum):
    """The privilege-tier jump of one step (axis 1 of the nomenclature standard)."""

    T2_T0D = "t2t0d"
    T1_T0D = "t1t0d"
    T2_T0E = "t2t0e"
    T1_T0E = "t1t0e"
    T2_T1 = "t2t1"
    LATERAL = "lat"
    #: No tier crossing at all: an unauthenticated read that discloses
    #: information and controls nothing (a guest or null session). Carries no
    #: jump weight; the band comes from what is disclosed (founder, 2026-12-08).
    DISCLOSURE = "disc"
    NONE = "none"


class Control(str, Enum):
    """Control strength of an access step (``edge_kind.ControlStrength``)."""

    FULL = "full"
    SESSION = "sess"
    CONDITIONAL_EXEC = "cond"
    LOW = "low"
    NA = "na"


class Reach(str, Enum):
    """Share of the enabled non-Tier-0 population that can exercise the step."""

    UNAUTH = "unauth"
    ALL = "all"
    MOST = "most"
    LARGE = "large"
    DEPARTMENT = "dept"
    FEW = "few"
    ONE = "one"
    NONE = "none"


class Evidence(str, Enum):
    """What the assessment observed for the step (spec section 3.3)."""

    PROVEN = "proven"
    ATTEMPTED = "att"
    THEORETICAL = "theo"


class TechniqueClass(str, Enum):
    """Which band rule family a technique follows (spec section 3.1)."""

    DIRECT = "direct"
    PROBABILISTIC = "probabilistic"
    ACCESS = "access"
    #: Unauthenticated information disclosure: a guest or null session that
    #: reads a list of accounts or a share and controls nothing. No tier jump;
    #: graded by WHAT is disclosed (:data:`DISCLOSURE_TECHNIQUES`), never by the
    #: route the information enables. A secret found in a description or a share
    #: is its own finding (``PasswordInShare``, ``UserDescription``) and is never
    #: inherited by the disclosure (founder decision, 2026-12-08).
    DISCLOSURE = "disclosure"


class Band(str, Enum):
    """The published severity bands, worst first."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


#: Impact of the tier jump. ``NONE`` is not a finding and carries no weight;
#: ``DISCLOSURE`` carries none either (its impact is what is disclosed).
JUMP_WEIGHT: dict[Jump, float] = {
    Jump.T2_T0D: 1.00,
    Jump.T1_T0D: 0.95,
    Jump.T2_T0E: 0.88,
    Jump.T1_T0E: 0.84,
    Jump.T2_T1: 0.75,
    Jump.LATERAL: 0.55,
}

#: Jumps ordered weakest to strongest (the monotonicity order of property P4).
JUMP_ORDER: tuple[Jump, ...] = (
    Jump.LATERAL,
    Jump.T2_T1,
    Jump.T1_T0E,
    Jump.T2_T0E,
    Jump.T1_T0D,
    Jump.T2_T0D,
)

TIER0_DIRECT_JUMPS: frozenset[Jump] = frozenset({Jump.T2_T0D, Jump.T1_T0D})
TIER0_ESCALATION_JUMPS: frozenset[Jump] = frozenset({Jump.T2_T0E, Jump.T1_T0E})

#: Control strength of access steps; every non-access step is ``NA`` (1.0).
CONTROL_WEIGHT: dict[Control, float] = {
    Control.FULL: 1.00,
    Control.SESSION: 0.80,
    Control.CONDITIONAL_EXEC: 0.85,
    Control.LOW: 0.45,
    Control.NA: 1.00,
}

#: AdminTo > SQLAdmin > CanRDP = CanPSRemote = ExecuteDCOM > SQLAccess
#: (decided 2026-12-07): sysadmin runs commands as the SQL service account by
#: design, which reaches SYSTEM through SeImpersonate; a non-admin session needs
#: a separate local privilege escalation.
CONTROL_ORDER: tuple[Control, ...] = (
    Control.LOW,
    Control.SESSION,
    Control.CONDITIONAL_EXEC,
    Control.FULL,
)

#: Reach factor per bracket. ``UNAUTH`` (anyone on the network, no credential)
#: ranks above ``ALL`` (every domain account).
REACH_WEIGHT: dict[Reach, float] = {
    Reach.UNAUTH: 1.00,
    Reach.ALL: 0.95,
    Reach.MOST: 0.90,
    Reach.LARGE: 0.86,
    Reach.DEPARTMENT: 0.82,
    Reach.FEW: 0.75,
    Reach.ONE: 0.68,
    Reach.NONE: 0.57,
}

#: Brackets ordered narrowest to widest (property P1).
REACH_ORDER: tuple[Reach, ...] = (
    Reach.NONE,
    Reach.ONE,
    Reach.FEW,
    Reach.DEPARTMENT,
    Reach.LARGE,
    Reach.MOST,
    Reach.ALL,
    Reach.UNAUTH,
)

#: Share thresholds of the population brackets (first match wins, widest first).
REACH_SHARE_ALL = 0.90
REACH_SHARE_MOST = 0.50
REACH_SHARE_LARGE = 0.25
REACH_SHARE_DEPARTMENT = 0.05

#: Brackets that count as "half the population or more" for the band rules.
REACH_HALF_OR_MORE: frozenset[Reach] = frozenset({Reach.MOST, Reach.ALL, Reach.UNAUTH})

#: Likelihood of an unexecuted step: ``L = BASE + SPAN * x``; a proven step is 1.0.
LIKELIHOOD_BASE = 0.60
LIKELIHOOD_SPAN = 0.40

#: Account-fact adjustments of the exploitability ``x`` (spec section 3.3).
FOUND_CREDENTIAL_UNVERIFIED_X = 0.90
MANAGED_PASSWORD_X = 0.05
AES_ONLY_FACTOR = 0.70
OLD_PASSWORD_FACTOR = 1.25
OLD_PASSWORD_DAYS = 365
WORDLIST_FAILED_FACTOR = 0.85
X_FLOOR = 0.05
X_CEILING = 1.0

#: Exploitability of a technique the tables do not name and whose effort is unknown.
DEFAULT_EXPLOITABILITY = EFFORT_TO_EXPLOITABILITY["other"]

#: Band thresholds on the 0-100 scale: today's published 0-10 bands times ten.
BAND_SPANS: dict[Band, tuple[float, float]] = {
    Band.CRITICAL: (90.0, 100.0),
    Band.HIGH: (70.0, 89.0),
    Band.MEDIUM: (40.0, 69.0),
    Band.LOW: (1.0, 39.0),
    Band.INFO: (0.0, 0.0),
}

BAND_ORDER: tuple[Band, ...] = (Band.INFO, Band.LOW, Band.MEDIUM, Band.HIGH, Band.CRITICAL)

#: Inside a band fixed by a rule, an instance is placed by
#: ``clamp((raw/100 - PLACEMENT_OFFSET) / PLACEMENT_SCALE, 0, 1)``.
PLACEMENT_OFFSET = 0.55
PLACEMENT_SCALE = 0.45

#: Unauthenticated disclosures the model grades, keyed by what they disclose:
#: ``key -> (impact, technical label, finding key)``. The impact replaces the
#: jump and control weights; reach is always ``unauth`` and the evidence always
#: ``proven`` (a disclosure is graded only once it was observed). A list of
#: accounts (with or without descriptions) or the directory read anonymously is
#: Medium; readable shares on a domain controller are Medium; readable shares on
#: a member server are Low; a session accepted that disclosed nothing is Low.
#: Never above Medium (:data:`DISCLOSURE_BAND_CAP`), on any path that stamps a
#: finding of the class (:func:`disclosure_finding_keys`).
DISCLOSURE_TECHNIQUES: dict[str, tuple[float, str, str]] = {
    "ldapanonymousread": (0.55, "Anonymous LDAP directory read", "ldap_anonymous"),
    "nullsessionsamr": (0.55, "Null session MS-SAMR account and description read", "smb_null_domain"),
    "guestridcycling": (0.50, "Guest session RID cycling account list", "smb_guest_shares"),
    "guestsharereaddc": (0.45, "Guest session share read on a domain controller", "smb_guest_shares"),
    "guestshareread": (0.30, "Guest session share read on a member server", "smb_guest_shares"),
    "nullsessionempty": (0.20, "Null session accepted, no account disclosed", "smb_null_domain"),
}

#: The highest band a disclosure can take.
DISCLOSURE_BAND_CAP = Band.MEDIUM


def disclosure_finding_keys() -> frozenset[str]:
    """The finding keys of the disclosure class: none is ever stamped above Medium."""
    return frozenset(vuln_key for _impact, _label, vuln_key in DISCLOSURE_TECHNIQUES.values())

#: Techniques that expose a credential: graded LATERAL when they stay inside one
#: tier (a Tier 2 account's password exposed to Tier 2 accounts).
CREDENTIAL_EXPOSURE_TECHNIQUES: frozenset[str] = frozenset(
    {
        "kerberoasting",
        "asreproasting",
        "timeroasting",
        "poisoncapturentlmv2crack",
        "crackntlmv1",
        "passwordinshare",
        "passwordinfile",
        "gpppassword",
        "userdescription",
        "passwordspray",
        "useraspass",
        "blankpassword",
        "computerpre2k",
        "mssqlntlmv2theft",
    }
)

#: Techniques that FIND a stored credential (unverified ``x`` = 0.90).
FOUND_CREDENTIAL_TECHNIQUES: frozenset[str] = frozenset(
    {"passwordinshare", "passwordinfile", "gpppassword", "userdescription"}
)

#: Finding keys graded per account, mapped to the technique that grades them.
PER_ACCOUNT_FINDING_TECHNIQUE: dict[str, str] = {
    "kerberoast": "kerberoasting",
    "asreproast": "asreproasting",
    "llmnr_nbtns_poisoning": "poisoncapturentlmv2crack",
}

#: Techniques whose ATTEMPTED evidence with a failed wordlist lowers ``x``.
WORDLIST_TECHNIQUES: frozenset[str] = frozenset(
    {"kerberoasting", "asreproasting", "poisoncapturentlmv2crack", "timeroasting"}
)

#: Techniques a crackable wordlist never gates and whose account is never
#: "managed" (a reduction to the NT hash, a read credential, a pre-2000 default,
#: a captured secret): the managed-password floor and the wordlist adjustment
#: must not apply to them (pentester review item 8, 2026-12-07).
NON_MANAGED_CREDENTIAL_TECHNIQUES: frozenset[str] = frozenset(
    {"crackntlmv1", "computerpre2k", "timeroasting"}
)


def normalize_technique(value: object) -> str:
    """The canonical technique key: lower case, no spaces or underscores."""
    return str(value or "").strip().lower().replace(" ", "").replace("_", "")


def finding_rule_techniques() -> list[str]:
    """Techniques the model does not grade: their findings follow their own rule.

    The scanner observes a CVE or a coercion on a host; no principal exercises
    it, so the finding's own rule grades it (whether a relay target exists,
    whether it was executed) and the calculator does not offer it (second
    review B3). A disclosure step (a guest or anonymous session) is not one of
    them: what it disclosed is graded from :data:`DISCLOSURE_TECHNIQUES`. Read
    from the catalog projection, never retyped.
    """
    from adscan_core.severity_model.catalog_profile import TECHNIQUE_PROFILE  # noqa: PLC0415

    return sorted(
        k
        for k, v in TECHNIQUE_PROFILE.items()
        if not v.get("model_graded", True) and v.get("class") != TechniqueClass.DISCLOSURE.value
    )


def tables_payload() -> dict[str, object]:
    """Every table as plain JSON-ready data (annex, audit, site export, digest)."""
    return {
        "model_version": MODEL_VERSION,
        "vector_prefix": VECTOR_PREFIX,
        "jump_weight": {k.value: v for k, v in JUMP_WEIGHT.items()},
        "control_weight": {k.value: v for k, v in CONTROL_WEIGHT.items()},
        "reach_weight": {k.value: v for k, v in REACH_WEIGHT.items()},
        "reach_shares": {
            "all": REACH_SHARE_ALL,
            "most": REACH_SHARE_MOST,
            "large": REACH_SHARE_LARGE,
            "dept": REACH_SHARE_DEPARTMENT,
        },
        "likelihood": {"base": LIKELIHOOD_BASE, "span": LIKELIHOOD_SPAN},
        "account_facts": {
            "found_credential_unverified_x": FOUND_CREDENTIAL_UNVERIFIED_X,
            "managed_password_x": MANAGED_PASSWORD_X,
            "aes_only_factor": AES_ONLY_FACTOR,
            "old_password_factor": OLD_PASSWORD_FACTOR,
            "old_password_days": OLD_PASSWORD_DAYS,
            "wordlist_failed_factor": WORDLIST_FAILED_FACTOR,
            "x_floor": X_FLOOR,
            "x_ceiling": X_CEILING,
        },
        "bands": {k.value: list(v) for k, v in BAND_SPANS.items()},
        "placement": {"offset": PLACEMENT_OFFSET, "scale": PLACEMENT_SCALE},
        "relation_exploitability": dict(sorted(RELATION_EXPLOITABILITY.items())),
        "effort_exploitability": dict(sorted(EFFORT_TO_EXPLOITABILITY.items())),
        "credential_exposure_techniques": sorted(CREDENTIAL_EXPOSURE_TECHNIQUES),
        "wordlist_techniques": sorted(WORDLIST_TECHNIQUES),
        "found_credential_techniques": sorted(FOUND_CREDENTIAL_TECHNIQUES),
        "non_managed_credential_techniques": sorted(NON_MANAGED_CREDENTIAL_TECHNIQUES),
        "finding_rule_techniques": finding_rule_techniques(),
        "disclosure_techniques": {
            k: {"impact": v[0], "label": v[1], "vuln_key": v[2]}
            for k, v in sorted(DISCLOSURE_TECHNIQUES.items())
        },
        "disclosure_band_cap": DISCLOSURE_BAND_CAP.value,
    }


def tables_digest() -> str:
    """sha256 of the canonical JSON of every table (audit baseline, site parity)."""
    from adscan_core.severity_model.catalog_profile import TECHNIQUE_PROFILE  # noqa: PLC0415

    payload = dict(tables_payload())
    payload["technique_profile"] = {k: dict(v) for k, v in sorted(TECHNIQUE_PROFILE.items())}
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()
