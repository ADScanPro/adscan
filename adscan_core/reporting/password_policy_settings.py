"""Each default-domain password-policy setting, graded on its own observed value.

The scan reads the Default Domain Password Policy once (minimum length,
complexity, lockout threshold, history, maximum age) and persists the values it
read twice over: on the ``weak_password_policy`` finding (``details.observed``)
when a knob is loose, and on the ``strong_password_policy`` positive control
(``details``) when the policy meets the bar. Both records are COMPOSITES: one
finding for the whole policy, one positive for the whole policy.

A compliance framework whose requirements are ONE SETTING each (the CIS
benchmark's 1.1.x and 1.2.x) cannot be graded from a composite. Mapping the
composite finding onto every setting printed "open findings" on "Account
lockout threshold 5 or fewer" for a domain whose threshold was read as 5, and
left "Enforce password history 24 or more" as "Not assessed" for a domain whose
history was read as 24. Each setting is a fact the scan observed, so each is
graded here, against its own bar, and nowhere else.

The falsehood boundary (``CLAUDE.md`` § "Persist the POSITIVE result too"): a
setting is graded only on a value the directory returned. A value the record
does not carry, or carries as ``None``, is UNREAD: neither met nor failed, so
the requirement it governs stays not assessed. Nothing is inferred from the
absence of a finding.

Pure, stdlib plus the i18n runtime, so the engine, the report and the web can
all import it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

from adscan_core.reporting.i18n import tr

#: The finding that carries the observed policy values when the policy is weak.
WEAK_PASSWORD_POLICY_FINDING_KEY = "weak_password_policy"
#: The positive control that carries them when the policy meets the bar.
STRONG_PASSWORD_POLICY_CONTROL_KEY = "strong_password_policy"

SETTING_HISTORY = "password_history_length"
SETTING_MAX_AGE = "maximum_password_age"
SETTING_MIN_LENGTH = "minimum_password_length"
SETTING_COMPLEXITY = "password_complexity"
SETTING_LOCKOUT_THRESHOLD = "account_lockout_threshold"

MEETS = "meets"
FAILS = "fails"

#: The bars, as the CIS Microsoft Windows Server Benchmark states them. Named
#: once so a test can pin each boundary.
HISTORY_MIN = 24
MAX_AGE_DAYS_MAX = 365
MIN_LENGTH_MIN = 14
LOCKOUT_THRESHOLD_MAX = 5


def _as_int(value: Any) -> int | None:
    """An integer the directory returned, or ``None`` when unread or not a number."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    return None


def _as_bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _history_meets(value: int) -> bool:
    return value >= HISTORY_MIN


def _max_age_meets(value: int) -> bool:
    # "365 or fewer days, but not 0": 0 means passwords never expire.
    return 0 < value <= MAX_AGE_DAYS_MAX


def _min_length_meets(value: int) -> bool:
    return value >= MIN_LENGTH_MIN


def _lockout_meets(value: int) -> bool:
    # "5 or fewer invalid logon attempt(s), but not 0": 0 disables lockout.
    return 0 < value <= LOCKOUT_THRESHOLD_MAX


@dataclass(frozen=True)
class PolicySetting:
    """One setting of the default domain password policy."""

    key: str
    #: The field names the value is stored under, in the order they are read:
    #: the weak finding's ``observed`` block first, then the strong positive's
    #: ``details``.
    fields: tuple[str, ...]
    kind: str  # "int" or "bool"
    meets: Callable[[Any], bool]

    def read(self, record: Mapping[str, Any]) -> int | bool | None:
        """The value of this setting in ``record``, or ``None`` when unread."""
        for name in self.fields:
            if name not in record:
                continue
            raw = record.get(name)
            value = _as_bool(raw) if self.kind == "bool" else _as_int(raw)
            if value is not None:
                return value
        return None

    def grade(self, value: int | bool | None) -> str | None:
        """``MEETS`` / ``FAILS`` for a read value, ``None`` when unread."""
        if value is None:
            return None
        return MEETS if self.meets(value) else FAILS


POLICY_SETTINGS: tuple[PolicySetting, ...] = (
    PolicySetting(
        SETTING_HISTORY,
        ("pwd_history_length", "password_history_length"),
        "int",
        _history_meets,
    ),
    PolicySetting(
        SETTING_MAX_AGE,
        ("max_pwd_age_days", "max_age_days"),
        "int",
        _max_age_meets,
    ),
    PolicySetting(
        SETTING_MIN_LENGTH,
        ("min_pwd_length", "min_length"),
        "int",
        _min_length_meets,
    ),
    PolicySetting(
        SETTING_COMPLEXITY,
        ("complexity_enabled", "require_complexity"),
        "bool",
        lambda value: value is True,
    ),
    PolicySetting(
        SETTING_LOCKOUT_THRESHOLD,
        ("lockout_threshold",),
        "int",
        _lockout_meets,
    ),
)

POLICY_SETTINGS_BY_KEY: dict[str, PolicySetting] = {s.key: s for s in POLICY_SETTINGS}


def observed_values(record: Mapping[str, Any] | None) -> dict[str, int | bool]:
    """The settings ``record`` carries a read value for, keyed by setting."""
    if not isinstance(record, Mapping):
        return {}
    values: dict[str, int | bool] = {}
    for setting in POLICY_SETTINGS:
        value = setting.read(record)
        if value is not None:
            values[setting.key] = value
    return values


def grade_settings(record: Mapping[str, Any] | None) -> dict[str, str]:
    """``{setting: MEETS | FAILS}`` for every setting ``record`` read a value for."""
    grades: dict[str, str] = {}
    for key, value in observed_values(record).items():
        verdict = POLICY_SETTINGS_BY_KEY[key].grade(value)
        if verdict is not None:
            grades[key] = verdict
    return grades


def weak_finding_observed(vuln_data: Any) -> Mapping[str, Any] | None:
    """The ``observed`` block of a ``weak_password_policy`` finding, or ``None``."""
    if not isinstance(vuln_data, Mapping):
        return None
    observed = vuln_data.get("observed")
    if not isinstance(observed, Mapping):
        details = vuln_data.get("details")
        observed = details.get("observed") if isinstance(details, Mapping) else None
    return observed if isinstance(observed, Mapping) and observed else None


def setting_title(setting_key: str, value: int | bool) -> str:
    """The client title of an observed-good setting, naming the value read."""
    if setting_key == SETTING_HISTORY:
        return tr(
            "Password history of {value} in the default domain policy", value=value
        )
    if setting_key == SETTING_MAX_AGE:
        return tr(
            "Maximum password age of {value} days in the default domain policy",
            value=value,
        )
    if setting_key == SETTING_MIN_LENGTH:
        return tr(
            "Minimum password length of {value} in the default domain policy",
            value=value,
        )
    if setting_key == SETTING_COMPLEXITY:
        return tr("Password complexity required in the default domain policy")
    if setting_key == SETTING_LOCKOUT_THRESHOLD:
        return tr(
            "Account lockout threshold of {value} in the default domain policy",
            value=value,
        )
    return setting_key


__all__ = [
    "FAILS",
    "HISTORY_MIN",
    "LOCKOUT_THRESHOLD_MAX",
    "MAX_AGE_DAYS_MAX",
    "MEETS",
    "MIN_LENGTH_MIN",
    "POLICY_SETTINGS",
    "POLICY_SETTINGS_BY_KEY",
    "PolicySetting",
    "SETTING_COMPLEXITY",
    "SETTING_HISTORY",
    "SETTING_LOCKOUT_THRESHOLD",
    "SETTING_MAX_AGE",
    "SETTING_MIN_LENGTH",
    "STRONG_PASSWORD_POLICY_CONTROL_KEY",
    "WEAK_PASSWORD_POLICY_FINDING_KEY",
    "grade_settings",
    "observed_values",
    "setting_title",
    "weak_finding_observed",
]
