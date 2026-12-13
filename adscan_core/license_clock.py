"""Why the Enterprise license refuses a launch when the cause is the machine clock.

The appliance has no time sync on purpose and reads its hardware clock as UTC.
A laptop that ran Windows keeps that clock in local time, and a dead CMOS
battery starts the machine years in the past. The license then refuses new
assessments (the clock is before the license's start, or behind the last
recorded launch or the issue time by more than the tolerance), and before this
module the refusal read like a license problem the client could neither
diagnose nor fix.

This is the ONE derivation of that explanation. :func:`clock_problem_for_rollback`
and :func:`clock_problem_for_start` build a :class:`LicenseClockProblem` (code,
the clock reading, the expected value, the remedy and the sentence); the license
evaluation (:mod:`adscan_core.enterprise_license`) attaches it to the status, and
every surface renders it: the engine's refusal and the run marker the appliance
worker stores, the web launch refusal, Settings > License. None of them words it
again.

It changes no rule. The license decides WHEN to refuse; this module only says
why, in plain words, and names the remedy: the appliance console option
:data:`APPLIANCE_CONSOLE_CLOCK_OPTION` (its number and label are mirrored in the
console's own menu table and locked by a contract test, so the sentence cannot
drift from the console).

Stdlib only: the web backend, the engine and the license issuer import it.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any

#: The appliance console (tty1) menu entry that sets the date and time. Mirrored
#: in ``appliance/pov-appliance/luks-prod/prod-files/adscan-console``
#: (``MENU_OPTIONS`` / ``CLOCK_OPTION``) and locked by
#: ``tests/unit/appliance/test_appliance_console_clock.py``.
APPLIANCE_CONSOLE_CLOCK_OPTION = 14
APPLIANCE_CONSOLE_CLOCK_OPTION_LABEL = "Date, time and time zone"

#: The machine clock is before the first day of the license.
REASON_CLOCK_BEFORE_LICENSE_START = "clock_before_license_start"
#: The machine clock is more than the tolerance behind the last recorded launch.
REASON_CLOCK_BEHIND_LAST_ASSESSMENT = "clock_behind_last_assessment"
#: The machine clock is more than the tolerance behind the license's issue time.
REASON_CLOCK_BEHIND_LICENSE_ISSUE = "clock_behind_license_issue"
CLOCK_REASON_CODES = frozenset(
    {
        REASON_CLOCK_BEFORE_LICENSE_START,
        REASON_CLOCK_BEHIND_LAST_ASSESSMENT,
        REASON_CLOCK_BEHIND_LICENSE_ISSUE,
    }
)

#: What the expected value IS, per reason (a label next to the reading).
EXPECTED_LABELS = {
    REASON_CLOCK_BEFORE_LICENSE_START: "License starts",
    REASON_CLOCK_BEHIND_LAST_ASSESSMENT: "Last assessment started",
    REASON_CLOCK_BEHIND_LICENSE_ISSUE: "License issued",
}

#: The label next to the machine clock reading, on every surface that shows it.
CLOCK_LABEL = "This machine's clock"

#: Where the appliance's configured time zone is read for display. The console
#: writes ``/etc/adscan/timezone`` with the zone it applies; the web backend
#: sees ``/etc/adscan`` read-only at ``/opt/adscan/host-config``. Containers run
#: in UTC, so without one of these the reading is shown in UTC only.
DISPLAY_TIMEZONE_ENV = "ADSCAN_DISPLAY_TIMEZONE"
DISPLAY_TIMEZONE_FILES = (
    Path("/opt/adscan/host-config/timezone"),
    Path("/etc/adscan/timezone"),
)
#: The appliance's delivery profile (``hypervisor`` for the OVA, ``baremetal``
#: for the laptop), written by the recipe's install-profile.sh at
#: ``/etc/adscan/delivery-profile``; the web backend sees it read-only at
#: ``/opt/adscan/host-config``. Unknown (a dev stack, a container without the
#: mount) words every sentence for no profile in particular.
DELIVERY_PROFILE_ENV = "ADSCAN_APPLIANCE_DELIVERY_PROFILE"
DELIVERY_PROFILE_FILES = (
    Path("/opt/adscan/host-config/delivery-profile"),
    Path("/etc/adscan/delivery-profile"),
)
PROFILE_HYPERVISOR = "hypervisor"
PROFILE_BAREMETAL = "baremetal"
_PROFILES = frozenset({PROFILE_HYPERVISOR, PROFILE_BAREMETAL})
_ZONE_NAME_RE = re.compile(r"[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}")
_UTC_NAMES = frozenset({"UTC", "Etc/UTC", "Etc/Universal", "Universal", "Zulu", "Etc/Zulu"})

_MONTHS = (
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
)


def console_remedy() -> str:
    """Where the client corrects the clock, as a phrase."""
    return (
        f"the appliance console, option {APPLIANCE_CONSOLE_CLOCK_OPTION} "
        f"({APPLIANCE_CONSOLE_CLOCK_OPTION_LABEL})"
    )


def human_date(value: date) -> str:
    """``17 November 2026`` whatever the process locale."""
    return f"{value.day} {_MONTHS[value.month - 1]} {value.year}"


def _zone(name: str) -> tzinfo | None:
    """The zone to show a reading in; None for UTC or anything unloadable."""
    if not name or name in _UTC_NAMES or not _ZONE_NAME_RE.fullmatch(name):
        return None
    try:
        from zoneinfo import ZoneInfo  # noqa: PLC0415 - optional tz database

        return ZoneInfo(name)
    except Exception:  # noqa: BLE001 - no tz database in this image: show UTC
        return None


def format_reading(instant: datetime, zone_name: str = "") -> str:
    """``17 November 2026, 09:15 Europe/Madrid (08:15 UTC)``; UTC alone when unknown."""
    utc = instant.astimezone(timezone.utc)
    utc_text = f"{utc:%H:%M} UTC"
    zone = _zone(zone_name)
    if zone is None:
        return f"{human_date(utc.date())}, {utc_text}"
    local = utc.astimezone(zone)
    if local.date() != utc.date():
        utc_text = f"{human_date(utc.date())}, {utc_text}"
    return f"{human_date(local.date())}, {local:%H:%M} {zone_name} ({utc_text})"


def display_timezone(
    *, env: dict[str, str] | None = None, files: tuple[Path, ...] = DISPLAY_TIMEZONE_FILES
) -> str:
    """The appliance's configured time zone, or ``""`` (show UTC). Never raises."""
    source = os.environ if env is None else env
    explicit = str(source.get(DISPLAY_TIMEZONE_ENV, "") or "").strip()
    if explicit:
        return explicit if _ZONE_NAME_RE.fullmatch(explicit) else ""
    for path in files:
        try:
            name = path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            continue
        if name and _ZONE_NAME_RE.fullmatch(name):
            return name
    return ""


def display_now(*, zone_name: str | None = None) -> datetime:
    """The current instant in the appliance's configured display zone.

    The SSOT for the calendar day a client reads on a report cover or in a
    sentence ("the assessment of 1 Dec"): containers run in UTC, so a plain
    ``date.today()`` shows the previous day for the first hours after a local
    midnight. Without a configured zone it is the process-local time, exactly
    what ``datetime.now()`` returned before. Never raises.
    """
    zone = _zone(display_timezone() if zone_name is None else zone_name)
    if zone is None:
        return datetime.now().astimezone()
    return datetime.now(timezone.utc).astimezone(zone)


def in_display_zone(instant: datetime, *, zone_name: str | None = None) -> datetime:
    """``instant`` expressed in the display zone (UTC when none is configured)."""
    zone = _zone(display_timezone() if zone_name is None else zone_name)
    return _aware(instant).astimezone(zone if zone is not None else timezone.utc)


def delivery_profile(
    *, env: dict[str, str] | None = None, files: tuple[Path, ...] = DELIVERY_PROFILE_FILES
) -> str:
    """``hypervisor``, ``baremetal`` or ``""`` when this machine does not say. Never raises."""
    source = os.environ if env is None else env
    explicit = str(source.get(DELIVERY_PROFILE_ENV, "") or "").strip().lower()
    if explicit:
        return explicit if explicit in _PROFILES else ""
    for path in files:
        try:
            name = path.read_text(encoding="utf-8").strip().lower()
        except (OSError, UnicodeDecodeError):
            continue
        if name in _PROFILES:
            return name
    return ""


def license_install_hint(profile: str = "") -> str:
    """How an administrator installs a license file, on this kind of appliance.

    The laptop has no file upload (its kiosk browser cannot pick files): the
    file comes from a USB drive on the same page. Lab gate defect D6.
    """
    if profile == PROFILE_BAREMETAL:
        return "An administrator can load a license file from a USB drive under Settings > License."
    return "An administrator can upload a license file under Settings > License."


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def _instant(value: datetime) -> str:
    return _aware(value).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class LicenseClockProblem:
    """A refusal whose cause is (or may be) the machine clock."""

    code: str
    #: The machine clock at the decision.
    clock: datetime
    #: What the license compares it against (start, last launch, issue time).
    expected: datetime
    tolerance_hours: int | None = None
    #: Zone the readings are shown in (``""`` = UTC only).
    display_timezone: str = ""
    #: True while ADscan holds the clock on a domain controller's time for a
    #: running assessment: the clock is not wrong, it is borrowed.
    held_by_assessment: bool = False
    #: ``The license for <customer>`` when known; the opening of the start sentence.
    subject: str = "The license"
    #: The appliance's delivery profile (:func:`delivery_profile`): on the OVA
    #: the clock usually comes from the hypervisor, so the remedy names it too.
    delivery_profile: str = ""

    @property
    def clock_display(self) -> str:
        return format_reading(self.clock, self.display_timezone)

    @property
    def expected_label(self) -> str:
        return EXPECTED_LABELS.get(self.code, "Expected")

    @property
    def expected_display(self) -> str:
        if self.code == REASON_CLOCK_BEFORE_LICENSE_START:
            return f"{human_date(_aware(self.expected).astimezone(timezone.utc).date())} (UTC)"
        return format_reading(self.expected, self.display_timezone)

    @property
    def remedy(self) -> str:
        if self.held_by_assessment:
            return (
                "New assessments can start once that assessment ends and the clock "
                "is put back."
            )
        hypervisor = (
            " On a virtual machine the usual cause is the hypervisor's clock for "
            "this machine, so check that too."
            if self.delivery_profile == PROFILE_HYPERVISOR
            else ""
        )
        if self.code == REASON_CLOCK_BEFORE_LICENSE_START:
            return f"If the clock is wrong, set it from {console_remedy()}.{hypervisor}"
        return (
            f"Set it from {console_remedy()}.{hypervisor} If the clock already "
            "shows the correct time, contact ADscan support."
        )

    @property
    def sentence(self) -> str:
        """The explanation every surface shows, remedy included."""
        if self.held_by_assessment:
            reading = (
                f"This machine's clock reads {self.clock_display} because a running "
                "assessment is holding it on a domain controller's time."
            )
        else:
            reading = f"This machine's clock reads {self.clock_display}."
        hours = self.tolerance_hours
        margin = f"more than {hours} hours " if hours else ""
        if self.code == REASON_CLOCK_BEFORE_LICENSE_START:
            middle = (
                f"{self.subject} starts on {self.expected_display}, so new "
                "assessments cannot start yet."
            )
        elif self.code == REASON_CLOCK_BEHIND_LAST_ASSESSMENT:
            middle = (
                f"The last assessment on this appliance started at "
                f"{self.expected_display}, and a clock {margin}behind that is "
                "treated as moved back, so new assessments cannot start until "
                "the clock is correct."
            )
        else:
            middle = (
                f"That is {margin}before the license was issued, on "
                f"{self.expected_display}, so new assessments cannot start "
                "until the clock is correct."
            )
        return f"{reading} {middle} {self.remedy}"

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe projection (web API, run marker, ``--json``)."""
        return {
            "code": self.code,
            "clock": _instant(self.clock),
            "clock_label": CLOCK_LABEL,
            "clock_display": self.clock_display,
            "expected": _instant(self.expected),
            "expected_label": self.expected_label,
            "expected_display": self.expected_display,
            "tolerance_hours": self.tolerance_hours,
            "display_timezone": self.display_timezone or None,
            "held_by_assessment": self.held_by_assessment,
            "console_option": APPLIANCE_CONSOLE_CLOCK_OPTION,
            "console_option_label": APPLIANCE_CONSOLE_CLOCK_OPTION_LABEL,
            "remedy": self.remedy,
            "sentence": self.sentence,
        }


def clock_problem_for_rollback(
    now: datetime,
    *,
    issued_at: datetime,
    last_seen: datetime | None,
    tolerance_hours: int,
    display_timezone: str = "",
    held_by_assessment: bool = False,
    delivery_profile: str = "",
) -> LicenseClockProblem:
    """The explanation for a clock-rollback refusal, against the reference the rule used.

    The rule compares the clock with the later of the issue time and the last
    recorded launch; the explanation names whichever of the two that was.
    """
    if last_seen is not None and _aware(last_seen) >= _aware(issued_at):
        code, expected = REASON_CLOCK_BEHIND_LAST_ASSESSMENT, last_seen
    else:
        code, expected = REASON_CLOCK_BEHIND_LICENSE_ISSUE, issued_at
    return LicenseClockProblem(
        code=code,
        clock=_aware(now),
        expected=_aware(expected),
        tolerance_hours=tolerance_hours,
        display_timezone=display_timezone,
        held_by_assessment=held_by_assessment,
        delivery_profile=delivery_profile,
    )


def clock_problem_for_start(
    now: datetime,
    *,
    starts_at: datetime,
    customer: str = "",
    display_timezone: str = "",
    held_by_assessment: bool = False,
    delivery_profile: str = "",
) -> LicenseClockProblem:
    """The explanation for "not yet active": the clock may be wrong, or the start is ahead."""
    subject = f"The license for {customer}" if customer else "The license"
    return LicenseClockProblem(
        code=REASON_CLOCK_BEFORE_LICENSE_START,
        clock=_aware(now),
        expected=_aware(starts_at),
        display_timezone=display_timezone,
        held_by_assessment=held_by_assessment,
        subject=subject,
        delivery_profile=delivery_profile,
    )


def clock_gap(problem: LicenseClockProblem) -> timedelta:
    """How far the clock is behind the expected value (zero or positive)."""
    return max(timedelta(0), _aware(problem.expected) - _aware(problem.clock))


__all__ = [
    "APPLIANCE_CONSOLE_CLOCK_OPTION",
    "APPLIANCE_CONSOLE_CLOCK_OPTION_LABEL",
    "CLOCK_LABEL",
    "CLOCK_REASON_CODES",
    "DISPLAY_TIMEZONE_ENV",
    "DISPLAY_TIMEZONE_FILES",
    "EXPECTED_LABELS",
    "LicenseClockProblem",
    "REASON_CLOCK_BEFORE_LICENSE_START",
    "REASON_CLOCK_BEHIND_LAST_ASSESSMENT",
    "REASON_CLOCK_BEHIND_LICENSE_ISSUE",
    "clock_gap",
    "clock_problem_for_rollback",
    "clock_problem_for_start",
    "console_remedy",
    "display_timezone",
    "format_reading",
    "human_date",
]
