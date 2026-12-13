"""How a licence refusal is presented, as a table the renderer consumes.

The same split as ``adscan_launcher.docker_pull_diagnostics``: the chrome and
the copy of a failure live in one table, so the renderer decides nothing and a
new refusal kind is registered rather than coded. The field names are
deliberately the same (``glyph``, ``title``, ``border_style``, ``what_lines``,
``why_lines``, ``fix_steps``, ``followup``), because an operator reads both
panels and they should read as one product. It is a separate table, not an
import of that one: a pull failure is diagnosed from a Docker client's stderr
and carries its retry command and the registry's own words, while a licence
refusal arrives as a signed notice whose code names the case exactly.

**The refusal's facts come from the server, never from a constant here.** The
server already composes one sentence that carries them (the date a window
closed, for instance), so the presentation takes that sentence as its first
"What happened" line. A date hardcoded in the engine would state our commercial
terms back at a customer whose grant was issued on different ones, and an
engine from before a notice code existed still prints that same sentence.

**A fix step must be able to fix it.** Where the holder cannot resolve the
refusal at the keyboard, the steps stay empty and the followup carries the one
real action. Listing a diagnostic command that cannot change the answer teaches
people that the steps are decorative, and then the diagnostics that DO work get
ignored too.
"""

from __future__ import annotations

from dataclasses import dataclass

from adscan_core.outbound_links import ADSCAN_CONTACT_EMAIL
from adscan_core.pro_license import documents as docs


@dataclass(frozen=True, slots=True)
class LicenceRefusalPresentation:
    """Chrome and copy for one licence-refusal panel.

    Attributes:
        glyph: Short visual marker, always paired with the title text so the
            signal survives ``NO_COLOR``. Never colour alone.
        title: Headline in the panel's title bar, in plain language.
        border_style: Rich colour name. ``"red"`` when nothing the holder types
            changes the answer, ``"yellow"`` when their own machine can.
        what_lines: Lines added AFTER the server's own sentence, which is
            always first. Usually empty: the server said it.
        why_lines: One or two lines on why ADscan answers this way.
        fix_steps: Copy-pasteable commands, and only ones that can fix it.
        followup: The final line, dim. Where a refusal needs us, this is where
            the contact route goes, and nowhere else.
        reason_code: What an unattended caller reads beside the exit code.
    """

    glyph: str
    title: str
    border_style: str
    why_lines: tuple[str, ...]
    reason_code: str
    what_lines: tuple[str, ...] = ()
    fix_steps: tuple[str, ...] = ()
    followup: str = ""


#: Keyed by the notice code the licence server signs. A code that is not here
#: keeps the plain one-line error the command has always printed, so adding a
#: code to the server is never blocked on adding a panel for it.
_PRESENTATION: dict[str, LicenceRefusalPresentation] = {
    docs.NOTICE_ACTIVATION_EXPIRED: LicenceRefusalPresentation(
        glyph="🔑",
        title="This activation key was not used in time",
        border_style="red",
        why_lines=(
            "Each key is issued with a last day to activate it.",
            "This one was never used, so the licence it opens was never taken up, and the key "
            "no longer opens it.",
            "Nothing on this machine changed, and no other licence is affected.",
        ),
        followup=(
            "Reply to the email your key arrived in and ask for a new one, or write to "
            f"{ADSCAN_CONTACT_EMAIL}."
        ),
        reason_code="pro_license_activation_expired",
    ),
}


def refusal_presentation(notice_code: str) -> LicenceRefusalPresentation | None:
    """The presentation registered for a notice code, or None to print one line."""
    return _PRESENTATION.get(str(notice_code or ""))


__all__ = ["LicenceRefusalPresentation", "refusal_presentation"]
