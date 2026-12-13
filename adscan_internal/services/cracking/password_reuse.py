"""Rule 1 of the enqueue seam: reuse an unchanged earlier-recovered password.

Spec ``2026-12-09-password-recovery-service.md`` section 5.3 rule 1 (founder,
2026-12-09). When an earlier assessment of this workspace recovered an account's
password and the account's password epoch is unchanged, ADscan does NOT crack
the freshly captured hash again. It hands the earlier-recovered secret to
``add_credential`` (``adscan_internal/cli/creds.py``), the ONE seam that verifies
a credential through the lockout guard, stores it and declares it as the route's
own material.

* **Verified** (the sign-in succeeded): the step is marked success through the
  one crack-outcome path (:func:`apply_crack_outcome`), carrying the
  ``earlier_recovery`` basis so its evidence reads how the password was obtained,
  not a generic proven line. The credential is stored under
  :data:`ORIGIN_EARLIER_RECOVERY`, so every figure counts it as reused and still
  weak, never as recovered by a crack pass of this scan.
* **Not verified** (the sign-in was refused despite an equal epoch: an
  administrator reset to the same key version, a stale ``pwdLastSet`` read): the
  remembered password is invalidated for that epoch
  (:func:`adscan_core.credential_ledger.forget_known_password`) so a later scan
  does not try it again, and the caller falls back to cracking (rule 3 or 4).

The verification is add_credential's own business, so this module never opens a
connection, reads badPwdCount or chooses an attempt budget: the lockout guard on
the auth seam does (CLAUDE.md "Account lockout"). Reuse applies to a roast or a
held NT hash; only a roast has a step to mark.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from adscan_core import credential_ledger as cl
from adscan_core import telemetry
from adscan_core.credential_ledger import PasswordEpoch
from adscan_core.reporting.step_evidence import EARLIER_RECOVERY_BASIS
from adscan_core.rich_output import print_exception, print_info_debug
from adscan_internal.services.credential_origin_core import ORIGIN_EARLIER_RECOVERY

__all__ = [
    "EARLIER_RECOVERY_BASIS",
    "ORIGIN_EARLIER_RECOVERY",
    "ReuseDecision",
    "ReuseOutcome",
    "reuse_decision",
    "try_reuse",
]


@dataclass(frozen=True)
class ReuseDecision:
    """A reuse that applies: the secret to verify and the step's display fields."""

    secret: str
    basis_detail: dict[str, Any]


@dataclass
class ReuseOutcome:
    """What :func:`try_reuse` did.

    Attributes:
        applies: An earlier-recovered password for this unchanged epoch existed,
            so reuse was attempted (``False`` means the caller cracks normally).
        verified: The sign-in succeeded and the step was marked success.
        invalidated: The sign-in failed and the remembered password was dropped
            for that epoch; the caller falls back to cracking.
    """

    applies: bool = False
    verified: bool = False
    invalidated: bool = False


def _display_date(stamp: Any) -> str:
    """A short, human date (``18 Nov 2026``) from an ISO stamp or datetime."""
    value = stamp
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return ""
        try:
            value = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return text
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.strftime("%d %b %Y")
    return ""


def reuse_decision(
    secret: str, *, recovered_since: str, epoch: PasswordEpoch
) -> Optional[ReuseDecision]:
    """Decide whether an earlier-recovered password may be reused, with its fields.

    Pure. Reuse applies only when a remembered ``secret`` exists AND an earlier
    scan recovered this same password (``recovered_since``). The display fields
    are the recovery date and, for a ``pwdLastSet`` epoch, the password-set date;
    a key-version epoch carries no set date.
    """
    if not secret or not str(recovered_since or "").strip():
        return None
    detail: dict[str, Any] = {"recovered_on": _display_date(recovered_since)}
    set_on = _display_date(epoch.changed_at()) if isinstance(epoch, PasswordEpoch) else ""
    if set_on:
        detail["password_set_on"] = set_on
    return ReuseDecision(secret=secret, basis_detail=detail)


def _lookup_from_shell(shell: Any, domain: str, user: str) -> tuple[PasswordEpoch, str, str]:
    """``(current epoch, remembered secret, earlier-recovery date)`` for ``user``.

    Reads the account's current epoch from the attack graph, the remembered
    plaintext for that epoch from the secret store, and when an EARLIER scan
    recovered that same password. Empty secret / date when none applies.
    """
    from adscan_internal.services.credential_ledger_state import (  # noqa: PLC0415
        account_epochs,
        open_ledger,
        scan_id,
        workspace_root,
    )

    epochs = account_epochs(shell, domain, [user])
    epoch = epochs.get(cl.account_key(user)) or PasswordEpoch()
    if not epoch.known:
        return epoch, "", ""
    root = workspace_root(shell)
    if not root:
        return epoch, "", ""
    secret = cl.known_password_for(cl.load_known_passwords(root), domain, user, epoch)
    if not secret:
        return epoch, "", ""
    since = ""
    with open_ledger(shell, write=False) as ledger:
        if ledger is not None:
            since = ledger.known_since(domain, user, epoch, scan=scan_id(shell)) or ""
    return epoch, secret, since


def _invalidate_known_password(shell: Any, domain: str, user: str, epoch: PasswordEpoch) -> bool:
    """Drop the remembered plaintext of ``user`` at ``epoch`` from the secret store."""
    from adscan_internal.services.credential_ledger_state import workspace_root  # noqa: PLC0415

    root = workspace_root(shell)
    if not root:
        return False
    known = cl.load_known_passwords(root)
    if cl.forget_known_password(known, domain, user, epoch):
        cl.save_known_passwords(root, known)
        return True
    return False


def _default_apply_outcome(shell: Any, outcome: Any, **kwargs: Any) -> Any:
    from adscan_internal.services.cracking.crack_outcome import (  # noqa: PLC0415
        apply_crack_outcome,
    )

    return apply_crack_outcome(shell, outcome, **kwargs)


def _default_add_credential(
    shell: Any, domain: str, user: str, cred: str, *, credential_origin: str, **kwargs: Any
) -> Any:
    from adscan_internal.cli.creds import add_credential  # noqa: PLC0415

    return add_credential(shell, domain, user, cred, credential_origin=credential_origin, **kwargs)


def try_reuse(
    shell: Any,
    *,
    domain: str,
    user: str,
    mode: str,
    capture_origin: str = "",
    lookup: Callable[[Any, str, str], tuple[PasswordEpoch, str, str]] = _lookup_from_shell,
    add_credential: Optional[Callable[..., Any]] = None,
    apply_outcome: Optional[Callable[..., Any]] = None,
) -> ReuseOutcome:
    """Reuse an unchanged earlier-recovered password for ``user`` instead of cracking.

    Returns a :class:`ReuseOutcome`. ``applies=False`` means the caller cracks as
    usual. Best-effort: any failure returns ``applies=False`` so a capture is
    never lost — the caller still cracks. Runs on the foreground thread (it calls
    ``add_credential``, which authenticates); callers off the main thread must not
    invoke it.
    """
    add_cred = add_credential or _default_add_credential
    apply_out = apply_outcome or _default_apply_outcome
    try:
        epoch, secret, recovered_since = lookup(shell, domain, user)
        decision = reuse_decision(secret, recovered_since=recovered_since, epoch=epoch)
        if decision is None:
            return ReuseOutcome(applies=False)

        from adscan_internal.cli.creds import CredentialVerdict  # noqa: PLC0415

        verdict = add_cred(
            shell,
            domain,
            user,
            decision.secret,
            credential_origin=ORIGIN_EARLIER_RECOVERY,
            prompt_for_user_privs_after=False,
        )
        if verdict == CredentialVerdict.VERIFIED:
            from adscan_internal.services.cracking.crack_outcome import (  # noqa: PLC0415
                CrackOutcome,
            )

            outcome = CrackOutcome(
                domain=domain,
                mode=str(mode),
                capture_origin=str(capture_origin or ""),
                accounts=(user,),
                recovered={user: decision.secret},
                held_settled=True,
                wordlist="reuse",
                credential_basis=EARLIER_RECOVERY_BASIS,
                basis_detail=decision.basis_detail,
            )
            apply_out(shell, outcome)
            print_info_debug(
                f"password-reuse: domain={domain} user={user} mode={mode} verified, step marked"
            )
            return ReuseOutcome(applies=True, verified=True)

        # Equal epoch but the sign-in was refused: the remembered password is no
        # longer valid for this epoch. Drop it so a later scan does not retry it,
        # and fall back to cracking the captured hash.
        invalidated = _invalidate_known_password(shell, domain, user, epoch)
        print_info_debug(
            f"password-reuse: domain={domain} user={user} mode={mode} rejected, "
            f"invalidated={invalidated}; falling back to crack"
        )
        return ReuseOutcome(applies=True, verified=False, invalidated=invalidated)
    except Exception as exc:  # noqa: BLE001 - a capture is never lost to reuse
        telemetry.capture_exception(exc)
        print_exception(exception=exc)
        return ReuseOutcome(applies=False)
