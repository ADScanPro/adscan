"""Write-ahead recording for every change ADscan makes in a client's directory.

The change ledger used to record a directory write only AFTER the directory
confirmed it. A kill, a power cut or the memory sentinel's exit between the
directory's reply and the ledger flush left a change on the client's directory
that nothing recorded, nothing reverted and no report named. Ctrl+C cannot hit
that window (the stop is cooperative); everything else can.

The protocol, one seam for every write path:

1. The caller opens :func:`directory_write_intent` around the write, naming the
   change kind, the object, the executor and what it already knows.
2. BEFORE the directory is touched, the exact undo payload is persisted as a
   ledger record with ``write_state="intent"``, durably (file and directory
   fsync'd): :meth:`WriteIntent.plan` at the call site when the caller knows the
   payload, or :func:`plan_pending_write` from inside a native primitive, right
   before its ``modify``, when only the primitive knows it (the exact access
   entries it is about to append, the owner it is about to replace). A plan that
   cannot be persisted raises :class:`WriteIntentNotPersisted`, and the write
   does not run.
3. The outcome settles the record: :meth:`WriteIntent.applied` (or the seam's
   ``record_*`` helper in ``directory_write_ledger``, which settles the open
   intent instead of registering a second record) or
   :meth:`WriteIntent.not_applied` (nothing was written: the record is dropped,
   so a change that never happened is never reported).

A record left as ``intent`` was written by a session that died during the write.
The next session of the workspace reads the directory to settle it
(``interrupted_change_recovery``): applied records are reverted through the
shared ladder, records whose write never landed are dropped, and records it
cannot observe stay in place as manual with their instruction.

A missing ledger keeps the historical best-effort contract (``ledger_or_warn``
warns and the technique runs): there is nothing to write ahead into.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Iterator, Optional

from adscan_core import telemetry
from adscan_core.rich_output import print_exception

__all__ = [
    "guarded_modify",
    "note_write_outcome",
    "is_transport_error",
    "WriteIntent",
    "WriteIntentNotPersisted",
    "active_write_intent",
    "directory_write_intent",
    "plan_pending_write",
]

_ACTIVE: ContextVar[Optional["WriteIntent"]] = ContextVar("adscan_write_intent", default=None)

_STATE_OPEN = "open"
_STATE_PLANNED = "planned"
_STATE_APPLIED = "applied"
_STATE_NOT_APPLIED = "not_applied"


class WriteIntentNotPersisted(RuntimeError):
    """The intent could not be recorded durably: the write must not run."""


class WriteIntent:
    """One directory write under the write-ahead protocol (see module docstring)."""

    def __init__(
        self,
        shell: Any,
        *,
        kind: str,
        domain: str,
        target_domain: str,
        target: str,
        exec_username: str,
        exec_password: str,
        method: str,
        detail: Optional[dict[str, Any]] = None,
        action_kind: Optional[str] = None,
        change_class: Optional[str] = None,
        queue_cleanup: bool = True,
    ) -> None:
        self.shell = shell
        self.kind = str(kind)
        self.domain = str(domain)
        self.target_domain = str(target_domain or domain)
        self.target = str(target)
        self.exec_username = str(exec_username or "")
        self.exec_password = exec_password or ""
        self.method = str(method)
        self.action_kind = action_kind
        self.change_class = change_class
        self.queue_cleanup = queue_cleanup
        self.detail: dict[str, Any] = dict(detail or {})
        self.change_id: Optional[str] = None
        self.state = _STATE_OPEN
        self.outcome_unknown = False
        #: What the guarded ``modify`` reported: ``landed``, ``refused`` (the
        #: directory answered no) or ``None`` (no guarded modify ran).
        self.write_result: Optional[str] = None

    # ── protocol ─────────────────────────────────────────────────────────────

    @property
    def settled(self) -> bool:
        return self.state in (_STATE_APPLIED, _STATE_NOT_APPLIED)

    def _ledger(self) -> Any:
        from adscan_internal.services.ledger_guard import ledger_or_warn  # noqa: PLC0415

        return ledger_or_warn(self.shell, action=f"write_intent:{self.kind}")

    def _ledger_detail(self) -> dict[str, Any]:
        detail: dict[str, Any] = {
            "target_domain": self.target_domain,
            "target_object": self.target,
            "exec_username": self.exec_username,
            "executor_username": self.exec_username,
            "executor_auth_domain": self.domain,
            "credential_lookup_domain": self.domain,
        }
        detail.update(self.detail)
        return detail

    def plan(self, **payload: Any) -> Optional[str]:
        """Persist the intent (with ``payload`` merged into its detail) BEFORE the write.

        Idempotent: a primitive retried by the auth-aware layer plans again and
        the same record is updated, durably. Raises
        :class:`WriteIntentNotPersisted` when the record cannot be made durable.
        """
        if self.settled:
            return self.change_id
        self.detail.update(payload)
        ledger = self._ledger()
        if ledger is None:
            self.state = _STATE_PLANNED
            return None
        from adscan_internal.services.environment_change_ledger import (  # noqa: PLC0415
            CHANGE_CLASS_AUTO_REVERT,
            LedgerNotDurable,
        )

        try:
            if self.change_id is None:
                self.change_id = ledger.register_change(
                    kind=self.kind,
                    domain=self.domain,
                    target=self.target,
                    detail=self._ledger_detail(),
                    method=self.method,
                    change_class=self.change_class or CHANGE_CLASS_AUTO_REVERT,
                    write_intent=True,
                )
            else:
                ledger.update_detail(self.change_id, **payload)
                ledger.flush(durable=True)
        except LedgerNotDurable as exc:
            raise WriteIntentNotPersisted(str(exc)) from exc
        except Exception as exc:  # noqa: BLE001 - any failure to persist blocks the write
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
            raise WriteIntentNotPersisted(str(exc)) from exc
        self.state = _STATE_PLANNED
        return self.change_id

    def applied(self, *, detail: Optional[dict[str, Any]] = None) -> Optional[str]:
        """The write happened: confirm the record and queue its exit cleanup.

        Without a prior :meth:`plan` (a write path that has not been moved to
        write-ahead yet) the change is registered as applied, as before.
        Returns the ledger change id. Never raises.
        """
        if self.state == _STATE_APPLIED:
            return self.change_id
        if detail:
            self.detail.update(detail)
        ledger = self._ledger()
        try:
            if ledger is not None:
                if self.change_id is None:
                    from adscan_internal.services.environment_change_ledger import (  # noqa: PLC0415
                        CHANGE_CLASS_AUTO_REVERT,
                    )

                    self.change_id = ledger.register_change(
                        kind=self.kind,
                        domain=self.domain,
                        target=self.target,
                        detail=self._ledger_detail(),
                        method=self.method,
                        change_class=self.change_class or CHANGE_CLASS_AUTO_REVERT,
                    )
                else:
                    ledger.confirm_write(self.change_id, detail=dict(detail or {}))
        except Exception as exc:  # noqa: BLE001 - the write is done; never fail the step
            telemetry.capture_exception(exc)
            print_exception(exception=exc)
        self.state = _STATE_APPLIED
        if self.queue_cleanup:
            self._queue_cleanup_action()
        return self.change_id

    def mark_outcome_unknown(self) -> None:
        """The write was sent and failed in a way that does not prove it did not land.

        A transport error after the request left (a reset connection, a
        timeout) may or may not have changed the directory. The record then
        stays ``intent`` and :meth:`not_applied` no longer drops it: the
        recovery reads the directory to settle it.
        """
        self.outcome_unknown = True

    def not_applied(self) -> None:
        """The write did not happen: drop the record (ADscan changed nothing).

        Ignored after :meth:`mark_outcome_unknown`: an unproven "did not land"
        is never turned into "nothing to report".
        """
        if self.settled or self.outcome_unknown:
            return
        if self.change_id is not None:
            ledger = self._ledger()
            if ledger is not None:
                try:
                    ledger.discard_change(self.change_id)
                except Exception as exc:  # noqa: BLE001
                    telemetry.capture_exception(exc)
                    print_exception(exception=exc)
        self.state = _STATE_NOT_APPLIED

    def _queue_cleanup_action(self) -> None:
        actions = getattr(self.shell, "acl_cleanup_actions", None)
        if not isinstance(actions, list):
            return
        action: dict[str, Any] = {
            "kind": self.action_kind or self.kind,
            "domain": self.domain,
            "target_domain": self.target_domain,
            "target": self.target,
            "exec_username": self.exec_username,
            "exec_password": self.exec_password,
            "_ledger_change_id": self.change_id,
        }
        action.update(self.detail)
        actions.append(action)


@contextmanager
def directory_write_intent(
    shell: Any,
    *,
    kind: str,
    domain: str,
    target_domain: str,
    target: str,
    exec_username: str,
    exec_password: str,
    method: str,
    detail: Optional[dict[str, Any]] = None,
    action_kind: Optional[str] = None,
    change_class: Optional[str] = None,
    queue_cleanup: bool = True,
) -> Iterator[WriteIntent]:
    """Open the write-ahead scope for one directory write (see module docstring).

    Leaving the scope never settles an open intent on its own: an exception or
    a kill during the write leaves it as ``intent``, which is exactly what the
    next session must resolve by reading the directory.
    """
    intent = WriteIntent(
        shell,
        kind=kind,
        domain=domain,
        target_domain=target_domain,
        target=target,
        exec_username=exec_username,
        exec_password=exec_password,
        method=method,
        detail=detail,
        action_kind=action_kind,
        change_class=change_class,
        queue_cleanup=queue_cleanup,
    )
    token = _ACTIVE.set(intent)
    try:
        yield intent
        # Leaving normally after the directory REFUSED the write: nothing
        # landed, so the intent is dropped even if the caller only checked the
        # primitive's failure. A landed write the caller has not confirmed yet
        # stays an intent until it does (``record_*(..., intent=...)``).
        if intent.write_result == "refused" and intent.state == _STATE_PLANNED:
            intent.not_applied()
    finally:
        _ACTIVE.reset(token)


def active_write_intent(kind: Optional[str] = None) -> Optional[WriteIntent]:
    """The open intent of this context (of ``kind`` when given), or ``None``."""
    intent = _ACTIVE.get()
    if intent is None or intent.settled:
        return None
    if kind is not None and intent.kind != kind:
        return None
    return intent


def plan_pending_write(**payload: Any) -> None:
    """Called by a native primitive right before it writes: persist the open intent.

    A no-op outside a write-intent scope (the revert path, which removes what a
    record names, writes too and must not record a new change). Raises
    :class:`WriteIntentNotPersisted` when the intent cannot be made durable, so
    the primitive aborts before its ``modify``.
    """
    intent = active_write_intent()
    if intent is None:
        return
    intent.plan(**payload)


_TRANSPORT_TOKENS = (
    "timeout",
    "timed out",
    "connection reset",
    "connection aborted",
    "connection closed",
    "connectionerror",
    "connectionreset",
    "broken pipe",
    "eoferror",
    "incompleteread",
)


def is_transport_error(error: Any) -> bool:
    """Whether an error is the transport's (the request may have landed) or the DC's answer."""
    if error is None or error == "":
        return False
    if isinstance(error, (OSError, TimeoutError, ConnectionError, EOFError)):
        return True
    text = f"{type(error).__name__} {error}".lower()
    return any(token in text for token in _TRANSPORT_TOKENS)


def guarded_modify(conn: Any, *args: Any, **kwargs: Any) -> Any:
    """Run ``conn.modify`` under the open intent's outcome rules.

    The directory's answer (success, or an LDAP result such as
    insufficientAccessRights) settles the write. A transport failure, raised or
    swallowed into ``conn.last_error`` as the ADscan LDAP connection does, means
    the request may have landed: the open intent is marked outcome-unknown so it
    is never dropped as "not written".
    """
    intent = active_write_intent()
    try:
        result = conn.modify(*args, **kwargs)
    except BaseException:
        if intent is not None:
            intent.mark_outcome_unknown()
        raise
    if intent is not None:
        if result:
            intent.write_result = "landed"
        elif is_transport_error(getattr(conn, "last_error", None)):
            intent.mark_outcome_unknown()
        else:
            intent.write_result = "refused"
    return result


def note_write_outcome(*, landed: bool, error: Any = None) -> None:
    """Report a write's result to the open intent, for a primitive with its own modify.

    The async primitives (badldap ``await conn.modify`` returns ``(result, err)``)
    cannot use :func:`guarded_modify`; they report here instead, with the same
    rules: a landed write, a refusal, or a transport failure (outcome unknown).
    """
    intent = active_write_intent()
    if intent is None:
        return
    if landed:
        intent.write_result = "landed"
    elif is_transport_error(error):
        intent.mark_outcome_unknown()
    else:
        intent.write_result = "refused"
