"""What credential material THIS step produced, now, never what the store holds.

A step whose product is a credential (a roast whose hash is cracked, a spray
that finds a password) succeeds only when THAT attempt produced the credential.
Asking the credential store instead ("is a credential for the target stored?")
answers a different question: after the domain is compromised, a replication
already stored every account's hash, so a roast whose crack recovered nothing
read "Succeeded" and the next step of the route ran with material another route
recovered (seen live: a Kerberoast step read success 90 s after the crack panel
said "no match").

This module is the single record of what a window of work produced. A caller
opens a window around the work it judges, and the two seams every credential
passes through write into every window open on the session:

* the crack-outcome seam (``services/cracking/crack_outcome.apply_crack_outcome``)
  writes each account a crack RECOVERED (:data:`SOURCE_CRACK`), whatever lane
  cracked it (the foreground hashcat loop, the reuse pass, the John lane);
* the credential store seam (``cli/creds.add_credential``, through its lineage
  wrapper) writes each credential it stored, unchanged duplicates included
  (:data:`SOURCE_STORE`), because a producer that re-finds a credential the
  store already held still produced it.

A step whose product is a CRACKED password reads :data:`SOURCE_CRACK` only: a
store write is not a crack. Background crack jobs settle their own step through
the crack-outcome seam when they drain, so they are never read through a window.

Windows are held weakly: a window whose owner went away (an exception unwound
its frame) stops collecting on its own, so :func:`begin_step_products` needs no
explicit close. Thread-safe. Never raises into a caller.
"""

from __future__ import annotations

import threading
import weakref
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator

from adscan_core import telemetry
from adscan_core.rich_output import print_exception

#: A crack recovered the account's password (the crack-outcome seam).
SOURCE_CRACK = "crack"
#: The credential store stored a credential for the account (``add_credential``).
SOURCE_STORE = "store"

_SOURCES = frozenset({SOURCE_CRACK, SOURCE_STORE})

#: Shell attribute holding the open windows (a ``weakref.WeakSet``).
_WINDOWS_ATTR = "_step_credential_product_windows"

_LOCK = threading.Lock()


def _account_name(account: object) -> str:
    """The bare account name of ``account``, whichever spelling the producer used.

    A crack reports the name as its hash line carries it (an AS-REP hash names
    ``user@REALM``), a store names the bare sAMAccountName, and a step asks with
    the bare name. A sAMAccountName holds neither ``@`` nor a backslash, so the
    realm suffix and a NetBIOS domain prefix are dropped; without this a recovered
    AS-REP password was never found by the step that cracked it.
    """
    name = str(account or "").strip()
    if "\\" in name:
        name = name.rsplit("\\", 1)[1]
    if "@" in name:
        name = name.split("@", 1)[0]
    return name.strip().lower()


def _key(domain: object, account: object) -> tuple[str, str]:
    return (
        str(domain or "").strip().rstrip(".").lower(),
        _account_name(account),
    )


@dataclass(eq=False)
class StepProducts:
    """The credentials one window of work produced, per source."""

    _records: dict[str, dict[tuple[str, str], str]] = field(default_factory=dict)

    def _add(self, source: str, domain: str, account: str, secret: str) -> None:
        bucket = self._records.setdefault(source, {})
        bucket[_key(domain, account)] = str(secret or "")

    def produced(self, domain: str, account: str, *, source: str) -> bool:
        """Whether this window produced a credential for ``account`` from ``source``."""
        return _key(domain, account) in self._records.get(source, {})

    def secret(self, domain: str, account: str, *, source: str) -> str:
        """The secret this window produced for ``account`` from ``source`` (``""`` if none)."""
        return self._records.get(source, {}).get(_key(domain, account), "")

    def accounts(self, *, source: str) -> tuple[tuple[str, str], ...]:
        """Every ``(domain, account)`` key this window produced from ``source``."""
        return tuple(sorted(self._records.get(source, {})))


def _windows(shell: Any, *, create: bool) -> "weakref.WeakSet[StepProducts] | None":
    windows = getattr(shell, _WINDOWS_ATTR, None)
    if isinstance(windows, weakref.WeakSet):
        return windows
    if not create:
        return None
    windows = weakref.WeakSet()
    try:
        setattr(shell, _WINDOWS_ATTR, windows)
    except Exception:  # noqa: BLE001 - a frozen shell records nothing
        return None
    return windows


def begin_step_products(shell: Any) -> StepProducts:
    """Open a window on ``shell`` and return it; it collects while referenced.

    For a call site that cannot wrap its work in :func:`step_products_scope`.
    The window stops collecting when the caller drops its reference.
    """
    products = StepProducts()
    with _LOCK:
        windows = _windows(shell, create=True)
        if windows is not None:
            windows.add(products)
    return products


def end_step_products(shell: Any, products: StepProducts) -> None:
    """Close a window opened with :func:`begin_step_products` (idempotent)."""
    with _LOCK:
        windows = _windows(shell, create=False)
        if windows is not None:
            windows.discard(products)


@contextmanager
def step_products_scope(shell: Any) -> Iterator[StepProducts]:
    """A window around one step's work; yields what it produced."""
    products = begin_step_products(shell)
    try:
        yield products
    finally:
        end_step_products(shell, products)


def record_step_product(
    shell: Any, *, domain: str, account: str, secret: str = "", source: str
) -> None:
    """Record a produced credential in every window open on ``shell``. Never raises."""
    if source not in _SOURCES or not _account_name(account):
        return
    try:
        with _LOCK:
            windows = _windows(shell, create=False)
            open_windows = list(windows) if windows is not None else []
            for products in open_windows:
                products._add(source, domain, account, secret)
    except Exception as exc:  # noqa: BLE001 - a record never fails the work it records
        telemetry.capture_exception(exc)
        print_exception(exception=exc)


__all__ = [
    "SOURCE_CRACK",
    "SOURCE_STORE",
    "StepProducts",
    "begin_step_products",
    "end_step_products",
    "record_step_product",
    "step_products_scope",
]
