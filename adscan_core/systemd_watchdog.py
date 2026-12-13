"""Tell systemd's service watchdog that this process is still alive.

systemd restarts a service whose main process stops sending ``WATCHDOG=1`` for
its watchdog interval. The appliance's scan worker uses it so a worker that
hangs without exiting (a stopped process, a deadlock holding the interpreter)
is killed and restarted, which ``Restart=always`` alone never does.

The protocol is ``sd_notify(3)``: one datagram per message on the
``AF_UNIX`` socket named by ``NOTIFY_SOCKET`` (an ``@`` prefix means the
abstract namespace). It needs no package, so this module is stdlib only and
the worker imports it from the source tree.

The watchdog is ARMED by the process at run time (``WATCHDOG_USEC=``), not by
``WatchdogSec=`` in the unit: systemd starts timing a unit's watchdog the
moment the process starts, so a worker still connecting to its broker, or an
older release after a rollback that does not ping, would be killed for a
heartbeat it was never going to send. The unit sets only ``NotifyAccess=main``,
which is what makes systemd pass ``NOTIFY_SOCKET`` at all.

Every call is best effort and never raises: a missing ping only ever leads to
the restart the watchdog exists for.
"""

from __future__ import annotations

import os
import socket
from typing import MutableMapping, Optional

#: Environment variables systemd sets for a unit with a notify socket or a watchdog.
NOTIFY_SOCKET_ENV = "NOTIFY_SOCKET"
WATCHDOG_PID_ENV = "WATCHDOG_PID"
WATCHDOG_USEC_ENV = "WATCHDOG_USEC"


class WatchdogNotifier:
    """Send ``sd_notify`` messages to one notify socket."""

    def __init__(self, address: str) -> None:
        self._address = "\0" + address[1:] if address.startswith("@") else address

    @classmethod
    def from_environment(
        cls,
        environ: Optional[MutableMapping[str, str]] = None,
        *,
        pid: Optional[int] = None,
        unset: bool = True,
    ) -> Optional["WatchdogNotifier"]:
        """The notifier for this process, or ``None`` when systemd gave it no socket.

        The variables are taken out of ``environ`` (``os.environ`` by default) so
        the processes this one starts (the launcher, docker) do not inherit them:
        they are not the unit's main process, and systemd ignores what they send.
        A ``WATCHDOG_PID`` naming another process means the socket is not ours.
        """
        env = os.environ if environ is None else environ
        address = str(env.get(NOTIFY_SOCKET_ENV) or "")
        owner = str(env.get(WATCHDOG_PID_ENV) or "").strip()
        if unset:
            for key in (NOTIFY_SOCKET_ENV, WATCHDOG_PID_ENV, WATCHDOG_USEC_ENV):
                env.pop(key, None)
        if not address:
            return None
        me = os.getpid() if pid is None else int(pid)
        if owner and owner != str(me):
            return None
        return cls(address)

    def notify(self, message: str) -> bool:
        """Send one message; True when the socket took it."""
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as sock:
                sock.sendto(message.encode("utf-8"), self._address)
            return True
        except OSError:
            return False

    def arm(self, seconds: float) -> bool:
        """Set (or reset) the watchdog interval of this service, from now."""
        return self.notify(f"WATCHDOG_USEC={int(float(seconds) * 1_000_000)}")

    def ping(self) -> bool:
        """``WATCHDOG=1``: this process is alive; the interval starts again."""
        return self.notify("WATCHDOG=1")
