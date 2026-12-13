"""Redis channels of the console's notification bell, and the worker's nudge.

The backend's notification reconciler reads every source on a timer; a fact
point that wants the bell to move at once publishes a one-line nudge on
:data:`NUDGE_CHANNEL`, which wakes the reconciler. Removing a nudge costs
latency, never a notification. The reconciler publishes each new notification
id on :data:`NOTIFICATIONS_CHANNEL`, which the console's socket relays to the
readers allowed to see it.

Stdlib only at import; ``redis`` is imported lazily by :func:`nudge`.
"""

from __future__ import annotations

import logging
import threading
from typing import Any, Optional

__all__ = ["NOTIFICATIONS_CHANNEL", "NUDGE_CHANNEL", "nudge"]

NOTIFICATIONS_CHANNEL = "adscan:notifications"
NUDGE_CHANNEL = "adscan:notifications:nudge"

logger = logging.getLogger(__name__)

_CLIENTS: dict[str, Any] = {}
_CLIENTS_LOCK = threading.Lock()


def _client(url: str) -> Any:
    with _CLIENTS_LOCK:
        client = _CLIENTS.get(url)
        if client is None:
            import redis  # noqa: PLC0415 - only processes that nudge need it

            client = redis.from_url(url, socket_timeout=1, socket_connect_timeout=1)
            _CLIENTS[url] = client
        return client


def nudge(redis_url: Optional[str], subject: str = "") -> bool:
    """Wake the reconciler. Best effort: never raises, returns whether it was sent."""
    if not redis_url:
        return False
    try:
        _client(redis_url).publish(NUDGE_CHANNEL, str(subject or ""))
        return True
    except Exception:  # noqa: BLE001 - a lost nudge only delays the bell
        logger.debug("notification nudge not sent", exc_info=True)
        return False
