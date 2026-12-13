"""Spanish messages: the executive summary's proven-route chain nodes.

Keys are the English source text (the KIND phrases in
``adscan_core.reporting.executive_chains.CHAIN_NODE_PHRASES``). ``{name}`` is
filled from the humanised principal label, so it is kept verbatim. Every string
passes the ``adscan-writing`` gate and the guards under ``tests/unit/i18n/``.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "Answered a broadcast name lookup": "Respondió a una consulta de nombres",
    "Captured a network sign-in": "Capturó un inicio de sesión",
    "Cracked password for {name}": "Rompió la contraseña de {name}",
    "Recovered a privileged credential": "Recuperó una credencial privilegiada",
    "Impersonated a privileged identity with a certificate": "Suplantó una identidad privilegiada con un certificado",
    "Took control of {name}": "Tomó el control de {name}",
    "Acted as {name}": "Suplantó a {name}",
    "Replicated directory secrets": "Replicó secretos del directorio",
    "Escalated to domain control": "Escaló al control del dominio",
    "The {name} account": "La cuenta {name}",
    "Full domain control": "Control total del dominio",
}
