"""Spanish messages: which published password list a recovered password came from.

Written for ``adscan_core.reporting.recovery_sources`` (the published-list
sentence of the credential testing block, the SAR, the AD Password Hygiene
Report and the web CTEM). Counts, list names and kinds of change only: no
sentence names a password, a list word or a rule. List names (Hashmob,
kerberoast_pws, Kaonashi, RockYou, Richelieu) are never translated.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "another password recovered in this assessment": "otra contraseña recuperada en esta evaluación",
    "the organisation's or the account's own context":
        "el contexto propio de la organización o de la cuenta",
    "a list supplied for this assessment": "una lista aportada para esta evaluación",
    "common passwords and words of the environment's language":
        "contraseñas comunes y palabras del idioma del entorno",
    "a change of letter case": "un cambio de mayúsculas y minúsculas",
    "characters added at the end": "caracteres añadidos al final",
    "characters added at the start": "caracteres añadidos al principio",
    "letters swapped for look-alike characters": "letras cambiadas por caracteres parecidos",
    "characters inserted or removed": "caracteres insertados o eliminados",
    "characters reordered": "caracteres reordenados",
    "the word repeated": "la palabra repetida",
    "another small change": "otro cambio pequeño",
    "in {lists}, as written": "en {lists}, tal cual",
    "a variant of a word in {lists} ({changes})": "una variante de una palabra de {lists} ({changes})",
    "a variant of a word in {lists}": "una variante de una palabra de {lists}",
    "from {lists}": "de {lists}",
    "a published password list ({lists})": {
        "one": "una lista de contraseñas publicada ({lists})",
        "other": "listas de contraseñas publicadas ({lists})",
    },
    "The password recovered offline appears in {where}, as written or as a close variant.":
        "La contraseña recuperada con cracking offline figura en {where}, tal cual o como una "
        "variante cercana.",
    "All {total} passwords recovered offline appear in {where}, as written or as a close variant.":
        "Las {total} contraseñas recuperadas con cracking offline figuran en {where}, tal cual o "
        "como una variante cercana.",
    "{n} of the {total} passwords recovered offline appears in {where}, as written or as a close variant.": {
        "one": "{n} de las {total} contraseñas recuperadas con cracking offline figura en {where}, "
        "tal cual o como una variante cercana.",
        "other": "{n} de las {total} contraseñas recuperadas con cracking offline figuran en {where}, "
        "tal cual o como una variante cercana.",
    },
    "The password recovered offline in this scan appears in {where}, as written or as a close variant.":
        "La contraseña recuperada con cracking offline en este análisis figura en {where}, tal cual o "
        "como una variante cercana.",
    "All {total} passwords recovered offline in this scan appear in {where}, as written or as a close variant.":
        "Las {total} contraseñas recuperadas con cracking offline en este análisis figuran en "
        "{where}, tal cual o como una variante cercana.",
    "{n} of the {total} passwords recovered offline in this scan appears in {where}, as written or as a close "
    "variant.": {
        "one": "{n} de las {total} contraseñas recuperadas con cracking offline en este análisis figura en "
        "{where}, tal cual o como una variante cercana.",
        "other": "{n} de las {total} contraseñas recuperadas con cracking offline en este análisis figuran en "
        "{where}, tal cual o como una variante cercana.",
    },
    "{n} of them appears exactly as written and {variant} as a variant.": {
        "one": "{n} de ellas figura exactamente tal cual y {variant} como variante.",
        "other": "{n} de ellas figuran exactamente tal cual y {variant} como variante.",
    },
    "Attackers try these lists first. Add their passwords to a banned-password list that is "
    "checked at every password change, so these passwords and their close variants cannot be "
    "set again, and change the passwords of the accounts listed.":
        "Un atacante prueba estas listas en primer lugar. Añada sus contraseñas a una lista de "
        "contraseñas prohibidas que se compruebe en cada cambio de contraseña, para que estas "
        "contraseñas y sus variantes cercanas no puedan volver a usarse, y cambie las contraseñas "
        "de las cuentas indicadas.",
}
