"""Spanish messages: which cracking pass recovered a password.

Written for ``adscan_core.reporting.recovery_passes`` (the by-pass breakdown of
the password hygiene block, the SAR and the web CTEM, and the per-step
``notes.crack_pass`` phrase). Counts and methods only: no sentence names a
password or a tool.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "Recovered passwords, by how they were found: {breakdown}.":
        "Contraseñas recuperadas, según cómo se obtuvieron: {breakdown}.",
    "recovery pass\u0004{count} from {label}": "{count} mediante {label}",
    "the environment itself (a description, a share or a policy file)":
        "el propio entorno (una descripción, un recurso compartido o un fichero de política)",
    "The password was found in the environment, in plain sight, and signing in with it succeeded.":
        "La contraseña se encontró a la vista en el propio entorno y el inicio de sesión con ella funcionó.",
    "reuse or a variant of another compromised password":
        "la reutilización o una variante de otra contraseña comprometida",
    "the account's own context (name, service, year)":
        "el contexto propio de la cuenta (nombre, servicio, año)",
    "the organisation's context (name, sites, domain)":
        "el contexto de la organización (nombre, sedes, dominio)",
    "words and patterns of the environment's language":
        "palabras y patrones del idioma del entorno",
    "a general list of common passwords": "una lista general de contraseñas comunes",
    "the Kaonashi supplementary password list":
        "la lista complementaria de contraseñas Kaonashi",
    "The password was recovered offline because it was a reuse or a variant of another "
    "password already compromised in this assessment.":
        "La contraseña se recuperó con cracking offline porque era una reutilización o una "
        "variante de otra contraseña ya comprometida en esta evaluación.",
    "The password was recovered offline from the account's own context: its name, the "
    "service it runs or its own dates.":
        "La contraseña se recuperó con cracking offline a partir del contexto propio de la "
        "cuenta, como su nombre, el servicio que ejecuta o sus propias fechas.",
    "The password was recovered offline from the organisation's own context: its name, "
    "its sites or its domain.":
        "La contraseña se recuperó con cracking offline a partir del contexto propio de la "
        "organización, como su nombre, sus sedes o su dominio.",
    "The password was recovered offline from the words and patterns of the environment's "
    "own language.":
        "La contraseña se recuperó con cracking offline a partir de las palabras y los "
        "patrones del propio idioma del entorno.",
    "The password was recovered offline because it appears on a general list of common "
    "passwords.":
        "La contraseña se recuperó con cracking offline porque figura en una lista general de "
        "contraseñas comunes.",
    "The password was recovered offline from a supplementary password list.":
        "La contraseña se recuperó con cracking offline a partir de una lista complementaria "
        "de contraseñas.",
    "not run": "no ejecutada",
    "not attributed to one pass": "sin atribuir a una pasada",
    # adscan_core/reporting/password_hygiene.py: the predictable-pattern figure.
    "The recovered password analysed does not follow a predictable pattern of a word with a "
    "year or a trailing symbol.":
        "La contraseña recuperada analizada no sigue un patrón predecible de palabra con un año "
        "o un símbolo final.",
    "None of the {total} recovered passwords analysed follows a predictable pattern of a word "
    "with a year or a trailing symbol.":
        "Ninguna de las {total} contraseñas recuperadas analizadas sigue un patrón predecible de "
        "palabra con un año o un símbolo final.",
    "The recovered password analysed follows a predictable pattern, a word with a year or a "
    "trailing symbol.":
        "La contraseña recuperada analizada sigue un patrón predecible, una palabra con un año o "
        "un símbolo final.",
    "{n} of the {total} recovered passwords analysed follows a predictable pattern, a word with "
    "a year or a trailing symbol.": {
        "one": (
            "{n} de las {total} contraseñas recuperadas analizadas sigue un patrón predecible, una "
            "palabra con un año o un símbolo final."
        ),
        "other": (
            "{n} de las {total} contraseñas recuperadas analizadas siguen un patrón predecible, una "
            "palabra con un año o un símbolo final."
        ),
    },
    "A password built this way is guessed again after a reset unless the pattern itself changes.":
        "Una contraseña construida así se vuelve a adivinar tras un restablecimiento si el patrón "
        "no cambia.",
}
