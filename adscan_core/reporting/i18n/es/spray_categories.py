"""Spanish messages: the client sentence for each password-spray category.

Written for ``adscan_internal.services.spray_category_phrasing`` (the shared
phrase the SAR and the web CTEM edge-detail panel both render). Keys carry the
``spray_category`` context. The sentence never names the password; the
``{Season}``/``{Month}``/``{Year}`` markers are generic and stay as they are.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "spray_category\u0004The account kept a default or previously leaked password.":
        "La cuenta mantenía una contraseña por defecto o ya filtrada.",
    "spray_category\u0004The password reused a pattern already recovered from another account.":
        "La contraseña reutilizaba un patrón ya recuperado de otra cuenta.",
    "spray_category\u0004The password followed the season-and-year pattern of its last change "
    "({Season}{Year}).":
        "La contraseña seguía el patrón de estación y año de su último cambio "
        "({Season}{Year}).",
    "spray_category\u0004The password followed the month-and-year pattern of its last change "
    "({Month}{Year}).":
        "La contraseña seguía el patrón de mes y año de su último cambio "
        "({Month}{Year}).",
    "spray_category\u0004The password combined a word tied to the account or the organisation "
    "with a year.":
        "La contraseña combinaba una palabra ligada a la cuenta o a la organización con un año.",
    "spray_category\u0004The password was the service's own name followed by a year.":
        "La contraseña era el propio nombre del servicio seguido de un año.",
    "spray_category\u0004The password appeared on a known list of common passwords.":
        "La contraseña figuraba en una lista conocida de contraseñas comunes.",
    "spray_category\u0004The account used its own username as the password.":
        "La cuenta usaba su propio nombre de usuario como contraseña.",
    "spray_category\u0004The account had no password set.":
        "La cuenta no tenía ninguna contraseña establecida.",
    "spray_category\u0004The computer account still used its pre-Windows-2000 default password "
    "(its name).":
        "La cuenta de equipo seguía usando su contraseña por defecto anterior a Windows 2000 "
        "(su nombre).",
    "spray_category\u0004The password reused a credential already recovered in this engagement.":
        "La contraseña reutilizaba una credencial ya recuperada en este encargo.",
    "spray_category\u0004The account used a commonly guessed password.":
        "La cuenta usaba una contraseña habitual fácil de adivinar.",
}
