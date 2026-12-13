"""Spanish messages: the collapsed-route member sentence (``collapsed_route_members``).

One sentence family the SAR, the LITE report and the web print under a route
that several accounts or computers open. Keys are the English source text
(``adscan_core.reporting.i18n.runtime``).
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "ADscan executed it end to end to full domain compromise.": (
        "ADscan la ejecutó de principio a fin hasta el compromiso total del dominio."
    ),
    "ADscan did not execute it end to end.": "ADscan no la ejecutó de principio a fin.",
    "ADscan consolidated {n} equivalent candidate route into this one attack path; {proof}": {
        "one": "ADscan agrupó {n} ruta candidata equivalente en esta única ruta de ataque. {proof}",
        "other": "ADscan agrupó {n} rutas candidatas equivalentes en esta única ruta de ataque. {proof}",
    },
    "ADscan did not walk it end to end.": "ADscan no la recorrió de principio a fin.",
    "walked end to end": "recorrida de principio a fin",
    "password recovered, route not walked end to end": (
        "contraseña recuperada, ruta no recorrida de principio a fin"
    ),
    "password not recovered": "contraseña no recuperada",
    "password recovered another way, not by this step": (
        "contraseña recuperada por otra vía, no por este paso"
    ),
    "recovery not attempted": "recuperación no intentada",
    "partly proven": "demostrada en parte",
    "attempted, not completed": "intentada, no completada",
    "not walked end to end": "no recorrida de principio a fin",
    'later steps proven on another route': "pasos posteriores demostrados en otra ruta",
    'ADscan recovered the password of {names}. The later steps of this route were proven on another route and not run again here.': {
        "one": "ADscan recuperó la contraseña de {names}. Los pasos posteriores de esta ruta se demostraron en otra ruta y no se volvieron a ejecutar aquí.",
        "other": "ADscan recuperó las contraseñas de {names}. Los pasos posteriores de esta ruta se demostraron en otra ruta y no se volvieron a ejecutar aquí.",
    },
    'Through {names}, the later steps of this route were proven on another route and not run again here.': {
        "one": "A través de {names}, los pasos posteriores de esta ruta se demostraron en otra ruta y no se volvieron a ejecutar aquí.",
        "other": "A través de {names}, los pasos posteriores de esta ruta se demostraron en otra ruta y no se volvieron a ejecutar aquí.",
    },
    "{lead}: {names}.": "{lead}: {names}.",
    "{n} more": "{n} más",
    "{n} account can open this route once its password is recovered.": {
        "one": "{n} cuenta puede abrir esta ruta en cuanto se recupere su contraseña.",
        "other": "{n} cuentas pueden abrir esta ruta en cuanto se recupere su contraseña.",
    },
    "ADscan recovered the password of {names} and walked the route end to end with it.": {
        "one": "ADscan recuperó la contraseña de {names} y recorrió la ruta de principio a fin con esa cuenta.",
        "other": "ADscan recuperó las contraseñas de {names} y recorrió la ruta de principio a fin con esas cuentas.",
    },
    "ADscan recovered the password of {names}, but did not walk the rest of the route with it.": {
        "one": "ADscan recuperó la contraseña de {names}, pero no recorrió el resto de la ruta con esa cuenta.",
        "other": "ADscan recuperó las contraseñas de {names}, pero no recorrió el resto de la ruta con esas cuentas.",
    },
    "This route's step did not recover the password of {names} in this run, but ADscan recovered it another way.": {
        "one": (
            "El paso de esta ruta no recuperó la contraseña de {names} en esta ejecución, pero ADscan "
            "la recuperó por otra vía."
        ),
        "other": (
            "El paso de esta ruta no recuperó las contraseñas de {names} en esta ejecución, pero ADscan "
            "las recuperó por otra vía."
        ),
    },
    "The password of {names} was not recovered.": {
        "one": "No se recuperó la contraseña de {names}.",
        "other": "No se recuperaron las contraseñas de {names}.",
    },
    "Recovery was not attempted for {names}.": {
        "one": "No se intentó recuperar la contraseña de {names}.",
        "other": "No se intentó recuperar las contraseñas de {names}.",
    },
    "This route opens through any of {n} computer": {
        "one": "Esta ruta se abre a través de cualquiera de {n} equipo",
        "other": "Esta ruta se abre a través de cualquiera de {n} equipos",
    },
    "This route opens through any of {n} group": {
        "one": "Esta ruta se abre a través de cualquiera de {n} grupo",
        "other": "Esta ruta se abre a través de cualquiera de {n} grupos",
    },
    "This route opens through any of {n} account": {
        "one": "Esta ruta se abre a través de cualquiera de {n} cuenta",
        "other": "Esta ruta se abre a través de cualquiera de {n} cuentas",
    },
    "{lead}; ADscan walked it end to end through {names}.": {
        "one": "{lead}; ADscan la recorrió de principio a fin a través de {names}.",
        "other": "{lead}; ADscan la recorrió de principio a fin a través de {names}.",
    },
    "The route was not walked end to end through {names}, which opens it the same way.": {
        "one": "La ruta no se recorrió de principio a fin a través de {names}, que la abre de la misma forma.",
        "other": "La ruta no se recorrió de principio a fin a través de {names}, que la abren de la misma forma.",
    },
    "It holds the right through membership of {group}, directly or through a nested group.": {
        "one": "Tiene el permiso por su pertenencia a {group}, directamente o a través de un grupo anidado.",
        "other": "Tienen el permiso por su pertenencia a {group}, directamente o a través de un grupo anidado.",
    },
    "Reachable from {n} foothold: {names}.": {
        "one": "Accesible desde {n} foothold: {names}.",
        "other": "Accesible desde {n} footholds: {names}.",
    },
    "Reachable from {n} foothold: {names}, and {remaining} more.": {
        "one": "Accesible desde {n} foothold: {names} y {remaining} más.",
        "other": "Accesible desde {n} footholds: {names} y {remaining} más.",
    },
    "Path {path}, step {step}": "Ruta {path}, paso {step}",
    "Appendix R.{num}": "Apéndice R.{num}",
}
