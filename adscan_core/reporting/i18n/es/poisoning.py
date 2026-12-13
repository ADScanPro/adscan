"""Spanish messages: broadcast-poisoning coverage (``poisoning_coverage``) and its LITE lines.

Keys are the English source text (``adscan_core.reporting.i18n.runtime``).
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    # ── adscan_core/reporting/poisoning_coverage.py ───────────────────────────
    (
        "At least one host was looking up wpad, the name Windows uses to find a web proxy automatically. "
        "Turn off automatic proxy detection by Group Policy where no proxy is discovered this way, or publish "
        "a wpad name in DNS that your organization controls, so no other device on the segment can answer it."
    ): (
        "Al menos un host buscaba wpad, el nombre que Windows usa para encontrar automáticamente un proxy web. "
        "Desactive la detección automática del proxy por directiva de grupo donde ningún proxy se descubra de "
        "esta forma, o publique en el DNS un nombre wpad que controle su organización, para que ningún otro "
        "dispositivo del segmento pueda responderlo."
    ),
    "Captured by broadcast poisoning on the local network segment.": (
        "Autenticación capturada mediante envenenamiento por difusión en el segmento de red local."
    ),
    "Captured on {segment} from {host}, which was resolving {name}.": (
        "Autenticación capturada en {segment} desde {host}, que intentaba resolver {name}."
    ),
    "Captured on {segment} from {host}.": "Autenticación capturada en {segment} desde {host}.",
    "First and last seen are given in the {clock}.": (
        "La primera y la última vez se indican según el {clock}."
    ),
    (
        "On {segment}, ADscan listened for {duration} and answered name lookups broadcast by {hosts}. "
        "No authentication followed."
    ): (
        "En {segment}, ADscan escuchó durante {duration} y respondió a las búsquedas de nombres difundidas "
        "por {hosts}. No siguió ninguna autenticación."
    ),
    (
        "On {segment}, ADscan listened for {duration}, answered name lookups broadcast by {hosts} and "
        "captured {captures}."
    ): (
        "En {segment}, ADscan escuchó durante {duration}, respondió a las búsquedas de nombres difundidas "
        "por {hosts} y capturó {captures}."
    ),
    "On {segment}, no capture was observed in {duration} of listening.": (
        "En {segment} no se observó ninguna captura en {duration} de escucha."
    ),
    (
        "On {segment}, {n} Active Directory asset is reached through this interface, but broadcast poisoning "
        "did not run on it, so this segment was not tested."
    ): {
        "one": (
            "En {segment}, se llega a {n} activo de Active Directory a través de esta interfaz, pero el "
            "envenenamiento por difusión no se ejecutó en ella, así que este segmento no se probó."
        ),
        "other": (
            "En {segment}, se llega a {n} activos de Active Directory a través de esta interfaz, pero el "
            "envenenamiento por difusión no se ejecutó en ella, así que este segmento no se probó."
        ),
    },
    (
        "On {segment}, no known Active Directory asset was behind this interface when broadcast poisoning "
        "started; {n} Active Directory asset is reached through it now, discovered later in the scan, so "
        "this segment was not tested."
    ): {
        "one": (
            "En {segment}, no había ningún activo de Active Directory conocido tras esta interfaz cuando "
            "empezó el envenenamiento por difusión; ahora se llega a {n} activo de Active Directory a través "
            "de ella, descubierto más tarde en el escaneo, así que este segmento no se probó."
        ),
        "other": (
            "En {segment}, no había ningún activo de Active Directory conocido tras esta interfaz cuando "
            "empezó el envenenamiento por difusión; ahora se llega a {n} activos de Active Directory a través "
            "de ella, descubiertos más tarde en el escaneo, así que este segmento no se probó."
        ),
    },
    "Broadcast poisoning ran only on the interface chosen for this scan. Segments found later were not added.": (
        "El envenenamiento por difusión solo se ejecutó en la interfaz elegida para este escaneo. Los "
        "segmentos encontrados después no se añadieron."
    ),
    "The register is bounded. {n} further record was observed and not kept.": {
        "one": "El registro tiene un límite. Se observó {n} entrada más que no se conservó.",
        "other": "El registro tiene un límite. Se observaron {n} entradas más que no se conservaron.",
    },
    "less than a minute": "menos de un minuto",
    "{accounts} captured from {hosts} on {interfaces}, {recovered}.": (
        "Se capturó la autenticación de {accounts} desde {hosts} en {interfaces}, {recovered}."
    ),
    "{n} authentication": {"one": "{n} autenticación", "other": "{n} autenticaciones"},
    (
        "{n} capture on the shared listener had no poisoned answer from ADscan behind it, so it is not "
        "attributed to a segment."
    ): {
        "one": (
            "{n} captura del receptor compartido no tenía detrás ninguna respuesta envenenada de ADscan, "
            "así que no se atribuye a ningún segmento."
        ),
        "other": (
            "{n} capturas del receptor compartido no tenían detrás ninguna respuesta envenenada de ADscan, "
            "así que no se atribuyen a ningún segmento."
        ),
    },
    "poisoning\x04{n} host": {"one": "{n} host", "other": "{n} hosts"},
    "{n} of {total} network interface": {
        "one": "{n} de {total} interfaz de red",
        "other": "{n} de {total} interfaces de red",
    },
    "{n} password recovered": {"one": "{n} contraseña recuperada", "other": "{n} contraseñas recuperadas"},
    # ── adscan_core/reporting/affected_asset_roles.py ─────────────────────────
    "asset role\x04Broadcasting host": "Host que difunde consultas",
    # ── adscan_internal/services/lite_html_report.py (template) ───────────────
    (
        'The <a href="%(url)s">ADscan PRO</a> report lists each broadcasting host, the names it was looking '
        "for and the interfaces tested."
    ): (
        'El informe de <a href="%(url)s">ADscan PRO</a> enumera cada host que difundió consultas, los nombres '
        "que buscaba y las interfaces evaluadas."
    ),
}
