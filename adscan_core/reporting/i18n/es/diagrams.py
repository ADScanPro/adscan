"""Spanish messages: the attack-route diagrams and their key.

The diagram engine, its palette and the object state tracks are shared by the
LITE exposure report and the PRO deliverable
(``adscan_internal/services/report_diagrams``), so their copy is translated in
the shared tables: a table under ``pro/`` is not shipped with LITE, and the free
report would draw its key in English inside a Spanish document. Keys are the
English source text; see ``adscan_core.reporting.i18n.runtime`` for the table
format. Every string passes the ``adscan-writing`` gate and the guards under
``tests/unit/i18n/``.

Moved verbatim from the PRO Security Assessment Report table when the engine
left ``pro/``, so both reports keep wording each label the same way.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

#: Diagram keys and node captions (``report_diagrams/palette.py``,
#: ``state_track.py``, ``cytoscape_renderer.py``).
MESSAGES: dict[str, Message] = {
    "User account": "Cuenta de usuario",
    "Group: privilege held by membership": "Grupo (otorga privilegios a sus miembros)",
    "Computer or machine account": "Equipo o cuenta de equipo",
    "Privileged (Tier 0) principal": "Entidad de seguridad con privilegios (Tier 0)",
    "Certificate services object": "Objeto de Servicios de certificados",
    "Directory container or policy object": "Contenedor del directorio u objeto de directiva",
    "Outcome: full domain compromise": "Resultado. Compromiso total del dominio",
    "Outcome: Tier 0 reached, control not proven": "Resultado. Tier 0 alcanzado, control no demostrado",
    "Outcome: advances toward Tier 0, does not reach it": "Resultado. Avanza hacia Tier 0 sin llegar a él",
    "Outcome: closed by configuration already in place": "Resultado. Cerrado por la configuración existente",
    "Other directory object": "Otro objeto del directorio",
    "Ringed: where the route starts": "Con anillo. Punto de partida de la ruta",
    "Executed end to end": "Ejecutado de principio a fin",
    "Entry step proven": "Paso de entrada demostrado",
    "Confirmed and not executed": "Confirmado y no ejecutado",
    "Attempted: execution did not complete": "Intentado. La ejecución no se completó",
    "Mapped from configuration": "Identificado a partir de la configuración",
    "Closed by configuration already in place": "Cerrado por la configuración existente",
    "{stage}, control not proven": "{stage}, control no demostrado",
    "Property: {label}": "Propiedad: {label}",
    # The route style (``report_diagrams/route_style.py``).
    "Tier 0": "Tier 0",
    "Tier 0 · Account": "Tier 0 · Cuenta",
    "Tier 0 · Group": "Tier 0 · Grupo",
    "Tier 0 · Computer": "Tier 0 · Equipo",
    "Tier 0 · Domain": "Tier 0 · Dominio",
    "Tier 0 · Certificate services": "Tier 0 · Servicios de certificados",
    "Tier 0 · Directory object": "Tier 0 · Objeto del directorio",
    "Reached in {n} step": {
        "one": "Alcanzado en {n} paso",
        "other": "Alcanzado en {n} pasos",
    },
    "Reached at step {n}": "Alcanzado en el paso {n}",
    "Mapped at step {n}": "Identificado en el paso {n}",
    "{outcome} in {n} step": {
        "one": "{outcome} en {n} paso",
        "other": "{outcome} en {n} pasos",
    },
    "{k} of {n} step executed by ADscan.": {
        "one": "ADscan ejecutó {k} de {n} paso.",
        "other": "ADscan ejecutó {k} de {n} pasos.",
    },
    "Tier 0 object: the target mark, grouped in the Tier 0 area": (
        "Objeto de Tier 0. La diana, agrupado en el área de Tier 0"
    ),
    "Red border: an executed step reached this object": (
        "Borde rojo. Un paso ejecutado alcanzó este objeto"
    ),
    "Numbered capsule: the technique of that step in the list below": (
        "Cápsula numerada. La técnica de ese paso en la lista inferior"
    ),
    "{n} route through {target}": {
        "one": "{n} ruta que pasa por {target}",
        "other": "{n} rutas que pasan por {target}",
    },
    "{n} route through {target}, starting from {start}": {
        "one": "{n} ruta que pasa por {target}, desde {start}",
        "other": "{n} rutas que pasan por {target}, desde {start}",
    },
    "{n} route through {target}, one from each other start": {
        "one": "{n} ruta que pasa por {target}, una desde cada otro punto de partida",
        "other": "{n} rutas que pasan por {target}, una desde cada otro punto de partida",
    },
    "{caption} (map {k} of {m})": "{caption} (mapa {k} de {m})",
    "+{n} more equivalent pivot": {
        "one": "+{n} pivote equivalente más",
        "other": "+{n} pivotes equivalentes más",
    },
    # Who can start a route (``attack_path_overview.plain_start_phrase``,
    # shared by the attack-path board and the overview).
    "The account provisioned for this assessment ({name})": "La cuenta facilitada para esta evaluación ({name})",
    "Members of {name}, such as {member}": "Miembros de {name}, como {member}",
    "Members of {name}": "Miembros de {name}",
    "The computer {name}": "El equipo {name}",
    "The account {name}": "La cuenta {name}",
    # The attack-path overview (``attack_path_overview.py``).
    "{n} more starting point": {
        "one": "{n} punto de partida más",
        "other": "{n} puntos de partida más",
    },
    "{n} more target": {
        "one": "{n} objetivo más",
        "other": "{n} objetivos más",
    },
    "{p} of {n} attack path was executed end to end during the assessment.": {
        "one": "Durante la evaluación se ejecutó de principio a fin {p} de {n} ruta de ataque.",
        "other": "Durante la evaluación se ejecutaron de principio a fin {p} de {n} rutas de ataque.",
    },
    # The routes the overview does not draw (no open exposure).
    "{n} attack path already closed by the existing configuration is not counted.": {
        "one": "No se cuenta {n} ruta de ataque cerrada por la configuración existente.",
        "other": "No se cuentan {n} rutas de ataque cerradas por la configuración existente.",
    },
    "{n} attack path ADscan proved not vulnerable is not counted.": {
        "one": "No se cuenta {n} ruta de ataque que ADscan comprobó que no es vulnerable.",
        "other": "No se cuentan {n} rutas de ataque que ADscan comprobó que no son vulnerables.",
    },
    "{n} attack path ADscan could not evaluate is not counted.": {
        "one": "No se cuenta {n} ruta de ataque que ADscan no pudo evaluar.",
        "other": "No se cuentan {n} rutas de ataque que ADscan no pudo evaluar.",
    },
    # The § 4.4 sufficiency ladder, stated only when a verified minimum set
    # exists (``remediation_plan.minimum_sets.domain``).
    "Number on a line: how many attack paths pass along it; the line is red when at least one of them was executed end to end": (
        "Número sobre una línea. Las rutas de ataque que pasan por ella; la línea es roja cuando al "
        "menos una de ellas se ejecutó de principio a fin"
    ),
}
