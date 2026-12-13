"""Spanish messages: shared copy in adscan_core/reporting, modules engine_followup to well_known_principals.

Owned by Task 12b of the report-language plan
(``docs/superpowers/plans/2026-11-17-report-language-es.md``). Keys are the
English source text; see ``adscan_core.reporting.i18n.runtime`` for the table
format. Every string follows the glossary (``glossary_es.py``), passes the
``adscan-writing`` gate and the guards under ``tests/unit/i18n/``.

Also covers two modules outside ``adscan_core/reporting`` whose labels those
modules render: the status badge of ``adscan_internal.services.path_state`` and
the unread-source clauses of ``adscan_core.engagement.sources``.

A step label, phase title, domain, host, tenant or account interpolated into a
sentence is a name and is never translated here; a sentence that embeds a
count agrees with it through a plural entry.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

#: ``engine_followup``.
_ENGINE_FOLLOWUP: dict[str, Message] = {
    "ADscan adds this step after the access it depends on; it was not read from the directory.": (
        "ADscan añade este paso después del acceso del que depende. No procede de una lectura del directorio."
    ),
}

#: ``host_reachability_labels``.
_HOST_REACHABILITY: dict[str, Message] = {
    "Reachable, key services exposed": "Accesible, servicios clave expuestos",
    "Reachable, no key services exposed": "Accesible, sin servicios clave expuestos",
    "Reachable (discovery only)": "Accesible (solo descubrimiento)",
    "Likely offline": "Probablemente sin conexión",
    "Not reached from the scanner (filtered segment)": "No alcanzado desde el escáner (segmento filtrado)",
}

#: ``measured_figure``. A translated figure name carries its own article.
_MEASURED_FIGURE: dict[str, Message] = {
    "Not measured": "Sin medir",
    "figure": "la cifra",
    (
        "The {name} could not be computed for this assessment, so it is reported as not measured. "
        "A zero here would be a measured result about your directory, and this is not one."
    ): (
        "No fue posible calcular {name} en esta evaluación, así que se indica como sin medir. "
        "Un cero aquí sería un resultado medido sobre su directorio, y este no lo es."
    ),
}

#: ``guest_access_coverage``.
_GUEST_ACCESS: dict[str, Message] = {
    (
        "Guest access not checked on {n} host: the guest name's absence from the directory could not be "
        "confirmed, so guest probing stopped after a few refusals to keep any account that might carry the "
        "name from being locked."
    ): {
        "one": (
            "No se comprobó el acceso de invitado en {n} host. No se pudo confirmar que el nombre de invitado "
            "no existiera en el directorio, así que las pruebas de invitado se detuvieron tras unos pocos "
            "rechazos para que ninguna cuenta que pudiera llevar ese nombre quedara bloqueada."
        ),
        "other": (
            "No se comprobó el acceso de invitado en {n} hosts. No se pudo confirmar que el nombre de invitado "
            "no existiera en el directorio, así que las pruebas de invitado se detuvieron tras unos pocos "
            "rechazos para que ninguna cuenta que pudiera llevar ese nombre quedara bloqueada."
        ),
    },
}

#: ``folded_route_count``.
_FOLDED_ROUTE_COUNT: dict[str, Message] = {
    "{n} route ({routes} counting each entry point)": {
        "one": "{n} ruta ({routes} contando cada punto de entrada)",
        "other": "{n} rutas ({routes} contando cada punto de entrada)",
    },
}

#: ``route_collapse_coverage``.
_ROUTE_COLLAPSE: dict[str, Message] = {
    "{n} attack path": {"one": "{n} ruta de ataque", "other": "{n} rutas de ataque"},
    "ADscan evaluated {n} candidate route, which deduplicated into {paths}.": {
        "one": "ADscan evaluó {n} ruta candidata, que tras eliminar duplicados quedó en {paths}.",
        "other": "ADscan evaluó {n} rutas candidatas, que tras eliminar duplicados quedaron en {paths}.",
    },
    "ADscan executed {executed} of {n} evaluated candidate route, which deduplicated into {paths}.": {
        "one": (
            "ADscan ejecutó {executed} de {n} ruta candidata evaluada, que tras eliminar duplicados "
            "quedó en {paths}."
        ),
        "other": (
            "ADscan ejecutó {executed} de {n} rutas candidatas evaluadas, que tras eliminar duplicados "
            "quedaron en {paths}."
        ),
    },
    "ADscan walked {executed} of them fully to domain compromise and proved {partial} more in part.": (
        "ADscan recorrió {executed} de ellas por completo hasta el compromiso del dominio y demostró en "
        "parte otras {partial}."
    ),
    "ADscan proved {partial} of them in part. None were walked to full domain compromise.": (
        "ADscan demostró en parte {partial} de ellas. Ninguna se recorrió hasta el compromiso "
        "total del dominio."
    ),
    "The report lists the top {paths} here, with the remainder in the appendix.": (
        "El informe muestra aquí las {paths} principales y el resto en el anexo."
    ),
}

#: ``tier_basis``.
_TIER_BASIS: dict[str, Message] = {
    "tier confidence\x04deterministic": "determinista",
    "tier confidence\x04inferred": "inferido",
    "tier confidence\x04assigned by your team": "asignado por su equipo",
    "{confidence}: {reason}": "{reason} ({confidence})",
    "control-plane group membership": "pertenencia a un grupo del plano de control",
    "holds control over a Tier 0 asset": "controla un activo de Tier 0",
    "member server by operating-system role": "servidor miembro por el rol de su sistema operativo",
    "runs a line-of-business application server": "ejecuta un servidor de aplicaciones de negocio",
    "multi-user session host where standard users log on interactively": (
        "host de sesiones multiusuario en el que usuarios estándar inician sesión de forma interactiva"
    ),
    "service identity that runs a Tier 1 application": "identidad de servicio que ejecuta una aplicación de Tier 1",
    "administers a server of this tier": "administra un servidor de este Tier",
    "Tier 0 by control of {host}, not by group membership": "Tier 0 por control de {host}, no por pertenencia a un grupo",
    "Tier 0 by control of {host}, through membership of {group}": "Tier 0 por control de {host}, a través de la pertenencia a {group}",
    "member of a group that administers a server of this tier": "miembro de un grupo que administra un servidor de este Tier",
    "member server by its server-role services": "servidor miembro por sus servicios de rol de servidor",
    "your team corrected the tier ADscan inferred": "su equipo corrigió el tier que ADscan infirió",
    'Tier 0 read directly from your directory; a correction cannot move it.': 'Tier 0 leído directamente de su directorio; una corrección no puede moverlo.',
    'Every account or computer of the domain belongs to it, so its tier cannot be re-assigned.': 'Todas las cuentas o equipos del dominio pertenecen a él, por lo que su tier no se puede reasignar.',
    'A built-in Tier 0 object of Active Directory; its tier cannot be lowered.': 'Un objeto Tier 0 integrado de Active Directory; su tier no se puede bajar.',
    'It holds this tier through a group it belongs to; remove it from that group to change its tier.': 'Tiene este tier por un grupo al que pertenece. Para cambiarlo, sáquelo de ese grupo.',
    'It administers or controls a Tier 0 asset; remove that access to change its tier.': 'Administra o controla un activo Tier 0. Para cambiar su tier, retire ese acceso.',
    'No object of this name was found in the directory read by this scan.': 'No se encontró ningún objeto con este nombre en el directorio leído por este análisis.',
    "domain controller or control-plane role": "controlador de dominio o rol del plano de control",
    "member server": "servidor miembro",
}


#: ``lifecycle_copy``: the coverage-aware lifecycle wording.
_LIFECYCLE: dict[str, Message] = {
    "Not re-checked in the latest scan": "No se volvió a comprobar en el último análisis",
    "The check that observes this finding did not run on this scope": (
        "La comprobación que observa este hallazgo no se ejecutó en este alcance"
    ),
    "The check that observes this step did not run on this scope": (
        "La comprobación que observa este paso no se ejecutó en este alcance"
    ),
    "None of the steps of this route could be re-checked": (
        "No se pudo volver a comprobar ninguno de los pasos de esta ruta"
    ),
    "The check that observes this finding ran on only part of this scope": (
        "La comprobación que observa este hallazgo solo se ejecutó en una parte de este alcance"
    ),
    "The check that observes this step ran on only part of this scope": (
        "La comprobación que observa este paso solo se ejecutó en una parte de este alcance"
    ),
    "{clause}: {basis}.": "{clause}, porque {basis}.",
    "The latest scan did not finish.": "El último análisis no terminó.",
    "ADscan has no record of what the latest scan checked, so nothing was closed from it.": (
        "ADscan no tiene constancia de lo que comprobó el último análisis, así que no se cerró nada a partir de él."
    ),
    "The latest scan's results could not be read, so nothing was closed from them.": (
        "No se pudieron leer los resultados del último análisis, así que no se cerró nada a partir de ellos."
    ),
    "The platform could not load all of the latest scan's results, so nothing was closed from them.": (
        "La plataforma no pudo cargar todos los resultados del último análisis, así que no se cerró nada a "
        "partir de ellos."
    ),
    (
        "The latest scan did not finish building its relationship graph, so the previous one is kept and "
        "nothing was closed from it."
    ): (
        "El último análisis no terminó de construir su grafo de relaciones, así que se conserva el anterior y "
        "no se cerró nada a partir de él."
    ),
    "No re-check is defined for it yet.": "Todavía no hay una nueva comprobación definida para este elemento.",
    "Only a deliberate re-check closes it, since its absence from a scan proves nothing.": (
        "Solo una nueva comprobación deliberada lo cierra, porque su ausencia en un análisis no demuestra nada."
    ),
    "That check did not produce a result in the latest scan.": (
        "Esa comprobación no produjo ningún resultado en el último análisis."
    ),
    "That check covered only part of the scope in the latest scan.": (
        "Esa comprobación solo cubrió una parte del alcance en el último análisis."
    ),
    "That check failed in the latest scan.": "Esa comprobación falló en el último análisis.",
    "That check did not cover this domain in the latest scan.": (
        "Esa comprobación no cubrió este dominio en el último análisis."
    ),
    "The latest scan had less access than the scan that last observed it.": (
        "El último análisis tuvo menos acceso que el análisis que lo observó por última vez."
    ),
    "No step of the route could be re-checked in the latest scan.": (
        "No se pudo volver a comprobar ningún paso de la ruta en el último análisis."
    ),
    "This finding has an updated identifier. It replaces a finding ADscan retired. The weakness is the same, and it keeps the date it was first seen.": (
        "Aparece con un identificador nuevo porque sustituye a otro hallazgo que ADscan retiró. Es la misma debilidad y conserva la fecha de primera detección."
    ),
    "The route could not be tied to a recorded step.": "No se pudo vincular la ruta a un paso registrado.",
    (
        "The object it acts on did not appear in what the latest scan could read, and the scan could not "
        "establish whether it was deleted or is hidden from its account."
    ): (
        "El objeto sobre el que actúa no apareció en lo que el último análisis pudo leer, y el análisis no pudo "
        "determinar si se eliminó o si está oculto para su cuenta."
    ),
    "Open": "Abierto",
    "Reopened": "Reabierto",
    "No longer detected": "Ya no se detecta",
    "Object no longer in the directory": "El objeto ya no está en el directorio",
    "Risk accepted": "Riesgo aceptado",
    "Not verified yet": "Aún sin verificar",
    "Last verified": "Última verificación",
    (
        "Closed because the object this finding concerns is no longer in the directory. "
        "It is not recorded as a fix."
    ): (
        "Cerrado porque el objeto al que se refiere este hallazgo ya no está en el directorio. "
        "No se registra como una remediación."
    ),
    (
        "Closed because the object this step acts on is no longer in the directory. "
        "It is not recorded as a fix."
    ): (
        "Cerrado porque el objeto sobre el que actúa este paso ya no está en el directorio. "
        "No se registra como una remediación."
    ),
    (
        "Closed because an object one of this route's steps acts on is no longer in the directory. "
        "It is not recorded as a fix."
    ): (
        "Cerrada porque un objeto sobre el que actúa uno de los pasos de esta ruta ya no está en el directorio. "
        "No se registra como una remediación."
    ),
}

#: ``adscan_core.engagement.sources.BASIS_LABELS``: the read that was not
#: obtained. Each reads as a clause after "porque" and, capitalised, alone.
_BASIS_LABELS: dict[str, Message] = {
    "the registry of one or more hosts was not read, which needs local administrator rights on the host": (
        "no se leyó el registro de uno o más hosts, lo que requiere derechos de administrador local en el host"
    ),
    "one or more hosts did not answer the SMB protocol check": (
        "uno o más hosts no respondieron a la comprobación del protocolo SMB"
    ),
    "one or more hosts were not fully examined": "uno o más hosts no se examinaron por completo",
    "the permissions of one or more shares were not read": (
        "no se leyeron los permisos de uno o más recursos compartidos"
    ),
    "one or more shares were not readable with this account": (
        "uno o más recursos compartidos no se pudieron leer con esta cuenta"
    ),
    "SQL Server permissions were not read on every server": (
        "no se leyeron los permisos de SQL Server en todos los servidores"
    ),
    "one or more hosts did not answer the check": "uno o más hosts no respondieron a la comprobación",
    (
        "the domain controllers' registry settings were not read; "
        "reading them needs an administrator of the domain controllers"
    ): (
        "no se leyó la configuración del registro de los controladores de dominio, y leerla requiere "
        "un administrador de los controladores de dominio"
    ),
    "the domain controller did not give a definitive answer to the check": (
        "el controlador de dominio no dio una respuesta definitiva a la comprobación"
    ),
    (
        "the certification authority's registry settings were not read; "
        "reading them needs an administrator of the CA host"
    ): (
        "no se leyó la configuración del registro de la entidad de certificación, y leerla requiere un "
        "administrador del host de la CA"
    ),
    (
        "the certification authority's permissions were not read; "
        "reading them needs CA administrator rights"
    ): (
        "no se leyeron los permisos de la entidad de certificación, y leerlos requiere derechos de "
        "administrador de la CA"
    ),
    "the certification authority's web enrollment endpoint could not be verified": (
        "no se pudo verificar el punto de conexión de inscripción web de la entidad de certificación"
    ),
    "the fine-grained password policies were not readable with this account": (
        "las directivas de contraseña específicas no se pudieron leer con esta cuenta"
    ),
    "the Group Policy files were not read": "no se leyeron los archivos de directiva de grupo",
    "an access control list it depends on was not returned": (
        "no se devolvió una lista de control de acceso de la que depende"
    ),
    "the issuance policy links were not read": "no se leyeron los vínculos de las directivas de emisión",
}

#: ``adscan_internal.services.path_state``: the status badge both report tiers
#: and the web share. Masculine: the badge names the state of a step or route.
_PATH_STATE: dict[str, Message] = {
    "Partially Validated": "Validado parcialmente",
    "Attempted": "Intentado",
    "Not Assessed": "No evaluado",
    "Not Executed for Safety": "No ejecutado por seguridad",
    "Attack Surface Reduced": "Superficie de ataque reducida",
    "Reachable (route sampled)": "Alcanzable (ruta muestreada)",
    "Not Vulnerable": "No vulnerable",
    "Theoretical": "Teórico",
    "Validated": "Validado",
    "Exploited": "Explotado",
}


_IDENTITY_GRAPH_COMPLETE = (
    "El grafo de identidades está completo. Se mapearon todos los usuarios, grupos, equipos, ACL y relaciones "
    "de confianza, y las rutas de ataque y el alcance de compromiso se calculan sobre el directorio completo."
)
_SMB_ENRICHMENT_PARTS = (
    "El enriquecimiento de hosts por SMB (sesiones iniciadas, pertenencia al grupo de administradores locales y "
    "exposición de recursos compartidos)"
)

#: ``host_enrichment_coverage``.
_HOST_ENRICHMENT: dict[str, Message] = {
    (
        "Logged-on sessions and local-administrator membership were not collected on any host: "
        "the operator deselected them for this assessment."
    ): (
        "Las sesiones iniciadas y la pertenencia al grupo de administradores locales no se recopilaron en "
        "ningún host. El operador las desactivó para esta evaluación."
    ),
    "Share exposure was not collected on any host: the operator deselected it for this assessment.": (
        "La exposición de recursos compartidos no se recopiló en ningún host. El operador la desactivó para "
        "esta evaluación."
    ),
    (
        "Logged-on sessions and local-administrator membership and share exposure were not collected "
        "on any host: the operator deselected them for this assessment."
    ): (
        "Las sesiones iniciadas, la pertenencia al grupo de administradores locales y la exposición de "
        "recursos compartidos no se recopilaron en ningún host. El operador las desactivó para esta evaluación."
    ),
    (
        "SMB host enrichment covered every reachable host: logged-on sessions, local-administrator membership "
        "and share exposure were evaluated across the full estate."
    ): (
        "El enriquecimiento de hosts por SMB cubrió todos los hosts accesibles. Se evaluaron las sesiones "
        "iniciadas, la pertenencia al grupo de administradores locales y la exposición de recursos compartidos "
        "en todo el entorno."
    ),
    (
        "The identity graph is complete: every user, group, computer, ACL and trust was mapped, and attack "
        "paths and reach are computed over the full directory. SMB host enrichment (logged-on sessions, "
        "local-administrator membership and share exposure) covered {swept} of {total} reachable hosts, "
        "highest-value first. Session, local-admin and share exposure on the remaining hosts was not "
        "evaluated. Re-running host enrichment across the full estate will settle it."
    ): (
        _IDENTITY_GRAPH_COMPLETE + " " + _SMB_ENRICHMENT_PARTS + " cubrió {swept} de {total} hosts "
        "accesibles, empezando por los de mayor valor. No se evaluó la exposición de sesiones, de "
        "administración local ni de recursos compartidos en el resto de hosts. Volver a ejecutar el "
        "enriquecimiento de hosts en todo el entorno lo resolverá."
    ),
    (
        "The identity graph is complete: every user, group, computer, ACL and trust was mapped, and attack "
        "paths and reach are computed over the full directory. SMB host enrichment (logged-on sessions, "
        "local-administrator membership and share exposure) was not run across the {total} reachable hosts "
        "in this assessment, so those exposures were not evaluated. Running host enrichment will add them."
    ): (
        _IDENTITY_GRAPH_COMPLETE + " " + _SMB_ENRICHMENT_PARTS + " no se ejecutó sobre los {total} hosts "
        "accesibles de esta evaluación, así que esas exposiciones no se evaluaron. Ejecutar el enriquecimiento "
        "de hosts las añadirá."
    ),
    (
        "The identity graph is complete: every user, group, computer, ACL and trust was mapped, and attack "
        "paths and reach are computed over the full directory. SMB host enrichment (logged-on sessions, "
        "local-administrator membership and share exposure) was stopped after {swept} of {total} reachable "
        "hosts, highest-value first. The remaining hosts were not evaluated. Re-running host enrichment will "
        "cover them."
    ): (
        _IDENTITY_GRAPH_COMPLETE + " " + _SMB_ENRICHMENT_PARTS + " se detuvo tras {swept} de {total} hosts "
        "accesibles, empezando por los de mayor valor. El resto de hosts no se evaluó. Volver a ejecutar el "
        "enriquecimiento de hosts los cubrirá."
    ),
    (
        "The identity graph is complete: every user, group, computer, ACL and trust was mapped, and attack "
        "paths and reach are computed over the full directory."
    ): _IDENTITY_GRAPH_COMPLETE,
    (
        "SMB host enrichment (logged-on sessions, local-administrator membership and share exposure) was not "
        "collected on any host: the operator deselected it for this assessment, so those exposures were not "
        "evaluated."
    ): (
        _SMB_ENRICHMENT_PARTS + " no se recopiló en ningún host. El operador lo desactivó para esta evaluación, "
        "así que esas exposiciones no se evaluaron."
    ),
}

#: ``operator_stop_coverage``. The step label and phase title are quoted names.
_OPERATOR_STOP: dict[str, Message] = {
    "hosts": "hosts",
    "shares": "recursos compartidos",
    "candidate usernames": "nombres de usuario candidatos",
    "host checks": "comprobaciones de hosts",
    "connections": "conexiones",
    "candidate routes": "rutas candidatas",
    "users": "usuarios",
    "spray rounds": "rondas de password spraying",
    "routes": "rutas",
    "objects": "objetos",
    "logins": "inicios de sesión",
    "items": "elementos",
    "files": "archivos",
    "edges": "aristas",
    "database servers": "servidores de bases de datos",
    "candidates": "candidatos",
    "attempts": "intentos",
    "accounts": "cuentas",
    "documents": "documentos",
    "the step": "el paso",
    "a step": "un paso",
    "the {label}": "el paso «{label}»",
    "after {examined} of {total} {unit}": "tras {examined} de {total} {unit}",
    "after {examined} of {total}": "tras {examined} de {total}",
    "The remaining {n} {unit} was not examined.": {
        "one": "El {n} restante ({unit}) no se examinó.",
        "other": "Los {n} {unit} restantes no se examinaron.",
    },
    "The remaining {n} was not examined.": {
        "one": "El {n} restante no se examinó.",
        "other": "Los {n} restantes no se examinaron.",
    },
    "the {title} phase": "la fase «{title}»",
    "the current phase": "la fase en curso",
    "Attack path mapping": "El mapeo de rutas de ataque",
    "Attack path validation": "La validación de rutas de ataque",
    "Domain intelligence": "La inteligencia del dominio",
    "Password hygiene": "La higiene de contraseñas",
    "Password spraying": "El rociado de contraseñas",
    "The review of file shares": "La revisión de recursos compartidos",
    "The unauthenticated attack surface review": "La revisión de la superficie de ataque sin autenticar",
    "CVE verification": "La verificación de CVE",
    "Compliance mapping": "El mapeo de cumplimiento",
    "The exposure score": "La puntuación de exposición",
    "{section} was not assessed in this assessment.": "{section} no se evaluó en esta evaluación.",
    "{section} was only partly assessed.": "{section} solo se evaluó en parte.",
    "{phases} stopped before finishing.": "{phases} se detuvo antes de terminar.",
    "{phases} did not run.": "{phases} no se ejecutó.",
    "{who} finished the assessment early.": "{who} terminó la evaluación antes de tiempo.",
    "The operator finished the assessment early.": "El operador terminó la evaluación antes de tiempo.",
    "The operator cut it short.": "El operador la interrumpió.",
    "during {step}": "durante {step}",
    "{phase} was not run because {who} finished the assessment early.": (
        "{phase} no se ejecutó porque {who} terminó la evaluación antes de tiempo."
    ),
    (
        "the assessment was finished early by {who} during {phase}. Results found up to that point are "
        "included in this report; the phases that would have run afterwards were not run."
    ): (
        "{who} terminó la evaluación antes de tiempo durante {phase}. Los resultados obtenidos hasta ese "
        "momento se incluyen en este informe y las fases que se habrían ejecutado después no se ejecutaron."
    ),
    "{phase} was not run because the operator finished the assessment early.": (
        "{phase} no se ejecutó porque el operador terminó la evaluación antes de tiempo."
    ),
    (
        "the operator finished the assessment early during {phase}. Results found up to that point are "
        "included in this report; the phases that would have run afterwards were not run."
    ): (
        "El operador terminó la evaluación antes de tiempo durante {phase}. Los resultados obtenidos hasta ese "
        "momento se incluyen en este informe y las fases que se habrían ejecutado después no se ejecutaron."
    ),
    "{subject} was stopped by the operator{progress}. Results found up to that point are included in this report.": (
        "El operador detuvo {subject}{progress}. Los resultados obtenidos hasta ese momento se incluyen en este "
        "informe."
    ),
    (
        "{phase} was cut short by the operator{during}. Results found up to that point are included in this "
        "report; the rest of the phase was not run."
    ): (
        "El operador interrumpió {phase}{during}. Los resultados obtenidos hasta ese momento se incluyen en este "
        "informe y el resto de la fase no se ejecutó."
    ),
    (
        "the assessment stopped {where}: the directory showed that the account it signs in with is excluded "
        "from the engagement scope. Results found up to that point are included in this report; the checks "
        "that would have run afterwards were not run."
    ): (
        "La evaluación se detuvo {where}. El directorio mostró que la cuenta con la que inicia sesión está "
        "excluida del alcance de la evaluación. Los resultados obtenidos hasta ese momento se incluyen en este "
        "informe y las comprobaciones que se habrían ejecutado después no se ejecutaron."
    ),
    (
        "the assessment was stopped by the operator {where}. Results found up to that point are included in "
        "this report; the checks that would have run afterwards were not run."
    ): (
        "El operador detuvo la evaluación {where}. Los resultados obtenidos hasta ese momento se incluyen en "
        "este informe y las comprobaciones que se habrían ejecutado después no se ejecutaron."
    ),
    "Stopped by the operator": "Detenido por el operador",
    "Stopped before the end": "Detenido antes de terminar",
}

#: ``time_to_compromise``.
_TIME_TO_COMPROMISE: dict[str, Message] = {
    "Time to domain compromise": "Tiempo hasta el compromiso del dominio",
    (
        "Measured from the start of this scan to proven domain compromise, on the network position this "
        "engagement ran from."
    ): (
        "Medido desde el inicio de este análisis hasta el compromiso demostrado del dominio, desde la posición "
        "de red en la que se realizó esta evaluación."
    ),
    "Measured from the start of this scan to proven domain compromise.": (
        "Medido desde el inicio de este análisis hasta el compromiso demostrado del dominio."
    ),
    "From scan start, holding no credentials": "Desde el inicio del análisis, sin ninguna credencial",
    "From the start of this scan": "Desde el inicio de este análisis",
    "Assessment duration": "Duración de la evaluación",
    "Elapsed time, start to finish": "Tiempo transcurrido, de principio a fin",
    "{n} hour": {"one": "{n} hora", "other": "{n} horas"},
    "{n} minute": {"one": "{n} minuto", "other": "{n} minutos"},
    "{n} second": {"one": "{n} segundo", "other": "{n} segundos"},
    "the domain": "el dominio",
    (
        "Starting with no credentials and only the IP of your domain controller, ADscan held full control of "
        "{target} in {duration}."
    ): (
        "Partiendo sin credenciales y solo con la IP de su controlador de dominio, ADscan obtuvo el control "
        "total sobre {target} en {duration}."
    ),
    "ADscan held full control of {target} in {duration}.": (
        "ADscan obtuvo el control total sobre {target} en {duration}."
    ),
    (
        "With no account, ADscan answered network broadcast name lookups in this assessment, captured "
        "administrator authentication, recovered the password, and held full control of {target} in {duration}."
    ): (
        "Sin ninguna cuenta, ADscan respondió en esta evaluación a consultas de resolución de nombres por "
        "difusión en la red. Capturó la autenticación de un administrador y recuperó su contraseña. Obtuvo el "
        "control total sobre {target} en {duration}."
    ),
    "From the domain account you provided, ADscan held full control of {target} in {duration}.": (
        "Desde la cuenta de dominio que usted facilitó, ADscan obtuvo el control total sobre {target} en {duration}."
    ),
    "From the network, with no account": "Desde la red, sin ninguna cuenta",
    "From the domain account you provided": "Cuenta de dominio que usted facilitó",
    (
        "Timing ran from when ADscan began listening on the network to proven domain compromise in this "
        "assessment. This route depended on someone signing in while ADscan was listening, so the time varies "
        "by network and day."
    ): (
        "El tiempo se midió desde que ADscan empezó a escuchar en la red hasta demostrar el compromiso del "
        "dominio en esta evaluación. Esta ruta dependió de que alguien iniciara sesión mientras ADscan "
        "escuchaba, así que el tiempo varía según la red y el día."
    ),
    (
        "This assessment ran for {duration}, start to finish. That is the elapsed time to budget for repeating "
        "it on the same estate."
    ): (
        "Esta evaluación duró {duration}, de principio a fin. Es el tiempo que hay que reservar para repetirla "
        "sobre el mismo entorno."
    ),
}

#: ``share_credential_verification``.
_SHARE_CREDENTIAL: dict[str, Message] = {
    (
        "Read access confirmed live for this group, verified with the scanning identity, which belongs to it. "
        "This is a verified floor for the group, not an exact per-principal mapping."
    ): (
        "Acceso de lectura confirmado en directo para este grupo, verificado con la identidad del análisis, "
        "que pertenece a él. Es un mínimo verificado para el grupo, no una correspondencia exacta por entidad "
        "de seguridad."
    ),
    "Share and file NTFS permissions were both evaluated for this principal.": (
        "Se evaluaron tanto los permisos del recurso compartido como los permisos NTFS del archivo para esta "
        "entidad de seguridad."
    ),
    (
        "Share-level access only. The file's NTFS permissions could not be verified, so this attribution is a "
        "lead rather than a confirmed read."
    ): (
        "Solo acceso a nivel de recurso compartido. No se pudieron verificar los permisos NTFS del archivo, así "
        "que esta atribución es un indicio y no una lectura confirmada."
    ),
    (
        "Folder-level access only. The folder's NTFS permissions were read but the share permissions were not, "
        "so this attribution is a lead rather than a confirmed read."
    ): (
        "Solo acceso a nivel de carpeta. Se leyeron los permisos NTFS de la carpeta, pero no los del recurso "
        "compartido, así que esta atribución es un indicio y no una lectura confirmada."
    ),
    "Share-level only": "Solo a nivel de recurso compartido",
    "Share-level only: NTFS not verified, review recommended": (
        "Solo a nivel de recurso compartido. NTFS sin verificar, se recomienda revisarlo"
    ),
    "Folder-level only": "Solo a nivel de carpeta",
    "Folder NTFS permissions only, share permissions not read. Review recommended": (
        "Solo permisos NTFS de la carpeta, sin leer los permisos del recurso compartido. Se recomienda revisarlo"
    ),
    (
        "No read set was measured for this share, so the step is attributed to the account that read the "
        "file: its own access is proven, who else can read it is not."
    ): (
        "No se midió quién puede leer este recurso compartido, así que el paso se atribuye a la cuenta que "
        "leyó el archivo. Su propio acceso está demostrado; el de los demás, no."
    ),
    (
        "Only one permission layer was read for this share (the share-level permission or the folder's NTFS "
        "permission, not both), which is an upper bound on who can read the file rather than the effective "
        "access, so the step is attributed to the account that read the file: its own access is proven, who "
        "else can read it is not."
    ): (
        "Solo se leyó una de las dos capas de permisos de este recurso compartido (el permiso del recurso o "
        "el permiso NTFS de la carpeta, no ambos), lo que es una cota superior de quién puede leer el archivo "
        "y no el acceso efectivo, así que el paso se atribuye a la cuenta que leyó el archivo. Su propio acceso "
        "está demostrado; el de los demás, no."
    ),
    "Readable by {readers}.": "Pueden leerlo: {readers}.",
    "Also readable by {readers}.": "También pueden leerlo: {readers}.",
    "Not fully verified": "Sin verificar por completo",
    "Read from one permission layer only (share or folder), review recommended": (
        "Leído de una sola capa de permisos (recurso compartido o carpeta), se recomienda revisarlo"
    ),
}

#: ``tier0_hardening``.
_TIER0_HARDENING: dict[str, Message] = {
    "(target tenant {tenant}, running on {host})": "(tenant de destino {tenant}, en ejecución en {host})",
    "(target tenant {tenant})": "(tenant de destino {tenant})",
    "(running on {host})": "(en ejecución en {host})",
    (
        "Verify this account first: its synchronization target does not match this organization's "
        "domains{where}. Confirm the installation is authorized; if no such deployment exists, its "
        "directory-replication rights are unauthorized and must be removed."
    ): (
        "Verifique esta cuenta en primer lugar. Su destino de sincronización no coincide con los dominios de "
        "esta organización{where}. Confirme que la instalación está autorizada. Si no existe esa "
        "implementación, sus derechos de replicación del directorio no están autorizados y deben eliminarse."
    ),
    (
        "Confirm this account belongs to an authorized Azure AD Connect installation{where} before treating it "
        "as benign."
    ): (
        "Confirme que esta cuenta pertenece a una instalación autorizada de Azure AD Connect{where} antes de "
        "considerarla legítima."
    ),
    ", and the sync tenant already accepted as this organization's ({tenants})": {
        "one": ", y el tenant de sincronización ya aceptado como propio de esta organización ({tenants})",
        "other": ", y los tenants de sincronización ya aceptados como propios de esta organización ({tenants})",
    },
    "this sync target": "este destino de sincronización",
    "Matched against this organization's domains ({domains}){tenants_clause}; {tenant} carries none of those identifiers.": (
        "Comparado con los dominios de esta organización ({domains}){tenants_clause}; {tenant} no contiene "
        "ninguno de esos identificadores."
    ),
}

#: ``user_exposure_ranking``.
_USER_EXPOSURE: dict[str, Message] = {
    "{total} ordinary, non-administrative accounts with at least one route": (
        "{total} cuentas ordinarias, sin privilegios administrativos, con al menos una ruta"
    ),
    ", {n} of them validated end to end": {
        "one": ", {n} de ellas validada de extremo a extremo",
        "other": ", {n} de ellas validadas de extremo a extremo",
    },
    (
        "All {population} hold the same route{proven}, so none of them is less exposed than another and "
        "ranking them would separate nothing. A single shared chain carries the whole population, and "
        "closing it clears the exposure for all {total}."
    ): (
        "Todas las {population} tienen la misma ruta{proven}, así que ninguna está menos expuesta que otra y "
        "ordenarlas no distinguiría nada. Una única cadena compartida afecta a toda la población, y cerrarla "
        "elimina la exposición de las {total}."
    ),
    (
        "There is no low-risk ordinary account here: all {population} reach the same {routes}{proven}. Harden "
        "the shared chains the whole population funnels through rather than any single account."
    ): (
        "Aquí no hay ninguna cuenta ordinaria de bajo riesgo. Todas las {population} alcanzan las mismas "
        "{routes}{proven}. Bastione las cadenas compartidas por las que pasa toda la población, y "
        "no a una cuenta concreta."
    ),
    "{n} compromise route": {"one": "{n} ruta de compromiso", "other": "{n} rutas de compromiso"},
}


#: ``unauthenticated_reach``. Everyone, Users, Guests and Anonymous Logon are
#: directory names and stay as the directory returns them.
_UNAUTHENTICATED_REACH: dict[str, Message] = {
    "Executable without credentials: confirmed": "Ejecutable sin credenciales (confirmado)",
    "any unauthenticated actor": "cualquier actor no autenticado",
    (
        "A path to full domain compromise starts here with no credentials at all. ADscan confirmed {n} route "
        "that begins with no account and no foothold to obtain first."
    ): {
        "one": (
            "Aquí empieza una ruta hasta el compromiso total del dominio sin ninguna credencial. ADscan confirmó "
            "{n} ruta que empieza sin cuenta y sin ningún foothold que obtener antes."
        ),
        "other": (
            "Aquí empieza una ruta hasta el compromiso total del dominio sin ninguna credencial. ADscan confirmó "
            "{n} rutas que empiezan sin cuenta y sin ningún foothold que obtener antes."
        ),
    },
    (
        "This path to domain compromise starts with no credential. Any actor with network access to this "
        "server, holding no account, can begin it, with no foothold to obtain first. ADscan confirmed this by "
        "reaching the entry point with no credential, so it is a proven exposure, not a potential one."
    ): (
        "Esta ruta hasta el compromiso del dominio empieza sin ninguna credencial. Cualquier actor con acceso "
        "de red a este servidor, sin ninguna cuenta, puede iniciarla sin necesidad de obtener antes un "
        "foothold. ADscan lo confirmó alcanzando el punto de entrada sin credenciales, así que es una "
        "exposición demostrada y no una posibilidad."
    ),
    (
        "The share was readable over an SMB null session: an unauthenticated connection with no username and "
        "no password. This is not because the Anonymous Logon identity holds a permission on the share: the "
        "share's permissions grant read to broad groups such as Everyone and Users, and the anonymous token "
        "does not carry those. The read works because the server permits null-session access to this "
        "particular non-standard share, while the default system shares are not reachable this way. ADscan "
        "proved it by reading the file with no credential."
    ): (
        "El recurso compartido se pudo leer mediante una sesión nula de SMB, una conexión sin autenticar, sin "
        "nombre de usuario ni contraseña. El motivo no está en que la identidad Anonymous Logon tenga un "
        "permiso sobre el recurso. Los permisos del recurso conceden lectura a grupos amplios como Everyone y "
        "Users, y el token anónimo no los incluye. La lectura funciona porque el servidor permite el acceso "
        "con sesión nula a este recurso compartido concreto, que no es estándar, mientras que los recursos "
        "compartidos predeterminados del sistema no son accesibles de este modo. ADscan lo demostró leyendo el "
        "archivo sin ninguna credencial."
    ),
    (
        "The share was readable over an SMB guest session: a logon that required no real domain credential, "
        "because the server accepts the built-in guest account with a blank or trivial secret. This is not "
        "because the Guests group holds a permission on the share: the share's permissions grant read to "
        "broad groups such as Everyone and Users, and the guest logon lands the session in one of those. The "
        "read works because the server permits guest logon to this resource. ADscan proved it by reading the "
        "file with no domain credential."
    ): (
        "El recurso compartido se pudo leer mediante una sesión de invitado de SMB, un inicio de sesión que no "
        "requirió ninguna credencial real del dominio, porque el servidor acepta la cuenta de invitado "
        "integrada con un secreto vacío o trivial. El motivo no está en que el grupo Guests tenga un permiso "
        "sobre el recurso. Los permisos del recurso conceden lectura a grupos amplios como Everyone y Users, "
        "y el inicio de sesión de invitado sitúa la sesión en uno de ellos. La lectura funciona porque el "
        "servidor permite el inicio de sesión de invitado en este recurso. ADscan lo demostró leyendo el "
        "archivo sin ninguna credencial del dominio."
    ),
    (
        "This path to domain compromise starts with no credential. Any device on the same network segment as "
        "the victim, holding no account, can begin it by answering a name-resolution request. ADscan confirmed "
        "this by capturing the account's authentication and recovering its password, so it is a proven "
        "exposure, not a potential one."
    ): (
        "Esta ruta hasta el compromiso del dominio empieza sin ninguna credencial. Cualquier equipo del mismo "
        "segmento de red que la víctima, sin ninguna cuenta, puede iniciarla respondiendo a una petición de "
        "resolución de nombres. ADscan lo confirmó capturando la autenticación de la cuenta y recuperando su "
        "contraseña, así que es una exposición demostrada y no una posibilidad."
    ),
    (
        "A host on this network segment asked the local network to resolve a name through LLMNR, NBT-NS or "
        "mDNS, which answer any device that replies. ADscan replied from the same segment, the host "
        "authenticated to it, and the captured NetNTLM response was cracked offline into the account's "
        "password. No account and no permission were needed: only a position on the segment where the "
        "request was broadcast."
    ): (
        "Un equipo de este segmento de red pidió a la red local que resolviera un nombre mediante LLMNR, "
        "NBT-NS o mDNS, que aceptan la respuesta de cualquier equipo. ADscan respondió desde el mismo "
        "segmento, el equipo se autenticó contra él y la respuesta NetNTLM capturada se crackeó offline hasta "
        "obtener la contraseña de la cuenta. No hizo falta ninguna cuenta ni ningún permiso, solo una posición "
        "en el segmento donde se difundió la petición."
    ),
    "Reachable from a position on the local network segment, with no account": (
        "Accesible desde una posición en el segmento de red local, sin ninguna cuenta"
    ),
    (
        "Turn off LLMNR through Group Policy: Computer Configuration > Administrative Templates > Network > DNS "
        "Client > Turn off multicast name resolution = Enabled, linked to every OU that holds computers."
    ): (
        "Desactive LLMNR mediante directiva de grupo: Computer Configuration > Administrative Templates > "
        "Network > DNS Client > Turn off multicast name resolution = Enabled, vinculada a todas las OU que "
        "contienen equipos."
    ),
    (
        "Disable NetBIOS over TCP/IP on every interface (DHCP scope option 001 value 0x2, or the adapter's "
        "NetbiosOptions registry value set to 2), and turn off mDNS by setting EnableMDNS to 0 under "
        "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters."
    ): (
        "Desactive NetBIOS sobre TCP/IP en todas las interfaces (opción 001 del ámbito DHCP con valor 0x2, o el "
        "valor del registro NetbiosOptions del adaptador a 2), y desactive mDNS poniendo EnableMDNS a 0 en "
        "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters."
    ),
    (
        "Rotate the password of every account whose authentication was captured, and require passphrases long "
        "enough that a captured NetNTLM response cannot be cracked offline."
    ): (
        "Cambie la contraseña de todas las cuentas cuya autenticación se capturó, y exija frases de contraseña "
        "lo bastante largas para que una respuesta NetNTLM capturada no se pueda crackear offline."
    ),
    (
        "This account does not require Kerberos pre-authentication, so a domain controller answers a logon "
        "request for it from anyone who can reach its Kerberos service, with no account and no password. Part "
        "of that answer is encrypted with the account's password and can be cracked offline. Only the "
        "account's name is needed, and account names can often be listed or guessed without signing in."
    ): (
        "Esta cuenta no exige la preautenticación de Kerberos, así que un controlador de dominio responde a una "
        "petición de inicio de sesión para ella a cualquiera que llegue a su servicio Kerberos, sin cuenta y "
        "sin contraseña. Parte de esa respuesta va cifrada con la contraseña de la cuenta y se puede crackear "
        "offline. Solo hace falta el nombre de la cuenta, y los nombres de cuenta a menudo se pueden listar o "
        "adivinar sin iniciar sesión."
    ),
    (
        "This path to domain compromise starts with no credential. Anyone who can reach a domain controller "
        "on the network and knows this account's name can begin it, holding no account of their own. ADscan "
        "read the setting that allows it from the directory, and with that setting the domain controller "
        "answers the request for anyone."
    ): (
        "Esta ruta hasta el compromiso del dominio empieza sin ninguna credencial. Cualquiera que llegue por la "
        "red a un controlador de dominio y conozca el nombre de esta cuenta puede iniciarla, sin tener ninguna "
        "cuenta propia. ADscan leyó del directorio la configuración que lo permite, y con esa configuración el "
        "controlador de dominio responde a la petición de cualquiera."
    ),
    "Reachable from any host that can reach a domain controller, with no account": (
        "Accesible desde cualquier equipo que llegue a un controlador de dominio, sin ninguna cuenta"
    ),
    (
        "Require Kerberos pre-authentication on the account (Set-ADAccountControl with -DoesNotRequirePreAuth "
        "$false), then list any account that still lacks it with Get-ADUser -Filter 'DoesNotRequirePreAuth "
        "-eq $true'."
    ): (
        "Exija la preautenticación de Kerberos en la cuenta (Set-ADAccountControl con -DoesNotRequirePreAuth "
        "$false) y después liste las cuentas que aún no la tengan con Get-ADUser -Filter 'DoesNotRequirePreAuth "
        "-eq $true'."
    ),
    (
        "Where an application needs pre-authentication left off, give the account a long random password (25 "
        "characters or more) so the answer cannot be cracked offline, and watch event 4768 with "
        "pre-authentication type 0 on the domain controllers."
    ): (
        "Si una aplicación necesita que la preautenticación siga desactivada, asigne a la cuenta una contraseña "
        "aleatoria larga (25 caracteres o más) para que la respuesta no se pueda crackear offline, y vigile el "
        "evento 4768 con tipo de preautenticación 0 en los controladores de dominio."
    ),
    "Reachable over an unauthenticated SMB null session": (
        "Accesible mediante una sesión nula de SMB sin autenticar"
    ),
    "Reachable over an unauthenticated SMB guest session": (
        "Accesible mediante una sesión de invitado de SMB sin autenticar"
    ),
    (
        "Remove this share from null-session access: on the server, confirm the share is not listed under the "
        "registry value HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\NullSessionShares, "
        "and ensure RestrictNullSessAccess is set to 1 (the hardened default). List and audit the shares with "
        "Get-SmbShare, and tighten the share's permissions with Set-SmbShare / Grant-SmbShareAccess / "
        "Revoke-SmbShareAccess."
    ): (
        "Retire este recurso compartido del acceso con sesión nula. En el servidor, confirme que el recurso no "
        "figura en el valor del registro "
        "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\NullSessionShares, y asegúrese "
        "de que RestrictNullSessAccess vale 1 (el valor predeterminado bastionado). Enumere y audite los "
        "recursos compartidos con Get-SmbShare, y restrinja sus permisos con Set-SmbShare / "
        "Grant-SmbShareAccess / Revoke-SmbShareAccess."
    ),
    (
        "Remove the broad read grant (Everyone / Users) from the share's permissions so that only the accounts "
        "that need the content can read it, and apply the matching restriction through Group Policy where the "
        "share is managed centrally."
    ): (
        "Quite la concesión amplia de lectura (Everyone / Users) de los permisos del recurso compartido para "
        "que solo las cuentas que necesitan el contenido puedan leerlo, y aplique la misma restricción "
        "mediante directiva de grupo cuando el recurso se gestione de forma centralizada."
    ),
    (
        "Remove the exposed secret at its source: delete the file that stored the credential in a recoverable "
        "form, and rotate the account it exposed, confirming no other object still carries the old secret."
    ): (
        "Elimine el secreto expuesto en su origen. Borre el archivo que almacenaba la credencial de forma "
        "recuperable y cambie las credenciales de la cuenta expuesta, comprobando que ningún otro objeto "
        "conserva el secreto antiguo."
    ),
}

#: ``vantage_coverage``.
_VANTAGE: dict[str, Message] = {
    (
        "directory replication rights (Replicating Directory Changes and Replicating Directory Changes All)"
    ): (
        "derechos de replicación del directorio (Replicating Directory Changes y Replicating Directory "
        "Changes All)"
    ),
    "the directory replication protocol (MS-DRSR)": "el protocolo de replicación del directorio (MS-DRSR)",
    (
        "it runs over TCP only, on a port assigned on request out of the dynamic range 49152-65535 by the "
        "endpoint mapper on port 135"
    ): (
        "solo funciona sobre TCP, en un puerto que el asignador de extremos del puerto 135 asigna a petición "
        "dentro del intervalo dinámico 49152-65535"
    ),
    (
        "From any position where that port range is open, the same permission allows an attacker to read the "
        "password material of every account in the domain, including the account that signs Kerberos tickets."
    ): (
        "Desde cualquier posición en la que ese intervalo de puertos esté abierto, el mismo permiso permite a "
        "un atacante leer el material de contraseñas de todas las cuentas del dominio, incluida la cuenta que "
        "firma los tickets de Kerberos."
    ),
    "Confirm the replication rights on the domain object": (
        "Confirme los derechos de replicación sobre el objeto de dominio"
    ),
    "Read the dynamic port range in force on the domain controller": (
        "Consulte el intervalo de puertos dinámicos vigente en el controlador de dominio"
    ),
    "Read the inbound rules that admit replication traffic to it": (
        "Consulte las reglas de entrada que admiten el tráfico de replicación hacia él"
    ),
    (
        "{holder} holds, directly or through its group membership, {privilege} on {target}. That permission "
        "was read from the directory, so this finding does not rest on the attempt described next."
    ): (
        "{holder} tiene, directamente o mediante su pertenencia a grupos, {privilege} sobre {target}. Ese "
        "permiso se leyó del directorio, así que este hallazgo no depende del intento que se describe a "
        "continuación."
    ),
    (
        "The assessment could not exercise it from the network position it ran from. The privilege is "
        "exercised over {protocol}, and {requirement}."
    ): (
        "La evaluación no pudo ejercerlo desde la posición de red en la que se realizó. El privilegio se "
        "ejerce mediante {protocol}, y {requirement}."
    ),
    (
        "Port {answered} answered from the assessment host; no port in the {silent} range answered within the "
        "time allowed."
    ): (
        "El puerto {answered} respondió desde el host de la evaluación, pero ningún puerto del intervalo "
        "{silent} respondió en el tiempo permitido."
    ),
    "No port in the {silent} range answered from the assessment host within the time allowed.": (
        "Ningún puerto del intervalo {silent} respondió desde el host de la evaluación en el tiempo permitido."
    ),
    (
        "This describes the route between the assessment host and the domain controller, and it is not "
        "evidence that the domain controller refuses replication: what was measured is the assessment's own "
        "reach, not a filtering decision on your side. {consequence} The checks below settle both halves from "
        "inside your own network."
    ): (
        "Esto describe la ruta entre el host de la evaluación y el controlador de dominio, y no demuestra que "
        "el controlador de dominio rechace la replicación. Lo que se midió es el alcance de red de la propia "
        "evaluación, no una decisión de filtrado de su organización. {consequence} Las comprobaciones "
        "siguientes resuelven ambas cuestiones desde dentro de su propia red."
    ),
}

#: ``route_overlay``: the legend of the attack-path map.
_ROUTE_OVERLAY: dict[str, Message] = {
    "Arrives as a session": "Llega como sesión",
    (
        "A line ending in a bar. The route holds a session on the object and goes no further along this line; "
        "it controls the object only after a later step takes it over, such as a credential dump or a "
        "delegation."
    ): (
        "Una línea que termina en una barra. La ruta mantiene una sesión en el objeto y no avanza más por esta "
        "línea. Solo controla el objeto cuando un paso posterior lo toma, por ejemplo un volcado de "
        "credenciales o una delegación."
    ),
    "Route ends here": "La ruta termina aquí",
    (
        "A faint line is a route that stops at a box other routes go on from. The lines leaving that box "
        "belong to those other routes."
    ): (
        "Una línea tenue es una ruta que se detiene en un recuadro desde el que continúan otras rutas. Las "
        "líneas que salen de ese recuadro pertenecen a esas otras rutas."
    ),
    "Step on the object itself": "Paso sobre el propio objeto",
    (
        "A step performed on that object, such as a credential dump, drawn inside its box between the state "
        "it starts from and the state it leaves."
    ): (
        "Un paso realizado sobre ese objeto, por ejemplo un volcado de credenciales, dibujado dentro de su "
        "recuadro entre el estado del que parte y el estado en el que lo deja."
    ),
    "Access (control not proven)": "Acceso (control no demostrado)",
    (
        "A solid outline. ADscan used this session or login on the object, and the route has not taken the "
        "object over."
    ): (
        "Un contorno continuo. ADscan usó esta sesión o este inicio de sesión en el objeto, y la ruta no ha "
        "tomado el control del objeto."
    ),
    "Access (mapped)": "Acceso (identificado)",
    "A dashed outline. The configuration grants this session or login, and ADscan did not use it.": (
        "Un contorno discontinuo. La configuración concede esta sesión o este inicio de sesión, y ADscan no lo "
        "usó."
    ),
    "Compromised": "Comprometido",
    "A filled box. A step ADscan executed took the object over.": (
        "Un recuadro relleno. Un paso que ADscan ejecutó tomó el control del objeto."
    ),
    "Compromised (mapped)": "Comprometido (identificado)",
    (
        "A dashed box, not filled. The configuration lets a route take the object over, and ADscan did not "
        "execute the step that would."
    ): (
        "Un recuadro discontinuo, sin relleno. La configuración permite que una ruta tome el control del "
        "objeto, y ADscan no ejecutó el paso que lo haría."
    ),
    "Property of the object": "Propiedad del objeto",
    (
        "A mark on the box for a setting the object carries, such as an existing shadow credential or a "
        "delegation right. It is not a step of the route."
    ): (
        "Una marca en el recuadro que señala una configuración del objeto, como una shadow credential ya "
        "existente o un derecho de delegación. No es un paso de la ruta."
    ),
    "{n} route ends here": {"one": "Aquí termina {n} ruta", "other": "Aquí terminan {n} rutas"},
}

#: ``runbook_model``: the role nouns, the click-path frames and the scope notes
#: of a multi-object command.
_RUNBOOK: dict[str, Message] = {
    "runbook noun\x04account": "cuenta",
    "runbook noun\x04certificate template": "plantilla de certificado",
    "runbook noun\x04principal holding the right": "entidad de seguridad que tiene el derecho",
    "runbook noun\x04computer": "equipo",
    "runbook noun\x04service host": "host de servicio",
    "runbook noun\x04share": "recurso compartido",
    "runbook noun\x04certificate authority": "entidad de certificación",
    "runbook noun\x04host": "host",
    "runbook noun\x04service principal name": "nombre de entidad de seguridad de servicio (SPN)",
    "runbook noun\x04mapped account": "cuenta asignada",
    "runbook nouns\x04accounts": "cuentas",
    "runbook nouns\x04certificate templates": "plantillas de certificado",
    "runbook nouns\x04principals holding the right": "entidades de seguridad que tienen el derecho",
    "runbook nouns\x04computers": "equipos",
    "runbook nouns\x04service hosts": "hosts de servicio",
    "runbook nouns\x04shares": "recursos compartidos",
    "runbook nouns\x04certificate authorities": "entidades de certificación",
    "runbook nouns\x04hosts": "hosts",
    "runbook nouns\x04service principal names": "nombres de entidad de seguridad de servicio (SPN)",
    "runbook nouns\x04mapped accounts": "cuentas asignadas",
    "runbook noun\x04controlled object": "objeto controlado",
    "runbook noun\x04Group Policy object": "objeto de directiva de grupo (GPO)",
    "runbook nouns\x04controlled objects": "objetos controlados",
    "runbook nouns\x04Group Policy objects": "objetos de directiva de grupo (GPO)",
    "In the Group Policy linked to the {container}": "En la directiva de grupo vinculada a {container}",
    "In Group Policy": "En la directiva de grupo",
    "{where}, set {setting} to {value}": "{where}, establezca {setting} en {value}",
    "{where}, open {path}": "{where}, abra {path}",
    "In the console, go to {path}": "En la consola, vaya a {path}",
    (
        "Shown for {value}. Run it for each of the {count} affected {nouns}, with that {noun}'s own values. "
        "The full list is under Affected Assets."
    ): (
        "Se muestra para {value}. Ejecútelo para cada uno de los {count} elementos afectados ({nouns}), con "
        "los valores propios de cada {noun}. La lista completa figura en Activos afectados."
    ),
    "Run this once. Its query selects every affected {noun}, {count} at the time of the assessment.": (
        "Ejecútelo una sola vez. Su consulta selecciona todos los elementos afectados de tipo {noun}, {count} "
        "en el momento de la evaluación."
    ),
    "Run this once. It covers both affected {nouns}.": (
        "Ejecútelo una sola vez. Cubre los dos elementos afectados ({nouns})."
    ),
    "Run this once. It covers the {count} administrative accounts among the affected ones.": (
        "Ejecútelo una sola vez. Cubre las {count} cuentas administrativas entre las afectadas."
    ),
    "Run this once. It covers the {count} standard accounts among the affected ones.": (
        "Ejecútelo una sola vez. Cubre las {count} cuentas estándar entre las afectadas."
    ),
    "Run this once. It covers all {count} affected {nouns}.": (
        "Ejecútelo una sola vez. Cubre los {count} elementos afectados ({nouns})."
    ),
}


#: ``enumerated_surface_evidence``: the cleared-surface rows.
_ENUMERATED_SURFACE: dict[str, Message] = {
    "Delegated Object Rights Confined to Tier 0": "Derechos delegados sobre objetos limitados a Tier 0",
    "security descriptor read on every enumerated directory object": (
        "descriptor de seguridad leído en cada objeto del directorio enumerado"
    ),
    (
        "ADscan read the security descriptor of {examined} {examined_unit} and evaluated {secondary} "
        "{secondary_unit}. None grants a write, ownership or extended right over a directory object to a "
        "principal outside the Tier 0 administrative set, so no object-permission escalation was available "
        "from an ordinary account."
    ): (
        "ADscan leyó el descriptor de seguridad de {examined} {examined_unit} y evaluó {secondary} "
        "{secondary_unit}. Ninguna concede un derecho de escritura, de propiedad o extendido sobre un objeto "
        "del directorio a una entidad de seguridad ajena al conjunto administrativo de Tier 0, así que no "
        "había ninguna escalada mediante permisos sobre objetos al alcance de una cuenta ordinaria."
    ),
    "surface unit\x04directory object": "objeto del directorio",
    "surface unit\x04directory objects": "objetos del directorio",
    "surface unit\x04access control entry": "entrada de control de acceso",
    "surface unit\x04access control entries": "entradas de control de acceso",
    "This reading covers rights held in the directory. Writable file shares are assessed separately.": (
        "Esta lectura cubre los derechos que existen en el directorio. Los recursos compartidos con permisos "
        "de escritura se evalúan por separado."
    ),
    "Directory Replication Rights Confined to Tier 0": "Derechos de replicación del directorio limitados a Tier 0",
    "replication rights evaluated on the domain object per principal": (
        "derechos de replicación evaluados en el objeto de dominio para cada entidad de seguridad"
    ),
    (
        "ADscan evaluated the directory replication rights of {examined} {examined_unit} against the domain "
        "object, including the rights each principal carries through its own well-known group membership. "
        "Only Tier 0 administrative principals hold them, so no ordinary account can replicate the domain's "
        "password hashes."
    ): (
        "ADscan evaluó los derechos de replicación del directorio de {examined} {examined_unit} sobre el objeto "
        "de dominio, incluidos los derechos que cada entidad de seguridad obtiene por su propia pertenencia a "
        "grupos conocidos. Solo las entidades de seguridad administrativas de Tier 0 los tienen, así que "
        "ninguna cuenta ordinaria puede replicar los hashes de contraseña del dominio."
    ),
    "surface unit\x04directory principal": "entidad de seguridad del directorio",
    "surface unit\x04directory principals": "entidades de seguridad del directorio",
    (
        "This reading covers the directory permission. Credential extraction from individual hosts is "
        "assessed separately."
    ): (
        "Esta lectura cubre el permiso en el directorio. La extracción de credenciales de hosts concretos se "
        "evalúa por separado."
    ),
    "No Accounts Exposed to Offline Kerberos Cracking": "Ninguna cuenta expuesta al crackeo offline de Kerberos",
    "service principal name and pre-authentication setting read per enabled user account": (
        "nombre de entidad de seguridad de servicio y configuración de preautenticación leídos en cada cuenta "
        "de usuario habilitada"
    ),
    (
        "ADscan read the service principal names and the pre-authentication setting of {examined} enabled "
        "{examined_unit}. None publishes a service principal name and all require Kerberos "
        "pre-authentication, so no account ticket can be requested and cracked offline."
    ): (
        "ADscan leyó los nombres de entidad de seguridad de servicio y la configuración de preautenticación de "
        "{examined} {examined_unit}. Ninguna publica un nombre de entidad de seguridad de servicio y todas "
        "requieren la preautenticación de Kerberos, así que no se puede solicitar el ticket de ninguna cuenta "
        "para crackearlo offline."
    ),
    "surface unit\x04user account": "cuenta de usuario habilitada",
    "surface unit\x04user accounts": "cuentas de usuario habilitadas",
    (
        "This reading covers the accounts an ordinary user can request tickets for. Secrets held by a "
        "read-only domain controller are assessed separately."
    ): (
        "Esta lectura cubre las cuentas para las que un usuario ordinario puede solicitar tickets. Los "
        "secretos de un controlador de dominio de solo lectura se evalúan por separado."
    ),
}

#: ``object_state_track``: the stages and arrival states of an object's track.
_OBJECT_STATE: dict[str, Message] = {
    "Access": "Acceso",
    (
        "A session or administrator access on the object. Control of the object is not proven until a later "
        "step takes it over."
    ): (
        "Una sesión o un acceso de administrador en el objeto. El control del objeto no está demostrado hasta "
        "que un paso posterior lo toma."
    ),
    "control not proven": "control no demostrado",
    "SQL Server login": "Inicio de sesión en SQL Server",
    "A login on the SQL Server instance. The host it runs on is not controlled yet.": (
        "Un inicio de sesión en la instancia de SQL Server. Todavía no se controla el host en el que se ejecuta."
    ),
    "host not controlled": "host sin controlar",
    "Commands as service account": "Comandos como cuenta de servicio",
    (
        "Operating-system commands run on the host as the SQL Server service account, which is less than "
        "control of the host."
    ): (
        "Comandos del sistema operativo ejecutados en el host como la cuenta de servicio de SQL Server, lo que "
        "no equivale a controlar el host."
    ),
    "not yet SYSTEM": "aún no es SYSTEM",
    "Control of the object is proven: its credentials were read, or the route acts as it or as SYSTEM on it.": (
        "El control del objeto está demostrado. Se leyeron sus credenciales, o la ruta actúa como él o como "
        "SYSTEM en él."
    ),
    "Administrator access": "Acceso de administrador",
    "credentials not yet read": "credenciales aún sin leer",
    "Remote session": "Sesión remota",
    "Logged-on session": "Sesión iniciada",
    "not yet acting as the user": "aún no actúa como el usuario",
    "{label} (mapped)": "{label} (identificado)",
}

#: ``kit_facts``: the shared kit labels and the reconciling footnotes.
_KIT_FACTS: dict[str, Message] = {
    "Findings on a validated path": "Hallazgos en una ruta validada",
    "Accounts with a validated path": "Cuentas con una ruta validada",
    "Checks verified clear": "Comprobaciones superadas",
    # positive_control_titles: each positive control's title, by key.
    "LDAP Signing Enforced": "Firma LDAP obligatoria",
    "LDAP Channel Binding Enforced": "Channel binding de LDAP obligatorio",
    "SMB Signing Enforced": "Firma SMB obligatoria",
    "LDAPS Available for Encrypted Directory Traffic": "LDAPS disponible para cifrar el tráfico del directorio",
    "StartTLS Available for Encrypted Directory Traffic": "StartTLS disponible para cifrar el tráfico del directorio",
    "Kerberos AES Encryption Enforced (RC4 Refused)": "Cifrado AES de Kerberos obligatorio (RC4 rechazado)",
    "Domain Controller Patched Against Zerologon": "Controlador de dominio parcheado contra Zerologon",
    "Domain Controller Patched Against NoPac (sAMAccountName Spoofing)": "Controlador de dominio parcheado contra NoPac (suplantación de sAMAccountName)",
    "Host Patched Against MS17-010 (EternalBlue)": "Host parcheado contra MS17-010 (EternalBlue)",
    "Strong Default Domain Password Policy": "Directiva de contraseñas del dominio con requisitos estrictos",
    "Reversible Password Storage Disabled in Policy": "Almacenamiento reversible de contraseñas desactivado en la directiva",
    "Machine Account Quota Set to Zero": "Cuota de cuentas de equipo a cero",
    "SMBv1 Protocol Disabled": "Protocolo SMBv1 desactivado",
    "Endpoint Protection Software Deployed": "Software de protección de endpoints desplegado",
    "LSASS Protection (RunAsPPL) Enabled": "Protección de LSASS (RunAsPPL) activada",
    "WDigest Cleartext Credential Caching Disabled": "Caché de credenciales en claro de WDigest desactivada",
    "LAN Manager Hash Storage Disabled": "Almacenamiento del hash de LAN Manager desactivado",
    "LAN Manager Authentication Level Hardened": "Nivel de autenticación de LAN Manager bastionado",
    "NTLM SSP Minimum Session Security Enforced": "Seguridad mínima de sesión de NTLM SSP obligatoria",
    "Custom SSP/AP Loading Into LSASS Disallowed": "Carga de SSP/AP personalizados en LSASS no permitida",
    "ADCS Application-Policy Injection Not Honoured (ESC15 / EKUwu Patched)": "ADCS no acepta directivas de aplicación inyectadas (ESC15 / EKUwu parcheado)",
    "Strong Certificate Binding Enforced (ESC14 Explicit-Mapping Abuse Mitigated)": "Vinculación fuerte de certificados obligatoria (abuso de asignación explícita ESC14 mitigado)",
    "Strong Certificate Binding Enforced (ESC9 / ESC10 Implicit-Mapping Abuse Mitigated)": "Vinculación fuerte de certificados obligatoria (abuso de asignación implícita ESC9 / ESC10 mitigado)",
    # control_evidence_state: the evidence states, the counts and the fixed texts.
    'With open findings': 'Con hallazgos abiertos',
    'No findings in the AD checks': 'Sin hallazgos en las comprobaciones de AD',
    'Measures related to the AD checks': 'Medidas relacionadas con las comprobaciones de AD',
    'ADscan maps Active Directory checks to framework measures. This is technical evidence. It is not a certification. It is not a compliance opinion. It is not a threat-led penetration test (TLPT). The conformity opinion is issued by the auditor or the competent authority.': 'Estos datos aportan evidencia técnica relacionada con las medidas del marco. El informe no es una certificación, ni un dictamen de cumplimiento, ni una prueba de penetración basada en amenazas (TLPT). El dictamen lo emite el auditor o la autoridad competente.',
    "These counts state what the checks covered and what they found. They are not a "
    "degree of compliance and are never added across frameworks. A measure not reached "
    "by any check in this assessment reads \"Not assessed\". \"Client evidence required\" "
    "marks a measure where only your own records can settle what ADscan found.": "Los recuentos indican qué cubrieron las comprobaciones y qué encontraron. No "
                                                                                 "indican un grado de conformidad ni se suman entre marcos. Una medida a la que no "
                                                                                 "llega ninguna comprobación de esta evaluación figura como «No evaluado». «Requiere "
                                                                                 "evidencia del cliente» señala una medida en la que solo sus propios registros "
                                                                                 "pueden resolver lo que encontró ADscan.",
    "Each finding in this report lists the framework measures it is direct evidence for. The evidence index by control is in the AD Control Coverage Report. It lists each control's evidence state and the checks behind it. Those entries include the check date and result, even when no findings appeared.": 'Cada hallazgo de este informe indica las medidas de las que es evidencia directa. El índice de evidencia por control está en el Informe de cobertura de controles de AD. Allí figuran el estado de cada control, las comprobaciones que lo respaldan, su fecha y su resultado. Se incluyen las que salieron sin hallazgos.',
    'Download the AD Control Coverage Report from the Scans page. It provides the Active Directory evidence by control for the auditor.': 'El Informe de cobertura de controles de AD se descarga desde la página Escaneos. Contiene la evidencia de Active Directory por control para el auditor.',
    "check": "comprobación",
    "control code": "código de control",
    "Checks run": "Comprobaciones ejecutadas",
    "Partial assessment": "Evaluación parcial",
    "Not comparable with a complete scan": "No comparable con un escaneo completo",
    "Client evidence required": "Requiere evidencia del cliente",
    "Not assessed": "No evaluado",
    "Not assessed, excluded by the scan policy": "No evaluado, excluido por la política de análisis",
    "Not assessed, not confirmed on every host": "No evaluado, sin confirmar en todos los hosts",
    "Not assessed, separated by assignment and not enforced by the system": (
        "No evaluado, separado por asignación y sin que el sistema lo imponga"
    ),
    "{n} check": {"one": "{n} comprobación", "other": "{n} comprobaciones"},
    "{n} check verified clear": {"one": "{n} comprobación superada", "other": "{n} comprobaciones superadas"},
    "recorded under {n} control code ({codes})": {
        "one": "con registro en {n} código de control ({codes})",
        "other": "con registro en {n} códigos de control ({codes})",
    },
    "{n} check run": {"one": "{n} comprobación ejecutada", "other": "{n} comprobaciones ejecutadas"},
    "{n} hop is structural group membership": {
        "one": "{n} salto es una pertenencia estructural a un grupo",
        "other": "{n} saltos son pertenencias estructurales a grupos",
    },
    "{n} technique step across a {hops}-hop chain ({structural})": {
        "one": "{n} paso de técnica en una cadena de {hops} saltos ({structural})",
        "other": "{n} pasos de técnica en una cadena de {hops} saltos ({structural})",
    },
    "This count includes the krbtgt account key.": "Este recuento incluye la clave de la cuenta krbtgt.",
    "This count includes the krbtgt account key and {n} user or service account, {total} in all.": {
        "one": (
            "Este recuento incluye la clave de la cuenta krbtgt y {n} cuenta de usuario o de servicio, {total} "
            "en total."
        ),
        "other": (
            "Este recuento incluye la clave de la cuenta krbtgt y {n} cuentas de usuario y de servicio, {total} "
            "en total."
        ),
    },
}

#: ``reach_claim``: the reach phrases both tiers slot into their sentences.
#: Feminine: each one describes a route ("ruta").
_REACH_CLAIM: dict[str, Message] = {
    "That account's route has not been validated end to end yet.": (
        "La ruta de esa cuenta aún no se ha validado de principio a fin."
    ),
    "None of them has a route validated end to end yet.": (
        "Ninguna de ellas tiene todavía una ruta validada de principio a fin."
    ),
    "See the routes proven in part.": "Consulte las rutas demostradas en parte.",
    "None of the {n} ordinary (non-administrative) domain user account has a path to full domain compromise.": {
        "one": "La única cuenta de usuario ordinaria (sin privilegios administrativos) del dominio no tiene ninguna ruta hasta el compromiso total del dominio.",
        "other": "Ninguna de las {n} cuentas de usuario ordinarias (sin privilegios administrativos) del dominio tiene una ruta hasta el compromiso total del dominio.",
    },
    "ADscan validated that account's route end to end.": (
        "ADscan validó de principio a fin la ruta de esa cuenta."
    ),
    "ADscan validated a route end to end for all {n} of them.": (
        "ADscan validó de principio a fin una ruta para cada una de las {n}."
    ),
    "ADscan validated a route end to end for {k} of those {n}.": (
        "ADscan validó de principio a fin una ruta para {k} de esas {n}."
    ),
    "a path to full domain compromise, confirmed by configuration": (
        "una ruta hasta el compromiso total del dominio, confirmada por la configuración"
    ),
    "a mapped path to full domain compromise, proven in part": (
        "una ruta identificada hasta el compromiso total del dominio, demostrada en parte"
    ),
    "the operator did not answer within {n} minute": {
        "one": "el operador no respondió en {n} minuto",
        "other": "el operador no respondió en {n} minutos",
    },
    "the operator did not answer an earlier question ({time} UTC)": (
        "el operador no respondió a una pregunta anterior ({time} UTC)"
    ),
    "no operator was present to decide": "no había ningún operador presente para decidir",
    "awaiting approval because {cause}": "pendiente de aprobación porque {cause}",
    "not executed because your scan policy excludes a step": (
        "no ejecutada porque su política de análisis excluye un paso"
    ),
    "not executed because the operator chose not to run it": (
        "no ejecutada porque el operador decidió no ejecutarla"
    ),
    "not executed because a step on it is outside the engagement scope": (
        "no ejecutada porque uno de sus pasos está fuera del alcance de la evaluación"
    ),
    "not executed in this assessment": "no ejecutada en esta evaluación",
    "a mapped path to full domain compromise that was attempted and did not complete": (
        "una ruta identificada hasta el compromiso total del dominio que se intentó y no se completó"
    ),
    "a mapped path to full domain compromise, {tail}": (
        "una ruta identificada hasta el compromiso total del dominio, {tail}"
    ),
    "reach full domain compromise": "alcanzan el compromiso total del dominio",
    "reaches full domain compromise": "alcanza el compromiso total del dominio",
    "attempted, did not complete": "intentada, no se completó",
    "{entry} proven in part, {mapped} mapped and not executed": (
        "{entry} demostradas en parte, {mapped} identificadas y no ejecutadas"
    ),
    "mapped, {tail}": "identificada, {tail}",
    "proven in part, not walked end to end": (
        "demostrada en parte, no recorrida de extremo a extremo"
    ),
    "whose routes reach full domain compromise ({note})": (
        "cuyas rutas alcanzan el compromiso total del dominio ({note})"
    ),
    "whose route reaches full domain compromise ({note})": (
        "cuya ruta alcanza el compromiso total del dominio ({note})"
    ),
    "have a path to Tier 0, confirmed by configuration": (
        "tienen una ruta hasta Tier 0, confirmada por la configuración"
    ),
    "have a mapped path to Tier 0 that was attempted and did not complete": (
        "tienen una ruta identificada hasta Tier 0 que se intentó y no se completó"
    ),
    "have a mapped path to Tier 0, {tail}": "tienen una ruta identificada hasta Tier 0, {tail}",
    "have a mapped path to Tier 0, proven in part": (
        "tienen una ruta identificada hasta Tier 0, demostrada en parte"
    ),
    (
        "Measured across all {count} enabled domain accounts in scope, administrative accounts included. It "
        "counts only the routes that land on a Tier 0 host or the domain object itself: a route that stops at "
        "a Tier 0 group is carried under Tier 0 group takeover in the compromise reach breakdown and is "
        "outside this figure. The per-account exposure figures in this report count a smaller group, the "
        "ordinary accounts that hold at least one route."
    ): (
        "Medido sobre las {count} cuentas de dominio habilitadas del alcance, incluidas las cuentas "
        "administrativas. Solo cuenta las rutas que terminan en un host de Tier 0 o en el propio objeto de "
        "dominio. Una ruta que se detiene en un grupo de Tier 0 figura como «Toma de un grupo de Tier 0» en el "
        "desglose del alcance de compromiso y queda fuera de esta cifra. Las cifras de exposición por cuenta de "
        "este informe cuentan un grupo más reducido, las cuentas ordinarias que tienen al menos una ruta."
    ),
    (
        "No account reaches a Tier 0 host or the domain object on any mapped route. The exposure this "
        "directory carries is reported under Tier 0 group takeover in the compromise reach breakdown."
    ): (
        "Ninguna cuenta alcanza un host de Tier 0 ni el objeto de dominio en ninguna ruta identificada. La "
        "exposición que tiene este directorio figura en «Toma de un grupo de Tier 0» dentro del desglose del "
        "alcance de compromiso."
    ),
}


#: ``resource_coverage``: a stage that stopped before it finished. Each stage
#: label is the subject of its sentence.
_RESOURCE_COVERAGE: dict[str, Message] = {
    "The reading of documents copied from network shares": (
        "La lectura de los documentos copiados de los recursos compartidos de red"
    ),
    "{n} protected with a password": {
        "one": "{n} protegido con contraseña",
        "other": "{n} protegidos con contraseña",
    },
    "{n} damaged or incomplete": {
        "one": "{n} dañado o incompleto",
        "other": "{n} dañados o incompletos",
    },
    "{n} larger than the size the review reads": {
        "one": "{n} de mayor tamaño que el que lee la revisión",
        "other": "{n} de mayor tamaño que el que lee la revisión",
    },
    "The review of file contents on network shares could not read {n} of {total} documents: {kinds}.": {
        "one": (
            "La revisión del contenido de los archivos de los recursos compartidos de red "
            "no pudo leer {n} de {total} documentos: {kinds}."
        ),
        "other": (
            "La revisión del contenido de los archivos de los recursos compartidos de red "
            "no pudo leer {n} de {total} documentos: {kinds}."
        ),
    },
    "The review of file contents on network shares could not read {n} document: {kinds}.": {
        "one": (
            "La revisión del contenido de los archivos de los recursos compartidos de red "
            "no pudo leer {n} documento: {kinds}."
        ),
        "other": (
            "La revisión del contenido de los archivos de los recursos compartidos de red "
            "no pudo leer {n} documentos: {kinds}."
        ),
    },
    "Its contents were not evaluated, so this assessment does not show whether it holds further exposure.": {
        "one": (
            "Su contenido no se evaluó, así que esta evaluación no muestra si contiene "
            "más exposición."
        ),
        "other": (
            "Su contenido no se evaluó, así que esta evaluación no muestra si contienen "
            "más exposición."
        ),
    },
    "Directory collection": "La recopilación del directorio",
    "Building the relationship graph": "La construcción del grafo de relaciones",
    "Exporting the relationship graph": "La exportación del grafo de relaciones",
    "Attack-path discovery": "El descubrimiento de rutas de ataque",
    "Choke-point analysis": "El análisis de choke points",
    "Rendering this report": "La generación de este informe",
    "Loading the assessment into the platform": "La carga de la evaluación en la plataforma",
    "Live attack-path computation": "El cálculo en directo de rutas de ataque",
    "The review of a database server after sign-in": (
        "La revisión de un servidor de bases de datos tras iniciar sesión"
    ),
    "The file review on a database server": "La revisión de archivos en un servidor de bases de datos",
    "The file search on a host over Windows Remote Management after sign-in": (
        "La búsqueda de archivos en un host mediante Windows Remote Management tras iniciar sesión"
    ),
    "The file review on a host over Windows Remote Management": (
        "La revisión de archivos en un host mediante Windows Remote Management"
    ),
    "The review of file contents on a host over Windows Remote Management": (
        "La revisión del contenido de archivos en un host mediante Windows Remote Management"
    ),
    "The review of file contents on a database server": (
        "La revisión del contenido de archivos en un servidor de bases de datos"
    ),
    "The file review of network shares": "La revisión de archivos de los recursos compartidos de red",
    "The file listing of network shares": "El listado de archivos de los recursos compartidos de red",
    "The review of file contents on network shares": (
        "La revisión del contenido de archivos de los recursos compartidos de red"
    ),
    "The analysis of files copied from network shares": (
        "El análisis de los archivos copiados de los recursos compartidos de red"
    ),
    "Offline password recovery": "La recuperación de contraseñas sin conexión",
    "Naming the accounts that can read a share file": (
        "La identificación de las cuentas que pueden leer un archivo de un recurso compartido"
    ),
    "Measuring the impact of each remediation": "La medición del impacto de cada corrección",
    "Assessment not completed": "Evaluación no completada",
    "Password recovery not completed": "Recuperación de contraseñas no completada",
    "One part of this assessment": "Una parte de esta evaluación",
    (
        "Password recovery for {n} account was still running when this report was "
        "written and continues after the assessment. A new version of this report "
        "states what it recovers."
    ): {
        "one": (
            "La recuperación de contraseñas de {n} cuenta seguía en curso cuando se redactó "
            "este informe y continúa después de la evaluación. Una nueva versión de este "
            "informe indica lo que recupere."
        ),
        "other": (
            "La recuperación de contraseñas de {n} cuentas seguía en curso cuando se redactó "
            "este informe y continúa después de la evaluación. Una nueva versión de este "
            "informe indica lo que recupere."
        ),
    },
    (
        "Password recovery after the assessment was stopped before every wordlist "
        "tier was tried for {n} account. Its password was not shown to be strong, "
        "only not recovered by the tiers that ran."
    ): {
        "one": (
            "La recuperación de contraseñas posterior a la evaluación se detuvo antes de "
            "probar todos los niveles de diccionario para {n} cuenta. No se demostró que su "
            "contraseña sea fuerte, solo que no la recuperaron los niveles que se ejecutaron."
        ),
        "other": (
            "La recuperación de contraseñas posterior a la evaluación se detuvo antes de "
            "probar todos los niveles de diccionario para {n} cuentas. No se demostró que sus "
            "contraseñas sean fuertes, solo que no las recuperaron los niveles que se ejecutaron."
        ),
    },
    (
        "Password recovery for {n} account was to continue after the assessment, "
        "but it ended before it could try the remaining wordlist tiers. Its password "
        "was not shown to be strong, only not recovered by the tiers this assessment ran."
    ): {
        "one": (
            "La recuperación de contraseñas de {n} cuenta debía continuar después de la "
            "evaluación, pero terminó antes de poder probar los niveles de diccionario "
            "restantes. No se demostró que su contraseña sea fuerte, solo que no la "
            "recuperaron los niveles que ejecutó esta evaluación."
        ),
        "other": (
            "La recuperación de contraseñas de {n} cuentas debía continuar después de la "
            "evaluación, pero terminó antes de poder probar los niveles de diccionario "
            "restantes. No se demostró que sus contraseñas sean fuertes, solo que no las "
            "recuperaron los niveles que ejecutó esta evaluación."
        ),
    },
    "coverage unit\x04graph element": "elemento del grafo",
    "coverage unit\x04graph elements": "elementos del grafo",
    "coverage unit\x04share": "recurso compartido",
    "coverage unit\x04shares": "recursos compartidos",
    "coverage unit\x04document": "documento",
    "coverage unit\x04documents": "documentos",
    "coverage unit\x04report document": "documento del informe",
    "coverage unit\x04report documents": "documentos del informe",
    "coverage unit\x04graph file": "archivo del grafo",
    "coverage unit\x04graph files": "archivos del grafo",
    "coverage unit\x04file": "archivo",
    "coverage unit\x04files": "archivos",
    "coverage unit\x04step": "paso",
    "coverage unit\x04steps": "pasos",
    "coverage unit\x04directory analysis": "análisis del directorio",
    "coverage unit\x04directory analyses": "análisis del directorio",
    "coverage unit\x04collected relationship": "relación recopilada",
    "coverage unit\x04collected relationships": "relaciones recopiladas",
    "coverage unit\x04relationship": "relación",
    "coverage unit\x04relationships": "relaciones",
    "coverage unit\x04directory object": "objeto del directorio",
    "coverage unit\x04directory objects": "objetos del directorio",
    "coverage unit\x04object": "objeto",
    "coverage unit\x04objects": "objetos",
    "coverage unit\x04host": "host",
    "coverage unit\x04hosts": "hosts",
    "coverage unit\x04edge": "arista",
    "coverage unit\x04edges": "aristas",
    "coverage unit\x04route": "ruta",
    "coverage unit\x04routes": "rutas",
    "coverage unit\x04candidate route": "ruta candidata",
    "coverage unit\x04candidate routes": "rutas candidatas",
    "coverage unit\x04candidate action": "acción candidata",
    "coverage unit\x04candidate actions": "acciones candidatas",
    "coverage unit\x04database server": "servidor de bases de datos",
    "coverage unit\x04database servers": "servidores de bases de datos",
    "coverage unit\x04item": "elemento",
    "coverage unit\x04items": "elementos",
    "coverage unit\x04account": "cuenta",
    "coverage unit\x04accounts": "cuentas",
    (
        "The assessment stopped before it finished. Anything it had not reached was not evaluated, so these "
        "results do not show whether it holds further exposure."
    ): (
        "La evaluación se detuvo antes de terminar. Lo que no había alcanzado no se evaluó, así que estos "
        "resultados no muestran si el entorno tiene más exposición."
    ),
    (
        "{label} stopped before it finished. Anything it had not reached was not evaluated, so this "
        "assessment does not show whether it holds further exposure."
    ): (
        "{label} se detuvo antes de terminar. Lo que no había alcanzado no se evaluó, así que esta evaluación "
        "no muestra si el entorno tiene más exposición."
    ),
    "{label} stopped before it could start, so nothing it covers was evaluated in this assessment.": (
        "{label} se detuvo antes de poder empezar, así que en esta evaluación no se evaluó nada de lo que "
        "cubre."
    ),
    "The last one was not evaluated, so this assessment does not show whether it holds further exposure.": (
        "El último elemento no se evaluó, así que esta evaluación no muestra si tiene más exposición."
    ),
    (
        "The other {rest} were not evaluated, so this assessment does not show whether they hold further "
        "exposure."
    ): (
        "Los otros {rest} elementos no se evaluaron, así que esta evaluación no muestra si tienen más "
        "exposición."
    ),
    "{label} stopped after {done} of {count}. {remainder}": "{label} se detuvo tras {done} de {count}. {remainder}",
    (
        "{label} stopped after {count}. Anything beyond that point was not evaluated, so this assessment does "
        "not show whether it holds further exposure."
    ): (
        "{label} se detuvo tras {count}. Lo que había más allá de ese punto no se evaluó, así que esta "
        "evaluación no muestra si el entorno tiene más exposición."
    ),
    "In {domain}, {statement}": "En {domain}, {statement}",
    "attack paths": "rutas de ataque",
    "further exposure": "más exposición",
    (
        "{label} did not run, because {before} stopped before it finished. This assessment therefore does not "
        "show whether the domain holds {subject}."
    ): (
        "{label} no se ejecutó, porque {before} se detuvo antes de terminar. Por tanto, esta evaluación no "
        "muestra si el dominio tiene {subject}."
    ),
}

#: ``adscan_core.scan_policy.revert_rights``: the checklist subjects (plural
#: noun phrases).
_REVERT_RIGHTS: dict[str, Message] = {
    "computer accounts ADscan creates": "cuentas de equipo que crea ADscan",
    "delegation a relayed computer writes on itself": (
        "delegación que un equipo sometido a relay escribe sobre sí mismo"
    ),
    "key credentials a relayed computer writes on itself": (
        "credenciales de clave que un equipo sometido a relay escribe sobre sí mismo"
    ),
    "other directory changes (permissions, group memberships, attributes)": (
        "otros cambios en el directorio (permisos, pertenencias a grupos, atributos)"
    ),
    "owners ADscan takes on directory objects": (
        "propietarios que ADscan toma sobre objetos del directorio"
    ),
    "certificate templates and the templates a CA publishes": (
        "plantillas de certificado y las plantillas que publica una CA"
    ),
    "certificates ADscan requests": "certificados que solicita ADscan",
    "certificate manager rights ADscan grants on the CA": (
        "derechos de administrador de certificados que ADscan concede en la CA"
    ),
}

#: ``reversal_capability``: who can undo a change, per forest, domain and CA.
_REVERSAL: dict[str, Message] = {
    "yes": "sí",
    "not with this account": "no con esta cuenta",
    "could not be confirmed": "no se pudo confirmar",
    "undone with the account that made it": "se revierte con la cuenta que lo hizo",
    "nobody can undo it": "nadie puede revertirlo",
    "no cleanup account was supplied for it": "no se proporcionó ninguna cuenta de limpieza para ello",
    "the account belongs to another forest": "la cuenta pertenece a otro bosque",
    "ADscan could not read the account's group memberships there yet": (
        "ADscan aún no pudo leer allí las pertenencias a grupos de la cuenta"
    ),
    "ADscan could not find the account in the directory": "ADscan no encontró la cuenta en el directorio",
    "the CA did not answer its administration interface": "la CA no respondió en su interfaz de administración",
    "the CA did not say which roles the account holds": "la CA no indicó qué roles tiene la cuenta",
    "ADscan could not read whether role separation is on": (
        "ADscan no pudo leer si la separación de roles está activada"
    ),
    "role separation is on and the account holds both CA roles, so the CA refuses it": (
        "la separación de roles está activada y la cuenta tiene los dos roles de la CA, así que la CA la rechaza"
    ),
    "ADscan could not read the CA's certificate manager restrictions": (
        "ADscan no pudo leer las restricciones de los administradores de certificados de la CA"
    ),
    "the CA restricts which accounts each certificate manager may act on": (
        "la CA restringe sobre qué cuentas puede actuar cada administrador de certificados"
    ),
    "it does not hold that right": "no tiene ese derecho",
    "the CA reports that it holds no role there": "la CA indica que no tiene ningún rol en ella",
    "the check did not complete": "la comprobación no terminó",
    "{head} and {last}": "{head} y {last}",
    "this CA": "esta CA",
    "An account holding {perms} on {name} closes this gap.": (
        "Una cuenta con {perms} sobre {name} resuelve esta carencia."
    ),
    "Held today by {holders}.": "Hoy está asignado a {holders}.",
    "{root} forest configuration": "configuración del bosque {root}",
    "{root} needs its own cleanup account. An Enterprise Admin of one forest holds nothing across a forest trust.": (
        "{root} necesita su propia cuenta de limpieza. Un miembro de Enterprise Admins de un bosque no tiene "
        "ningún derecho al otro lado de una relación de confianza entre bosques."
    ),
    "An Enterprise Admin of {root} covers every domain of this forest and its CAs.": (
        "Un miembro de Enterprise Admins de {root} cubre todos los dominios de este bosque y sus CA."
    ),
    "The cleanup account {account} is the domain's built-in Administrator account. A dedicated account limited to what reverting needs is safer.": (
        "La cuenta de limpieza {account} es la cuenta Administrator integrada del dominio. Es más seguro "
        "usar una cuenta dedicada, limitada a lo que necesita la reversión."
    ),
    "The cleanup account {account} belongs to {n} Tier 0 groups ({groups}). Reverting ADscan's changes here needs only membership in {minimum}.": (
        "La cuenta de limpieza {account} pertenece a {n} grupos de Tier 0 ({groups}). Para revertir aquí los "
        "cambios de ADscan basta con pertenecer a {minimum}."
    ),
    "The cleanup account {account} has a service principal name, so any domain account can request a ticket for it and try to crack its password offline. Remove the service principal name or give it a long random password.": (
        "La cuenta de limpieza {account} tiene un nombre de entidad de servicio, así que cualquier cuenta del "
        "dominio puede pedir un ticket para ella e intentar descifrar su contraseña sin conexión. Elimine ese "
        "nombre de entidad de servicio o asígnele una contraseña larga y aleatoria."
    ),
    "The cleanup account {account} does not require Kerberos pre-authentication, so anyone on the network can request material to crack its password offline. Turn pre-authentication back on.": (
        "La cuenta de limpieza {account} no exige la autenticación previa de Kerberos, así que cualquiera en la "
        "red puede pedir datos con los que descifrar su contraseña sin conexión. Vuelva a activar la "
        "autenticación previa."
    ),
    "The password of the cleanup account {account} never expires. Change it after the assessment, or give it an expiry.": (
        "La contraseña de la cuenta de limpieza {account} no caduca nunca. Cámbiela después de la evaluación "
        "o asígnele una caducidad."
    ),
    (
        "Nobody can undo {subject}. ADscan makes such a change only when the scan policy accepts a change that "
        "cannot be undone; Audit and Production-sensitive do not."
    ): (
        "Nadie puede revertir {subject}. ADscan solo realiza un cambio así cuando la política de análisis "
        "acepta un cambio irreversible, y Audit y Production-sensitive no lo aceptan."
    ),
    (
        "Nobody can undo {subject}. Your scan policy accepts a change that cannot be undone, so ADscan may "
        "make it and the report names the object."
    ): (
        "Nadie puede revertir {subject}. Su política de análisis acepta un cambio irreversible, así que ADscan "
        "puede realizarlo y el informe nombra el objeto."
    ),
    (
        "Nobody can undo {subject}. Your scan policy does not accept a change that cannot be undone, so ADscan "
        "does not make it."
    ): (
        "Nadie puede revertir {subject}. Su política de análisis no acepta un cambio irreversible, así que "
        "ADscan no lo realiza."
    ),
    "With this account, these techniques now run under {policy} ({techniques}).": (
        "Con esta cuenta, estas técnicas ya se ejecutan con {policy} ({techniques})."
    ),
    "With this account, these techniques now run ({techniques}).": (
        "Con esta cuenta, estas técnicas ya se ejecutan ({techniques})."
    ),
    "This account could undo these techniques, and your scan policy turns them off ({techniques}).": (
        "Esta cuenta podría revertir estas técnicas, y su política de análisis las desactiva ({techniques})."
    ),
}

#: ``scan_pacing_disclosure``: the pace the assessment ran at. Pace names
#: (Fragile, Polite, Normal, Fast) and policy names are product names.
_SCAN_PACING: dict[str, Message] = {
    "from the pace": "según el ritmo",
    "set for this assessment": "fijado para esta evaluación",
    "from the saved pace profile": "según el perfil de ritmo guardado",
    "set by an environment variable on the scanner": "fijado por una variable de entorno en el escáner",
    "limited by the scan policy": "limitado por la política de análisis",
    "fixed by ADscan": "fijado por ADscan",
    (
        "At this pace the {check} check makes {attempts} attempts on each {target} instead of the standard "
        "{standard}."
    ): (
        "A este ritmo, la comprobación «{check}» hace {attempts} intentos en cada {target}, en lugar de los "
        "{standard} estándar."
    ),
    (
        "An {target} it reports as not vulnerable therefore has about a {chance} chance of being vulnerable "
        "after all, against {standard} at the standard budget."
    ): (
        "Por tanto, la probabilidad de que un elemento ({target}) que figura como no vulnerable sí lo sea es de "
        "aproximadamente {chance}, frente a {standard} con el presupuesto estándar."
    ),
    (
        "A {target} it reports as not vulnerable therefore has about a {chance} chance of being vulnerable "
        "after all, against {standard} at the standard budget."
    ): (
        "Por tanto, la probabilidad de que un elemento ({target}) que figura como no vulnerable sí lo sea es de "
        "aproximadamente {chance}, frente a {standard} con el presupuesto estándar."
    ),
    "worked at most {n} host at a time with {connections} each": {
        "one": "trabajó como máximo con {n} host a la vez, con {connections} cada uno",
        "other": "trabajó como máximo con {n} hosts a la vez, con {connections} cada uno",
    },
    "{n} connection": {"one": "{n} conexión", "other": "{n} conexiones"},
    "worked at most {n} host at a time": {
        "one": "trabajó como máximo con {n} host a la vez",
        "other": "trabajó como máximo con {n} hosts a la vez",
    },
    "waited {delay} ms between operations on the same host": (
        "esperó {delay} ms entre operaciones sobre el mismo host"
    ),
    "sent no more than {rate} requests per second across the network": (
        "no envió más de {rate} solicitudes por segundo a la red"
    ),
    "held file downloads to {rate} MiB/s": "limitó las descargas de archivos a {rate} MiB/s",
    "It {limits}.": "El análisis {limits}.",
    "The scan policy '{name}' (revision {revision})": "La política de análisis '{name}' (revisión {revision})",
    "The scan policy '{name}'": "La política de análisis '{name}'",
    "The scan policy": "La política de análisis",
    "{who} set {level} as the fastest pace allowed.": "{who} fijó {level} como el ritmo más rápido permitido.",
    "The assessment was asked to run at {requested} and ran at {level} instead.": (
        "Se pidió ejecutar la evaluación con el ritmo {requested} y se ejecutó con {level}."
    ),
    "the saved pace profile '{name}' (revision {revision})": (
        "el perfil de ritmo guardado '{name}' (revisión {revision})"
    ),
    "the saved pace profile '{name}'": "el perfil de ritmo guardado '{name}'",
    "The pace came from {who}, adjusted for this assessment.": (
        "El ritmo procede de {who}, ajustado para esta evaluación."
    ),
    "The pace came from {who}.": "El ritmo procede de {who}.",
    "{values} lowered to fit the scan policy, {clause}.": (
        "{values} reducido para ajustarse a la política de análisis, {clause}."
    ),
    "{n} other": {"one": "{n} más", "other": "{n} más"},
    "The automatic slowdown for servers that struggle was turned off for this assessment.": (
        "La ralentización automática para servidores con dificultades se desactivó en esta evaluación."
    ),
    "ADscan did not need to slow down for any server.": "ADscan no tuvo que reducir el ritmo con ningún servidor.",
    "ADscan slowed down on {n} server that responded more slowly during the assessment ({hosts}).": {
        "one": (
            "ADscan redujo el ritmo con {n} servidor que respondió más despacio durante la evaluación ({hosts})."
        ),
        "other": (
            "ADscan redujo el ritmo con {n} servidores que respondieron más despacio durante la evaluación "
            "({hosts})."
        ),
    },
    (
        "It paused {n} server that stopped responding ({hosts}). The checks it had not yet run there are not "
        "assessed."
    ): {
        "one": (
            "Pausó {n} servidor que dejó de responder ({hosts}). Las comprobaciones que aún no había ejecutado "
            "en él no se han evaluado."
        ),
        "other": (
            "Pausó {n} servidores que dejaron de responder ({hosts}). Las comprobaciones que aún no había "
            "ejecutado en ellos no se han evaluado."
        ),
    },
    (
        "When several servers struggled at once it also reduced how many it worked in parallel, then recovered "
        "gradually."
    ): (
        "Cuando varios servidores tuvieron dificultades a la vez, también redujo cuántos trabajaba en paralelo "
        "y después se recuperó de forma gradual."
    ),
    "This assessment ran at the {label} pace, the standard ADscan pace.": (
        "Esta evaluación se ejecutó con el ritmo {label}, el ritmo estándar de ADscan."
    ),
    "This assessment ran at the {label} pace.": "Esta evaluación se ejecutó con el ritmo {label}.",
    (
        "The workspace was set to the Fast pace, which an unattended run does not carry over, so this run used "
        "Normal."
    ): (
        "El espacio de trabajo tenía configurado el ritmo Fast, que una ejecución desatendida no hereda, así "
        "que esta ejecución usó Normal."
    ),
    "{label} pace, the standard ADscan pace. ADscan did not need to slow down for any server.": (
        "Ritmo {label}, el ritmo estándar de ADscan. ADscan no tuvo que reducir el ritmo con ningún servidor."
    ),
    (
        "{n} server paused by the slowdown safeguard ({hosts}). The checks ADscan had not yet run there are not "
        "assessed."
    ): {
        "one": (
            "{n} servidor en pausa por la protección de ralentización ({hosts}). Las comprobaciones que ADscan "
            "aún no había ejecutado en él no se han evaluado."
        ),
        "other": (
            "{n} servidores en pausa por la protección de ralentización ({hosts}). Las comprobaciones que ADscan "
            "aún no había ejecutado en ellos no se han evaluado."
        ),
    },
    "{n} deprecated scanner environment variable changed the pace for this run.": {
        "one": "{n} variable de entorno obsoleta del escáner cambió el ritmo de esta ejecución.",
        "other": "{n} variables de entorno obsoletas del escáner cambiaron el ritmo de esta ejecución.",
    },
}


#: ``severity_methodology``: the published grading method (the annex).
_SEVERITY_METHODOLOGY: dict[str, Message] = {
    "severity\x04Info": "Informativa",
    "{low} to {high}": "{low} a {high}",
    "Source privilege": "Privilegio de origen",
    "What the account taking the step already holds in the directory.": (
        "Lo que ya tiene en el directorio la cuenta que da el paso."
    ),
    "Target privilege": "Privilegio de destino",
    "What the object on the receiving end of the step holds.": "Lo que tiene el objeto que recibe el paso.",
    "Kind of step": "Tipo de paso",
    (
        "What the step does to that object: takes control of it, authenticates into it, inherits it through a "
        "group, or crosses a trust."
    ): (
        "Lo que el paso hace sobre ese objeto. Toma su control, se autentica en él, lo hereda a través de un "
        "grupo o atraviesa una relación de confianza."
    ),
    "Target tier, graded": "Tier de destino, graduado",
    (
        "A domain controller or the domain object itself outranks a certificate authority or a mail server, "
        "even though all of them sit inside the Tier 0 boundary."
    ): (
        "Un controlador de dominio o el propio objeto de dominio pesan más que una entidad de certificación o "
        "un servidor de correo, aunque todos estén dentro del perímetro de Tier 0."
    ),
    "Proven reach with no credentials": "Alcance demostrado sin credenciales",
    (
        "Whether the step was proven from an unauthenticated position, and whether the proven chain forward "
        "from it arrives inside Tier 0. An attacker who needs no account at all is the worst case, so this is "
        "read from what the assessment executed rather than from what the configuration permits."
    ): (
        "Si el paso se demostró desde una posición sin autenticar y si la cadena demostrada que parte de él "
        "llega dentro de Tier 0. Un atacante que no necesita ninguna cuenta es el peor caso, así que esto se "
        "lee de lo que ejecutó la evaluación y no de lo que permite la configuración."
    ),
    "Password recovered": "Contraseña recuperada",
    "Category": "Categoría",
    (
        "Whether the finding is a working exploit, a primitive that enables an attack chain, or a control that "
        "is absent. The three are graded on different ceilings."
    ): (
        "Si el hallazgo es un exploit funcional, una primitiva que permite una cadena de ataque o un control "
        "ausente. Las tres se califican con techos distintos."
    ),
    "Baseline grade": "Calificación de referencia",
    (
        "What the technique is worth in any directory, before this one is looked at. It is the same figure in "
        "every report, so a raised grade can be traced to what raised it. ADscan authors it from the "
        "technique's reach in a directory, and it is not read from any CVSS vector. Where a finding happens to "
        "have both, the two often disagree, which is part of why this report rates on one of them only."
    ): (
        "Lo que vale la técnica en cualquier directorio, antes de examinar este. Es la misma cifra en todos los "
        "informes, así que una calificación elevada se puede rastrear hasta lo que la elevó. ADscan la define "
        "a partir del alcance de la técnica en un directorio y no la lee de ningún vector CVSS. Cuando un "
        "hallazgo tiene ambos, a menudo no coinciden, y esa es parte de la razón por la que este informe "
        "califica solo con uno de ellos."
    ),
    "What this assessment observed": "Lo que observó esta evaluación",
    (
        "Whether a Tier 0 account or a domain controller is in scope of the finding, whether the technique was "
        "carried through to a result, whether that result was reached on the Tier 0 account itself, and whether "
        "another finding of this assessment depends on it. The grade this produces is the one every count in the report is grouped by, so the figure you are asked "
        "to plan from is the figure the report totals."
    ): (
        "Si una cuenta de Tier 0 o un controlador de dominio entra en el alcance del hallazgo, si la técnica se "
        "llevó hasta un resultado, si ese resultado se alcanzó sobre la propia cuenta de Tier 0 y si otro "
        "hallazgo de esta evaluación depende de él. La "
        "calificación resultante es la que agrupa todos los recuentos del informe, así que la cifra con la que "
        "se le pide planificar es la misma que suma el informe."
    ),
    'The observation can only raise a grade, never lower one. Where the two differ, the card carries the catalog baseline band beside the grade the finding is rated and counted at. A finding graded by the per-instance model shows its band alone, with no baseline and no score beside it.': 'La observación solo puede subir una calificación, nunca bajarla. Cuando ambas difieren, la tarjeta muestra la banda base del catálogo junto a la calificación con la que se valora y se cuenta el hallazgo. Un hallazgo calificado por el modelo por instancia muestra solo su banda, sin base y sin puntuación al lado.',
    (
        "An absent control is capped at High even on a Tier 0 account, because the finding records a control "
        "nobody turned on rather than an exploited one."
    ): (
        "Un control ausente tiene un máximo de Alta incluso en una cuenta de Tier 0, porque el hallazgo "
        "registra un control que nadie activó y no uno explotado."
    ),
    "A primitive reaches Critical only once the chain it enables was confirmed to have somewhere to go.": (
        "Una primitiva solo llega a Crítica cuando se confirma que la cadena que permite tiene a dónde llegar."
    ),
    "Why no CVSS column appears": "Por qué no aparece una columna CVSS",
    (
        "DORA (Reg. (EU) 2022/2554, Art. 24(5)) and its ICT risk-management technical standard (Reg. (EU) "
        "2024/1774, Art. 10(2)(f)) require findings to be prioritised and classified by criticality and name "
        "no instrument for it."
    ): (
        "DORA (Reglamento (UE) 2022/2554, artículo 24, apartado 5) y su norma técnica de gestión del riesgo de "
        "TIC (Reglamento Delegado (UE) 2024/1774, artículo 10, apartado 2, letra f) exigen priorizar y "
        "clasificar los hallazgos según su criticidad y no nombran ningún instrumento para ello."
    ),
    (
        "NIS2 (Dir. (EU) 2022/2555) is qualitative throughout, as is the implementing regulation that details "
        "its risk-management measures for the entity types that regulation covers (Reg. (EU) 2024/2690)."
    ): (
        "NIS2 (Directiva (UE) 2022/2555) es cualitativa en todo su texto, igual que el reglamento de ejecución "
        "que desarrolla sus medidas de gestión de riesgos para los tipos de entidad que ese reglamento cubre "
        "(Reglamento de Ejecución (UE) 2024/2690)."
    ),
    (
        "The ENS (RD 311/2022) and the Instrucción Técnica de Seguridad de Auditoría that governs its audits "
        "(BOE-A-2018-4573) name no scoring instrument either."
    ): (
        "El ENS (RD 311/2022) y la Instrucción Técnica de Seguridad de Auditoría que rige sus auditorías "
        "(BOE-A-2018-4573) tampoco nombran ningún instrumento de puntuación."
    ),
    (
        "ISO/IEC 27001:2022 (Annex A, control 8.8) asks the organisation to evaluate its exposure to technical "
        "vulnerabilities and act on it, and prescribes no scoring method."
    ): (
        "ISO/IEC 27001:2022 (anexo A, control 8.8) pide a la organización que evalúe su exposición a "
        "vulnerabilidades técnicas y actúe en consecuencia, y no prescribe ningún método de puntuación."
    ),
    (
        "The CIS benchmark is a configuration baseline rather than a vulnerability rating scheme, so it does "
        "not call for CVSS either."
    ): (
        "El benchmark de CIS es una línea base de configuración y no un sistema de calificación de "
        "vulnerabilidades, así que tampoco exige CVSS."
    ),
    (
        "scopes it to external scanning by an approved vendor and routes internal assessment to the entity's "
        "own risk ranking"
    ): (
        "lo limita al escaneo externo realizado por un proveedor aprobado y remite la evaluación interna a la "
        "clasificación de riesgos propia de la entidad"
    ),
    (
        "No compliance framework was selected for this engagement, by the assessor's decision, so this report "
        "cites no regime. Severity here is reported on the model above, which does not depend on any framework."
    ): (
        "Por decisión del evaluador, no se seleccionó ningún marco de cumplimiento para esta evaluación, así que este "
        "informe no cita ningún régimen. La severidad se informa aquí con el modelo anterior, que no depende de "
        "ningún marco."
    ),
    (
        "No compliance framework was selected for this report, so it cites no regime. Severity here is "
        "reported on the model above, which does not depend on any framework."
    ): (
        "No se seleccionó ningún marco de cumplimiento para este informe, así que no cita ningún régimen. La "
        "severidad se informa aquí con el modelo anterior, que no depende de ningún marco."
    ),
    (
        "Of the frameworks mapped in this report, none except PCI DSS asks for one, on the text of the "
        "instruments themselves."
    ): (
        "De los marcos que mapea este informe, ninguno salvo PCI DSS lo exige, según el texto de los propios "
        "instrumentos."
    ),
    "The framework mapped in this report does not ask for one, on the text of the instrument itself.": (
        "El marco que mapea este informe no lo exige, según el texto del propio instrumento."
    ),
    "None of the frameworks mapped in this report asks for one, on the text of the instruments themselves.": (
        "Ninguno de los marcos que mapea este informe lo exige, según el texto de los propios instrumentos."
    ),
    "The scale is left to the assessor in each case.": "En cada caso, la escala queda a criterio del evaluador.",
    "The one standard here that does mandate a CVSS, PCI DSS, {limit}.": (
        "La única norma de esta lista que sí exige un CVSS, PCI DSS, {limit}."
    ),
    (
        "PCI DSS, the framework mapped in this report, does mandate a CVSS, but it {limit}, which is the basis "
        "this report grades on."
    ): (
        "PCI DSS, el marco que mapea este informe, sí exige un CVSS, pero {limit}, que es la base con la que "
        "califica este informe."
    ),
    (
        "{with_vector} of the {total} finding types ADscan catalogues map to a published Base vector. Printing "
        "a CVSS column would therefore fill {with_vector} rows and leave {blank} blank, so every finding here "
        "is graded by the model set out above, with its bands and its inputs published. Where a finding does "
        "map to a vector, ADscan holds both the vector and the score it computes, and prints them when an "
        "engagement is contractually scoped to CVSS."
    ): (
        "{with_vector} de los {total} tipos de hallazgo que cataloga ADscan corresponden a un vector Base "
        "publicado. Una columna CVSS llenaría por tanto {with_vector} filas y dejaría {blank} en blanco, así "
        "que cada hallazgo de este informe se califica con el modelo descrito arriba, con sus bandas y sus "
        "entradas publicadas. Cuando un hallazgo sí corresponde a un vector, ADscan conserva tanto el vector "
        "como la puntuación que calcula, y los muestra cuando un contrato acota la evaluación a CVSS."
    ),
    (
        "A CVSS Base score means something because the reader can recompute it from the vector behind it. Most "
        "Active Directory exposures have no published vector: a certificate template the whole domain can "
        "enrol from, a password attribute any account can read, a control nobody turned on. A decimal printed "
        "without its vector cannot be verified by the reader, and an unverifiable figure is the one an auditor "
        "queries."
    ): (
        "Una puntuación Base de CVSS tiene sentido porque el lector puede recalcularla a partir del vector que "
        "la respalda. La mayoría de las exposiciones de Active Directory no tienen vector publicado, como una "
        "plantilla de certificado en la que puede inscribirse todo el dominio, un atributo de contraseña que "
        "puede leer cualquier cuenta o un control que nadie activó. El lector no puede verificar un decimal "
        "impreso sin su vector, y una cifra que no se puede verificar es justo la que cuestiona un auditor."
    ),
    (
        "A named CVE is the exception, because its score is somebody else's work and can be checked at the "
        "source. Where a finding concerns one, the report names the CVE so the official NVD score can be "
        "looked up against it."
    ): (
        "Un CVE concreto es la excepción, porque su puntuación es trabajo de un tercero y se puede comprobar en "
        "la fuente. Cuando un hallazgo se refiere a uno, el informe nombra el CVE para que se pueda consultar "
        "su puntuación oficial en NVD."
    ),
    "What the weights do, and what the rules do": "Qué hacen los pesos y qué hacen las reglas",
    "Why some grades moved since your last report": "Por qué algunas severidades cambiaron desde su último informe",
    "How a finding is graded": "Cómo se califica un hallazgo",
}


#: ``host_reach_coverage``: which computers answered over the network.
_HOST_REACH: dict[str, Message] = {
    "No computer answered": "Ningún equipo respondió",
    "Some computers did not answer": "Algunos equipos no respondieron",
    "Every computer answered": "Todos los equipos respondieron",
    (
        "Findings drawn from the directory itself, such as accounts, groups, permissions and certificate "
        "templates, still include it."
    ): (
        "Los hallazgos que proceden del propio directorio, como cuentas, grupos, permisos y plantillas de "
        "certificado, siguen incluyéndolo."
    ),
    (
        "Findings drawn from the directory itself, such as accounts, groups, permissions and certificate "
        "templates, still include them."
    ): (
        "Los hallazgos que proceden del propio directorio, como cuentas, grupos, permisos y plantillas de "
        "certificado, siguen incluyéndolos."
    ),
    "{names} and {n} more": "{names} y {n} más",
    "in the directory and in scope": "del directorio y dentro del alcance",
    "in the directory": "del directorio",
    (
        "One further enabled computer was excluded from the engagement scope at your request. It was not "
        "contacted and is not counted above."
    ): (
        "Además, a petición suya se excluyó del alcance de la evaluación un equipo habilitado. No se contactó "
        "con él y no se cuenta en las cifras anteriores."
    ),
    (
        "A further {n} enabled computers were excluded from the engagement scope at your request. They were "
        "not contacted and are not counted above."
    ): (
        "Además, a petición suya se excluyeron del alcance de la evaluación {n} equipos habilitados. No se "
        "contactó con ellos y no se cuentan en las cifras anteriores."
    ),
    (
        "One further enabled computer could not be confirmed as within the engagement scope, so it was left "
        "alone and is not counted above."
    ): (
        "Además, no se pudo confirmar que un equipo habilitado estuviera dentro del alcance de la evaluación, "
        "así que no se tocó y no se cuenta en las cifras anteriores."
    ),
    (
        "A further {n} enabled computers could not be confirmed as within the engagement scope, so they were "
        "left alone and are not counted above."
    ): (
        "Además, no se pudo confirmar que {n} equipos habilitados estuvieran dentro del alcance de la "
        "evaluación, así que no se tocaron y no se cuentan en las cifras anteriores."
    ),
    (
        "Network reachability was not measured in this assessment, so the one enabled computer {where} was not "
        "assessed over the network. {clause} Running the assessment with network discovery enabled will cover "
        "it."
    ): (
        "La accesibilidad de red no se midió en esta evaluación, así que el único equipo habilitado {where} no "
        "se evaluó por la red. {clause} Ejecutar la evaluación con el descubrimiento de red activado lo "
        "cubrirá."
    ),
    (
        "Network reachability was not measured in this assessment, so none of the {n} enabled computers "
        "{where} was assessed over the network. {clause} Running the assessment with network discovery "
        "enabled will cover them."
    ): (
        "La accesibilidad de red no se midió en esta evaluación, así que ninguno de los {n} equipos "
        "habilitados {where} se evaluó por la red. {clause} Ejecutar la evaluación con el descubrimiento de red "
        "activado los cubrirá."
    ),
    "The one enabled computer {where} answered over the network from where the assessment ran.": (
        "El único equipo habilitado {where} respondió por la red desde donde se realizó la evaluación."
    ),
    "Both enabled computers {where} answered over the network from where the assessment ran.": (
        "Los dos equipos habilitados {where} respondieron por la red desde donde se realizó la evaluación."
    ),
    "All {n} enabled computers {where} answered over the network from where the assessment ran.": (
        "Los {n} equipos habilitados {where} respondieron por la red desde donde se realizó la evaluación."
    ),
    "{reached} of {n} enabled computer {where} answered over the network from where the assessment ran.": {
        "one": (
            "Respondieron por la red {reached} de {n} equipo habilitado {where}, desde donde se realizó la "
            "evaluación."
        ),
        "other": (
            "Respondieron por la red {reached} de {n} equipos habilitados {where}, desde donde se realizó la "
            "evaluación."
        ),
    },
    (
        "The remaining computer was not assessed over the network, so its services, shares, sessions and local "
        "settings are not covered by this report."
    ): (
        "El equipo restante no se evaluó por la red, así que sus servicios, recursos compartidos, sesiones y "
        "configuración local no se cubren en este informe."
    ),
    (
        "The remaining {n} were not assessed over the network, so their services, shares, sessions and local "
        "settings are not covered by this report."
    ): (
        "Los {n} restantes no se evaluaron por la red, así que sus servicios, recursos compartidos, sesiones y "
        "configuración local no se cubren en este informe."
    ),
    "No computer answered at all in the network segment {segment}.": (
        "Ningún equipo respondió en el segmento de red {segment}."
    ),
    "No computer answered at all in {n} network segments ({segments}).": (
        "Ningún equipo respondió en {n} segmentos de red ({segments})."
    ),
    "One more did not answer in a segment where other computers did.": (
        "Otro equipo no respondió en un segmento en el que otros equipos sí lo hicieron."
    ),
    "A further {n} did not answer in segments where other computers did.": (
        "Otros {n} no respondieron en segmentos en los que otros equipos sí lo hicieron."
    ),
    "It did not answer in a segment where other computers did.": (
        "No respondió en un segmento en el que otros equipos sí lo hicieron."
    ),
    "They did not answer in segments where other computers did.": (
        "No respondieron en segmentos en los que otros equipos sí lo hicieron."
    ),
    "Of these, {n} did not answer in segments where other computers did.": (
        "De ellos, {n} no respondieron en segmentos en los que otros equipos sí lo hicieron."
    ),
    "No network address could be found in the directory's DNS for it, so there was nothing to test.": (
        "No se encontró ninguna dirección de red para él en el DNS del directorio, así que no había nada que "
        "probar."
    ),
    "No network address could be found in the directory's DNS for {n} of them, so there was nothing to test.": (
        "No se encontró ninguna dirección de red para {n} de ellos en el DNS del directorio, así que no había "
        "nada que probar."
    ),
    "Network reachability was not measured for it.": "No se midió su accesibilidad de red.",
    "Network reachability was not measured for {n} of them.": (
        "No se midió la accesibilidad de red de {n} de ellos."
    ),
    (
        "Giving the scanning host a network path to that segment, through an interface on the segment or a "
        "route and firewall rule, and re-running the assessment will cover it."
    ): (
        "Dar al host de análisis una ruta de red hacia ese segmento, mediante una interfaz en el segmento o una "
        "ruta y una regla de firewall, y volver a ejecutar la evaluación lo cubrirá."
    ),
    (
        "Giving the scanning host a network path to those segments, through an interface on the segment or a "
        "route and firewall rule, and re-running the assessment will cover them."
    ): (
        "Dar al host de análisis una ruta de red hacia esos segmentos, mediante una interfaz en el segmento o "
        "una ruta y una regla de firewall, y volver a ejecutar la evaluación los cubrirá."
    ),
    (
        "Re-running the assessment while that computer is online, or from a network position that reaches it, "
        "will cover it."
    ): (
        "Volver a ejecutar la evaluación mientras ese equipo esté en línea, o desde una posición de red que lo "
        "alcance, lo cubrirá."
    ),
    (
        "Re-running the assessment while those computers are online, or from a network position that reaches "
        "them, will cover them."
    ): (
        "Volver a ejecutar la evaluación mientras esos equipos estén en línea, o desde una posición de red que "
        "los alcance, los cubrirá."
    ),
    (
        "Assessed from a host connected to several network segments, with additional reach through a pivot on "
        "{pivot}."
    ): (
        "Evaluado desde un host conectado a varios segmentos de red, con alcance adicional a través de un pivot "
        "en {pivot}."
    ),
    "Assessed from a host connected to several network segments.": (
        "Evaluado desde un host conectado a varios segmentos de red."
    ),
    (
        "Assessed from a single network position inside the engagement network, with additional reach through "
        "a pivot on {pivot}."
    ): (
        "Evaluado desde una única posición de red dentro de la red de la evaluación, con alcance adicional a "
        "través de un pivot en {pivot}."
    ),
    "Assessed from a single network position inside the engagement network.": (
        "Evaluado desde una única posición de red dentro de la red de la evaluación."
    ),
    (
        "One network interface reached in-scope computers only through a gateway and was left out of "
        "automatic credential capture, because a computer on that network may not be able to connect back "
        "to it."
    ): (
        "Una interfaz de red solo alcanzaba equipos del alcance a través de una puerta de enlace y quedó "
        "fuera de la captura automática de credenciales, porque un equipo de esa red podría no poder "
        "conectarse de vuelta a ella."
    ),
    (
        "{n} network interfaces reached in-scope computers only through a gateway and were left out of "
        "automatic credential capture, because a computer on those networks may not be able to connect "
        "back to them."
    ): (
        "{n} interfaces de red solo alcanzaban equipos del alcance a través de una puerta de enlace y "
        "quedaron fuera de la captura automática de credenciales, porque un equipo de esas redes podría no "
        "poder conectarse de vuelta a ellas."
    ),
    (
        "One network segment the scanning host was connected to had no in-scope computer reached through it, "
        "so no computer on that segment was assessed."
    ): (
        "A través de un segmento de red al que estaba conectado el host de análisis no se alcanzó ningún equipo "
        "del alcance, así que no se evaluó ningún equipo de ese segmento."
    ),
    (
        "{n} network segments the scanning host was connected to had no in-scope computer reached through "
        "them, so no computer on those segments was assessed."
    ): (
        "A través de {n} segmentos de red a los que estaba conectado el host de análisis no se alcanzó ningún "
        "equipo del alcance, así que no se evaluó ningún equipo de esos segmentos."
    ),
}


#: ``execution_failure_explanations``: why an attack step did not complete,
#: per protocol error. Never attributes the outcome to a security product.
_FAILURE_EXPLANATIONS: dict[str, Message] = {
    # PKINIT
    "The domain controller did not accept certificate sign-in.": (
        "El controlador de dominio no aceptó el inicio de sesión con certificado."
    ),
    (
        "The certificate was obtained, but the domain controller does not offer Kerberos certificate "
        "authentication (PKINIT). This usually means the domain controller holds no certificate valid for "
        "Kerberos authentication."
    ): (
        "Se obtuvo el certificado, pero el controlador de dominio no ofrece autenticación de Kerberos con "
        "certificado (PKINIT). Esto suele significar que el controlador de dominio no tiene ningún certificado "
        "válido para la autenticación Kerberos."
    ),
    (
        "Authenticate with the certificate over LDAPS instead, or retry once the domain controllers hold a "
        "Kerberos Authentication certificate."
    ): (
        "Autentíquese con el certificado mediante LDAPS, o vuelva a intentarlo cuando los controladores de "
        "dominio tengan un certificado de Kerberos Authentication."
    ),
    "The domain controller did not trust the certificate.": (
        "El controlador de dominio no confió en el certificado."
    ),
    (
        "The domain controller rejected the certificate chain. Typical causes are an issuing authority that is "
        "not in the enterprise NTAuth store, or a clock difference with the domain controller at sign-in time."
    ): (
        "El controlador de dominio rechazó la cadena del certificado. Las causas habituales son una entidad "
        "emisora que no está en el almacén NTAuth de la empresa o una diferencia de reloj con el controlador de "
        "dominio en el momento del inicio de sesión."
    ),
    (
        "Confirm the issuing CA is trusted for authentication and that the host clock matches the domain "
        "controller, then retry the step."
    ): (
        "Confirme que la CA emisora es de confianza para la autenticación y que el reloj del host coincide con "
        "el del controlador de dominio, y vuelva a intentar el paso."
    ),
    "The certificate is not valid for signing in.": "El certificado no es válido para iniciar sesión.",
    (
        "The domain controller read the certificate but its usage does not allow client authentication, or it "
        "does not map to the requested account."
    ): (
        "El controlador de dominio leyó el certificado, pero su uso no permite la autenticación de cliente o no "
        "se corresponde con la cuenta solicitada."
    ),
    (
        "Request the certificate from a template whose usage allows client authentication, or authenticate it "
        "over LDAPS."
    ): (
        "Solicite el certificado con una plantilla cuyo uso permita la autenticación de cliente, o autentíquelo "
        "mediante LDAPS."
    ),
    # Kerberos account and key
    "The domain controller rejected the credential.": "El controlador de dominio rechazó la credencial.",
    "The password or key used for this account is not the current one.": (
        "La contraseña o la clave usada para esta cuenta no es la actual."
    ),
    "Refresh the stored credential for this account and retry the step.": (
        "Actualice la credencial almacenada de esta cuenta y vuelva a intentar el paso."
    ),
    "The account cannot sign in right now.": "La cuenta no puede iniciar sesión en este momento.",
    "The domain controller reports the account as disabled, locked out or expired.": (
        "El controlador de dominio indica que la cuenta está deshabilitada, bloqueada o caducada."
    ),
    "Check the account state in the directory; use another controlled account for this step.": (
        "Compruebe el estado de la cuenta en el directorio. Use otra cuenta controlada para este paso."
    ),
    "The account password has expired.": "La contraseña de la cuenta ha caducado.",
    "The domain controller requires a password change before this account can sign in.": (
        "El controlador de dominio exige cambiar la contraseña antes de que esta cuenta pueda iniciar sesión."
    ),
    (
        "Use another controlled account, or record the expired password as a finding and continue with the "
        "next path."
    ): (
        "Use otra cuenta controlada, o registre la contraseña caducada como hallazgo y continúe con la "
        "siguiente ruta."
    ),
    "The domain controller does not know this account.": "El controlador de dominio no conoce esta cuenta.",
    (
        "The account name used for sign-in does not exist in the domain that was asked, often because the "
        "account lives in another domain."
    ): (
        "El nombre de cuenta usado para iniciar sesión no existe en el dominio consultado, a menudo porque la "
        "cuenta pertenece a otro dominio."
    ),
    "Confirm which domain owns the account and retry against that domain.": (
        "Confirme a qué dominio pertenece la cuenta y vuelva a intentarlo contra ese dominio."
    ),
    "The domain controller does not know the requested service.": (
        "El controlador de dominio no conoce el servicio solicitado."
    ),
    (
        "No account in the directory carries the service name that was requested, so no ticket can be issued "
        "for it."
    ): (
        "Ninguna cuenta del directorio tiene el nombre de servicio solicitado, así que no se puede emitir ningún "
        "ticket para él."
    ),
    "Check the service name and the target host name; retry with the host's fully qualified name.": (
        "Compruebe el nombre del servicio y el nombre del host de destino. Vuelva a intentarlo con el nombre "
        "completo (FQDN) del host."
    ),
    "The domain controller refused the requested encryption type.": (
        "El controlador de dominio rechazó el tipo de cifrado solicitado."
    ),
    "The account or the domain only allows encryption types that the request did not offer.": (
        "La cuenta o el dominio solo permiten tipos de cifrado que la solicitud no ofrecía."
    ),
    "Retry the step; ADscan adapts to the domain's encryption policy once it has observed it.": (
        "Vuelva a intentar el paso. ADscan se adapta a la directiva de cifrado del dominio una vez que la ha "
        "observado."
    ),
    "The domain controller refused the delegation because it is set to Kerberos only.": (
        "El controlador de dominio rechazó la delegación porque está configurada solo para Kerberos."
    ),
    (
        "The account's delegation has no protocol transition, so a ticket it obtains for a user who never "
        "signed in to it cannot be forwarded to the target service. The delegation can still be abused "
        "through further techniques that the scan does not carry out on its own, so this is not a "
        "mitigating configuration."
    ): (
        "La delegación de la cuenta no tiene transición de protocolo, así que un ticket que obtiene para un "
        "usuario que nunca inició sesión en ella no se puede reenviar al servicio de destino. La delegación "
        "se puede seguir aprovechando con otras técnicas que el análisis no lleva a cabo por sí solo, así "
        "que no es una configuración de mitigación."
    ),
    "The domain controller refused the delegation request.": (
        "El controlador de dominio rechazó la solicitud de delegación."
    ),
    (
        "The account is not allowed to obtain a ticket on behalf of the requested user, or that user is marked "
        "as sensitive and cannot be delegated."
    ): (
        "La cuenta no puede obtener un ticket en nombre del usuario solicitado, o ese usuario está marcado como "
        "confidencial y no se puede delegar."
    ),
    "Pick a target user that can be delegated, or record the protected account as a mitigating configuration.": (
        "Elija un usuario de destino que se pueda delegar, o registre la cuenta protegida como una "
        "configuración de mitigación."
    ),
    "The domain controller refused the request by policy.": (
        "El controlador de dominio rechazó la solicitud por una directiva."
    ),
    (
        "A logon restriction applies to this account, for example membership in a protected group or a "
        "workstation restriction."
    ): (
        "Esta cuenta tiene una restricción de inicio de sesión, por ejemplo la pertenencia a un grupo protegido "
        "o una restricción de estaciones de trabajo."
    ),
    "Check the account's logon restrictions and use another controlled account for this step.": (
        "Compruebe las restricciones de inicio de sesión de la cuenta y use otra cuenta controlada para este "
        "paso."
    ),
    "The request reached a domain controller of another domain.": (
        "La solicitud llegó a un controlador de dominio de otro dominio."
    ),
    (
        "The account or service belongs to a different Kerberos domain than the domain controller that "
        "answered."
    ): (
        "La cuenta o el servicio pertenece a un dominio de Kerberos distinto del controlador de dominio que "
        "respondió."
    ),
    "Retry against a domain controller of the account's own domain.": (
        "Vuelva a intentarlo contra un controlador de dominio del propio dominio de la cuenta."
    ),
    "The host clock is too far from the domain controller.": (
        "El reloj del host está demasiado desviado respecto al del controlador de dominio."
    ),
    "Kerberos accepts at most five minutes of difference between the two clocks.": (
        "Kerberos acepta como máximo cinco minutos de diferencia entre los dos relojes."
    ),
    "Synchronize the host clock with the domain controller and retry.": (
        "Sincronice el reloj del host con el del controlador de dominio y vuelva a intentarlo."
    ),
    "The target service could not read the ticket.": "El servicio de destino no pudo leer el ticket.",
    (
        "The ticket was issued for a service name that maps to a different key than the one the target host "
        "uses."
    ): (
        "El ticket se emitió para un nombre de servicio que corresponde a una clave distinta de la que usa el "
        "host de destino."
    ),
    "Retry using the target host's fully qualified name.": (
        "Vuelva a intentarlo con el nombre completo (FQDN) del host de destino."
    ),
    "The Kerberos ticket expired during the step.": "El ticket de Kerberos caducó durante el paso.",
    "The ticket used by the step reached its end of life before the target accepted it.": (
        "El ticket que usaba el paso llegó al final de su vigencia antes de que el destino lo aceptara."
    ),
    "Retry the step; a fresh ticket is requested automatically.": (
        "Vuelva a intentar el paso. Se solicita automáticamente un ticket nuevo."
    ),
    # Certificate authority
    "The certificate authority denied enrollment on this template.": (
        "La entidad de certificación denegó la inscripción en esta plantilla."
    ),
    "The account does not hold enrollment rights on the template at this certificate authority.": (
        "La cuenta no tiene derechos de inscripción en la plantilla de esta entidad de certificación."
    ),
    "Confirm which principal holds enrollment rights and run the step as that principal.": (
        "Confirme qué entidad de seguridad tiene derechos de inscripción y ejecute el paso como esa entidad."
    ),
    "The certificate authority does not issue this template.": (
        "La entidad de certificación no emite esta plantilla."
    ),
    (
        "The template exists in the directory but is not published on the certificate authority that received "
        "the request."
    ): (
        "La plantilla existe en el directorio, pero no está publicada en la entidad de certificación que recibió "
        "la solicitud."
    ),
    "Retry against a certificate authority that publishes the template.": (
        "Vuelva a intentarlo contra una entidad de certificación que publique la plantilla."
    ),
    "The certificate request is waiting for approval.": "La solicitud de certificado está pendiente de aprobación.",
    (
        "The template requires a certificate manager to approve each request, so no certificate was issued "
        "during the step."
    ): (
        "La plantilla exige que un administrador de certificados apruebe cada solicitud, así que no se emitió "
        "ningún certificado durante el paso."
    ),
    (
        "Record the approval requirement as a mitigating configuration; the step cannot complete unattended."
    ): (
        "Registre el requisito de aprobación como una configuración de mitigación. El paso no se puede "
        "completar de forma desatendida."
    ),
    "The certificate authority denied the request.": "La entidad de certificación denegó la solicitud.",
    "The certificate authority evaluated the request and refused to issue a certificate.": (
        "La entidad de certificación evaluó la solicitud y se negó a emitir un certificado."
    ),
    "Review the request details in the technical log and the template's issuance requirements.": (
        "Revise los detalles de la solicitud en el log técnico y los requisitos de emisión de la plantilla."
    ),
    # LDAP
    "The directory refused the change for this account.": "El directorio rechazó el cambio para esta cuenta.",
    (
        "The account used for the step does not hold the right on the target object that the change requires."
    ): (
        "La cuenta usada en el paso no tiene sobre el objeto de destino el derecho que exige el cambio."
    ),
    (
        "Confirm the right is held by the account that ran the step, or run it as the principal that holds it."
    ): (
        "Confirme que la cuenta que ejecutó el paso tiene ese derecho, o ejecútelo como la entidad de seguridad "
        "que lo tiene."
    ),
    "The directory requires a signed or encrypted connection.": (
        "El directorio exige una conexión firmada o cifrada."
    ),
    "The domain controller enforces LDAP signing or channel binding and refused an unsigned request.": (
        "El controlador de dominio exige la firma LDAP o el channel binding y rechazó una solicitud sin firmar."
    ),
    "Retry the step; ADscan switches to a signed connection once it has observed the requirement.": (
        "Vuelva a intentar el paso. ADscan cambia a una conexión firmada una vez que ha observado el requisito."
    ),
    "The directory rejected the value that was written.": "El directorio rechazó el valor que se escribió.",
    "The change broke a constraint on the attribute, such as a password policy or a single-value rule.": (
        "El cambio incumplía una restricción del atributo, como una directiva de contraseñas o una regla de "
        "valor único."
    ),
    "Review the attempted value in the technical log; retry with a value the policy accepts.": (
        "Revise el valor intentado en el log técnico. Vuelva a intentarlo con un valor que acepte la directiva."
    ),
    "The directory declined the operation.": "El directorio rechazó la operación.",
    (
        "The domain controller refused to perform this change on the object, for example on a protected or "
        "system-owned object."
    ): (
        "El controlador de dominio se negó a realizar este cambio en el objeto, por ejemplo en un objeto "
        "protegido o propiedad del sistema."
    ),
    "Review the target object; the step may not apply to it.": (
        "Revise el objeto de destino. Es posible que el paso no se aplique a él."
    ),
    "The target object was not found in the directory.": "No se encontró el objeto de destino en el directorio.",
    "The object the step acts on no longer exists or lives under another distinguished name.": (
        "El objeto sobre el que actúa el paso ya no existe o tiene otro nombre distintivo."
    ),
    "Refresh the directory data and retry the path.": (
        "Actualice los datos del directorio y vuelva a intentar la ruta."
    ),
    "The directory rejected the credential.": "El directorio rechazó la credencial.",
    "The domain controller did not accept the credential presented for this account.": (
        "El controlador de dominio no aceptó la credencial presentada para esta cuenta."
    ),
    # NTSTATUS
    "The account is locked out.": "La cuenta está bloqueada.",
    "The host refused sign-in because the account is locked.": (
        "El host rechazó el inicio de sesión porque la cuenta está bloqueada."
    ),
    "Wait for the lockout window to expire or use another controlled account.": (
        "Espere a que termine el periodo de bloqueo o use otra cuenta controlada."
    ),
    "The account is disabled.": "La cuenta está deshabilitada.",
    "The host refused sign-in because the account is disabled in the directory.": (
        "El host rechazó el inicio de sesión porque la cuenta está deshabilitada en el directorio."
    ),
    "Use another controlled account for this step.": "Use otra cuenta controlada para este paso.",
    "The host refused sign-in until the password is changed.": (
        "El host rechazó el inicio de sesión hasta que se cambie la contraseña."
    ),
    "A sign-in restriction applies to this account.": "Esta cuenta tiene una restricción de inicio de sesión.",
    (
        "The account is not allowed to sign in this way, for example because of a blank password rule or a "
        "logon-hours restriction."
    ): (
        "La cuenta no puede iniciar sesión de este modo, por ejemplo por una regla de contraseña en blanco o una "
        "restricción de horas de inicio de sesión."
    ),
    "The host does not accept NTLM sign-in.": "El host no acepta el inicio de sesión con NTLM.",
    "The target only allows Kerberos for this kind of sign-in.": (
        "El destino solo permite Kerberos para este tipo de inicio de sesión."
    ),
    "Retry the step; ADscan uses Kerberos once it has observed the policy.": (
        "Vuelva a intentar el paso. ADscan usa Kerberos una vez que ha observado la directiva."
    ),
    "The host rejected the credential.": "El host rechazó la credencial.",
    "The target did not accept the credential presented for this account.": (
        "El destino no aceptó la credencial presentada para esta cuenta."
    ),
    "The host denied access for this account.": "El host denegó el acceso a esta cuenta.",
    (
        "The account signed in but does not hold the right the step needs on the target, such as local "
        "administrator rights."
    ): (
        "La cuenta inició sesión, pero no tiene en el destino el derecho que necesita el paso, como los "
        "derechos de administrador local."
    ),
    "Confirm the account's rights on the target, or run the step as an account that holds them.": (
        "Confirme los derechos de la cuenta en el destino, o ejecute el paso con una cuenta que los tenga."
    ),
    "The requested share does not exist on the host.": "El recurso compartido solicitado no existe en el host.",
    "The step needs a share or service that the target does not expose.": (
        "El paso necesita un recurso compartido o un servicio que el destino no expone."
    ),
    "Confirm the target host is the right one for this step.": (
        "Confirme que el host de destino es el adecuado para este paso."
    ),
    "A remote management service on the host did not answer.": (
        "Un servicio de administración remota del host no respondió."
    ),
    (
        "The step reads the target through a remote management service, such as Remote Registry, that is "
        "stopped or does not start for this account."
    ): (
        "El paso lee el destino a través de un servicio de administración remota, como Registro remoto, "
        "que está detenido o no se inicia para esta cuenta."
    ),
    "Confirm the service is running on the target, or run the step as an account that is allowed to start it.": (
        "Confirme que el servicio está en ejecución en el destino, o ejecute el paso con una cuenta "
        "autorizada a iniciarlo."
    ),
    "The remote host closed the connection during the operation.": (
        "El host remoto cerró la conexión durante la operación."
    ),
    "The target ended the session before the step completed. The cause is not visible from the network.": (
        "El destino terminó la sesión antes de que se completara el paso. La causa no es visible desde la red."
    ),
    "Retry the step; if it repeats, check the target host's state and logs.": (
        "Vuelva a intentar el paso. Si se repite, revise el estado y los logs del host de destino."
    ),
    # Network
    "Directory replication could not be reached from this vantage point.": (
        "No se pudo alcanzar la replicación del directorio desde esta posición de red."
    ),
    (
        "Directory replication runs over dynamic RPC ports 49152-65535, and those ports did not answer from "
        "the scanning host to the domain controller. The replication rights read from the directory still "
        "stand; only the attempt was impossible from here."
    ): (
        "La replicación del directorio usa los puertos RPC dinámicos 49152-65535, y esos puertos no "
        "respondieron desde el host de análisis hacia el controlador de dominio. Los permisos de replicación "
        "leídos del directorio siguen siendo válidos; solo el intento fue imposible desde aquí."
    ),
    (
        "Confirm that TCP ports 49152-65535 reach the domain controller from this vantage point, then retry "
        "the step. On restricted networks only well-known ports may be routed."
    ): (
        "Confirme que los puertos TCP 49152-65535 llegan al controlador de dominio desde esta posición de red "
        "y vuelva a intentar el paso. En redes restringidas solo se enrutan los puertos conocidos."
    ),
    "The target refused the connection.": "El destino rechazó la conexión.",
    "Nothing was listening on the port the step needs, or the connection was refused before any sign-in.": (
        "No había nada escuchando en el puerto que necesita el paso, o la conexión se rechazó antes de cualquier "
        "inicio de sesión."
    ),
    "Check the service is running on the target and reachable from this vantage point.": (
        "Compruebe que el servicio se está ejecutando en el destino y que es accesible desde esta posición de "
        "red."
    ),
    "The target did not answer in time.": "El destino no respondió a tiempo.",
    "The step waited for the target and received no answer within its time budget.": (
        "El paso esperó al destino y no recibió ninguna respuesta dentro de su tiempo límite."
    ),
    "Check reachability from this vantage point and retry the step.": (
        "Compruebe la accesibilidad desde esta posición de red y vuelva a intentar el paso."
    ),
    "The target is not reachable from this vantage point.": (
        "El destino no es accesible desde esta posición de red."
    ),
    "There is no network route from the scanning host to the target.": (
        "No hay ninguna ruta de red desde el host de análisis hasta el destino."
    ),
    "Run the step from a vantage point with a route to the target, or through a pivot.": (
        "Ejecute el paso desde una posición de red con ruta hasta el destino, o a través de un pivot."
    ),
    # Readiness
    "The step starts from an account that is not controlled yet.": (
        "El paso parte de una cuenta que todavía no está controlada."
    ),
    (
        "The preceding step that grants control of this account has not succeeded, so ADscan did not run this "
        "one as another principal."
    ): (
        "El paso anterior que concede el control de esta cuenta no se completó con éxito, así que ADscan no "
        "ejecutó este como otra entidad de seguridad."
    ),
    "Complete the preceding step first, then retry the path.": (
        "Complete primero el paso anterior y vuelva a intentar la ruta."
    ),
    "No stored credential can run this step.": "Ninguna credencial almacenada puede ejecutar este paso.",
    "ADscan holds no credential for the account this step must run as.": (
        "ADscan no tiene ninguna credencial de la cuenta con la que debe ejecutarse este paso."
    ),
    "Obtain a credential for one of the affected accounts, then retry.": (
        "Obtenga una credencial de una de las cuentas afectadas y vuelva a intentarlo."
    ),
    "No proven session on the host gives this step the privilege it needs.": (
        "Ninguna sesión demostrada en el host da a este paso el privilegio que necesita."
    ),
    (
        "This step runs inside a session that a preceding access step proves on the host, and no such session "
        "or stored credential was available."
    ): (
        "Este paso se ejecuta dentro de una sesión que demuestra en el host un paso de acceso anterior, y no "
        "había disponible ninguna sesión ni credencial almacenada de ese tipo."
    ),
    "Complete the access step that grants it on this host, then retry the path.": (
        "Complete el paso de acceso que la concede en este host y vuelva a intentar la ruta."
    ),
    "The only credential held for this host opens a different service.": (
        "La única credencial que se tiene para este host da acceso a otro servicio."
    ),
    (
        "A ticket valid for a single service on this host was available, and this step needs another service "
        "on it."
    ): (
        "Había disponible un ticket válido para un único servicio de este host, y este paso necesita otro "
        "servicio del mismo host."
    ),
    "Obtain a credential valid for the service this step uses, then retry the path.": (
        "Obtenga una credencial válida para el servicio que usa este paso y vuelva a intentar la ruta."
    ),
    "The account holding the proven access could not be identified.": (
        "No se pudo identificar la cuenta que tiene el acceso demostrado."
    ),
    (
        "A preceding step proved this access on the host, but ADscan could not tell which account holds it, so "
        "it did not run the step as a different account."
    ): (
        "Un paso anterior demostró este acceso en el host, pero ADscan no pudo determinar qué cuenta lo tiene, "
        "así que no ejecutó el paso con otra cuenta."
    ),
    "Check the access step's source principal in the attack graph, then retry the path.": (
        "Compruebe la entidad de seguridad de origen del paso de acceso en el grafo de ataque y vuelva a "
        "intentar la ruta."
    ),
    "The step's target could not be resolved.": "No se pudo resolver el destino del paso.",
    "The data needed to address the target of this step was not collected in this scan.": (
        "Los datos necesarios para localizar el destino de este paso no se recopilaron en este análisis."
    ),
    "Re-run collection for this domain, then retry the path.": (
        "Vuelva a ejecutar la recopilación de este dominio y vuelva a intentar la ruta."
    ),
    "No account this step could act on was available.": (
        "No había ninguna cuenta disponible sobre la que pudiera actuar este paso."
    ),
    (
        "The step needs a target account that meets its conditions, and none was found or selected in this run."
    ): (
        "El paso necesita una cuenta de destino que cumpla sus condiciones, y en esta ejecución no se encontró "
        "ni se seleccionó ninguna."
    ),
    "Review which accounts qualify as the target of this step, then retry the path.": (
        "Revise qué cuentas pueden ser el destino de este paso y vuelva a intentar la ruta."
    ),
    "This step is not automated and was not run.": "Este paso no está automatizado y no se ejecutó.",
    "The technique is mapped for this route, and the scan does not carry it out on its own.": (
        "La técnica está identificada en esta ruta, y el análisis no la lleva a cabo por sí solo."
    ),
    "Validate the step by hand with its manual command.": "Valide el paso a mano con su comando manual.",
    "The scanning host could not open the listener this step needs.": (
        "El host de análisis no pudo abrir el listener que necesita este paso."
    ),
    (
        "The local port was already in use on the scanning host or could not be opened there, so the step "
        "stopped before the target was asked to authenticate. This is a limit of the assessment host, not a "
        "finding about the environment."
    ): (
        "El puerto local ya estaba en uso en el host de análisis o no se pudo abrir en él, así que el paso se "
        "detuvo antes de pedir al destino que se autenticara. Se trata de un límite del host de la evaluación, "
        "no de un hallazgo sobre el entorno."
    ),
    "Free the port on the scanning host, then retry the step.": (
        "Libere el puerto en el host de análisis y vuelva a intentar el paso."
    ),
    "The target never authenticated back after the coercion request.": (
        "El destino no llegó a autenticarse de vuelta tras la solicitud de coerción."
    ),
    "The request was sent, and no sign-in from the target reached the scanning host during the step.": (
        "La solicitud se envió, y ningún inicio de sesión del destino llegó al host de análisis durante el paso."
    ),
    "Check that the target can reach the scanning host, then retry the step.": (
        "Compruebe que el destino puede alcanzar el host de análisis y vuelva a intentar el paso."
    ),
    "The target host did not answer on the port the step needs.": (
        "El host de destino no respondió en el puerto que necesita el paso."
    ),
    "The host was offline, or the port was filtered between the scanning host and the target.": (
        "El host estaba sin conexión, o el puerto estaba filtrado entre el host de análisis y el destino."
    ),
    "Check that the host is up and reachable from this vantage point, then retry the step.": (
        "Compruebe que el host está activo y es accesible desde esta posición de red, y vuelva a intentar el "
        "paso."
    ),
    "The service the step needs is not running on the host.": (
        "El servicio que necesita el paso no se está ejecutando en el host."
    ),
    "The host answered, and the port for this service was closed.": (
        "El host respondió, y el puerto de este servicio estaba cerrado."
    ),
    "Confirm the service is enabled on the target, then retry the step.": (
        "Confirme que el servicio está habilitado en el destino y vuelva a intentar el paso."
    ),
    "The SQL login is not allowed to turn on xp_cmdshell.": (
        "El inicio de sesión de SQL no tiene permiso para activar xp_cmdshell."
    ),
    "xp_cmdshell is off on this SQL Server instance, and the login the step ran as may not change the server configuration, so no command was run and nothing was changed.": (
        "xp_cmdshell está desactivado en esta instancia de SQL Server y el inicio de sesión con el "
        "que se ejecutó el paso no puede cambiar la configuración del servidor, así que no se "
        "ejecutó ningún comando y no se cambió nada."
    ),
    "Check which server roles the login holds on the instance; turning on xp_cmdshell needs sysadmin or serveradmin.": (
        "Compruebe qué roles de servidor tiene el inicio de sesión en la instancia; activar "
        "xp_cmdshell requiere sysadmin o serveradmin."
    ),
    "xp_cmdshell could not be turned on through the linked server.": (
        "No se pudo activar xp_cmdshell a través del servidor vinculado."
    ),
    "The linked server did not accept the configuration change. Either the link does not allow remote procedure calls, or the login it maps to may not change the remote server's configuration.": (
        "El servidor vinculado no aceptó el cambio de configuración. O el vínculo no permite "
        "llamadas a procedimientos remotos, o el inicio de sesión al que se asigna no puede "
        "cambiar la configuración del servidor remoto."
    ),
    "Check the link's RPC OUT setting and the server roles of the remote login it maps to.": (
        "Compruebe la opción RPC OUT del vínculo y los roles de servidor del inicio de sesión "
        "remoto al que se asigna."
    ),
    "xp_cmdshell is on, and this SQL login may not run commands with it.": (
        "xp_cmdshell está activado y este inicio de sesión de SQL no puede ejecutar comandos con él."
    ),
    "The login is not a sysadmin and the instance has no proxy account that lets it use xp_cmdshell. The setting was put back as it was.": (
        "El inicio de sesión no es sysadmin y la instancia no tiene una cuenta proxy que le "
        "permita usar xp_cmdshell. La opción se dejó como estaba."
    ),
    "Check the login's EXECUTE permission on xp_cmdshell and the instance's proxy account.": (
        "Compruebe el permiso EXECUTE del inicio de sesión sobre xp_cmdshell y la cuenta proxy "
        "de la instancia."
    ),
    "Commands cannot be executed through this linked server.": (
        "No se pueden ejecutar comandos a través de este servidor vinculado."
    ),
    "The link this route crosses does not allow remote procedure calls (RPC OUT is off), or the route crosses a chain of links, so nothing was sent.": (
        "El vínculo que cruza esta ruta no permite llamadas a procedimientos remotos (RPC OUT "
        "está desactivado), o la ruta cruza una cadena de vínculos, así que no se envió nada."
    ),
    "Record the link's RPC OUT setting as a mitigating configuration for this route.": (
        "Registre la opción RPC OUT del vínculo como una configuración que mitiga esta ruta."
    ),
    "The account signed in and lacks the access the step needs.": (
        "La cuenta inició sesión y no tiene el acceso que necesita el paso."
    ),
    "The host accepted the credential and then refused the operation for this account.": (
        "El host aceptó la credencial y después rechazó la operación para esta cuenta."
    ),
    "The host did not accept the credential for this account.": (
        "El host no aceptó la credencial de esta cuenta."
    ),
    "The sign-in was refused, so the step could not act on the target.": (
        "El inicio de sesión se rechazó, así que el paso no pudo actuar sobre el destino."
    ),
    # Credential dump / recovery
    "The credential dump did not complete on the host.": (
        "El volcado de credenciales no se completó en el host."
    ),
    "The read of the host's credential stores did not finish, so no secrets were recovered.": (
        "La lectura de los almacenes de credenciales del host no terminó, así que no se recuperó ningún secreto."
    ),
    "Confirm the account's rights on the host, then retry the step.": (
        "Confirme los permisos de la cuenta en el host y vuelva a intentar el paso."
    ),
    "The dump ran, and the account this step needed was not among the recovered secrets.": (
        "El volcado se ejecutó, y la cuenta que este paso necesitaba no estaba entre los secretos recuperados."
    ),
    (
        "Credentials were read from the host, and the machine account this path escalates through was not "
        "present among them."
    ): (
        "Se leyeron credenciales del host, y la cuenta de equipo por la que escala esta ruta no estaba "
        "entre ellas."
    ),
    "Review which account the step must recover, then retry the path.": (
        "Revise qué cuenta debe recuperar el paso y vuelva a intentar la ruta."
    ),
    "The step ran and recovered no usable credential.": (
        "El paso se ejecutó y no recuperó ninguna credencial utilizable."
    ),
    "The technique completed and produced no credential this path can continue with.": (
        "La técnica se completó y no produjo ninguna credencial con la que esta ruta pueda continuar."
    ),
    "Confirm the target account and its state, then retry the step.": (
        "Confirme la cuenta objetivo y su estado, y vuelva a intentar el paso."
    ),
}


#: ``file_evidence``. Lo que un administrador del cliente necesita para abrir
#: por su cuenta el fichero del que salió un hallazgo, porque el escaneo puede
#: no guardar ninguna copia. El nombre de la regla del detector no se traduce
#: porque no llega al documento; lo que llega es el motivo en palabras llanas.
_FILE_EVIDENCE: dict[str, Message] = {
    "The text of the document names a credential.": (
        "El texto del documento nombra una credencial."
    ),
    "The file names an account together with its password.": (
        "El fichero nombra una cuenta junto a su contraseña."
    ),
    "The file holds a private key.": "El fichero contiene una clave privada.",
    "The file holds a password hash.": "El fichero contiene un hash de contraseña.",
    "The file holds a value in a password field.": (
        "El fichero contiene un valor en un campo de contraseña."
    ),
    "The file holds a value in a key or token field.": (
        "El fichero contiene un valor en un campo de clave o de token."
    ),
    "The file holds a value shaped like a credential.": (
        "El fichero contiene un valor con forma de credencial."
    ),
    "a username beside the secret": "un nombre de usuario junto al secreto",
    "the profile path it sits in": "la ruta de perfil donde se encuentra",
    "the file or folder name": "el nombre del fichero o de la carpeta",
    "the file's NTFS owner": "el propietario NTFS del fichero",
    "a matching service account": "una cuenta de servicio coincidente",
    "the file": "el fichero",
    (
        "Owner confirmed: {account}, a SQL login on {host} "
        "(a targeted sign-in authenticated)."
    ): (
        "Propietario confirmado: {account}, un inicio de sesión SQL en {host} "
        "(un inicio de sesión dirigido se autenticó)."
    ),
    (
        "Owner confirmed: {account}, a SQL login (a targeted sign-in "
        "authenticated)."
    ): (
        "Propietario confirmado: {account}, un inicio de sesión SQL "
        "(un inicio de sesión dirigido se autenticó)."
    ),
    "Owner confirmed: {account} (a targeted sign-in authenticated).": (
        "Propietario confirmado: {account} (un inicio de sesión dirigido se autenticó)."
    ),
    "Owner suggested by {source}, not confirmed: {account}.": (
        "Propietario sugerido por {source}, sin confirmar: {account}."
    ),
    "This value is very likely a password chosen by a person.": (
        "Es muy probable que el valor sea una contraseña elegida por alguien."
    ),
    "This value may be a password chosen by a person.": (
        "Es posible que el valor sea una contraseña elegida por alguien."
    ),
    (
        "This value is unlikely to be a password chosen by a person, though ADscan still lists it "
        "because a low rating does not prove it harmless."
    ): (
        "Es poco probable que el valor sea una contraseña elegida por alguien, "
        "pero aparece por si lo es."
    ),
    " on {host}, line {line}": " en {host}, línea {line}",
    " on {host}": " en {host}",
    ", line {line}": ", línea {line}",
    (
        "{n} further file holds the same kind of value and is listed in the scan data."
    ): {
        "one": (
            "{n} fichero más contiene un valor del mismo tipo y aparece en los datos del escaneo."
        ),
        "other": (
            "{n} ficheros más contienen un valor del mismo tipo y aparecen en los datos del escaneo."
        ),
    },
}


#: ``route_execution_gap``.
# ── adscan_core/reporting/constrained_delegation.py (variant labels) ──────────
_CONSTRAINED_DELEGATION_VARIANT: dict[str, Message] = {
    "Delegation variant": "Variante de la delegación",
    "With protocol transition": "Con transición de protocolo",
    "Kerberos only, no protocol transition": "Solo Kerberos, sin transición de protocolo",
    "Protocol transition not recorded": "Transición de protocolo no registrada",
}

_ROUTE_EXECUTION_GAP: dict[str, Message] = {
    "After the domain was compromised, ADscan executed the routes the other accounts have to it, with the credentials it then held.": (
        "Tras comprometer el dominio, ADscan ejecutó las rutas que las demás cuentas tienen hacia él, con las "
        "credenciales que tenía entonces."
    ),
    "The scan policy stops once the domain is compromised, so the routes the other accounts have to it were mapped and not executed.": (
        "La política de análisis se detiene en cuanto el dominio está comprometido, así que las rutas que las "
        "demás cuentas tienen hacia él se identificaron y no se ejecutaron."
    ),
    "The domain was not compromised, so ADscan never held the other accounts' credentials and their routes were mapped and not executed.": (
        "El dominio no se comprometió, así que ADscan nunca tuvo las credenciales de las demás cuentas y sus "
        "rutas se identificaron y no se ejecutaron."
    ),
    "The domain was compromised, but this run stopped before it executed the routes the other accounts have to it.": (
        "El dominio se comprometió, pero esta ejecución se detuvo antes de ejecutar las rutas que las demás "
        "cuentas tienen hacia él."
    ),
    "The scan policy does not validate routes after the domain is compromised, so the routes the other accounts have to it were mapped and not executed.": (
        "La política de análisis no valida rutas después de comprometer el dominio, así que las rutas que las "
        "demás cuentas tienen hacia él se identificaron y no se ejecutaron."
    ),
    "The scan policy limits that to {limit} routes, so {n} more route was not validated.": {
        "one": "La política de análisis lo limita a {limit} rutas, así que {n} ruta más no se validó.",
        "other": "La política de análisis lo limita a {limit} rutas, así que {n} rutas más no se validaron.",
    },
    "Not executed: ADscan did not hold a credential for the account that takes this step.": (
        "No ejecutado. ADscan no tenía una credencial de la cuenta que da este paso."
    ),
    "Not executed: the assessment started with this account, so how an attacker would obtain it was mapped, not performed.": (
        "No ejecutado. La evaluación empezó con esta cuenta, así que la forma en que un atacante la obtendría se "
        "identificó y no se llevó a cabo."
    ),
    "Not executed: the scan policy stops once the domain is compromised.": (
        "No ejecutado. La política de análisis se detiene en cuanto el dominio está comprometido."
    ),
    "Not executed: this step would act as the cleanup account, which ADscan keeps to undo its own changes and never acts as.": (
        "No ejecutado. Este paso actuaría como la cuenta de limpieza, que ADscan reserva para deshacer "
        "sus propios cambios y con la que nunca actúa."
    ),
    "Not executed: the account selected to run this step is already the privileged account it would impersonate, so the escalation was mapped, not performed.": (
        "No ejecutado. La cuenta elegida para este paso ya es la cuenta con privilegios que suplantaría, "
        "así que la escalada se documentó, no se realizó."
    ),
    "Not validated: the scan policy limits how many routes are validated after the domain is compromised.": (
        "No validado. La política de análisis limita cuántas rutas se validan después de comprometer el dominio."
    ),
    "Not executed: the scan policy does not validate routes after the domain is compromised.": (
        "No ejecutado. La política de análisis no valida rutas después de comprometer el dominio."
    ),
    "Not executed: your scan policy excludes it.": "No ejecutado. Su política de análisis lo excluye.",
    "Not executed: ADscan does not automate this step in this run; the manual command validates it by hand.": (
        "No ejecutado. ADscan no automatiza este paso en esta ejecución; el comando manual lo valida a mano."
    ),
    "ADscan proved this route from its second step to the end. The first step was not proven.": (
        "ADscan demostró esta ruta desde su segundo paso hasta el final. El primer paso no se demostró."
    ),
    "Step {n} ran and did not complete.": "El paso {n} se ejecutó y no se completó.",
    "Step {n} did not run.": "El paso {n} no se ejecutó.",
    "Every step of this route ran, but its last step was confirmed with a credential ADscan obtained through another route, so the route is not counted as validated end to end.": (
        "Se ejecutaron todos los pasos de esta ruta, pero el último se confirmó con una credencial que "
        "ADscan obtuvo a través de otra ruta, así que la ruta no cuenta como validada de extremo a extremo."
    ),
    "Every step of this route ran, but step {n} was confirmed with a credential ADscan obtained through another route, so the route is not counted as validated end to end.": (
        "Se ejecutaron todos los pasos de esta ruta, pero el paso {n} se confirmó con una credencial que "
        "ADscan obtuvo a través de otra ruta, así que la ruta no cuenta como validada de extremo a extremo."
    ),
    "ADscan continued the route from there with the credential it already held.": (
        "ADscan continuó la ruta desde ahí con la credencial que ya tenía."
    ),
    "The proven steps after it used access ADscan obtained through another route.": (
        "Los pasos demostrados después de él usaron un acceso que ADscan obtuvo por otra ruta."
    ),
    "ADscan proved the start of this route, but did not walk it to the Tier 0 asset it reaches.": (
        "ADscan demostró el inicio de esta ruta, pero no la recorrió hasta el activo de Tier 0 al que llega."
    ),
    "ADscan proved the start of this route, but did not walk it to its end.": (
        "ADscan demostró el inicio de esta ruta, pero no la recorrió hasta su final."
    ),
    "ADscan proved the start of this route, but did not walk it to full domain compromise.": (
        "ADscan demostró el inicio de esta ruta, pero no la recorrió hasta el compromiso total del dominio."
    ),
    "Proven from the account supplied for this assessment to the end of the route. The first step, how an attacker would obtain that account, was mapped and not performed.": (
        "Demostrada desde la cuenta proporcionada para esta evaluación hasta el final de la ruta. El primer "
        "paso, la forma en que un atacante obtendría esa cuenta, se identificó y no se llevó a cabo."
    ),
    "ADscan proved part of this route, but did not walk it end to end.": (
        "ADscan demostró parte de esta ruta, pero no la recorrió de extremo a extremo."
    ),
    "This computer applies Group Policy every {window}; ADscan waits at most {cap} for a change it can verify, so the step was not executed.": (
        "Este equipo aplica la directiva de grupo cada {window}; ADscan espera como mucho {cap} a un cambio que "
        "pueda verificar, así que el paso no se ejecutó."
    ),
    "This computer's domain policy disables background Group Policy refresh, so a change applies only at restart; ADscan does not wait for a restart, so the step was not executed.": (
        "La directiva de dominio de este equipo deshabilita la actualización en segundo plano de la directiva de "
        "grupo, así que un cambio solo se aplica al reiniciar; ADscan no espera a un reinicio, así que el paso no "
        "se ejecutó."
    ),
    "ADscan could not reach {computer} from this network position, so it could not verify a Group Policy change and the step was not executed.": (
        "ADscan no pudo alcanzar {computer} desde esta posición de red, así que no pudo verificar un cambio de "
        "directiva de grupo y el paso no se ejecutó."
    ),
    "Group Policy on this computer applies within {window} ({source}); ADscan checked it for {checked} and did not observe the change.": (
        "La directiva de grupo en este equipo se aplica en {window} ({source}); ADscan lo comprobó durante "
        "{checked} y no observó el cambio."
    ),
    "ADscan forced a Group Policy refresh on this computer, checked it for {checked} and did not observe the change.": (
        "ADscan forzó una actualización de directiva de grupo en este equipo, lo comprobó durante {checked} y "
        "no observó el cambio."
    ),
    "Group Policy on this computer applies within {window} ({source}); ADscan's checks covered {checked} of that window, so whether the change applied was not observed.": (
        "La directiva de grupo en este equipo se aplica en {window} ({source}); las comprobaciones de ADscan "
        "cubrieron {checked} de esa ventana, así que no se observó si el cambio se aplicó."
    ),
    "{low} to {high} minutes": "{low} a {high} minutos",
    "set by your domain policy": "definido por su directiva de dominio",
    "the Windows default": "el valor predeterminado de Windows",
    "the target computer": "el equipo objetivo",
    "an account the assessment already controlled": "una cuenta que la evaluación ya controlaba",
    "the cleanup account": "la cuenta de limpieza",
    "ADscan triggered this computer's Group Policy refresh with {who} rather than waiting; an attacker would wait up to {window} for the next refresh. The change that applied is the same.": (
        "ADscan activó la actualización de directiva de grupo de este equipo con {who} en vez de esperar; un "
        "atacante esperaría hasta {window} a la siguiente actualización. El cambio que se aplicó es el mismo."
    ),
}


#: ``cleanup_account_check``: whether the client's cleanup account works, checked before it is needed.
_CLEANUP_ACCOUNT_CHECK: dict[str, Message] = {
    "The cleanup account {account} signed in successfully.": (
        "La cuenta de limpieza {account} inició sesión correctamente."
    ),
    "The cleanup account {account} does not exist in {domain}.": (
        "La cuenta de limpieza {account} no existe en {domain}."
    ),
    "The domain controller rejected the password or NT hash entered for the cleanup account {account}.": (
        "El controlador de dominio rechazó la contraseña o el hash NT introducidos para la cuenta de limpieza "
        "{account}."
    ),
    "The password of the cleanup account {account} has expired.": (
        "La contraseña de la cuenta de limpieza {account} ha caducado."
    ),
    "The cleanup account {account} must change its password before it can sign in.": (
        "La cuenta de limpieza {account} debe cambiar su contraseña antes de poder iniciar sesión."
    ),
    "The cleanup account {account} is disabled in Active Directory.": (
        "La cuenta de limpieza {account} está deshabilitada en Active Directory."
    ),
    "The cleanup account {account} is locked out.": "La cuenta de limpieza {account} está bloqueada.",
    "The domain controller refused the cleanup account {account} because of an account restriction (allowed sign-in hours, allowed computers or an account expiry date).": (
        "El controlador de dominio rechazó la cuenta de limpieza {account} por una restricción de la cuenta "
        "(horas de inicio de sesión permitidas, equipos permitidos o fecha de caducidad de la cuenta)."
    ),
    "ADscan could not reach a domain controller of {domain} to check the cleanup account {account}, so the account was not proven wrong.": (
        "ADscan no pudo alcanzar un controlador de dominio de {domain} para comprobar la cuenta de limpieza "
        "{account}, así que no se demostró que la cuenta sea incorrecta."
    ),
    "ADscan did not test the cleanup account {account}, because one more failed sign-in could lock it out.": (
        "ADscan no probó la cuenta de limpieza {account}, porque un inicio de sesión fallido más podría "
        "bloquearla."
    ),
    "ADscan could not check the cleanup account {account}, because this machine's clock differs too much from the domain controller's, so the account was not proven wrong.": (
        "ADscan no pudo comprobar la cuenta de limpieza {account}, porque el reloj de este equipo difiere "
        "demasiado del del controlador de dominio, así que no se demostró que la cuenta sea incorrecta."
    ),
    "ADscan could not determine whether the cleanup account {account} works, so it was not proven wrong.": (
        "ADscan no pudo determinar si la cuenta de limpieza {account} funciona, así que no se demostró que sea "
        "incorrecta."
    ),
    "ADscan uses it only to undo its own changes.": "ADscan la usa solo para revertir sus propios cambios.",
    "the cleanup account supplied for it could not be used": (
        "no se pudo usar la cuenta de limpieza proporcionada para él"
    ),
    "Check the account name and the domain it belongs to, then enter it again.": (
        "Compruebe el nombre de la cuenta y el dominio al que pertenece, y vuelva a introducirla."
    ),
    "Enter the account's current password or NT hash again. ADscan sent it once and does not retry.": (
        "Vuelva a introducir la contraseña o el hash NT actuales de la cuenta. ADscan los envió una vez y no "
        "reintenta."
    ),
    "Reset its password in Active Directory, then enter the new one.": (
        "Restablezca su contraseña en Active Directory e introduzca la nueva."
    ),
    "Set a new password for it, or clear \"User must change password at next logon\", then enter that password.": (
        "Asígnele una contraseña nueva, o desmarque \"El usuario debe cambiar la contraseña en el siguiente inicio "
        "de sesión\", e introduzca esa contraseña."
    ),
    "Enable the account in Active Directory, or provide another one.": (
        "Habilite la cuenta en Active Directory, o proporcione otra."
    ),
    "Clear the lockout in Active Directory, or wait for it to end, then check it again.": (
        "Retire el bloqueo en Active Directory, o espere a que termine, y vuelva a comprobarla."
    ),
    "Lift the restriction for this account, or provide another one.": (
        "Retire la restricción de esta cuenta, o proporcione otra."
    ),
    "ADscan keeps it for this scan. Check the network path to the domain controller, then check it again.": (
        "ADscan la conserva para este análisis. Compruebe la ruta de red hasta el controlador de dominio y vuelva "
        "a comprobarla."
    ),
    "ADscan keeps it for this scan. Check the account's failed sign-in count, then check it again.": (
        "ADscan la conserva para este análisis. Compruebe el número de inicios de sesión fallidos de la cuenta y "
        "vuelva a comprobarla."
    ),
    "ADscan keeps it for this scan. Synchronise this machine's clock, then check it again.": (
        "ADscan la conserva para este análisis. Sincronice el reloj de este equipo y vuelva a comprobarla."
    ),
    "ADscan keeps it for this scan.": "ADscan la conserva para este análisis.",
    "This scan runs as if no cleanup account had been supplied, and it does not try the account again.": (
        "Este análisis se ejecuta como si no se hubiera proporcionado una cuenta de limpieza, y no vuelve a "
        "probar la cuenta."
    ),
}


#: ``mssql_rce_coverage``.
_MSSQL_RCE_COVERAGE: dict[str, Message] = {
    "Operating-system command execution restricted on SQL Server": (
        "Ejecución de comandos del sistema operativo restringida en SQL Server"
    ),
    (
        "{n} account that can sign in to a database server was not checked for "
        "operating-system command execution: the assessment could not read its "
        "permissions on that server, so no route through it is shown and none is "
        "ruled out."
    ): {
        "one": (
            "No se comprobó si {n} cuenta que puede iniciar sesión en un servidor de bases de datos puede "
            "ejecutar comandos del sistema operativo. La evaluación no pudo leer sus permisos en ese servidor, "
            "así que no se muestra ninguna ruta a través de ella ni se descarta ninguna."
        ),
        "other": (
            "No se comprobó si {n} cuentas que pueden iniciar sesión en un servidor de bases de datos pueden "
            "ejecutar comandos del sistema operativo. La evaluación no pudo leer sus permisos en esos "
            "servidores, así que no se muestra ninguna ruta a través de ellas ni se descarta ninguna."
        ),
    },
    (
        "{n} account that does not administer a database server can run "
        "operating-system commands on it."
    ): {
        "one": (
            "{n} cuenta que no administra un servidor de bases de datos puede ejecutar comandos del sistema "
            "operativo en él."
        ),
        "other": (
            "{n} cuentas que no administran un servidor de bases de datos pueden ejecutar comandos del "
            "sistema operativo en él."
        ),
    },
    (
        "{n} account can sign in to a database server without administering "
        "it, and it was checked: it cannot run operating-system commands "
        "there."
    ): {
        "one": (
            "{n} cuenta puede iniciar sesión en un servidor de bases de datos sin administrarlo. Se comprobó, "
            "y no puede ejecutar comandos del sistema operativo en él."
        ),
        "other": (
            "Se comprobaron las {n} cuentas que pueden iniciar sesión en un servidor de bases de datos sin "
            "administrarlo, y ninguna puede ejecutar comandos del sistema operativo en él."
        ),
    },
    (
        "{n} account that can sign in to a database server was checked and "
        "cannot run operating-system commands on it; the others could not "
        "be checked."
    ): {
        "one": (
            "Se comprobó {n} cuenta que puede iniciar sesión en un servidor de bases de datos, y no puede "
            "ejecutar comandos del sistema operativo en él. Las demás no se pudieron comprobar."
        ),
        "other": (
            "Se comprobaron {n} cuentas que pueden iniciar sesión en un servidor de bases de datos, y ninguna "
            "puede ejecutar comandos del sistema operativo en él. Las demás no se pudieron comprobar."
        ),
    },
}


#: The SAR remediation box (``adscan_core.reporting.remediation_box``): where the
#: measured remediation plan comes from, now that no scan-time ranking is shown.
_REMEDIATION_BOX: dict[str, Message] = {
    'Each finding in Technical Findings carries its fix, with the change to make, the steps and the check that proves it.': 'Cada hallazgo de Hallazgos técnicos incluye su corrección, con el cambio que hay que hacer, los pasos y la comprobación que lo demuestra.',
    'How many attack paths each fix closes is measured by a generated remediation plan, never estimated in this report.': 'Cuántas rutas de ataque cierra cada corrección lo mide un plan de remediación generado; este informe nunca lo estima.',
    'Remediation plan': 'Plan de remediación',
    'Each finding below names the change that fixes it. They are ordered by severity, and no figure here claims how many attack paths a fix closes.': 'Cada hallazgo de abajo indica el cambio que lo corrige. Están ordenados por severidad, y ninguna cifra de aquí afirma cuántas rutas de ataque cierra una corrección.',
    'Where the {n} attack path starts and what it reaches': {'one': 'Dónde empieza la {n} ruta de ataque y qué alcanza', 'other': 'Dónde empiezan las {n} rutas de ataque y qué alcanzan'},
    "Your remediation plan": "Su plan de remediación",
    "Verified remediation plan": "Plan de remediación verificado",
    "Generate your remediation plan": "Genere su plan de remediación",
    (
        "Remediation plan v{version}, generated {date}. Verified routes to "
        "compromise fall from {before} before the plan to {after} after the "
        "planned fixes. The AD Hardening Playbook lays it out as a phased plan."
    ): (
        "Plan de remediación v{version}, generado el {date}. Las rutas de "
        "compromiso verificadas bajan de {before} antes del plan a {after} después "
        "de las correcciones previstas. El Playbook de bastionado de AD lo "
        "desarrolla como un plan por fases."
    ),
    (
        "Remediation plan v{version}, generated {date}. The AD Hardening Playbook "
        "lays it out as a phased plan."
    ): (
        "Plan de remediación v{version}, generado el {date}. El Playbook de "
        "bastionado de AD lo desarrolla como un plan por fases."
    ),
    (
        "The verified remediation plan is a PRO capability. It measures how "
        "many routes each fix closes and lays out a phased plan with owners "
        "and deadlines."
    ): (
        "El plan de remediación verificado es una capacidad PRO. Mide cuántas "
        "rutas cierra cada corrección y desarrolla un plan por fases con "
        "responsables y plazos."
    ),
    (
        "Generate your verified remediation plan on this workspace's "
        "Remediation page. It measures how many routes each fix closes and "
        "lays out a phased plan with owners and deadlines."
    ): (
        "Genere su plan de remediación verificado en la página de Remediación de "
        "este espacio de trabajo. Mide cuántas rutas cierra cada corrección y "
        "desarrolla un plan por fases con responsables y plazos."
    ),
    (
        "Generate it with the adscan remediation command, or on the Remediation "
        "page in the ADscan platform."
    ): (
        "Genérelo con el comando adscan remediation, o en la página de Remediación "
        "de la plataforma de ADscan."
    ),
}


# corrective_plan: the corrective action plan by finding (labels and the texts drafted by adscan-draft, run 2026-12-01-adscan-private-tool-plan-correccion-kit-redactar-cinco-textos-fijos).
_CORRECTIVE_PLAN: dict[str, Message] = {
    "Closed, verified by a later run": "Cerrado, verificado en una ejecución posterior",
    "Closed (object removed)": "Cerrado (objeto eliminado)",
    "False positive": "Falso positivo",
    "Re-test (adscan recheck)": "Repetición de la prueba (adscan recheck)",
    "Later assessment": "Evaluación posterior",
    "Corrective action plan": "Plan de acciones correctivas",
    "Deficiency": "Deficiencia",
    "Proposed correction": "Corrección propuesta",
    "Root cause": "Causa raíz",
    "Risk if not corrected": "Riesgo si no se corrige",
    "Owner": "Responsable",
    "Target date": "Fecha objetivo",
    "Closure evidence": "Evidencia de cierre",
    "Pending re-test": "Pendiente de repetir la prueba",
    "For your organisation to fill in": "A cumplimentar por la organización",
    "This section has one entry per finding of this assessment. Each entry lists the deficiency, the related measures of each selected framework, and proposed correction. It shows the ADscan Priority, the root cause where ADscan knows it, and risk. It also lists the owner, target date, status, and closure evidence. The layout follows article 13.2 of Delegated Regulation (EU) 2025/1190. That rule covers DORA threat-led penetration test (TLPT) remediation plans. It also fits the ENS corrective action plan. ADscan is not a TLPT. The conformity opinion stays with the auditor or competent authority.": "Esta sección lista una entrada por hallazgo de esta evaluación. Cada una recoge la deficiencia, las medidas relacionadas de cada marco seleccionado, la corrección propuesta y la Prioridad ADscan. Incluye la causa raíz conocida, el riesgo si no se corrige, el responsable, la fecha objetivo, el estado y la evidencia de cierre. La forma del plan sigue lo que pide el artículo 13.2 del Reglamento Delegado (UE) 2025/1190. Ese artículo regula el plan de corrección tras una prueba de penetración basada en amenazas (TLPT) de DORA. La forma sigue también lo que pide el Plan de Acciones Correctivas del ENS. ADscan no es una TLPT. El dictamen de conformidad corresponde al auditor o a la autoridad competente.",
    "The owner and target date fields are left blank for your organisation to fill in. Each proposed correction names how to fix the finding. The AD Hardening Playbook in this kit contains the steps and commands.": "El responsable y la fecha objetivo quedan en blanco para que los rellene la organización. Los pasos y comandos de cada corrección propuesta figuran en el Playbook de bastionado de AD. Ese documento va en el mismo kit.",
    "Closure evidence is a later run that no longer detects the finding, shown with its date. That run can be a re-test using adscan recheck or a new assessment. An entry without such a run stays open.": "El plan da una entrada por cerrada cuando una ejecución posterior ya no detecta el hallazgo, junto con su fecha. Puede ser una repetición de la prueba con adscan recheck o una evaluación nueva. Cualquier entrada sin esa evidencia sigue abierta.",
    "The root cause is a CWE code from the public catalogue of software and configuration weakness classes. It names the weakness class. The organisational cause is for your organisation's own analysis.": "La causa raíz muestra la clase de debilidad del hallazgo con un identificador CWE (catálogo público de clases de debilidades de software y configuración). La causa de fondo no se incluye. Queda para el estudio propio de la organización.",
    "The plan and the evidence by control ship in this kit. They come as three files. These are corrective_plan.csv, control_evidence.csv, and control_evidence.json. You can load them into a governance, risk and compliance (GRC) tool or a statement of applicability.": "El plan y la evidencia por control se entregan también en el kit como tres ficheros. Estos archivos son corrective_plan.csv, control_evidence.csv y control_evidence.json. Puede importarlos en una herramienta de gobierno, riesgo y cumplimiento (GRC) o en una Declaración de Aplicabilidad.",
}


MESSAGES: dict[str, Message] = {
    **_REMEDIATION_BOX,
    **_FILE_EVIDENCE,
    **_ENGINE_FOLLOWUP,
    **_HOST_REACHABILITY,
    **_MEASURED_FIGURE,
    **_GUEST_ACCESS,
    **_FOLDED_ROUTE_COUNT,
    **_ROUTE_COLLAPSE,
    **_TIER_BASIS,
    **_LIFECYCLE,
    **_BASIS_LABELS,
    **_PATH_STATE,
    **_HOST_ENRICHMENT,
    **_OPERATOR_STOP,
    **_TIME_TO_COMPROMISE,
    **_SHARE_CREDENTIAL,
    **_TIER0_HARDENING,
    **_USER_EXPOSURE,
    **_UNAUTHENTICATED_REACH,
    **_VANTAGE,
    **_ROUTE_OVERLAY,
    **_RUNBOOK,
    **_ENUMERATED_SURFACE,
    **_OBJECT_STATE,
    **_KIT_FACTS,
    **_REACH_CLAIM,
    **_RESOURCE_COVERAGE,
    **_REVERT_RIGHTS,
    **_REVERSAL,
    **_CLEANUP_ACCOUNT_CHECK,
    **_SCAN_PACING,
    **_SEVERITY_METHODOLOGY,
    **_HOST_REACH,
    **_FAILURE_EXPLANATIONS,
    **_ROUTE_EXECUTION_GAP,
    **_CONSTRAINED_DELEGATION_VARIANT,
    **_MSSQL_RCE_COVERAGE,
    **_CORRECTIVE_PLAN,
    # ── step_outcome_note (judge A3, 2026-12-03; queued for adscan-draft) ──────────
    'ADscan ran a command as {user} on {host} through the logged-on session. {user} does not administer the domain, so no account was created.': "ADscan ejecutó un comando como {user} en {host} a través de la sesión iniciada. "
                                                                                                                                                 "{user} no administra el dominio, así que no se creó ninguna cuenta.",
    'The command run through the session did not run as {user}': "El comando lanzado a través de la sesión no se ejecutó como {user}",
    'no output was returned': "no se devolvió ninguna salida",
    "The group memberships of {user} could not be read, so ADscan created no account. "
    "Whether that user administers the domain is unknown": "No se pudieron leer los grupos de {user}, así que ADscan no creó ninguna cuenta. No "
                                                           "se sabe si ese usuario administra el dominio",
    '{user} did not appear in {group} when the membership was read back': "{user} no aparecía en {group} al volver a leer los miembros",
    'group name\x04Domain Admins': 'Domain Admins',
    'group name\x04local Administrators': "el grupo local Administrators",
    'write access to the GPO proven; execution on the target not observed': "acceso de escritura a la GPO demostrado, sin ejecución observada en el destino",
    # ── password_policy_settings (CIS per-setting titles, 2026-12-06; queued for adscan-draft) ──
    'Password history of {value} in the default domain policy': 'Historial de contraseñas de {value} en la directiva de dominio predeterminada',
    'Maximum password age of {value} days in the default domain policy': 'Antigüedad máxima de la contraseña de {value} días en la directiva de dominio predeterminada',
    'Minimum password length of {value} in the default domain policy': 'Longitud mínima de la contraseña de {value} en la directiva de dominio predeterminada',
    'Password complexity required in the default domain policy': 'Complejidad de contraseña exigida en la directiva de dominio predeterminada',
    'Account lockout threshold of {value} in the default domain policy': 'Umbral de bloqueo de cuenta de {value} en la directiva de dominio predeterminada',
    "{n} account reaches full domain compromise through steps not yet listed as a full route: {names}.": {"one": "{n} cuenta llega al compromiso total del dominio mediante pasos que aún no figuran como una ruta completa: {names}.", "other": "{n} cuentas llegan al compromiso total del dominio mediante pasos que aún no figuran como una ruta completa: {names}."},
    "{n} account reaches full domain compromise through steps not yet listed as a full route.": {"one": "{n} cuenta llega al compromiso total del dominio mediante pasos que aún no figuran como una ruta completa.", "other": "{n} cuentas llegan al compromiso total del dominio mediante pasos que aún no figuran como una ruta completa."},
    # Share secrets: type, status, confidence band, grade and action (share_secret_types).
    'Domain account password': 'Contraseña de cuenta de dominio',
    'Password, account not identified': 'Contraseña, cuenta no identificada',
    'SQL or local login': 'Inicio de sesión SQL o local',
    'Service or application password': 'Contraseña de servicio o aplicación',
    'API key or token': 'Clave de API o token',
    'Private key or certificate': 'Clave privada o certificado',
    'Connection string': 'Cadena de conexión',
    'Password hash': 'Hash de contraseña',
    'File that stores credentials': 'Archivo que almacena credenciales',
    'Credential': 'Credencial',
    'Confirmed': 'Confirmado',
    'Owner suggested': 'Propietario sugerido',
    'Unconfirmed': 'Sin confirmar',
    'High confidence': 'Confianza alta',
    'Medium confidence': 'Confianza media',
    'Low confidence': 'Confianza baja',
    'How confidence is graded: ADscan rates each value with a model calibrated on public and fabricated data and reports the rating as high, medium or low, never as a percentage, because a decimal would read as more precise than the rating is. A low rating does not clear a value, so every value found is listed.': 'Cómo se califica la confianza. ADscan califica cada valor con un modelo calibrado con datos públicos y datos de prueba generados. Reporta la calificación como alta, media o baja, nunca como porcentaje, porque un decimal parecería más preciso de lo que es la calificación. Una calificación baja no descarta un valor, por lo que se lista cada valor encontrado.',
    'Proven domain credential': 'Credencial de dominio demostrada',
    'Hygiene': 'Higiene',
    "Change this account's password, then delete the value from the file. The assessment signed in with it.": 'Cambie la contraseña de esta cuenta y luego elimine el valor del archivo. La evaluación inició sesión con este valor.',
    'Delete the value from the file, revoke the key or token where it was issued, and keep its replacement in a secrets vault.': 'Elimine el valor del archivo, revoque la clave o el token donde se emitió y guarde su reemplazo en un almacén de secretos.',
    'Remove the key from the share, replace the key or certificate, and revoke the old one.': 'Retire la clave del recurso compartido, reemplace la clave o el certificado y revoque el anterior.',
    'Delete the value from the file and change the password the hash was made from.': 'Elimine el valor del archivo y cambie la contraseña con la que se generó el hash.',
    'Move the file out of the share and change the passwords it stores.': 'Mueva el archivo fuera del recurso compartido y cambie las contraseñas que almacena.',
    'Delete the value from the file, change the password on the system it opens, and keep it in a password vault.': 'Elimine el valor del archivo, cambie la contraseña en el sistema al que da acceso y guárdela en un almacén de contraseñas.',
    'Owner confirmed: {account} (a sign-in with this value authenticated).': 'El propietario confirmado es {account} (se autenticó un inicio de sesión con este valor).',
    'Type: {kind}. Status: {status}. {confidence}.': 'Tipo, {kind}. Estado, {status}. {confidence}.',
    'Type: {kind}. Status: {status}.': 'Tipo, {kind}. Estado, {status}.',
}
