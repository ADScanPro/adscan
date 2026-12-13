"""Spanish: the scan-policy disclosure, the not-run step chips and the stopped-step labels.

Sources: ``adscan_core/reporting/scan_policy_copy.py`` (the scope block's policy
row, the methodology section, the step chips, the unlock sentences),
``operator_stop_coverage.py`` (the step labels, units and phase titles a stop
names) and ``reversal_capability.py`` (the changes nobody can undo). Formal
register (usted), like the rest of the deliverable.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

#: Not-run step chips and the route unlock sentences.
_STEP_CHIPS: dict[str, Message] = {
    "Mapped, awaiting approval: no operator was present to decide.": (
        "Identificado, pendiente de aprobación. No había ningún operador para decidir."
    ),
    "Not executed: the operator chose not to run it.": "No ejecutado. El operador decidió no ejecutarlo.",
    "Not executed: the operator chose not to run it ({detail}).": (
        "No ejecutado. El operador decidió no ejecutarlo ({detail})."
    ),
    "by {who}": "por {who}",
    "Not executed: depends on a step awaiting approval.": (
        "No ejecutado. Depende de un paso pendiente de aprobación."
    ),
    "Not executed: depends on a step the operator chose not to run.": (
        "No ejecutado. Depende de un paso que el operador decidió no ejecutar."
    ),
    "Not executed: depends on a step your scan policy excludes.": (
        "No ejecutado. Depende de un paso que su política de análisis excluye."
    ),
    "Not executed: depends on an earlier step that did not complete.": (
        "No ejecutado. Depende de un paso anterior que no se completó."
    ),
    "Mapped, awaiting approval: it was not put to an operator in this run.": (
        "Identificado, pendiente de aprobación. En esta ejecución no se planteó a ningún "
        "operador."
    ),
    "Mapped, not executed in this assessment.": "Identificado, no ejecutado en esta evaluación.",
    "Mapped, awaiting approval: {cause}.": "Identificado, pendiente de aprobación ({cause}).",
    "Enabling {checks} in the scan policy would let ADscan prove this route.": (
        "Si habilita {checks} en la política de análisis, ADscan podrá demostrar esta ruta."
    ),
    (
        "A cleanup account able to undo the change of {checks}, or a scan policy that lists such "
        "changes for manual cleanup, would let ADscan prove this route."
    ): (
        "ADscan podría demostrar esta ruta con una cuenta de limpieza. Debe poder deshacer "
        "el cambio de {checks}. También podría hacerlo con una política de análisis. Debe "
        "listar esos cambios para su limpieza manual."
    ),
}

#: The scan-policy coverage block: statement, lines and table cells.
_COVERAGE: dict[str, Message] = {
    "The policy leaves each attack step to an operator, and this run had none, so ADscan mapped the attack steps and executed none of them.": (
        "La política deja cada paso de ataque en manos de un operador y en esta ejecución no "
        "había ninguno. Por eso, ADscan identificó los pasos de ataque y no ejecutó ninguno."
    ),
    "The policy ran unattended, so ADscan executed the enabled attack steps it reached without asking.": (
        "La política se ejecutó de forma desatendida, así que ADscan ejecutó sin preguntar "
        "los pasos de ataque habilitados a los que llegó."
    ),
    "An operator decided each attack step during the scan.": (
        "Un operador decidió cada paso de ataque durante el análisis."
    ),
    "Not assessed, excluded by the policy": "No evaluado, excluido por la política",
    "Not checked, excluded by the policy": "No comprobado, excluido por la política",
    "Not collected, excluded by the policy": "No recopilado, excluido por la política",
    "excluded check reason\x04Excluded by the policy": "Excluido por la política",
    "Not run because {check} is excluded": "No se ejecutó porque {check} está excluido",
    "set in the scan configuration": "fijada en la configuración del análisis",
    "set by the operator for this workspace": "fijada por el operador para este espacio de trabajo",
    "saved with this workspace": "guardada con este espacio de trabajo",
    "applied because the saved policy file could not be read": (
        "aplicada porque no se pudo leer el archivo de la política guardada"
    ),
    "Attack steps": "Pasos de ataque",
    "Vulnerabilities": "Vulnerabilidades",
    "Discovery & Collection": "Descubrimiento y recopilación",
    "Unauthenticated Access": "Acceso sin autenticación",
    "Exposed Credentials": "Credenciales expuestas",
    "Password Guessing & Reuse": "Adivinación y reutilización de contraseñas",
    "Kerberos Roasting": "Kerberos roasting",
    "ACL & Object Control": "ACL y control de objetos",
    "Password Changes": "Cambios de contraseña",
    "Delegation & Trusts": "Delegación y relaciones de confianza",
    "AD Certificate Services": "Servicios de certificados de AD",
    "Coercion, Poisoning & NTLM Relay": "Coerción, envenenamiento y relay NTLM",
    "Lateral Movement & Remote Execution": "Movimiento lateral y ejecución remota",
    "Credential Dumping & Secret Reads": "Volcado de credenciales y lectura de secretos",
    "Privileged Groups & Tier 0": "Grupos con privilegios y Tier 0",
    "SQL Server": "SQL Server",
    "Known Vulnerabilities": "Vulnerabilidades conocidas",
    "Authentication & Protocol Hardening": "Bastionado de la autenticación y los protocolos",
    "Account & Asset Hygiene": "Higiene de cuentas y activos",
    "Connection Posture Probes": "Sondeos de la configuración de conexión",
    "Checks Run With Each Credential Obtained": "Comprobaciones con cada credencial obtenida",
    "Full validation, the default policy. Every check ADscan can run was enabled.": (
        "Full validation, la política predeterminada. Todas las comprobaciones que ADscan "
        "puede ejecutar estaban habilitadas."
    ),
    "This assessment ran under the default policy, Full validation, which enables every check ADscan can run.": (
        "Esta evaluación se ejecutó con la política predeterminada, Full validation, que "
        "habilita todas las comprobaciones que ADscan puede ejecutar."
    ),
    "The automatic detection of authentication hardening was turned off for this run, so ADscan relied on what each connection reported.": (
        "La detección automática del bastionado de la autenticación estaba desactivada en "
        "esta ejecución, así que ADscan se basó en lo que indicó cada conexión."
    ),
    "the scan policy '{name}'": "la política de análisis '{name}'",
    "revision {n}": "revisión {n}",
    "based on {policy}": "basada en {policy}",
    "{policy} ({detail})": "{policy} ({detail})",
    "{n} attack step": {"one": "{n} paso de ataque", "other": "{n} pasos de ataque"},
    "{n} vulnerability check": {
        "one": "{n} comprobación de vulnerabilidad",
        "other": "{n} comprobaciones de vulnerabilidad",
    },
    "{n} collection step": {"one": "{n} paso de recopilación", "other": "{n} pasos de recopilación"},
    "{n} other check": {"one": "{n} comprobación más", "other": "{n} comprobaciones más"},
    "{n} technique": {"one": "{n} técnica", "other": "{n} técnicas"},
    "{n} detection": {"one": "{n} detección", "other": "{n} detecciones"},
    "This assessment ran under {policy}, which excluded no check.": (
        "Esta evaluación se ejecutó con {policy}, que no excluyó ninguna comprobación."
    ),
    (
        "This assessment ran under {policy}. It excluded {excluded}. Excluded attack steps stay on "
        "the attack paths as not executed, and every other excluded check is listed as not assessed."
    ): (
        "Esta evaluación usó {policy}. Dejó fuera {excluded}. Los pasos de ataque excluidos "
        "siguen en las rutas de ataque como no ejecutados. El resto de comprobaciones "
        "excluidas consta como no evaluado."
    ),
    (
        "1 attack path includes a step the policy excluded. It is shown with its own status and the "
        "excluded step is marked as not executed."
    ): {
        "one": (
            "{n} ruta de ataque incluye un paso que la política excluyó. Se muestra con su "
            "propio estado y el paso excluido figura como no ejecutado."
        ),
        "other": (
            "{n} rutas de ataque incluyen un paso que la política excluyó. Se muestran con su "
            "propio estado y cada paso excluido figura como no ejecutado."
        ),
    },
    "{n} attack path includes a step the policy excluded.": {
        "one": "{n} ruta de ataque incluye un paso que la política excluyó.",
        "other": "{n} rutas de ataque incluyen un paso que la política excluyó.",
    },
    (
        "This document prints {n} of them with its own status and the excluded step marked as not "
        "executed."
    ): {
        "one": "Este documento imprime {n} de ellas con su propio estado y el paso excluido marcado como no ejecutado.",
        "other": (
            "Este documento imprime {n} de ellas, cada una con su propio estado y el paso excluido "
            "marcado como no ejecutado."
        ),
    },
    "{names} and {others}": "{names} y {others}",
    "{n} time": {"one": "{n} vez", "other": "{n} veces"},
    (
        "During the run ADscan reached an excluded technique {times} and stopped each time without "
        "running it ({named})."
    ): (
        "Durante la ejecución, ADscan llegó a una técnica excluida {times} y se detuvo cada "
        "vez sin ejecutarla ({named})."
    ),
    "The scan policy '{name}' was removed by the operator on {date}": (
        "El operador retiró la política de análisis '{name}' el {date}"
    ),
    "The scan policy '{name}' was removed by the operator": (
        "El operador retiró la política de análisis '{name}'"
    ),
    "The previous scan policy was removed by the operator on {date}": (
        "El operador retiró la política de análisis anterior el {date}"
    ),
    "The previous scan policy was removed by the operator": (
        "El operador retiró la política de análisis anterior"
    ),
    "{lead}, before this run. This run used the default policy instead.": (
        "{lead}, antes de esta ejecución. Esta ejecución usó en su lugar la política "
        "predeterminada."
    ),
    (
        "ADscan never runs {n} further technique under any policy, because it treats them as unsafe "
        "for a live directory."
    ): {
        "one": (
            "Hay {n} técnica más que ADscan no ejecuta con ninguna política, porque la considera "
            "insegura para un directorio en producción."
        ),
        "other": (
            "Hay {n} técnicas más que ADscan no ejecuta con ninguna política, porque las "
            "considera inseguras para un directorio en producción."
        ),
    },
    "The policy names {n} check this version of ADscan does not know, so they had no effect.": {
        "one": (
            "La política nombra {n} comprobación que esta versión de ADscan no conoce, así que "
            "no tuvo efecto."
        ),
        "other": (
            "La política nombra {n} comprobaciones que esta versión de ADscan no conoce, así que "
            "no tuvieron efecto."
        ),
    },
    (
        "During the run the operator turned on a check that the scan policy kept off by default, "
        "when a route reached it: {checks}."
    ): {
        "one": (
            "Durante la ejecución, cuando una ruta llegó a ella, el operador activó {checks}, "
            "una comprobación que la política de análisis mantenía desactivada por defecto."
        ),
        "other": (
            "Durante la ejecución, cuando una ruta llegó a ellas, el operador activó {n} "
            "comprobaciones que la política de análisis mantenía desactivadas por defecto "
            "({checks})."
        ),
    },
}

#: The policy safety summary.
_SAFETY: dict[str, Message] = {
    "{n} roll back automatically when possible": {
        "one": "{n} se revierte automáticamente cuando es posible",
        "other": "{n} se revierten automáticamente cuando es posible",
    },
    "{n} roll back at exit when possible": {
        "one": "{n} se revierte al salir cuando es posible",
        "other": "{n} se revierten al salir cuando es posible",
    },
    "{n} roll back with the cleanup account": {
        "one": "{n} se revierte con la cuenta de limpieza",
        "other": "{n} se revierten con la cuenta de limpieza",
    },
    "{n} need a manual cleanup step": {
        "one": "{n} necesita un paso de limpieza manual",
        "other": "{n} necesitan un paso de limpieza manual",
    },
    "{n} cannot be undone": {"one": "{n} no se puede deshacer", "other": "{n} no se pueden deshacer"},
    "This policy runs {steps} and {checks}.": "Esta política ejecuta {steps} y {checks}.",
    "{on} of {n} attack step": {"one": "{on} de {n} paso de ataque", "other": "{on} de {n} pasos de ataque"},
    "{on} of {n} vulnerability check": {
        "one": "{on} de {n} comprobación de vulnerabilidad",
        "other": "{on} de {n} comprobaciones de vulnerabilidad",
    },
    "{n} of those attack steps writes to your environment, of which {how}.": {
        "one": "{n} de esos pasos de ataque escribe en su entorno, del que {how}.",
        "other": "{n} de esos pasos de ataque escriben en su entorno, de los que {how}.",
    },
    "Nothing it runs writes to your environment.": "Nada de lo que ejecuta escribe en su entorno.",
    "{subject} sends password attempts limited by a lockout guard.": {
        "one": "{subject} envía intentos de contraseña limitados por una protección contra el bloqueo.",
        "other": "{subject} envían intentos de contraseña limitados por una protección contra el bloqueo.",
    },
    "{subject} sends password attempts that can count toward account lockout.": {
        "one": "{subject} envía intentos de contraseña que pueden contar para el bloqueo de cuentas.",
        "other": "{subject} envían intentos de contraseña que pueden contar para el bloqueo de cuentas.",
    },
    "Nothing it runs sends password attempts that count toward lockout.": (
        "Nada de lo que ejecuta envía intentos de contraseña que cuenten para el bloqueo."
    ),
    "{subject} makes other systems authenticate to the scanner while it runs.": {
        "one": "{subject} hace que otros sistemas se autentiquen contra el escáner mientras se ejecuta.",
        "other": "{subject} hacen que otros sistemas se autentiquen contra el escáner mientras se "
                 "ejecutan.",
    },
    "{n} enabled check has safety details not declared yet.": {
        "one": "{n} comprobación habilitada aún no declara sus detalles de seguridad.",
        "other": "{n} comprobaciones habilitadas aún no declaran sus detalles de seguridad.",
    },
}

#: The password-attempt rule.
_PASSWORD_ATTEMPTS: dict[str, Message] = {
    (
        "The scan policy is for a lab and ignores the account lockout threshold, so a "
        "password-guessing check, if you turn one on, may lock accounts."
    ): (
        "La política de análisis es para un laboratorio e ignora el umbral de bloqueo de "
        "cuentas. Por eso, si activa una comprobación de adivinación de contraseñas, puede "
        "bloquear cuentas."
    ),
    (
        "The scan policy is for a lab and ignores the account lockout threshold, so password "
        "guessing may lock accounts."
    ): (
        "La política de análisis es para un laboratorio e ignora el umbral de bloqueo de "
        "cuentas. Por eso, la adivinación de contraseñas puede bloquear cuentas."
    ),
    (
        "If you turn on a password-guessing check, it stops {n} attempt short of each account's "
        "lockout threshold."
    ): {
        "one": (
            "Si activa una comprobación de adivinación de contraseñas, se detiene {n} intento "
            "antes del umbral de bloqueo de cada cuenta."
        ),
        "other": (
            "Si activa una comprobación de adivinación de contraseñas, se detiene {n} intentos "
            "antes del umbral de bloqueo de cada cuenta."
        ),
    },
    "Password guessing stops {n} attempt short of each account's lockout threshold.": {
        "one": "La adivinación de contraseñas se detiene {n} intento antes del umbral de bloqueo de "
               "cada cuenta.",
        "other": "La adivinación de contraseñas se detiene {n} intentos antes del umbral de bloqueo "
                 "de cada cuenta.",
    },
    (
        "If you turn on a password-guessing check, it may reach each account's lockout threshold, "
        "which the scan policy allows because it is for a lab."
    ): (
        "Si activa una comprobación de adivinación de contraseñas, puede llegar al umbral de "
        "bloqueo de cada cuenta. La política de análisis lo permite. Es para un laboratorio."
    ),
    (
        "Password guessing may reach each account's lockout threshold, which the scan policy allows "
        "because it is for a lab."
    ): (
        "La adivinación de contraseñas puede llegar al umbral de bloqueo de cada cuenta. La "
        "política de análisis lo permite porque es para un laboratorio."
    ),
    (
        "Where the threshold cannot be read, the lab policy lets guessing go ahead without the "
        "one-attempt-per-hour limit."
    ): (
        "Donde no se puede leer el umbral, la política de laboratorio deja seguir la "
        "adivinación sin el límite de un intento por hora."
    ),
    (
        "Where the threshold cannot be read, ADscan assumes a threshold of {n} and makes one attempt "
        "per account per hour."
    ): (
        "Donde no se puede leer el umbral, ADscan supone un umbral de {n} y hace un intento "
        "por cuenta y hora."
    ),
}

#: What the run established about the cleanup account.
_REVERT_VERDICTS: dict[str, Message] = {
    "this domain": "este dominio",
    "the cleanup account {account}": "la cuenta de limpieza {account}",
    (
        "In {domain}, {who} was confirmed as an administrator, so the steps whose change only it can "
        "undo were allowed to run there."
    ): (
        "En {domain} se confirmó que {who} es administradora, así que allí se permitió "
        "ejecutar los pasos cuyo cambio solo ella puede deshacer."
    ),
    (
        "In {domain}, {who} was confirmed as an administrator, so the steps whose change only it can "
        "undo were allowed to run there, but none of them made a change in this scan."
    ): (
        "En {domain} se confirmó que {who} es administradora. Por eso allí se permitió "
        "ejecutar los pasos cuyo cambio solo ella puede deshacer. Pero ninguno hizo cambios "
        "en este análisis."
    ),
    (
        "In {domain}, {who} was confirmed as an administrator, so the steps whose change only it can "
        "undo were allowed to run there. They ran there and were reverted with it."
    ): (
        "En {domain} se confirmó que {who} es administradora, así que allí se permitió "
        "ejecutar los pasos cuyo cambio solo ella puede deshacer. Se ejecutaron allí y se "
        "revirtieron con ella."
    ),
    (
        "In {domain}, {who} was confirmed as an administrator, so the steps whose change only it can "
        "undo were allowed to run there. They ran there and made {changes}, of which {reverted}. The "
        "change ledger records the status of each."
    ): (
        "En {domain} se confirmó que {who} es administradora, así que allí se permitió "
        "ejecutar los pasos cuyo cambio solo ella puede deshacer. Se ejecutaron allí e "
        "hicieron {changes}, de los que {reverted}. El registro de cambios recoge el estado "
        "de cada uno."
    ),
    "{n} change": {"one": "{n} cambio", "other": "{n} cambios"},
    "{n} is confirmed reverted": {
        "one": "{n} consta como revertido",
        "other": "{n} constan como revertidos",
    },
    (
        "In {domain}, no cleanup account was supplied, so the steps whose change only such an account "
        "can undo did not run there."
    ): (
        "En {domain} no se aportó ninguna cuenta de limpieza. Por eso, allí no se ejecutaron "
        "los pasos cuyo cambio solo una cuenta así puede deshacer."
    ),
    (
        "In {domain}, {who} belongs to another forest, and an administrator of one forest holds "
        "nothing across a forest trust, so the steps whose change only such an account can undo did "
        "not run there."
    ): (
        "En {domain}, {who} pertenece a otro bosque. Una administradora de un bosque no "
        "tiene derechos a través de una relación de confianza entre bosques. Por eso, allí "
        "no se ejecutaron los pasos cuyo cambio solo una cuenta así puede deshacer."
    ),
    (
        "In {domain}, {who} is not an administrator of the domain, so the steps whose change only "
        "such an account can undo did not run there."
    ): (
        "En {domain}, {who} no es administradora del dominio. Por eso, allí no se ejecutaron "
        "los pasos cuyo cambio solo una cuenta así puede deshacer."
    ),
    (
        "In {domain}, ADscan could not confirm that {who} is an administrator of the domain, so the "
        "steps whose change only such an account can undo did not run there."
    ): (
        "En {domain}, ADscan no pudo confirmar que {who} sea administradora del dominio. Por "
        "eso, allí no se ejecutaron los pasos cuyo cambio solo una cuenta así puede deshacer."
    ),
    "a password reset": "un restablecimiento de contraseña",
    "a copy of a CA's private key": "una copia de la clave privada de una CA",
}

#: The long-step labels, units and phase titles an operator stop names. Each
#: label is the subject of «el paso «…»», so it reads as a noun phrase.
_STOPPED_STEPS: dict[str, Message] = {
    "Audit wordlist download": "Descarga del diccionario de auditoría",
    "Cracking protected documents": "Cracking de documentos protegidos",
    "Credential cracking": "Cracking de credenciales",
    "DC candidate discovery": "Descubrimiento de controladores de dominio candidatos",
    "DPAPI bulk dump": "Volcado masivo de DPAPI",
    "Generating the remediation plan": "Generación del plan de remediación",
    "Important port scan": "Escaneo de puertos importantes",
    "LSA bulk dump": "Volcado masivo de LSA",
    "LSASS bulk dump": "Volcado masivo de LSASS",
    "Local admin reuse check": "Comprobación de reutilización del administrador local",
    "Local credential reuse check": "Comprobación de reutilización de credenciales locales",
    "Measuring remediation impact": "Medición del impacto de la remediación",
    "Owned account privilege check": "Comprobación de privilegios de las cuentas obtenidas",
    "Password recovery": "Recuperación de contraseñas",
    "Password recovery after the assessment": "Recuperación de contraseñas posterior a la evaluación",
    "Preparing the remediation choices": "Preparación de las opciones de remediación",
    "SAM bulk dump": "Volcado masivo de SAM",
    "Simulating the selected remediation": "Simulación de la remediación seleccionada",
    "Waiting for a user to browse a baited folder": "Espera a que un usuario abra una carpeta señuelo",
    "Waiting for background password cracks": "Espera al cracking de contraseñas en segundo plano",
    "Waiting for the domain controller to finish starting": (
        "Espera a que el controlador de dominio termine de arrancar"
    ),
    "Waiting for the target user to log on": "Espera a que el usuario objetivo inicie sesión",
    "Waiting for Group Policy to apply on the target": (
        "Espera a que la directiva de grupo se aplique en el objetivo"
    ),
    "Validating attack routes": "Validación de las rutas de ataque",
    "Validating remaining routes": "Validación de las rutas restantes",
    "Attack route": "Ruta de ataque",
    "{label}, route {done} of {total}": "{label}, ruta {done} de {total}",
    "minutes": "minutos",
    "steps": "pasos",
    "actions": "acciones",
    "builds": "reconstrucciones",
    "cracking passes": "pasadas de cracking",
    "hash groups": "grupos de hashes",
    "MB": "MB",
    "Exposure Validation": "Validación de la exposición",
    "CVE Verification": "Verificación de CVE",
    "Network Preflight": "Comprobación previa de la red",
    "Unauthenticated Attack Surface": "Superficie de ataque sin autenticación",
}

#: The decisions an operator took about attack steps (one row per step).
_OPERATOR_DECISIONS: dict[str, Message] = {
    "Attack steps an operator decision kept from running": (
        "Pasos de ataque que una decisión del operador dejó sin ejecutar"
    ),
    "{n} attack step was not executed because the operator chose to run no further route.": {
        "one": "{n} paso de ataque no se ejecutó porque el operador decidió no ejecutar ninguna ruta más.",
        "other": "{n} pasos de ataque no se ejecutaron porque el operador decidió no ejecutar ninguna ruta más.",
    },
    "{n} attack step was not executed because the operator declined it.": {
        "one": "{n} paso de ataque no se ejecutó porque el operador lo rechazó.",
        "other": "{n} pasos de ataque no se ejecutaron porque el operador los rechazó.",
    },
    "{n} attack step was not executed and awaits approval: its question got no answer.": {
        "one": "{n} paso de ataque no se ejecutó y está pendiente de aprobación. Su pregunta no obtuvo respuesta.",
        "other": "{n} pasos de ataque no se ejecutaron y están pendientes de aprobación. Sus preguntas no obtuvieron respuesta.",
    },
    "Attack step": "Paso de ataque",
    "From": "Desde",
    "To": "Hacia",
    "Why it did not run": "Por qué no se ejecutó",
}

MESSAGES: dict[str, Message] = {
    **_STEP_CHIPS,
    **_COVERAGE,
    **_SAFETY,
    **_PASSWORD_ATTEMPTS,
    **_REVERT_VERDICTS,
    **_STOPPED_STEPS,
    **_OPERATOR_DECISIONS,
}
