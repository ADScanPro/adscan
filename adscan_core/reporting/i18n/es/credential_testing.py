"""Spanish messages: what credential testing tried per account, and what came of it.

Written for ``adscan_core.reporting.credential_testing`` (the per-finding
result, the SAR coverage section, the per-account table of the Password Hygiene
Report and the web). Methods, categories and counts only: no sentence names a
password, a guess or a tool.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "{n} account still had the password an earlier scan of this environment tested "
    "(last on {date}), so those tests were not repeated; its result is listed with that date.": {
        "one": "{n} cuenta seguía con la contraseña que ya probó un análisis anterior de este "
        "entorno (el último, el {date}), así que esas pruebas no se repitieron; su resultado "
        "figura con esa fecha.",
        "other": "{n} cuentas seguían con la contraseña que ya probó un análisis anterior de este "
        "entorno (el último, el {date}), así que esas pruebas no se repitieron; sus resultados "
        "figuran con esa fecha.",
    },
    "{n} account still had the password an earlier scan of this environment tested, so "
    "those tests were not repeated.": {
        "one": "{n} cuenta seguía con la contraseña que ya probó un análisis anterior de este "
        "entorno, así que esas pruebas no se repitieron.",
        "other": "{n} cuentas seguían con la contraseña que ya probó un análisis anterior de este "
        "entorno, así que esas pruebas no se repitieron.",
    },
    "In an earlier scan: {methods}": "En un análisis anterior: {methods}",
    "A password that held was not recovered with the passes and guesses listed. That is not "
    "proof of strength, and the remediation of the finding still applies.":
        "Una contraseña que resistió no se recuperó con las pasadas y los intentos indicados. "
        "Eso no demuestra que sea segura, y la remediación del hallazgo sigue siendo necesaria.",
    "Already locked out when spraying ran": "Ya estaba bloqueada cuando se ejecutó el password spraying",
    "Credential already held by the assessment": "La evaluación ya tenía su credencial",
    "For {n} account the time budget ended a pass before it finished, so that password is not "
    "shown to be strong.": {
        "one": "En {n} cuenta el límite de tiempo cortó una pasada antes de terminar, así que no "
        "queda demostrado que esa contraseña sea segura.",
        "other": "En {n} cuentas el límite de tiempo cortó una pasada antes de terminar, así que "
        "no queda demostrado que esas contraseñas sean seguras.",
    },
    "Held back to stay clear of the lockout threshold": "Apartada para no acercarse al umbral de bloqueo",
    "Managed service account, password set by the system":
        "Cuenta de servicio administrada, con contraseña generada por el sistema",
    "No account was sent a guess that would leave it with fewer than {n} attempt before its "
    "lockout threshold.": {
        "one": "Ninguna cuenta recibió un intento que la dejara con menos de {n} intento antes de "
        "su umbral de bloqueo.",
        "other": "Ninguna cuenta recibió un intento que la dejara con menos de {n} intentos antes "
        "de su umbral de bloqueo.",
    },
    "Of the {n} account listed here, {clauses}.": {
        "one": "De la cuenta indicada aquí, {clauses}.",
        "other": "De las {n} cuentas indicadas aquí, {clauses}.",
    },
    "Offline": "Offline",
    "Offline password recovery ran against the hash of {n} account": {
        "one": "El cracking offline se ejecutó contra el hash de {n} cuenta",
        "other": "El cracking offline se ejecutó contra los hashes de {n} cuentas",
    },
    "Offline, {kinds}": "Offline, {kinds}",
    "{detail}; {source}": "{detail}; {source}",
    "Outside the engagement scope": "Fuera del alcance de la evaluación",
    "Password spraying sent guesses to {n} account and recovered {recovered}.": {
        "one": "El password spraying probó contraseñas en {n} cuenta y recuperó {recovered}.",
        "other": "El password spraying probó contraseñas en {n} cuentas y recuperó {recovered}.",
    },
    "Spraying": "Password spraying",
    "Spraying stopped at its attempt budget for this run. These candidates were not sent and "
    "remain untested.":
        "El password spraying se detuvo al agotar los intentos previstos para esta ejecución. "
        "Estas contraseñas no se enviaron y siguen sin probarse.",
    "Tested offline instead, from a hash already held":
        "Se atacó con cracking offline, a partir de un hash que ya se tenía",
    "The account supplied to undo the assessment's changes":
        "La cuenta facilitada para deshacer los cambios de la evaluación",
    "The domain enforces no account lockout threshold, so no lockout margin applied.":
        "El dominio no aplica ningún umbral de bloqueo de cuenta, así que no hizo falta margen.",
    "The passes covered {passes}.": "Las pasadas cubrieron {passes}.",
    "The scan policy for this run did not apply the lockout margin, as set for a lab environment.":
        "La política de análisis de esta ejecución no aplicó el margen de bloqueo, como corresponde "
        "a un entorno de laboratorio.",
    "a pass ended at its time budget": "una pasada se cortó por el límite de tiempo",
    "credential testing outcome\u0004Held": "Resistió",
    "credential testing outcome\u0004Not tested": "Sin probar",
    "credential testing outcome\u0004Recovered": "Recuperada",
    "credential testing outcome\u0004Recovered another way": "Recuperada por otra vía",
    "credential testing outcome\u0004Tested in part": "Prueba incompleta",
    "already recovered route\u0004by another route": "por otra vía",
    "already recovered route\u0004by cracking a different hash": "con cracking offline de otro hash",
    "already recovered route\u0004by password spraying": "con password spraying",
    "already recovered route\u0004because the assessment reset it": "porque la evaluación la restableció",
    "already recovered route\u0004from a value found in the environment":
        "a partir de un valor encontrado en el propio entorno",
    "{names} already had its password recovered {route}, so its {kind} was not attacked": {
        "one": "{names} ya tenía su contraseña recuperada {route}, así que no se atacó su {kind}",
        "other": "{names} ya tenían su contraseña recuperada {route}, así que no se atacó su {kind}",
    },
    "{names} had its password recovered {route}, although its {kind} was not cracked": {
        "one": "{names} tiene su contraseña recuperada {route}, aunque no se crackeó su {kind}",
        "other": "{names} tienen su contraseña recuperada {route}, aunque no se crackeó su {kind}",
    },
    "The password of the account listed here was recovered {route}, although its {kind} was not cracked.":
        "La contraseña de la cuenta indicada aquí se recuperó {route}, aunque no se crackeó su {kind}.",
    "The account listed here already had its password recovered {route}, so its {kind} was not "
    "attacked.":
        "La cuenta indicada aquí ya tenía su contraseña recuperada {route}, así que no se atacó "
        "su {kind}.",
    "from {label}": "mediante {label}",
    "guessed, {label}": "adivinada, {label}",
    "offline hash kind\u0004captured hash": "hash capturado",
    "offline hash kind\u0004captured network challenge": "desafío de red capturado",
    "offline hash kind\u0004password hash": "hash de contraseña",
    "offline hash kind\u0004pre-authentication reply": "respuesta sin preautenticación (AS-REP)",
    "offline hash kind\u0004service ticket": "ticket de servicio (TGS)",
    "spray tried\u0004a blank password": "una contraseña en blanco",
    "spray tried\u0004a default or leaked password": "una contraseña por defecto o filtrada",
    "spray tried\u0004a password chosen for this assessment": "una contraseña elegida para esta evaluación",
    "spray tried\u0004an account or organisation word with a year":
        "una palabra de la cuenta o de la organización con un año",
    "spray tried\u0004common passwords": "contraseñas comunes",
    "spray tried\u0004month and year of the last change": "mes y año del último cambio",
    "spray tried\u0004season and year of the last change": "estación y año del último cambio",
    "spray tried\u0004the pattern of a recovered password": "el patrón de una contraseña recuperada",
    "spray tried\u0004the pre-Windows 2000 computer default":
        "la contraseña por defecto de equipo anterior a Windows 2000",
    "spray tried\u0004the service name with a year": "el nombre del servicio con un año",
    "spray tried\u0004the username as password": "el nombre de usuario como contraseña",
    "And {n} more account whose {kind} was cracked: {names}.": {
        "one": "Y {n} cuenta más cuya contraseña se recuperó a partir de su {kind}: {names}.",
        "other": "Y {n} cuentas más cuya contraseña se recuperó a partir de su {kind}: {names}.",
    },
    "{n} account whose {kind} was cracked: {names}.": {
        "one": "{n} cuenta cuya contraseña se recuperó a partir de su {kind}: {names}.",
        "other": "{n} cuentas cuya contraseña se recuperó a partir de su {kind}: {names}.",
    },
    "{clause} (from {passes})": "{clause} (mediante {passes})",
    "{clause} ({passes})": "{clause} ({passes})",
    "{lead} An account whose password held is not safe. Its {kind} can still be requested and "
    "attacked with more time, so the remediation applies to every account listed.":
        "{lead} Una cuenta cuya contraseña resistió no está a salvo. Su {kind} se puede seguir "
        "solicitando y atacar con más tiempo, así que la remediación se aplica a todas las "
        "cuentas indicadas.",
    "{lead}.": "{lead}.",
    "{method} ({passes})": "{method} ({passes})",
    "{names} held against every pass that ran": {
        "one": "{names} resistió todas las pasadas que se ejecutaron",
        "other": "{names} resistieron todas las pasadas que se ejecutaron",
    },
    "{n} more account was tested and is counted by result rather than named.": {
        "one": "Se probó {n} cuenta más, que se cuenta por resultado sin nombrarla.",
        "other": "Se probaron {n} cuentas más, que se cuentan por resultado sin nombrarlas.",
    },
    "{n} was guessed by password spraying ({categories})": {
        "one": "{n} se adivinó con password spraying ({categories})",
        "other": "{n} se adivinaron con password spraying ({categories})",
    },
    "{names} was not tested offline in this assessment": {
        "one": "{names} no se probó con cracking offline en esta evaluación",
        "other": "{names} no se probaron con cracking offline en esta evaluación",
    },
    "{n} was found in the environment (a description, a share or a policy file) and proven by a sign-in": {
        "one": "{n} se encontró en el propio entorno (una descripción, un recurso compartido o un fichero de "
        "directiva) y un inicio de sesión con ella funcionó",
        "other": "{n} se encontraron en el propio entorno (una descripción, un recurso compartido o un fichero de "
        "directiva) y un inicio de sesión con ellas funcionó",
    },
    "The password of the account listed here was found in the environment (a description, a share or a "
    "policy file) and a sign-in with it succeeded.":
        "La contraseña de la cuenta indicada se encontró en el propio entorno (una descripción, un recurso "
        "compartido o un fichero de directiva) y un inicio de sesión con ella funcionó.",
    "{n} was recovered by an earlier scan of this environment": {
        "one": "{n} se recuperó en un análisis anterior de este entorno",
        "other": "{n} se recuperaron en un análisis anterior de este entorno",
    },
    "The password of the account listed here was recovered by an earlier scan of this environment.":
        "La contraseña de la cuenta indicada se recuperó en un análisis anterior de este entorno.",
    "{n} was obtained another way, stated beside the account in the list below": {
        "one": "{n} se obtuvo por otro método, indicado junto a la cuenta en la lista siguiente",
        "other": "{n} se obtuvieron por otros métodos, indicados junto a cada cuenta en la lista siguiente",
    },
    "{names} was recovered offline": {
        "one": "{names} se recuperó con cracking offline",
        "other": "{names} se recuperaron con cracking offline",
    },
    "{n} was recovered offline (from {passes})": {
        "one": "{n} se recuperó con cracking offline (mediante {passes})",
        "other": "{n} se recuperaron con cracking offline (mediante {passes})",
    },
    "{names} was tested only in part, because the time budget ended a pass first": {
        "one": "{names} se probó solo en parte, porque el límite de tiempo cortó antes una pasada",
        "other": "{names} se probaron solo en parte, porque el límite de tiempo cortó antes una pasada",
    },
    (
        "Hash captured; no password recovery pass has finished against it yet, so nothing is known about the "
        "password."
    ): (
        "Hash capturado; todavía no ha terminado ninguna pasada de recuperación de contraseña contra él, así "
        "que no se sabe nada de la contraseña."
    ),
    "Hash captured; the password recovery pass stopped at its time budget before trying every "
    "candidate, so the password is not shown to be strong.":
        "Se capturó el hash, pero la pasada de cracking se cortó por su límite de tiempo antes de "
        "probar todas las candidatas, así que no queda demostrado que la contraseña sea segura.",
    "For {n} account, a password recovery pass stopped at its time budget before trying every "
    "candidate, so that password is not shown to be strong.": {
        "one": "En {n} cuenta, una pasada de cracking se cortó por su límite de tiempo antes de "
        "probar todas las candidatas, así que no queda demostrado que esa contraseña sea segura.",
        "other": "En {n} cuentas, una pasada de cracking se cortó por su límite de tiempo antes de "
        "probar todas las candidatas, así que no queda demostrado que esas contraseñas sean seguras.",
    },
    "Separately, for {n} account a password recovery pass stopped at its time budget before "
    "trying every candidate, so that password is not shown to be strong.": {
        "one": "Además, en {n} cuenta una pasada de cracking se cortó por su límite de tiempo antes "
        "de probar todas las candidatas, así que no queda demostrado que esa contraseña sea segura.",
        "other": "Además, en {n} cuentas una pasada de cracking se cortó por su límite de tiempo "
        "antes de probar todas las candidatas, así que no queda demostrado que esas contraseñas "
        "sean seguras.",
    },
    "The password of the account listed here was recovered offline, from {passes}.":
        "La contraseña de la cuenta indicada aquí se recuperó con cracking offline, mediante {passes}.",
    "The password of the account listed here was recovered offline.":
        "La contraseña de la cuenta indicada aquí se recuperó con cracking offline.",
    "The account listed here held against every pass that ran ({passes}).":
        "La cuenta indicada aquí resistió todas las pasadas que se ejecutaron ({passes}).",
    "The account listed here held against every pass that ran.":
        "La cuenta indicada aquí resistió todas las pasadas que se ejecutaron.",
    "The account listed here was tested only in part, because the time budget ended a pass first.":
        "La cuenta indicada aquí se probó solo en parte, porque el límite de tiempo cortó antes una pasada.",
    "The account listed here was not tested offline in this assessment.":
        "La cuenta indicada aquí no se probó con cracking offline en esta evaluación.",
    "The password of the account listed here was guessed by password spraying ({categories}).":
        "La contraseña de la cuenta indicada aquí se adivinó con password spraying ({categories}).",
    "This {n} recovered credential covers {parts}.": {
        "one": "Esta {n} credencial recuperada cubre {parts}.",
        "other": "Estas {n} credenciales recuperadas cubren {parts}.",
    },
    "the krbtgt account key": "la clave de la cuenta krbtgt",
    "{held} of the {total} enabled account": {
        "one": "{held} de {total} cuenta habilitada",
        "other": "{held} de las {total} cuentas habilitadas",
    },
    "{n} account outside the enabled accounts (disabled or built-in)": {
        "one": "{n} cuenta fuera de las cuentas habilitadas (deshabilitada o integrada)",
        "other": "{n} cuentas fuera de las cuentas habilitadas (deshabilitadas o integradas)",
    },
    "Hash captured; no password recovery pass ran against it in this assessment, so nothing is known about the password.": (
        "Hash capturado; en esta evaluación no se ejecutó ninguna pasada de recuperación de contraseñas contra él, "
        "por lo que no se sabe nada de la contraseña."
    ),
    "Hash captured; no password recovery engine could run on the assessment host, so the password was not tested. This is a limit of the assessment host, not a finding about the environment.": (
        "Hash capturado; ningún motor de recuperación de contraseñas pudo ejecutarse en el equipo de la evaluación, "
        "por lo que la contraseña no se probó. Es un límite del equipo de la evaluación, no un hallazgo sobre el entorno."
    ),
    "Hash captured; the operator chose not to run password recovery against it in this assessment, so the password was not tested.": (
        "Hash capturado; el operador decidió no ejecutar la recuperación de contraseñas contra él en esta evaluación, "
        "por lo que la contraseña no se probó."
    ),
    # How a held password was obtained (adscan_core.reporting.recovered_passwords).
    "cracked offline from a Kerberos service ticket": "crackeada offline a partir de un ticket de servicio Kerberos",
    "cracked offline from a Kerberos sign-in response without pre-authentication": "crackeada offline a partir de una respuesta Kerberos sin preautenticación",
    "cracked offline from a captured NTLM network sign-in": "crackeada offline a partir de una autenticación NTLM capturada en la red",
    "cracked offline from a password hash": "crackeada offline a partir de un hash de contraseña",
    "guessed by reusing a password found for another account": "adivinada al reutilizar una contraseña encontrada en otra cuenta",
    "guessed because the password matches the account name": "adivinada porque coincide con el nombre de la cuenta",
    "guessed because the password is empty": "adivinada porque está vacía",
    "guessed from the default pre-Windows 2000 computer account password": "adivinada como contraseña por defecto de una cuenta de equipo pre-Windows 2000",
    "guessed by password spraying": "adivinada mediante password spraying",
    "found in the account's description attribute in the directory": "encontrada en el atributo de descripción de la cuenta en el directorio",
    "found in a file on a network share": "encontrada en un archivo de un recurso compartido de red",
    "found in a file": "encontrada en un archivo",
    "found in a Group Policy preference file in SYSVOL": "encontrada en un archivo de preferencias de directiva de grupo en SYSVOL",
    "found in a host's automatic sign-in (autologon) setting": "encontrada en el inicio de sesión automático (autologon) de un equipo",
    "found in a password manager file": "encontrada en un archivo de un gestor de contraseñas",
    "found in passwords saved by a web browser": "encontrada entre las contraseñas guardadas en un navegador web",
    "found in LSA secrets stored on a host": "encontrada en los secretos LSA almacenados en un equipo",
    "read from the memory of a host": "leída de la memoria de un equipo",
    "found in DPAPI-protected Windows credentials saved on a host": "encontrada en credenciales de Windows protegidas con DPAPI guardadas en un equipo",
    "read from a managed password stored in the directory": "leída de una contraseña gestionada almacenada en el directorio",
    "found stored in the environment": "encontrada almacenada en el entorno",
    "obtained during the assessment by another method": "obtenida durante la evaluación por otro método",
}
