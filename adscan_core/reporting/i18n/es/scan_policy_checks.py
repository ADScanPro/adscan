"""Spanish: scan-policy check titles and the cleanup-account sentences.

Source: ``adscan_core/reporting/scan_policy_copy.py`` (``CHECK_TITLES``, the
account switches, the held-back chip and the cleanup-account lines a scan
stores in English and a render rebuilds). A technique's own name (``CanRDP``,
``ADCS ESC1``) is not here: it stays as written. Formal register (usted).
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

#: Module checks and the attack steps whose relation label alone is ambiguous.
_TITLES: dict[str, Message] = {
    "Directory Graph & ACLs": "Grafo del directorio y ACL",
    "Port Scan": "Escaneo de puertos",
    "Sessions & Local Admins": "Sesiones y administradores locales",
    "Shares & Share Permissions": "Recursos compartidos y sus permisos",
    "MSSQL Authorization": "Autorización en MSSQL",
    "NTLM Auth-Type Sweep": "Barrido del tipo de autenticación NTLM",
    "Credential Reuse": "Reutilización de credenciales",
    "Local Credential Reuse Across Hosts": "Reutilización de credenciales locales entre hosts",
    "Month/Season + Year": "Mes o estación + año",
    "Account Context + Year": "Contexto de la cuenta + año",
    "Found Default Password": "Contraseña predeterminada encontrada",
    "Service Word + Year": "Palabra del servicio + año",
    "Common Password List": "Lista de contraseñas comunes",
    "GPP Autologin Search": "Búsqueda de inicio de sesión automático en GPP",
    "Readable-Share Credential Hunt": "Búsqueda de credenciales en recursos compartidos legibles",
    "Unauthenticated Attack Surface": "Superficie de ataque sin autenticación",
    "Broadcast Name Poisoning": "Envenenamiento de resolución de nombres por difusión",
    "Writable-Share Bait Files": "Ficheros señuelo en recursos compartidos con escritura",
    "Network Pivot Tunnel": "Túnel de pivote de red",
    "Kerberos-Only Constrained Delegation": "Delegación restringida solo con Kerberos",
    "Password Rotation When the Domain Requires a New Password": (
        "Cambio de contraseña cuando el dominio exige una nueva"
    ),
    "ADCS ESC15 Confirmation Enrollment": "Solicitud de confirmación de ADCS ESC15",
    "ADCS ESC9 / ESC10 Confirmation Enrollment": "Solicitud de confirmación de ADCS ESC9 / ESC10",
    "LDAPS Availability Probe": "Sondeo de disponibilidad de LDAPS",
    "StartTLS Availability Probe": "Sondeo de disponibilidad de StartTLS",
    "LDAP Signing Probe": "Sondeo de firma LDAP",
    "LDAP Channel Binding Probe": "Sondeo de channel binding de LDAP",
    "NTLM Availability Probe": "Sondeo de disponibilidad de NTLM",
    "Kerberos RC4 and AES-only Probe": "Sondeo de Kerberos RC4 y solo AES",
    "Kerberos Salt Probe": "Sondeo de la sal de Kerberos",
    "SMB Signing Probe": "Sondeo de firma SMB",
    "Host Access Check for Each Credential": "Comprobación de acceso a hosts con cada credencial",
    "Share Access Mapping for Each Credential": "Mapa de acceso a recursos compartidos con cada credencial",
    "Password Reuse Spray for Each Credential": "Prueba de reutilización de contraseña con cada credencial",
    "ForceChangePassword on a user account": "ForceChangePassword sobre una cuenta de usuario",
    "Shadow credentials": "Shadow credentials",
    "Targeted Kerberoast (write an SPN)": "Kerberoast dirigido (escribir un SPN)",
    "Add members to groups": "Añadir miembros a grupos",
    "Cross-Org TGT Delegation": "Delegación de TGT entre organizaciones",
    "SeImpersonate Privilege Abuse": "Abuso del privilegio SeImpersonate",
    "SQL Service Token Theft": "Robo del token del servicio SQL",
    "Child Domain Escalation": "Escalada desde un dominio hijo",
    "xp_cmdshell Command Execution": "Ejecución de comandos con xp_cmdshell",
    "Resource-based constrained delegation (RBCD)": "Delegación restringida basada en recursos (RBCD)",
    "Grant replication rights on the domain (DCSync)": (
        "Conceder derechos de replicación sobre el dominio (DCSync)"
    ),
    "OU inheritance abuse": "Abuso de la herencia de una OU",
    "Group Policy abuse": "Abuso de la directiva de grupo",
    "{label} on a computer account": "{label} sobre una cuenta de equipo",
    "{label} on a krbtgt account": "{label} sobre una cuenta krbtgt",
    "{label} on a managed service account": "{label} sobre una cuenta de servicio administrada",
    "{label} on an Entra ID sync account": "{label} sobre una cuenta de sincronización de Entra ID",
}

#: The "Accounts and privileges" switches and why one is off.
_ACCOUNT_SWITCHES: dict[str, Message] = {
    "Create a local administrator on a computer that is not a domain controller": (
        "Crear un administrador local en un equipo que no sea controlador de dominio"
    ),
    "Create a temporary account with domain-level privilege": (
        "Crear una cuenta temporal con privilegios en todo el dominio"
    ),
    "Add an existing account to a protected (Tier 0) group": (
        "Añadir una cuenta existente a un grupo protegido (Tier 0)"
    ),
    "Create computer accounts": "Crear cuentas de equipo",
    "the policy turns it off": "la política la desactiva",
    "this policy keeps it off": "esta política la mantiene desactivada",
    "no account known before the scan can undo the change": (
        "ninguna cuenta conocida antes del análisis puede deshacer el cambio"
    ),
    "it is on by default only when the cleanup account you supply can undo it": (
        "solo se activa por defecto cuando la cuenta de limpieza que usted facilite puede deshacerlo"
    ),
    "removing the account from the group later would leave adminCount and the protected access list on it": (
        "sacar después la cuenta del grupo le dejaría adminCount y la lista de acceso protegida"
    ),
    '"{setting}" is off, because {reason}.': "«{setting}» está desactivada, porque {reason}.",
    '"{setting}" is on because the policy turns it on.': "«{setting}» está activada porque la política la activa.",
    "A change no account can undo is listed in the report with the steps to remove it.": (
        "Un cambio que ninguna cuenta puede deshacer figura en el informe con los pasos para eliminarlo."
    ),
}

#: The cleanup-account lines and the held-back chip.
_CLEANUP_LINES: dict[str, Message] = {
    (
        "{n} attack step is on by default because the cleanup account was confirmed before the "
        "scan, without changing anything, to be able to undo its change in every domain in scope "
        "({checks})."
    ): {
        "one": (
            "{n} paso de ataque está activado por defecto porque antes del análisis se confirmó, "
            "sin cambiar nada, que la cuenta de limpieza puede deshacer su cambio en todos los "
            "dominios del alcance ({checks})."
        ),
        "other": (
            "{n} pasos de ataque están activados por defecto porque antes del análisis se confirmó, "
            "sin cambiar nada, que la cuenta de limpieza puede deshacer su cambio en todos los "
            "dominios del alcance ({checks})."
        ),
    },
    "ADscan undoes it with that account and re-reads to confirm.": {
        "one": "ADscan lo deshace con esa cuenta y vuelve a leerlo para confirmarlo.",
        "other": "ADscan deshace cada cambio con esa cuenta y vuelve a leerlo para confirmarlo.",
    },
    (
        "{n} attack step runs because the policy turns it on, although no account known before "
        "the scan can undo its change ({checks})."
    ): {
        "one": (
            "{n} paso de ataque se ejecuta porque la política lo activa, aunque ninguna cuenta "
            "conocida antes del análisis puede deshacer su cambio ({checks})."
        ),
        "other": (
            "{n} pasos de ataque se ejecutan porque la política los activa, aunque ninguna cuenta "
            "conocida antes del análisis puede deshacer su cambio ({checks})."
        ),
    },
    "A change nobody undoes is listed in the report with the steps to remove it.": (
        "Un cambio que nadie deshace figura en el informe con los pasos para eliminarlo."
    ),
    (
        "{n} attack step that requests a certificate from your certification authority runs "
        "because a cleanup account was supplied ({checks})."
    ): {
        "one": (
            "{n} paso de ataque que solicita un certificado a su entidad de certificación se "
            "ejecuta porque se facilitó una cuenta de limpieza ({checks})."
        ),
        "other": (
            "{n} pasos de ataque que solicitan un certificado a su entidad de certificación se "
            "ejecutan porque se facilitó una cuenta de limpieza ({checks})."
        ),
    },
    (
        "Before requesting one, ADscan confirms on that CA, without changing anything, that the "
        "account can revoke it, then revokes it with that account and re-reads the CA database to "
        "confirm."
    ): (
        "Antes de solicitarlo, ADscan confirma en esa CA, sin cambiar nada, que la cuenta puede "
        "revocarlo. Después lo revoca con esa cuenta y vuelve a leer la base de datos de la CA "
        "para confirmarlo."
    ),
    "Where it cannot confirm that, the step does not run.": {
        "one": "Donde no puede confirmarlo, el paso no se ejecuta.",
        "other": "Donde no puede confirmarlo, esos pasos no se ejecutan.",
    },
    (
        "Not executed, {check} later in this route is excluded by the scan policy, so this change "
        "would lead nowhere"
    ): (
        "No ejecutado. La política de análisis excluye {check}, más adelante en esta ruta, así que "
        "este cambio no llevaría a ninguna parte"
    ),
    (
        "Not executed, a later step in this route is excluded by the scan policy, so this change "
        "would lead nowhere"
    ): (
        "No ejecutado. La política de análisis excluye un paso posterior de esta ruta, así que "
        "este cambio no llevaría a ninguna parte"
    ),
}

#: Steps held back for want of a cleanup account (``cleanup_dependent``).
_CLEANUP_DEPENDENT: dict[str, Message] = {
    " under the scan policy '{name}'": " con la política de análisis '{name}'",
    (
        "No cleanup account is supplied for this scan, so {subject} whose change only such an "
        "account can undo does not run{under}."
    ): {
        "one": (
            "No se ha facilitado ninguna cuenta de limpieza para este análisis, así que {subject} "
            "cuyo cambio solo puede deshacer una cuenta así no se ejecuta{under}."
        ),
        "other": (
            "No se ha facilitado ninguna cuenta de limpieza para este análisis, así que {subject} "
            "cuyo cambio solo puede deshacer una cuenta así no se ejecutan{under}."
        ),
    },
    (
        "The cleanup account supplied was not confirmed to hold the rights that undo the change "
        "of {subject}, so it does not run{under}."
    ): {
        "one": (
            "No se confirmó que la cuenta de limpieza facilitada tenga los derechos para deshacer "
            "el cambio de {subject}, así que no se ejecuta{under}."
        ),
        "other": (
            "No se confirmó que la cuenta de limpieza facilitada tenga los derechos para deshacer "
            "el cambio de {subject}, así que no se ejecutan{under}."
        ),
    },
    (
        "{subject} waits for the cleanup account to be confirmed. Once the directory is read, "
        "ADscan checks, without changing anything, whether the account can undo each change and "
        "runs only the steps it can."
    ): {
        "one": (
            "{subject} espera a que se confirme la cuenta de limpieza. Una vez leído el directorio, "
            "ADscan comprueba, sin cambiar nada, si la cuenta puede deshacer cada cambio y ejecuta "
            "solo los pasos que puede deshacer."
        ),
        "other": (
            "{subject} esperan a que se confirme la cuenta de limpieza. Una vez leído el directorio, "
            "ADscan comprueba, sin cambiar nada, si la cuenta puede deshacer cada cambio y ejecuta "
            "solo los pasos que puede deshacer."
        ),
    },
    "{subject} runs{under} only when the scan has a cleanup account confirmed to undo its change.": {
        "one": (
            "{subject} se ejecuta{under} solo cuando el análisis cuenta con una cuenta de limpieza "
            "confirmada para deshacer su cambio."
        ),
        "other": (
            "{subject} se ejecutan{under} solo cuando el análisis cuenta con una cuenta de limpieza "
            "confirmada para deshacer su cambio."
        ),
    },
    "{headline} It is {names}.": {"one": "{headline} Es {names}.", "other": "{headline} Son {names}."},
}

#: What a cleanup account must hold, and why one check is left out without it.
_CLEANUP_REQUIREMENTS: dict[str, Message] = {
    # A change-ledger kind (cleanup_taxonomy.KIND_DISPLAY) that had no label.
    "Scheduled task that forces a Group Policy refresh": "Tarea programada que fuerza una actualización de la directiva de grupo",
    # Moved from the PRO SAR table: the shared copy asks for it too.
    "{items} or {last}": "{items} o {last}",
    "the right to undo it": "el derecho a deshacerlo",
    "the right to undo this change": "el derecho a deshacer este cambio",
    'the "{name}" permission on the certification authority that issued the certificate (it does not need to be a domain administrator)': (
        'el permiso "{name}" en la entidad de certificación que emitió el certificado (no hace falta que '
        "sea administrador del dominio)"
    ),
    "membership of {groups} of the forest root": "pertenencia a {groups} de la raíz del bosque",
    "membership of {groups} in the domain where the change is made": (
        "pertenencia a {groups} en el dominio donde se hace el cambio"
    ),
    "Undoing its change needs a cleanup account with {requirement}, and none was supplied for this scan.": (
        "Deshacer su cambio requiere una cuenta de limpieza con {requirement}, y no se facilitó "
        "ninguna para este análisis."
    ),
    (
        "Undoing its change needs a cleanup account with {requirement}, and the cleanup account "
        "supplied was not confirmed to hold it in {where}."
    ): {
        "one": (
            "Deshacer su cambio requiere una cuenta de limpieza con {requirement}, y no se confirmó "
            "que la cuenta de limpieza facilitada lo tenga en {where}."
        ),
        "other": (
            "Deshacer su cambio requiere una cuenta de limpieza con {requirement}, y no se confirmó "
            "que la cuenta de limpieza facilitada los tenga en {where}."
        ),
    },
    (
        "Undoing its change needs a cleanup account with {requirement}, and the cleanup account "
        "supplied was not confirmed to hold it."
    ): {
        "one": (
            "Deshacer su cambio requiere una cuenta de limpieza con {requirement}, y no se confirmó "
            "que la cuenta de limpieza facilitada lo tenga."
        ),
        "other": (
            "Deshacer su cambio requiere una cuenta de limpieza con {requirement}, y no se confirmó "
            "que la cuenta de limpieza facilitada los tenga."
        ),
    },
    (
        "Undoing its change needs a cleanup account with {requirement}. Whether the account supplied "
        "holds it is confirmed, without changing anything, once the directory is read."
    ): (
        "Deshacer su cambio requiere una cuenta de limpieza con {requirement}. Si la cuenta "
        "facilitada lo tiene se confirma, sin cambiar nada, una vez leído el directorio."
    ),
    "It runs only when the scan has a cleanup account with {requirement}.": (
        "Solo se ejecuta cuando el análisis cuenta con una cuenta de limpieza con {requirement}."
    ),
}

MESSAGES: dict[str, Message] = {
    **_TITLES,
    **_ACCOUNT_SWITCHES,
    **_CLEANUP_LINES,
    **_CLEANUP_DEPENDENT,
    **_CLEANUP_REQUIREMENTS,
}
