"""Spanish messages: the shared labels and the cleanup runbooks every surface reads.

Owned by Task 4 of the report-language plan
(``docs/superpowers/plans/2026-11-17-report-language-es.md``). Keys are the
English source text; see ``adscan_core.reporting.i18n.runtime`` for the table
format. Every string follows the glossary (``glossary_es.py``), passes the
``adscan-writing`` gate and the guards under ``tests/unit/i18n/``.

Covers: severity bands (``adscan_severity``), the attack-step enum labels
(``attack_step_labels``), the privilege-tier wording
(``privilege_tier_labels``, ``compromise_class``), the compromise-reach
ladder and the tier glossary (``compromise_class``), and the cleanup
vocabulary and runbooks (``cleanup_taxonomy``).

A cleanup runbook keeps every command line of its English byte for byte and
every placeholder token (``TARGET``, ``OBJECT_DN``...) the same number of
times (locked by ``tests/unit/i18n/test_shared_labels_es.py``). An instruction
that introduces a command ends with a period, not a colon; the one exception is
an indented line under a command that introduces the next one, where the colon
is what tells the runbook splitter it is an introduction and not a result.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

#: Severity bands (``adscan_severity.severity_band_label``), context ``severity``.
_SEVERITY: dict[str, Message] = {
    "severity\u0004Critical": "Crítica",
    "severity\u0004High": "Alta",
    "severity\u0004Medium": "Media",
    "severity\u0004Low": "Baja",
    "severity\u0004Informational": "Informativa",
}


#: Attack-step enum labels (``attack_step_labels``).
_STEP_LABELS: dict[str, Message] = {
    "Direct Compromise": "Compromiso directo",
    "Indirect Compromise": "Compromiso indirecto",
    "Privileged Access": "Acceso privilegiado",
    "Contextual": "Contextual",
    "Credential Recovery": "Obtención de credenciales",
    "Other": "Otro",
    "effort\u0004None": "Ninguno",
    "effort\u0004Immediate": "Inmediato",
    "effort\u0004Low": "Bajo",
    "effort\u0004Medium": "Medio",
    "effort\u0004High": "Alto",
    "effort\u0004Other": "Otro",
    "Validated by execution": "Validado mediante ejecución",
    "Read from the directory configuration": "Leído de la configuración del directorio",
    "Withheld for safety": "No ejecutado por seguridad",
    "Context step": "Paso de contexto",
    "complexity\u0004Low": "Baja",
    "complexity\u0004Medium": "Media",
    "complexity\u0004High": "Alta",
    "complexity\u0004Very high": "Muy alta",
    "Certificate Services (AD CS)": "Servicios de certificados (AD CS)",
    "Directory permissions": "Permisos del directorio",
    "Credential access": "Acceso a credenciales",
    "Privileged group": "Grupo privilegiado",
    "Lateral movement": "Movimiento lateral",
    "Initial access": "Acceso inicial",
    "Known vulnerability": "Vulnerabilidad conocida",
    "Kerberos": "Kerberos",
    "Kerberos delegation": "Delegación de Kerberos",
    "Context": "Contexto",
    "Authentication coercion": "Coerción de autenticación",
    "NTLM relay": "Relay NTLM",
    "NTLM": "NTLM",
    "Domain trust": "Relación de confianza entre dominios",
    "Code execution": "Ejecución de código",
    "Collection": "Recopilación",
    "Partially validated": "Validado parcialmente",
    "Attempted": "Intentado",
    "Closed by configuration": "Cerrado por la configuración",
    "Not vulnerable": "No vulnerable",
    "Structural": "Estructural",
    "Not assessed": "No evaluado",
    "Proven": "Demostrado",
    "Pending confirmation": "Pendiente de confirmación",
    "Failed": "Fallido",
    "ADscan ran this step in this environment and it succeeded.": "ADscan ejecutó este paso en este entorno y tuvo éxito.",
    "Mapped from the directory configuration and not executed in this assessment.": "Identificado a partir de la configuración del directorio y no ejecutado en esta evaluación.",
    "ADscan ran this step and it did not complete.": "ADscan ejecutó este paso y no se completó.",
    "Part of this step was validated by execution; it did not complete end to end.": "Parte de este paso se validó mediante ejecución; no se completó de principio a fin.",
    "This step is real and exploitable. ADscan chose not to execute it to avoid disrupting production systems.": "Este paso es real y explotable. ADscan decidió no ejecutarlo para no afectar a los sistemas de producción.",
    "Hardening ADscan observed in this environment closes this avenue.": "El bastionado que ADscan observó en este entorno cierra esta vía.",
    "ADscan checked this avenue and the target is not vulnerable.": "ADscan comprobó esta vía y el objetivo no es vulnerable.",
    "ADscan had no way to assess this avenue in this run.": "ADscan no tuvo forma de evaluar esta vía en esta ejecución.",
    "An Active Directory relationship that holds by configuration. There is nothing to execute.": "Una relación de Active Directory que se cumple por configuración. No hay nada que ejecutar.",
    "Password recovered on {recovered_on} in an earlier assessment, unchanged since (password last set {password_set_on}), verified by sign-in in this assessment.": "La contraseña se recuperó el {recovered_on} en una evaluación previa. Sigue sin cambios (se fijó por última vez el {password_set_on}). La contraseña se comprobó iniciando sesión en esta evaluación.",
    "Password recovered on {recovered_on} in an earlier assessment, the key version unchanged since, verified by sign-in in this assessment.": "La contraseña se recuperó el {recovered_on} en una evaluación previa. La versión de la clave sigue sin cambios. La contraseña se comprobó iniciando sesión en esta evaluación.",
    "The recovered password matches the replicated hash.": "La contraseña recuperada coincide con el hash replicado.",
}


#: Privilege-tier copy of ``privilege_tier_labels``.
_TIER_LABELS: dict[str, Message] = {
    "Not graded": "Sin clasificar",
    "{names} and {count} more": "{names} y {count} más",
    "{names} and {last}": "{names} y {last}",
    "The other account{names} is a Tier 1 server or application administrator.": {
        "one": "La otra cuenta{names} es una cuenta de Tier 1 que administra servidores o aplicaciones.",
        "other": "Las otras {n} cuentas{names} son cuentas de Tier 1 que administran servidores o aplicaciones.",
    },
}


#: Tier and compromise-reach labels and glossary (``compromise_class``).
_COMPROMISE: dict[str, Message] = {
    "Domain Breaker": "Compromiso del dominio",
    "Tier 0 Control": "Control de Tier 0",
    "Privileged Escalator": "Grupo de escalada de Tier 0",
    "Compromise Enabler": "Facilitador del compromiso",
    "Critical Asset Access (post-exploitation pending)": "Acceso a un activo crítico (postexplotación pendiente)",
    "Unauthenticated Principal (null session)": "Entidad de seguridad sin autenticar (sesión nula)",
    "Standard": "Estándar",
    "Tier 0: Domain Control": "Tier 0 (control del dominio)",
    "Tier 0: Escalation-capable": "Tier 0 (con capacidad de escalada)",
    "Tier 1: Server / Application Admin": "Tier 1 (administración de servidores y aplicaciones)",
    "Tier 2: Standard": "Tier 2 (estándar)",
    "Path to full domain compromise, confirmed by configuration (reaches the domain itself)": "Ruta al compromiso total del dominio, confirmada por la configuración (llega al propio dominio)",
    "Control of a Tier 0 account, confirmed by configuration (no route on to the domain itself was found)": "Control de una cuenta de Tier 0, confirmado por la configuración (no se encontró ninguna ruta hasta el propio dominio)",
    "Control of a Tier 0 account, confirmed by configuration (this view lists routes up to Tier 0, so the route stops there)": "Control de una cuenta de Tier 0, confirmado por la configuración (esta vista lista las rutas hasta Tier 0, así que la ruta se detiene ahí)",
    "The path's final step takes control of a Tier 0 account or machine (such as Domain Admins, the built-in Administrator, krbtgt or a Domain Controller). This view stops every route at the first Tier 0 account it reaches, so it does not say whether the route goes on to the domain itself.": "El último paso de la ruta toma el control de una cuenta o un equipo de Tier 0 (como Domain Admins, la cuenta Administrator integrada, krbtgt o un controlador de dominio). Esta vista detiene cada ruta en la primera cuenta de Tier 0 que alcanza, así que no indica si la ruta continúa hasta el propio dominio.",
    "Foothold on a Tier 0 asset (control pending validation)": "Foothold en un activo de Tier 0 (control pendiente de validación)",
    "Control of a Tier 0 escalation group (one technique from domain)": "Control de un grupo de escalada de Tier 0 (a una técnica del dominio)",
    "Path that advances toward Tier 0, confirmed by configuration": "Ruta que avanza hacia Tier 0, confirmada por la configuración",
    "Unauthenticated reach": "Alcance sin autenticación",
    "Standard reach": "Alcance estándar",
    "Full domain compromise": "Compromiso total del dominio",
    "Tier 0 control": "Control de Tier 0",
    "Tier 0 foothold": "Foothold en Tier 0",
    "Tier 0 group takeover": "Toma de un grupo de Tier 0",
    "Stepping-stone to Tier 0": "Paso intermedio hacia Tier 0",
    "Domain Compromised": "Dominio comprometido",
    "Tier 0 Foothold": "Foothold en Tier 0",
    "Tier 0 Group Takeover": "Toma de un grupo de Tier 0",
    "Stepping Stone to Tier 0": "Paso intermedio hacia Tier 0",
    "Unauthenticated Reach": "Alcance sin autenticación",
    "Standard Reach": "Alcance estándar",
    "Domain Compromise Reachable": "Compromiso del dominio alcanzable",
    "Domain Admins, Enterprise Admins, BUILTIN\\Administrators, Domain Controllers, Schema Admins, krbtgt, the built-in Administrator (RID 500); Domain Controller computers.": "Domain Admins, Enterprise Admins, BUILTIN\\Administrators, Domain Controllers, Schema Admins, krbtgt, la cuenta Administrator integrada (RID 500) y los equipos que son controladores de dominio.",
    "Identity control plane. Compromise is immediate, one-step ownership of the domain.": "Plano de control de identidades. Comprometerlo da el control del dominio de inmediato, en un solo paso.",
    "Backup Operators, Account Operators, Server Operators, Print Operators, DnsAdmins, Cert Publishers, Key Admins, Group Policy Creator Owners, the read-only Domain Controller groups, and the Exchange privileged groups; the Certification Authority and certificate templates.": "Backup Operators, Account Operators, Server Operators, Print Operators, DnsAdmins, Cert Publishers, Key Admins, Group Policy Creator Owners, los grupos de controladores de dominio de solo lectura y los grupos privilegiados de Exchange, además de la entidad de certificación y las plantillas de certificado.",
    "Inside the Tier 0 boundary: not immediate domain ownership, but owns the forest through one known escalation technique (e.g. Backup Operators reading NTDS.dit).": "Dentro del límite de Tier 0. No da el control inmediato del dominio, aunque controla el bosque mediante una técnica de escalada conocida (por ejemplo, Backup Operators leyendo NTDS.dit).",
    "Most groups in this tier have a concrete single-step escalation to domain control. A small set (Cryptographic Operators, Distributed COM Users, Performance Log Users) is included for industry-tooling parity: they are flagged conservatively as Tier 0 even though no single-step domain-compromise technique is known for them today.": "La mayoría de los grupos de este tier tienen una escalada concreta de un solo paso hasta el control del dominio. Un pequeño conjunto (Cryptographic Operators, Distributed COM Users, Performance Log Users) se incluye por coherencia con las herramientas del sector. Se marcan como Tier 0 por prudencia, aunque hoy no se conoce ninguna técnica de un solo paso que comprometa el dominio desde ellos.",
    "Member servers (SQL, Exchange, SharePoint, line-of-business application servers) and the accounts that administer them.": "Servidores miembro (SQL, Exchange, SharePoint, servidores de aplicaciones de negocio) y las cuentas que los administran.",
    "Server and application plane. Controls business workloads and their data, but not the identity control plane.": "Plano de servidores y aplicaciones. Controla las cargas de trabajo del negocio y sus datos, pero no el plano de control de identidades.",
    "Tier 1 is inferred, not read from a fixed attribute: a machine is graded Tier 1 from its server role (operating system and published service names such as SQL or Exchange), and an account is graded Tier 1 when it holds full administrative control over a Tier 1 server. A server where ordinary users log on interactively (a Remote Desktop or Citrix host) is treated as Tier 2, and a server that administers a Domain Controller or other Tier 0 asset is treated as Tier 0. These inferences are conservative and customer-overridable.": "Tier 1 se deduce, porque no hay ningún atributo fijo que lo indique. Un equipo se clasifica como Tier 1 por su función de servidor (el sistema operativo y los nombres de servicio publicados, como SQL o Exchange), y una cuenta se clasifica como Tier 1 cuando tiene control administrativo total sobre un servidor de Tier 1. Un servidor en el que usuarios normales inician sesión de forma interactiva (un servidor de Escritorio remoto o de Citrix) se trata como Tier 2, y un servidor que administra un controlador de dominio u otro activo de Tier 0 se trata como Tier 0. Estas deducciones son prudentes y su organización puede corregirlas.",
    "Standard user accounts and workstations.": "Cuentas de usuario estándar y estaciones de trabajo.",
    "Standard user plane. No granted privilege over servers or the domain by membership alone. This is where an intrusion begins and what ADscan measures reach from.": "Plano de usuarios estándar. La pertenencia a grupos no concede por sí sola ningún privilegio sobre los servidores ni sobre el dominio. Aquí empieza una intrusión, y desde aquí mide ADscan el alcance.",
    "Confidence of each tier": "Grado de certeza de cada tier",
    "Tier 0 is determined deterministically from control-plane group membership and Domain Controller role, so it is a high-confidence classification. Tier 1 is inferred from server role and administrative control, because Active Directory has no fixed attribute for it; every Tier 1 verdict is a conservative inference and is customer-overridable.": "Tier 0 se determina sin ambigüedad a partir de la pertenencia a grupos del plano de control y de la función de controlador de dominio, así que es una clasificación de alta certeza. Tier 1 se deduce de la función de servidor y del control administrativo, porque Active Directory no tiene ningún atributo fijo para él. Cada clasificación de Tier 1 es una deducción prudente y su organización puede corregirla.",
    "How ADscan maps to Microsoft's tier model": "Cómo se corresponde ADscan con el modelo de tiers de Microsoft",
    "ADscan applies Microsoft's AD DS tier model. Tier 0 (the identity control plane) and Tier 1 (server and application administration) follow Microsoft's definitions directly. For Tier 2, ADscan uses the attack-path convention (every standard user account), because that is where an intrusion begins and what ADscan measures reach FROM. Microsoft's tier model is an administration framework; ADscan is an exposure framework, so the two describe the same boundary from different sides.": "ADscan aplica el modelo de tiers de AD DS de Microsoft. Tier 0 (el plano de control de identidades) y Tier 1 (la administración de servidores y aplicaciones) siguen directamente las definiciones de Microsoft. Para Tier 2, ADscan usa la convención de las rutas de ataque (todas las cuentas de usuario estándar), porque ahí empieza una intrusión y desde ahí mide ADscan el alcance. El modelo de tiers de Microsoft es un marco de administración y ADscan es un marco de exposición, así que ambos describen el mismo límite desde lados distintos.",
    "Enterprise Access Model mapping": "Correspondencia con el modelo de acceso empresarial",
    "For teams that use Microsoft's newer Enterprise Access Model, the tiers map as follows: Tier 0 corresponds to the Control plane, Tier 1 to the Management and Data/Workload plane, and Tier 2 to User and Application access. Tier 0/1/2 remains the primary label throughout this report.": "En las organizaciones que usan el modelo de acceso empresarial de Microsoft, más reciente, Tier 0 corresponde al plano de control, Tier 1 al plano de administración y al plano de datos y cargas de trabajo, y Tier 2 al acceso de usuarios y aplicaciones. Tier 0/1/2 sigue siendo la etiqueta principal en todo este informe.",
    "The path reaches the domain itself, typically by taking control of a Domain Admin or a Domain Controller and replicating every password in the directory, so the domain is fully compromised.": "La ruta llega al propio dominio, normalmente tomando el control de una cuenta de Domain Admins o de un controlador de dominio y replicando todas las contraseñas del directorio, así que el dominio queda totalmente comprometido.",
    "The path's final step takes control of a Tier 0 account or machine (such as Domain Admins, the built-in Administrator, krbtgt or a Domain Controller), but no route from there to the domain itself was found, for example because its replication rights were removed. It is reported apart from full domain compromise for that reason.": "El último paso de la ruta toma el control de una cuenta o un equipo de Tier 0 (como Domain Admins, la cuenta Administrator integrada, krbtgt o un controlador de dominio), pero no se encontró ninguna ruta desde ahí hasta el propio dominio, por ejemplo porque se le quitaron los derechos de replicación. Por eso se informa aparte del compromiso total del dominio.",
    "The path's final step lands an interactive session on a Tier 0 machine (for example remote access to a Domain Controller). Full control of that machine is the next step and is pending validation.": "El último paso de la ruta abre una sesión interactiva en un equipo de Tier 0 (por ejemplo, acceso remoto a un controlador de dominio). El control total de ese equipo es el paso siguiente y está pendiente de validación.",
    "The path's final step takes control of a Tier 0 escalation group (such as Backup Operators or DnsAdmins). Membership in that group reaches the domain through one further known technique.": "El último paso de la ruta toma el control de un grupo de escalada de Tier 0 (como Backup Operators o DnsAdmins). Pertenecer a ese grupo lleva al dominio mediante una técnica conocida más.",
    "The path's final step lands on a waypoint below Tier 0 that meaningfully advances toward domain compromise without yet reaching a Tier 0 asset.": "El último paso de la ruta llega a un punto intermedio por debajo de Tier 0 que acerca de forma clara al compromiso del dominio sin alcanzar todavía un activo de Tier 0.",
}


#: Cleanup vocabulary and instructions built from a record (``cleanup_taxonomy``).
_CLEANUP_LABELS: dict[str, Message] = {
    "Group membership": "Pertenencia a grupo",
    "File written on an assessed host": "Archivo escrito en un equipo evaluado",
    "File uploaded to an assessed host": "Archivo subido a un equipo evaluado",
    "User created": "Usuario creado",
    "Password reset": "Contraseña restablecida",
    "Certificate template modified": "Plantilla de certificado modificada",
    "Certificate template published": "Plantilla de certificado publicada",
    "Certificate issued by your CA": "Certificado emitido por su CA",
    "CA private key copied off the CA host": "Clave privada de la CA copiada fuera del servidor de la CA",
    "Forged certificate (outside your CA database)": "Certificado falsificado (fuera de la base de datos de su CA)",
    "Temporary service on the CA host": "Servicio temporal en el servidor de la CA",
    "Temporary key-backup file on the CA host": "Archivo temporal de copia de seguridad de la clave en el servidor de la CA",
    "ACL modified": "ACL modificada",
    "Shadow credentials": "Shadow credentials",
    "Access control entry added to the object": "Entrada de control de acceso añadida al objeto",
    "Object owner": "Propietario del objeto",
    "SPN (Kerberoast)": "SPN (Kerberoast)",
    "SPN moved between accounts": "SPN movido entre cuentas",
    "Machine account": "Cuenta de equipo",
    "Computer account": "Cuenta de equipo",
    "RBCD delegation": "Delegación RBCD",
    "ADIDNS record": "Registro de ADIDNS",
    "KeyCredentialLink": "KeyCredentialLink",
    "User principal name": "Nombre principal de usuario",
    "Certificate mapping attribute": "Atributo de asignación de certificado",
    "Attribute on the computer account ADscan created": "Atributo en la cuenta de equipo que creó ADscan",
    "Replication rights granted on the domain object": "Derechos de replicación concedidos sobre el objeto de dominio",
    "Group Policy object attribute": "Atributo de objeto de directiva de grupo",
    "Group Policy version file": "Archivo de versión de directiva de grupo",
    "Group Policy folder in SYSVOL": "Carpeta de directiva de grupo en SYSVOL",
    "Group Policy file in SYSVOL": "Archivo de directiva de grupo en SYSVOL",
    "Database administrator account": "Cuenta de administrador de base de datos",
    "Administrator account or Domain Admins membership": "Cuenta de administrador o pertenencia a Domain Admins",
    "Database CLR assembly": "Ensamblado CLR de base de datos",
    "Database CLR configuration": "Configuración CLR de base de datos",
    "Database command execution setting": "Opción de ejecución de comandos de base de datos",
    "Scheduled task created on an assessed host": "Tarea programada creada en un equipo evaluado",
    "Logon script path (scriptPath)": "Ruta del script de inicio de sesión (scriptPath)",
    "RODC password-replication policy (msDS-RevealOnDemandGroup)": "Directiva de replicación de contraseñas del RODC (msDS-RevealOnDemandGroup)",
    "Disabled account enabled": "Cuenta deshabilitada que se habilitó",
    "Deleted object restored from the AD Recycle Bin": "Objeto eliminado restaurado desde la Papelera de reciclaje de AD",
    "Protected-group mark left on an account": "Marca de grupo protegido que queda en una cuenta",
    "Certificate manager (officer) right on your CA": "Derecho de administrador de certificados en su CA",
    "Automatic rollback failed after retries": "La reversión automática falló tras varios reintentos",
    "No automatic rollback is possible": "No es posible una reversión automática",
    "Session ended before rollback completed": "La sesión terminó antes de completar la reversión",
    "The session ended during this change and its outcome could not be read back": (
        "La sesión terminó durante este cambio y no se pudo comprobar si llegó a aplicarse"
    ),
    "No usable rollback credential was available": "No había ninguna credencial utilizable para la reversión",
    "Original-state metadata was unavailable": "No se disponía de los metadatos del estado original",
    "Rollback was denied by the directory": "El directorio denegó la reversión",
    "Operator chose to keep the object instead of reverting it": "El operador decidió conservar el objeto en lugar de revertirlo",
    "Rollback ran, but a follow-up read could not confirm it": "La reversión se ejecutó, pero una lectura posterior no pudo confirmarla",
    "The previous password was not known, so it could not be put back": "No se conocía la contraseña anterior, así que no se pudo reponer",
    "Previous password restored. Its owner must change it once": "Contraseña anterior restaurada. Su propietario debe cambiarla una vez",
    "Not exploitable in this topology: the domain's only domain controller also hosts the certificate authority, and a host's authentication cannot be relayed back to itself.": "No es explotable en esta topología. El dominio tiene un solo controlador de dominio, que también aloja la entidad de certificación, y la autenticación de un equipo no se puede retransmitir hacia ese mismo equipo.",
    "Manual cleanup required": "Requiere limpieza manual",
    "Reverted (confirmed)": "Revertido (confirmado)",
    "Reverted": "Revertido",
    "Pending": "Pendiente",
    "Revert in progress": "Reversión en curso",
    "Retrying revert": "Reintentando la reversión",
    "Requires manual cleanup": "Requiere limpieza manual",
    "the best credential available then": "la mejor credencial disponible en ese momento",
    "will be revoked at the end of the run by {who}": "se revocará al final de la ejecución con {who}",
    "will be reverted at the end of the run by {who}": "se revertirá al final de la ejecución con {who}",
    "Pending, revoked at the end of the run by {who}": "Pendiente, se revocará al final de la ejecución con {who}",
    "Pending, reverted at the end of the run by {who}": "Pendiente, se revertirá al final de la ejecución con {who}",
    "a privileged account verified during the run": "una cuenta con privilegios verificada durante la ejecución",
    "This ACE granted directory-replication (DCSync) rights. ": "Esta ACE concedía derechos de replicación del directorio (DCSync). ",
    "This ACE granted write-DACL rights. ": "Esta ACE concedía derechos de escritura de la DACL. ",
    "This ACE granted full-control (GenericAll) rights. ": "Esta ACE concedía control total (GenericAll). ",
    "This ACE granted {rights} rights. ": "Esta ACE concedía derechos {rights}. ",
    "It granted directory-replication (DCSync) rights.": "Concedía derechos de replicación del directorio (DCSync).",
    "It granted write-DACL rights.": "Concedía derechos de escritura de la DACL.",
    "It granted full-control (GenericAll) rights.": "Concedía control total (GenericAll).",
    "This ACE granted full control (GenericAll) that the objects inside the organizational unit inherit. ": "Esta ACE concedía control total (GenericAll), que heredan los objetos de la unidad organizativa. ",
    "It granted full control (GenericAll) that the objects inside the organizational unit inherit.": "Concedía control total (GenericAll), que heredan los objetos de la unidad organizativa.",
    "It granted {rights} rights.": "Concedía derechos {rights}.",
    "the CA on {host}": "la CA de {host}",
    "this CA": "esta CA",
    "an assessment-chosen serial": "un número elegido por la evaluación",
    "its embedded expiry": "la fecha de caducidad que lleva incluida",
    "the object": "el objeto",
    "an object": "un objeto",
    "change": "cambio",
    "Certificate {details}.": "Certificado {details}.",
    "authenticates as {principal}": "que se autentica como {principal}",
    "issued from template {template}": "emitido con la plantilla {template}",
    "by {ca}": "por {ca}",
    "valid until {date}": "válido hasta {date}",
    "Manually revert the 'KIND' change on 'TARGET'.": "Revierta manualmente el cambio 'KIND' en 'TARGET'.",
    "An access control entry for {who} was added to {target} during the engagement.{granted} The command below removes every entry that account holds on the object, so confirm it has no legitimate rights there before running it.": "Durante la evaluación se añadió a {target} una entrada de control de acceso para {who}.{granted} El comando siguiente quita todas las entradas que esa cuenta tiene en el objeto, así que confirme antes de ejecutarlo que no tiene derechos legítimos en él.",
    "Then confirm the entries are gone. The check counts the entries that account still holds on the object and should print 0.": "Después, confirme que las entradas ya no existen. La comprobación cuenta las entradas que esa cuenta conserva en el objeto y debe mostrar 0.",
    "Read the values on {target}:": "Lea los valores de {target}.",
    "Then remove the one added during the engagement, by its exact value:": "Después, quite el valor añadido durante la evaluación indicando su valor exacto.",
    "A key credential (msDS-KeyCredentialLink) was added to {target} during the engagement. Remove that one value, and only that one, so any Windows Hello for Business or other key the object legitimately holds stays in place:": "Durante la evaluación se añadió una credencial de clave (msDS-KeyCredentialLink) a {target}. Quite ese valor y solo ese, para que se conserven las claves de Windows Hello para empresas u otras que el objeto tenga de forma legítima.",
    "Then confirm the value is gone:": "Después, confirme que el valor ya no existe.",
    "Resource-based constrained delegation was configured on {target} during the engagement, and the attribute was empty before. Clear it:": "Durante la evaluación se configuró la delegación restringida basada en recursos en {target}, y el atributo estaba vacío antes. Bórrelo.",
    "Then confirm it is empty:": "Después, confirme que está vacío.",
    "Resource-based constrained delegation was configured on {target} during the engagement. Review who may delegate to it and remove the account added during the engagement, keeping any delegation that was there before:": "Durante la evaluación se configuró la delegación restringida basada en recursos en {target}. Revise quién puede delegar en él y quite la cuenta añadida durante la evaluación, conservando cualquier delegación que ya existiera.",
    "If the attribute was empty before the engagement, clear it:": "Si el atributo estaba vacío antes de la evaluación, bórrelo.",
    "A change of type '{label}' was made to {target} during the engagement and is still in place. Review the object with its owner and restore its previous state:": "Durante la evaluación se hizo un cambio de tipo '{label}' en {target} y sigue aplicado. Revise el objeto con su propietario y restaure su estado anterior.",
    "Review msDS-KeyCredentialLink on the target and remove only the value that was added during the engagement. Do not clear the whole attribute unless the client has confirmed there are no legitimate Windows Hello for Business or other PKINIT credentials on the object.": "Revise msDS-KeyCredentialLink en el objeto de destino y quite solo el valor que se añadió durante la evaluación. No borre el atributo completo salvo que se haya confirmado que el objeto no tiene credenciales legítimas de Windows Hello para empresas ni otras credenciales PKINIT.",
}


#: Cleanup runbook templates (``cleanup_taxonomy.MANUAL_*``).
_CLEANUP_RUNBOOKS: dict[str, Message] = {
    (
        "A CLR assembly (ASSEMBLY) was loaded into the msdb database on TARGET during the engagement. Drop it as a sysadmin:\n"
        "  Invoke-Sqlcmd -ServerInstance 'TARGET' -Database msdb -Query \"DROP ASSEMBLY [ASSEMBLY];\""
    ): (
        "Durante la evaluación se cargó un ensamblado CLR (ASSEMBLY) en la base de datos msdb de TARGET. Elimínelo con una cuenta sysadmin.\n"
        "  Invoke-Sqlcmd -ServerInstance 'TARGET' -Database msdb -Query \"DROP ASSEMBLY [ASSEMBLY];\""
    ),
    (
        "A SQL Server setting (OPTION) was changed on TARGET during the engagement. Set it back to its previous value as a sysadmin:\n"
        "  Invoke-Sqlcmd -ServerInstance 'TARGET' -Query \"EXEC sp_configure 'OPTION', ORIGINAL_VALUE; RECONFIGURE;\"\n"
        "Then confirm the running value:\n"
        "  Invoke-Sqlcmd -ServerInstance 'TARGET' -Query \"EXEC sp_configure 'OPTION';\""
    ): (
        "Durante la evaluación se cambió una opción de SQL Server (OPTION) en TARGET. Devuélvala a su valor anterior con una cuenta sysadmin.\n"
        "  Invoke-Sqlcmd -ServerInstance 'TARGET' -Query \"EXEC sp_configure 'OPTION', ORIGINAL_VALUE; RECONFIGURE;\"\n"
        "Después, confirme el valor en uso.\n"
        "  Invoke-Sqlcmd -ServerInstance 'TARGET' -Query \"EXEC sp_configure 'OPTION';\""
    ),
    (
        "A certificate mapping (altSecurityIdentities) was written on TARGET during the engagement. Read the attribute and remove the value added during the engagement:\n"
        "  Get-ADObject -Identity (Get-ADObject -LDAPFilter '(sAMAccountName=TARGET)').DistinguishedName -Properties altSecurityIdentities\n"
        "  Set-ADObject -Identity (Get-ADObject -LDAPFilter '(sAMAccountName=TARGET)').DistinguishedName -Remove @{altSecurityIdentities='MAPPING'}"
    ): (
        "Durante la evaluación se escribió una asignación de certificado (altSecurityIdentities) en TARGET. Lea el atributo y quite el valor añadido durante la evaluación.\n"
        "  Get-ADObject -Identity (Get-ADObject -LDAPFilter '(sAMAccountName=TARGET)').DistinguishedName -Properties altSecurityIdentities\n"
        "  Set-ADObject -Identity (Get-ADObject -LDAPFilter '(sAMAccountName=TARGET)').DistinguishedName -Remove @{altSecurityIdentities='MAPPING'}"
    ),
    (
        "A certificate was forged offline during the assessment using the compromised CA private key, and it authenticates as FORGED_IDENTITY. Because it was signed outside the CA, it has NO enrollment request, does NOT appear in the CA database, and the normal revocation procedure cannot reach it: there is no request id or database row to revoke. Its serial number (SERIAL_NUMBER) was chosen by the assessment.\n"
        "  1. You cannot revoke this certificate individually. It stays usable for authentication until it expires (valid until VALID_UNTIL) OR until the signing CA key it was forged with is retired.\n"
        "  2. Retire the compromised CA key as described in the CA private-key remediation. That is the only action that invalidates this forged certificate.\n"
        "  3. Reset the password of the impersonated account (FORGED_IDENTITY) so any Kerberos material already obtained with the forged certificate stops granting access, and review Event 4768 (a Kerberos ticket was requested) with a certificate mapping to that account from unexpected hosts:\n"
        "     Set-ADAccountPassword -Identity 'FORGED_IDENTITY' -Reset -NewPassword (Read-Host -AsSecureString 'New password')"
    ): (
        "Durante la evaluación se falsificó un certificado sin conexión con la clave privada comprometida de la CA, y ese certificado se autentica como FORGED_IDENTITY. Como se firmó fuera de la CA, no tiene solicitud de inscripción ni aparece en la base de datos de la CA, y el procedimiento normal de revocación no lo alcanza, porque no hay identificador de solicitud ni fila que revocar. Su número de serie (SERIAL_NUMBER) lo eligió la evaluación.\n"
        "  1. Este certificado no se puede revocar de forma individual. Sirve para autenticarse hasta que caduque (válido hasta VALID_UNTIL) o hasta que se retire la clave de firma de la CA con la que se falsificó.\n"
        "  2. Retire la clave comprometida de la CA como se describe en la remediación de la clave privada de la CA. Es la única acción que invalida este certificado falsificado.\n"
        "  3. Restablezca la contraseña de la cuenta suplantada (FORGED_IDENTITY) para que el material de Kerberos ya obtenido con el certificado falsificado deje de dar acceso, y revise los eventos 4768 (se solicitó un ticket de Kerberos) con un certificado asignado a esa cuenta desde equipos inesperados.\n"
        "     Set-ADAccountPassword -Identity 'FORGED_IDENTITY' -Reset -NewPassword (Read-Host -AsSecureString 'New password')"
    ),
    (
        "A database or host account (TARGET) was created during the engagement. Delete it with an administrator account:\n"
        "  Remove-ADUser -Identity 'TARGET' -Confirm:$false\n"
        "For a host-local account instead of a domain one, run this on the host:\n"
        "  Remove-LocalUser -Name 'TARGET'"
    ): (
        "Durante la evaluación se creó una cuenta de base de datos o de equipo (TARGET). Elimínela con una cuenta de administrador.\n"
        "  Remove-ADUser -Identity 'TARGET' -Confirm:$false\n"
        "Si es una cuenta local del equipo y no del dominio, ejecute esto en el propio equipo.\n"
        "  Remove-LocalUser -Name 'TARGET'"
    ),
    (
        "A logon script staged during the engagement resets this account's password the next time the user who runs it logs on. Check whether the reset ran:\n"
        "  Get-ADUser -Identity TARGET -Properties PasswordLastSet\n"
        "If PasswordLastSet is later than the time the script was staged, the previous password is gone; reset it to a value the client controls:\n"
        "  Set-ADAccountPassword -Identity TARGET -Reset -NewPassword (ConvertTo-SecureString 'NewPass' -AsPlainText -Force)"
    ): (
        "Un script de inicio de sesión preparado durante la evaluación restablece la contraseña de esta cuenta la próxima vez que inicie sesión el usuario que lo ejecuta. Compruebe si el restablecimiento ya se produjo.\n"
        "  Get-ADUser -Identity TARGET -Properties PasswordLastSet\n"
        "Si PasswordLastSet es posterior al momento en que se preparó el script, la contraseña anterior ya no existe. Restablézcala con un valor que controle su organización.\n"
        "  Set-ADAccountPassword -Identity TARGET -Reset -NewPassword (ConvertTo-SecureString 'NewPass' -AsPlainText -Force)"
    ),
    (
        "A scheduled task (TASK_NAME) was registered on ARTIFACT_HOST during the engagement to run a command, and ADscan could not confirm it was removed. Remove it with local administrator rights on that host:\n"
        "  1. Confirm it exists:\n"
        '     Get-ScheduledTask -TaskName "TASK_NAME" -CimSession "ARTIFACT_HOST"\n'
        "  2. Delete it:\n"
        '     Unregister-ScheduledTask -TaskName "TASK_NAME" -CimSession "ARTIFACT_HOST" -Confirm:$false\n'
        "  3. Review Event ID 4698 (a scheduled task was created) on ARTIFACT_HOST around the assessment window and confirm no other unexpected task remains."
    ): (
        "Durante la evaluación se registró una tarea programada (TASK_NAME) en ARTIFACT_HOST para ejecutar un comando, y ADscan no pudo confirmar que se eliminara. Elimínela con derechos de administrador local en ese equipo.\n"
        "  1. Confirme que existe.\n"
        '     Get-ScheduledTask -TaskName "TASK_NAME" -CimSession "ARTIFACT_HOST"\n'
        "  2. Elimínela.\n"
        '     Unregister-ScheduledTask -TaskName "TASK_NAME" -CimSession "ARTIFACT_HOST" -Confirm:$false\n'
        "  3. Revise el evento 4698 (se creó una tarea programada) en ARTIFACT_HOST durante el periodo de la evaluación y confirme que no queda ninguna otra tarea inesperada."
    ),
    (
        "A temporary Windows service (SERVICE_NAME) was created on the CA host (CA_HOST) to run the key-backup command, and ADscan could not confirm it was removed. Remove it manually with local administrator rights on that host:\n"
        "  1. Confirm it exists:\n"
        '     Get-Service -ComputerName "CA_HOST" -Name "SERVICE_NAME"\n'
        "  2. Delete it:\n"
        '     sc.exe \\\\CA_HOST delete "SERVICE_NAME"\n'
        "  3. Review Event ID 7045 (a service was installed in the system) on CA_HOST around the assessment window and confirm no other unexpected service remains."
    ): (
        "Se creó un servicio temporal de Windows (SERVICE_NAME) en el servidor de la CA (CA_HOST) para ejecutar la copia de seguridad de la clave, y ADscan no pudo confirmar que se eliminara. Elimínelo manualmente con derechos de administrador local en ese equipo.\n"
        "  1. Confirme que existe.\n"
        '     Get-Service -ComputerName "CA_HOST" -Name "SERVICE_NAME"\n'
        "  2. Elimínelo.\n"
        '     sc.exe \\\\CA_HOST delete "SERVICE_NAME"\n'
        "  3. Revise el evento 7045 (se instaló un servicio en el sistema) en CA_HOST durante el periodo de la evaluación y confirme que no queda ningún otro servicio inesperado."
    ),
    (
        "ADscan wrote the file ARTIFACT_PATH on ARTIFACT_HOST while running the technique, and could not confirm it was deleted afterwards. A process dump or a saved registry hive holds credential material that is readable by anyone who can read the file, so remove it before the host returns to normal use. Local administrator rights on that host are enough:\n"
        "  1. Confirm the file is still there:\n"
        '     Test-Path "ARTIFACT_PATH"\n'
        "  2. Delete it:\n"
        '     Remove-Item -Path "ARTIFACT_PATH" -Force\n'
        "  3. Confirm it is gone (this must return False):\n"
        '     Test-Path "ARTIFACT_PATH"\n'
        "  4. Review the rest of the temporary directory for anything else left from the assessment window:\n"
        "     Get-ChildItem 'C:\\Windows\\Temp' | Sort-Object LastWriteTime -Descending | Select-Object -First 20"
    ): (
        "ADscan escribió el archivo ARTIFACT_PATH en ARTIFACT_HOST al ejecutar la técnica y no pudo confirmar que se borrara después. Un volcado de proceso o un subárbol del registro guardado contiene credenciales que puede leer cualquiera con acceso al archivo, así que elimínelo antes de que el equipo vuelva a su uso normal. Bastan derechos de administrador local en ese equipo.\n"
        "  1. Confirme que el archivo sigue ahí.\n"
        '     Test-Path "ARTIFACT_PATH"\n'
        "  2. Elimínelo.\n"
        '     Remove-Item -Path "ARTIFACT_PATH" -Force\n'
        "  3. Confirme que ya no existe (debe devolver False).\n"
        '     Test-Path "ARTIFACT_PATH"\n'
        "  4. Revise el resto del directorio temporal por si queda algo más del periodo de la evaluación.\n"
        "     Get-ChildItem 'C:\\Windows\\Temp' | Sort-Object LastWriteTime -Descending | Select-Object -First 20"
    ),
    (
        "An attribute was written on the computer account TARGET, which the assessment created. Deleting that computer account removes the change:\n"
        "  Remove-ADComputer -Identity 'TARGET' -Confirm:$false"
    ): (
        "Se escribió un atributo en la cuenta de equipo TARGET, que creó la propia evaluación. Al eliminar esa cuenta de equipo desaparece el cambio.\n"
        "  Remove-ADComputer -Identity 'TARGET' -Confirm:$false"
    ),
    (
        "Clear or restore msDS-AllowedToActOnBehalfOfOtherIdentity on the target:\n"
        "  Set-ADComputer -Identity TARGET -Clear 'msDS-AllowedToActOnBehalfOfOtherIdentity'"
    ): (
        "Borre o restaure msDS-AllowedToActOnBehalfOfOtherIdentity en el objeto de destino.\n"
        "  Set-ADComputer -Identity TARGET -Clear 'msDS-AllowedToActOnBehalfOfOtherIdentity'"
    ),
    (
        "Delete the account created during the engagement with a privileged account:\n"
        "  Remove-ADUser -Identity 'TARGET' -Confirm:$false\n"
        "For a host-local account instead of a domain one, run this on the host:\n"
        "  Remove-LocalUser -Name 'TARGET'\n"
        "Then confirm a domain account is gone. The check should return nothing:\n"
        "  Get-ADUser -Filter \"sAMAccountName -eq 'TARGET'\""
    ): (
        "Elimine con una cuenta con privilegios la cuenta creada durante la evaluación.\n"
        "  Remove-ADUser -Identity 'TARGET' -Confirm:$false\n"
        "Si es una cuenta local del equipo y no del dominio, ejecute esto en el propio equipo.\n"
        "  Remove-LocalUser -Name 'TARGET'\n"
        "Después, confirme que la cuenta de dominio ya no existe. La comprobación no debe devolver nada.\n"
        "  Get-ADUser -Filter \"sAMAccountName -eq 'TARGET'\""
    ),
    (
        "Directory replication rights were granted to TRUSTEE on the domain object during the engagement. Remove them. This removes every permission the trustee holds on the domain object, so confirm it has no legitimate rights there first.\n"
        "  Import-Module ActiveDirectory\n"
        "  dsacls (Get-ADDomain).DistinguishedName /R 'TRUSTEE'\n"
        "Then confirm the entries are gone. The check counts the entries the trustee still holds on the domain object and should print 0.\n"
        "  @((Get-Acl \"AD:$((Get-ADDomain).DistinguishedName)\").Access | Where-Object { $_.IdentityReference -like '*TRUSTEE_NAME*' }).Count"
    ): (
        "Durante la evaluación se concedieron a TRUSTEE derechos de replicación del directorio sobre el objeto de dominio. Quítelos. Este comando quita todos los permisos que esa entidad de seguridad tiene sobre el objeto de dominio, así que confirme antes que no tiene derechos legítimos en él.\n"
        "  Import-Module ActiveDirectory\n"
        "  dsacls (Get-ADDomain).DistinguishedName /R 'TRUSTEE'\n"
        "Después, confirme que las entradas ya no existen. La comprobación cuenta las entradas que esa entidad de seguridad conserva sobre el objeto de dominio y debe mostrar 0.\n"
        "  @((Get-Acl \"AD:$((Get-ADDomain).DistinguishedName)\").Access | Where-Object { $_.IdentityReference -like '*TRUSTEE_NAME*' }).Count"
    ),
    (
        "Disable the account again. It was disabled before the engagement:\n"
        "  Disable-ADAccount -Identity 'TARGET'\n"
        "Then verify the change. Enabled should read False:\n"
        "  Get-ADObject -LDAPFilter '(sAMAccountName=TARGET)' -Properties userAccountControl"
    ): (
        "Vuelva a deshabilitar la cuenta. Estaba deshabilitada antes de la evaluación.\n"
        "  Disable-ADAccount -Identity 'TARGET'\n"
        "Después, compruebe el cambio. Enabled debe mostrar False.\n"
        "  Get-ADObject -LDAPFilter '(sAMAccountName=TARGET)' -Properties userAccountControl"
    ),
    (
        "Remove the ADIDNS record created during the engagement:\n"
        "  Remove-DnsServerResourceRecord -ZoneName 'ZONE' -Name 'RECORD' -RRType A -Force"
    ): (
        "Quite el registro de ADIDNS creado durante la evaluación.\n"
        "  Remove-DnsServerResourceRecord -ZoneName 'ZONE' -Name 'RECORD' -RRType A -Force"
    ),
    (
        "Remove the Issue and Manage Certificates permission granted to TARGET on the certificate authority: open the Certification Authority console (certsrv.msc) on the CA host, then Properties > Security, select the account and clear 'Issue and Manage Certificates'. Then confirm the account no longer holds it. Run this on the CA host:\n"
        "  certutil -getreg CA\\Security"
    ): (
        "Quite a TARGET el permiso Issue and Manage Certificates que se le concedió en la entidad de certificación. Abra la consola de la entidad de certificación (certsrv.msc) en el servidor de la CA, vaya a Properties > Security, seleccione la cuenta y desmarque 'Issue and Manage Certificates'. Después, confirme que la cuenta ya no lo tiene. Ejecute esto en el servidor de la CA.\n"
        "  certutil -getreg CA\\Security"
    ),
    (
        "Remove the access control entry added during the engagement. RIGHTS_NOTEThis removes every ACE the trustee holds on the object, so confirm the trustee has no legitimate rights on it before running it.\n"
        "  Import-Module ActiveDirectory\n"
        '  dsacls "OBJECT_DN" /R "TRUSTEE"\n'
        "Then confirm the entry is gone. The check counts the entries the trustee still holds on the object and should print 0.\n"
        "  @((Get-Acl \"AD:OBJECT_DN\").Access | Where-Object { $_.IdentityReference -like '*TRUSTEE_NAME*' }).Count"
    ): (
        "Quite la entrada de control de acceso añadida durante la evaluación. RIGHTS_NOTEEste comando quita todas las ACE que esa entidad de seguridad tiene en el objeto, así que confirme antes de ejecutarlo que no tiene derechos legítimos sobre él.\n"
        "  Import-Module ActiveDirectory\n"
        '  dsacls "OBJECT_DN" /R "TRUSTEE"\n'
        "Después, confirme que la entrada ya no existe. La comprobación cuenta las entradas que esa entidad de seguridad conserva en el objeto y debe mostrar 0.\n"
        "  @((Get-Acl \"AD:OBJECT_DN\").Access | Where-Object { $_.IdentityReference -like '*TRUSTEE_NAME*' }).Count"
    ),
    (
        "Remove the group member added during the engagement manually:\n"
        "  Remove-ADGroupMember -Identity 'GROUP' -Members 'MEMBER' -Confirm:$false"
    ): (
        "Quite manualmente el miembro del grupo añadido durante la evaluación.\n"
        "  Remove-ADGroupMember -Identity 'GROUP' -Members 'MEMBER' -Confirm:$false"
    ),
    (
        "Remove the injected service principal name manually:\n"
        "  Set-ADUser -Identity TARGET -ServicePrincipalNames @{Remove='SPN'}\n"
        "For a computer account, use this instead:\n"
        "  Set-ADComputer -Identity TARGET -ServicePrincipalNames @{Remove='SPN'}"
    ): (
        "Quite manualmente el nombre de entidad de seguridad de servicio insertado.\n"
        "  Set-ADUser -Identity TARGET -ServicePrincipalNames @{Remove='SPN'}\n"
        "Si es una cuenta de equipo, use esto en su lugar.\n"
        "  Set-ADComputer -Identity TARGET -ServicePrincipalNames @{Remove='SPN'}"
    ),
    (
        "Remove the machine account created during the engagement with a privileged account:\n"
        "  Remove-ADComputer -Identity 'TARGET' -Confirm:$false"
    ): (
        "Elimine con una cuenta con privilegios la cuenta de equipo creada durante la evaluación.\n"
        "  Remove-ADComputer -Identity 'TARGET' -Confirm:$false"
    ),
    (
        "Restore msDS-KeyCredentialLink on the target to its prior value list, removing the value added during the engagement:\n"
        "  Get-ADObject TARGET -Properties msDS-KeyCredentialLink\n"
        "Clear the whole attribute only if it was empty before the engagement:\n"
        "  Set-ADObject TARGET -Clear 'msDS-KeyCredentialLink'"
    ): (
        "Restaure en el objeto de destino la lista de valores anterior de msDS-KeyCredentialLink y quite el valor añadido durante la evaluación.\n"
        "  Get-ADObject TARGET -Properties msDS-KeyCredentialLink\n"
        "Borre el atributo completo solo si estaba vacío antes de la evaluación.\n"
        "  Set-ADObject TARGET -Clear 'msDS-KeyCredentialLink'"
    ),
    (
        "Restore the original owner of TARGET. The commands below write the owner only, so the object's permissions stay as they are. Run them as a domain administrator.\n"
        "  Import-Module ActiveDirectory\n"
        "  $dn = (Get-ADObject -LDAPFilter '(|(sAMAccountName=TARGET)(name=TARGET))').DistinguishedName\n"
        '  $entry = [ADSI]"LDAP://$dn"\n'
        "  $entry.psbase.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Owner\n"
        "  $entry.psbase.ObjectSecurity.SetOwner([System.Security.Principal.NTAccount]'ORIGINAL_OWNER')\n"
        "  $entry.psbase.CommitChanges()\n"
        "Then confirm the owner. The check should print ORIGINAL_OWNER.\n"
        '  ([ADSI]"LDAP://$dn").psbase.ObjectSecurity.GetOwner([System.Security.Principal.NTAccount]).Value'
    ): (
        "Restaure el propietario original de TARGET. Los comandos siguientes solo escriben el propietario, así que los permisos del objeto no cambian. Ejecútelos como administrador del dominio.\n"
        "  Import-Module ActiveDirectory\n"
        "  $dn = (Get-ADObject -LDAPFilter '(|(sAMAccountName=TARGET)(name=TARGET))').DistinguishedName\n"
        '  $entry = [ADSI]"LDAP://$dn"\n'
        "  $entry.psbase.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Owner\n"
        "  $entry.psbase.ObjectSecurity.SetOwner([System.Security.Principal.NTAccount]'ORIGINAL_OWNER')\n"
        "  $entry.psbase.CommitChanges()\n"
        "Después, confirme el propietario. La comprobación debe mostrar ORIGINAL_OWNER.\n"
        '  ([ADSI]"LDAP://$dn").psbase.ObjectSecurity.GetOwner([System.Security.Principal.NTAccount]).Value'
    ),
    (
        "The CA private key was written to a temporary file on the CA host during the backup (PFX_PATH), protected only by a fixed, publicly-known password, and ADscan could not confirm the file was deleted. Anyone who can read it recovers the CA signing key. Remove it with local administrator rights on the CA host:\n"
        "  1. Delete the file (and the parent working directory if present):\n"
        '     Remove-Item -Path "PFX_PATH" -Force\n'
        "  2. Search the working directory for any leftover key material:\n"
        "     Get-ChildItem 'C:\\Windows\\Tasks' -Include *.p12,*.pfx -Recurse\n"
        "  3. Because the file held the CA signing key under a known password, treat the CA key as exposed and follow the CA private-key remediation even if the file is already gone."
    ): (
        "Durante la copia de seguridad, la clave privada de la CA se escribió en un archivo temporal del servidor de la CA (PFX_PATH), protegido solo por una contraseña fija y conocida públicamente, y ADscan no pudo confirmar que el archivo se borrara. Quien pueda leerlo obtiene la clave de firma de la CA. Elimínelo con derechos de administrador local en el servidor de la CA.\n"
        "  1. Elimine el archivo (y el directorio de trabajo que lo contiene, si existe).\n"
        '     Remove-Item -Path "PFX_PATH" -Force\n'
        "  2. Busque en el directorio de trabajo cualquier resto de material de claves.\n"
        "     Get-ChildItem 'C:\\Windows\\Tasks' -Include *.p12,*.pfx -Recurse\n"
        "  3. Como el archivo contenía la clave de firma de la CA protegida con una contraseña conocida, trate la clave de la CA como expuesta y siga la remediación de la clave privada de la CA aunque el archivo ya no exista."
    ),
    (
        "The Group Policy object TARGET was changed during the engagement to run an immediate scheduled task. Remove the task from the policy and confirm the policy no longer carries it:\n"
        "  Get-GPO -Guid 'GPO_GUID' | Format-List DisplayName, ModificationTime\n"
        "Open the policy in the Group Policy Management console (gpmc.msc), go to Preferences > Control Panel Settings > Scheduled Tasks, and delete the task added during the engagement. Then run a policy update on an affected host:\n"
        "  gpupdate /force"
    ): (
        "Durante la evaluación se modificó el objeto de directiva de grupo TARGET para ejecutar una tarea programada inmediata. Quite la tarea de la directiva y confirme que la directiva ya no la incluye.\n"
        "  Get-GPO -Guid 'GPO_GUID' | Format-List DisplayName, ModificationTime\n"
        "Abra la directiva en la consola de administración de directivas de grupo (gpmc.msc), vaya a Preferences > Control Panel Settings > Scheduled Tasks y elimine la tarea añadida durante la evaluación. Después, actualice la directiva en un equipo afectado.\n"
        "  gpupdate /force"
    ),
    (
        "The certificate template TARGET was modified during the engagement. Read its current settings and compare them with your change records or a backup of the template:\n"
        "  Get-ADObject -SearchBase ('CN=Certificate Templates,CN=Public Key Services,CN=Services,' + (Get-ADRootDSE).configurationNamingContext) -LDAPFilter '(cn=TARGET)' -Properties *\n"
        "Restore the changed attributes (enrollment flags, extended key usages, permissions) in the Certificate Templates console (certtmpl.msc)."
    ): (
        "Durante la evaluación se modificó la plantilla de certificado TARGET. Lea su configuración actual y compárela con sus registros de cambios o con una copia de seguridad de la plantilla.\n"
        "  Get-ADObject -SearchBase ('CN=Certificate Templates,CN=Public Key Services,CN=Services,' + (Get-ADRootDSE).configurationNamingContext) -LDAPFilter '(cn=TARGET)' -Properties *\n"
        "Restaure los atributos modificados (marcas de inscripción, usos mejorados de clave, permisos) en la consola de plantillas de certificado (certtmpl.msc)."
    ),
    (
        "The certificate template TARGET was published on your certification authority during the engagement. If it was not published before, remove it from the CA's issued templates. Run this on the CA host:\n"
        "  certutil -SetCATemplates -TARGET\n"
        "Then confirm it is no longer listed:\n"
        "  certutil -CATemplates"
    ): (
        "Durante la evaluación se publicó la plantilla de certificado TARGET en su entidad de certificación. Si no estaba publicada antes, quítela de las plantillas que emite la CA. Ejecute esto en el servidor de la CA.\n"
        "  certutil -SetCATemplates -TARGET\n"
        "Después, confirme que ya no aparece en la lista.\n"
        "  certutil -CATemplates"
    ),
    (
        "The logon script (scriptPath) of TARGET was overwritten during the engagement so that a script runs the next time an affected user logs on. Restore it with a privileged account:\n"
        "  1. Read the current value:\n"
        "     Get-ADUser -Identity 'TARGET' -Properties scriptPath | Select-Object scriptPath\n"
        "  2. Clear it if the account had no logon script before:\n"
        "     Set-ADUser -Identity 'TARGET' -Clear scriptPath\n"
        "     If it had one, set it back to the original value instead:\n"
        "     Set-ADUser -Identity 'TARGET' -ScriptPath 'ORIGINAL_SCRIPT'\n"
        "  3. Remove the staged script file from the NETLOGON share and confirm it is gone."
    ): (
        "Durante la evaluación se sobrescribió el script de inicio de sesión (scriptPath) de TARGET para que se ejecute un script la próxima vez que inicie sesión un usuario afectado. Restáurelo con una cuenta con privilegios.\n"
        "  1. Lea el valor actual.\n"
        "     Get-ADUser -Identity 'TARGET' -Properties scriptPath | Select-Object scriptPath\n"
        "  2. Bórrelo si la cuenta no tenía script de inicio de sesión antes.\n"
        "     Set-ADUser -Identity 'TARGET' -Clear scriptPath\n"
        "     Si tenía uno, restablezca en su lugar el valor original:\n"
        "     Set-ADUser -Identity 'TARGET' -ScriptPath 'ORIGINAL_SCRIPT'\n"
        "  3. Quite del recurso compartido NETLOGON el archivo del script preparado y confirme que ya no existe."
    ),
    (
        "The password of TARGET was reset during the engagement and its previous value is no longer in place. Coordinate with the account's owner, then set a password they control:\n"
        "  Set-ADAccountPassword -Identity 'TARGET' -Reset -NewPassword (Read-Host -AsSecureString 'New password')\n"
        "For an account a person signs in with, require a new password at the next sign-in:\n"
        "  Set-ADUser -Identity 'TARGET' -ChangePasswordAtLogon $true\n"
        "Then confirm the reset. PasswordLastSet should be later than the engagement:\n"
        "  Get-ADUser -Identity 'TARGET' -Properties PasswordLastSet"
    ): (
        "Durante la evaluación se restableció la contraseña de TARGET y su valor anterior ya no está vigente. Coordínese con el propietario de la cuenta y establezca una contraseña que controle.\n"
        "  Set-ADAccountPassword -Identity 'TARGET' -Reset -NewPassword (Read-Host -AsSecureString 'New password')\n"
        "Si una persona inicia sesión con esta cuenta, exija una contraseña nueva en el siguiente inicio de sesión.\n"
        "  Set-ADUser -Identity 'TARGET' -ChangePasswordAtLogon $true\n"
        "Después, confirme el restablecimiento. PasswordLastSet debe ser posterior a la evaluación.\n"
        "  Get-ADUser -Identity 'TARGET' -Properties PasswordLastSet"
    ),
    (
        "The password of TARGET was reset during the engagement and then put back from its stored hash, so the account's owner can sign in with the previous password again. A hash cannot rebuild the account's Kerberos AES keys, so ask the owner to change the password once, or set one they control:\n"
        "  Set-ADUser -Identity 'TARGET' -ChangePasswordAtLogon $true\n"
        "Then confirm the change. PasswordLastSet should be later than the engagement:\n"
        "  Get-ADUser -Identity 'TARGET' -Properties PasswordLastSet"
    ): (
        "Durante la evaluación se restableció la contraseña de TARGET y después se repuso a partir de su hash almacenado, así que su propietario puede volver a iniciar sesión con la contraseña anterior. Un hash no permite reconstruir las claves AES de Kerberos de la cuenta, así que pida al propietario que cambie la contraseña una vez, o establezca una que controle.\n"
        "  Set-ADUser -Identity 'TARGET' -ChangePasswordAtLogon $true\n"
        "Después, confirme el cambio. PasswordLastSet debe ser posterior a la evaluación.\n"
        "  Get-ADUser -Identity 'TARGET' -Properties PasswordLastSet"
    ),
    (
        "The permissions of TARGET were changed during the engagement. List the access control entries and remove the ones added during the engagement:\n"
        "  $dn = (Get-ADObject -LDAPFilter '(|(sAMAccountName=TARGET)(name=TARGET))').DistinguishedName\n"
        '  (Get-Acl "AD:$dn").Access | Format-Table IdentityReference, ActiveDirectoryRights, AccessControlType'
    ): (
        "Durante la evaluación se cambiaron los permisos de TARGET. Enumere las entradas de control de acceso y quite las añadidas durante la evaluación.\n"
        "  $dn = (Get-ADObject -LDAPFilter '(|(sAMAccountName=TARGET)(name=TARGET))').DistinguishedName\n"
        '  (Get-Acl "AD:$dn").Access | Format-Table IdentityReference, ActiveDirectoryRights, AccessControlType'
    ),
    (
        "The private key of this certification authority (CA_IDENTITY) was copied off the CA host during the assessment. A copy of a CA signing key outside your control is a permanent compromise of the CA: anyone holding it can forge a certificate that your PKI will trust for ANY identity in the forest, including Domain Admins and domain controllers, with no enrollment request and no record in the CA database. Deleting files or revoking individual certificates does NOT undo this; the only remediation is to retire the compromised key.\n"
        "  1. Treat this CA's key as compromised and plan a maintenance window: retiring a CA certificate invalidates every certificate it issued.\n"
        "  2. Back up the CA database, then stand up a replacement CA with a NEW key pair. Do not reuse the key or its backup:\n"
        '     certutil -config "CA_CONFIG" -backupDB "C:\\CA-DB-Backup"\n'
        "  3. Retire the compromised CA certificate (revoke it at its parent for a subordinate CA, or roll out a new root and trust chain for a root CA), then publish a fresh CRL so domain members learn of it:\n"
        '     certutil -config "CA_CONFIG" -CRL\n'
        "  4. Once migration is complete, remove the old CA certificate from the trusted root/intermediate stores and from the NTAuthCertificates object in the forest Configuration partition, by its thumbprint. Deleting it from a server's local NTAuth copy leaves that object unchanged. Each domain controller keeps accepting the certificate until its own copy is refreshed, so run the last command on every one:\n"
        '     $ntauth = "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"\n'
        "     $old = (Get-ADObject $ntauth -Properties cACertificate).cACertificate | Where-Object { (New-Object Security.Cryptography.X509Certificates.X509Certificate2 (,$_)).Thumbprint -eq '<THUMBPRINT>' }\n"
        "     Set-ADObject $ntauth -Remove @{cACertificate = $old}\n"
        "     certutil -pulse\n"
        "  5. Because a forged certificate can carry any identity, once the new PKI is trusted reset the krbtgt account password twice and reset the passwords of privileged accounts (Domain Admins, Enterprise Admins) and domain controller machine accounts.\n"
        "Until the compromised key is retired, assume any certificate-based authentication in the forest can be spoofed."
    ): (
        "Durante la evaluación se copió fuera del servidor de la CA la clave privada de esta entidad de certificación (CA_IDENTITY). Una copia de la clave de firma de una CA fuera de su control compromete la CA de forma permanente. Quien la tenga puede falsificar, sin solicitud de inscripción y sin dejar registro en la base de datos de la CA, un certificado para cualquier identidad del bosque, incluidos Domain Admins y los controladores de dominio, y su PKI confiará en él. Borrar archivos o revocar certificados concretos no lo deshace. La única remediación es retirar la clave comprometida.\n"
        "  1. Trate la clave de esta CA como comprometida y planifique una ventana de mantenimiento, porque retirar el certificado de una CA invalida todos los certificados que emitió.\n"
        "  2. Haga una copia de seguridad de la base de datos de la CA y monte una CA de sustitución con un par de claves nuevo. No reutilice la clave ni su copia de seguridad.\n"
        '     certutil -config "CA_CONFIG" -backupDB "C:\\CA-DB-Backup"\n'
        "  3. Retire el certificado comprometido de la CA (revóquelo en la CA primaria si es una CA subordinada, o despliegue una raíz y una cadena de confianza nuevas si es una CA raíz) y publique una CRL nueva para que los miembros del dominio lo sepan.\n"
        '     certutil -config "CA_CONFIG" -CRL\n'
        "  4. Cuando termine la migración, quite el certificado de la CA antigua de los almacenes de entidades raíz e intermedias de confianza y del objeto NTAuthCertificates de la partición de configuración del bosque, por su huella digital. Borrarlo de la copia local de NTAuth de un servidor no cambia ese objeto. Después ejecute el último comando en cada controlador de dominio, porque cada uno sigue aceptando el certificado hasta que se actualiza su propia copia.\n"
        '     $ntauth = "CN=NTAuthCertificates,CN=Public Key Services,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"\n'
        "     $old = (Get-ADObject $ntauth -Properties cACertificate).cACertificate | Where-Object { (New-Object Security.Cryptography.X509Certificates.X509Certificate2 (,$_)).Thumbprint -eq '<THUMBPRINT>' }\n"
        "     Set-ADObject $ntauth -Remove @{cACertificate = $old}\n"
        "     certutil -pulse\n"
        "  5. Como un certificado falsificado puede llevar cualquier identidad, cuando la nueva PKI sea de confianza restablezca dos veces la contraseña de la cuenta krbtgt y restablezca las contraseñas de las cuentas con privilegios (Domain Admins, Enterprise Admins) y de las cuentas de equipo de los controladores de dominio.\n"
        "Mientras no se retire la clave comprometida, dé por hecho que cualquier autenticación con certificado en el bosque se puede suplantar."
    ),
    (
        "The read-only domain controller's password-replication policy (msDS-RevealOnDemandGroup on TARGET) was modified during the engagement to allow the target principal's secrets to be cached. Restore it with a privileged account:\n"
        "  1. Read the current allowed-list:\n"
        "     Get-ADObject 'TARGET' -Properties msDS-RevealOnDemandGroup\n"
        "  2. Remove the principal added during the engagement (REVEAL_PRINCIPAL):\n"
        "     Set-ADObject 'TARGET' -Remove @{'msDS-RevealOnDemandGroup'='REVEAL_PRINCIPAL'}\n"
        "  3. If the engagement also emptied msDS-NeverRevealGroup, restore its prior members, then clear any cached secrets with Reset-ADServiceAccountPassword on affected service accounts and consider resetting the exposed accounts' passwords."
    ): (
        "Durante la evaluación se modificó la directiva de replicación de contraseñas del controlador de dominio de solo lectura (msDS-RevealOnDemandGroup en TARGET) para permitir que se almacenaran en caché los secretos de la entidad de seguridad objetivo. Restáurela con una cuenta con privilegios.\n"
        "  1. Lea la lista de permitidos actual.\n"
        "     Get-ADObject 'TARGET' -Properties msDS-RevealOnDemandGroup\n"
        "  2. Quite la entidad de seguridad añadida durante la evaluación (REVEAL_PRINCIPAL).\n"
        "     Set-ADObject 'TARGET' -Remove @{'msDS-RevealOnDemandGroup'='REVEAL_PRINCIPAL'}\n"
        "  3. Si la evaluación también vació msDS-NeverRevealGroup, restaure sus miembros anteriores, borre los secretos en caché con Reset-ADServiceAccountPassword en las cuentas de servicio afectadas y valore restablecer las contraseñas de las cuentas expuestas."
    ),
    (
        "The service principal name SPN was moved to TARGET during the engagement. Remove it from that account and give it back to ORIGINAL_OWNER:\n"
        "  Set-ADObject -Identity (Get-ADObject -LDAPFilter '(sAMAccountName=TARGET)').DistinguishedName -Remove @{servicePrincipalName='SPN'}\n"
        "  Set-ADObject -Identity (Get-ADObject -LDAPFilter '(sAMAccountName=ORIGINAL_OWNER)').DistinguishedName -Add @{servicePrincipalName='SPN'}"
    ): (
        "Durante la evaluación se movió el nombre de entidad de seguridad de servicio SPN a TARGET. Quíteselo a esa cuenta y devuélvaselo a ORIGINAL_OWNER.\n"
        "  Set-ADObject -Identity (Get-ADObject -LDAPFilter '(sAMAccountName=TARGET)').DistinguishedName -Remove @{servicePrincipalName='SPN'}\n"
        "  Set-ADObject -Identity (Get-ADObject -LDAPFilter '(sAMAccountName=ORIGINAL_OWNER)').DistinguishedName -Add @{servicePrincipalName='SPN'}"
    ),
    (
        "The user principal name of TARGET was changed during the engagement. Set it back to its previous value:\n"
        "  Set-ADUser -Identity 'TARGET' -UserPrincipalName 'ORIGINAL_UPN'\n"
        "Then confirm it:\n"
        "  Get-ADUser -Identity 'TARGET' -Properties UserPrincipalName"
    ): (
        "Durante la evaluación se cambió el nombre principal de usuario de TARGET. Devuélvalo a su valor anterior.\n"
        "  Set-ADUser -Identity 'TARGET' -UserPrincipalName 'ORIGINAL_UPN'\n"
        "Después, confírmelo.\n"
        "  Get-ADUser -Identity 'TARGET' -Properties UserPrincipalName"
    ),
    (
        'TARGET was added to the protected group GROUP during the engagement and removed again. If SDProp ran while it was a member, the account keeps adminCount set to 1 and the AdminSDHolder access list with inheritance turned off. Check it. adminCount reads 1 when the mark is present:\n  Get-ADObject -LDAPFilter \'(sAMAccountName=TARGET)\' -Properties adminCount\nIf it reads 1 and the account belongs to no protected group, clear the mark, turn inheritance back on and reset its access list to the default:\n  $dn = (Get-ADObject -LDAPFilter \'(sAMAccountName=TARGET)\').DistinguishedName\n  Set-ADObject -Identity $dn -Clear adminCount\n  $acl = Get-Acl -Path "AD:$dn"\n  $acl.SetAccessRuleProtection($false, $true)\n  Set-Acl -Path "AD:$dn" -AclObject $acl\n  dsacls $dn /resetDefaultDACL'
    ): (
        'TARGET se añadió al grupo protegido GROUP durante la evaluación y se volvió a sacar. Si SDProp se ejecutó mientras era miembro, la cuenta conserva adminCount con valor 1 y la lista de acceso de AdminSDHolder con la herencia desactivada. Compruébelo. adminCount vale 1 cuando la marca está presente.\n  Get-ADObject -LDAPFilter \'(sAMAccountName=TARGET)\' -Properties adminCount\nSi vale 1 y la cuenta no pertenece a ningún grupo protegido, borre la marca, vuelva a activar la herencia y restablezca su lista de acceso predeterminada.\n  $dn = (Get-ADObject -LDAPFilter \'(sAMAccountName=TARGET)\').DistinguishedName\n  Set-ADObject -Identity $dn -Clear adminCount\n  $acl = Get-Acl -Path "AD:$dn"\n  $acl.SetAccessRuleProtection($false, $true)\n  Set-Acl -Path "AD:$dn" -AclObject $acl\n  dsacls $dn /resetDefaultDACL'
    ),
    (
        "This object was deleted before the engagement and was restored from the AD Recycle Bin. Confirm with its owner whether it should stay restored; if not, delete it again:\n"
        "  Remove-ADObject -Identity 'OBJECT_DN' -Confirm:$false"
    ): (
        "Este objeto estaba eliminado antes de la evaluación y se restauró desde la Papelera de reciclaje de Active Directory. Confirme con su propietario si debe seguir restaurado. Si no, vuelva a eliminarlo.\n"
        "  Remove-ADObject -Identity 'OBJECT_DN' -Confirm:$false"
    ),
    (
        "Your certification authority issued this certificate during the assessment. It stays valid for authentication until it expires or is revoked. ADscan did not revoke it, because no account it held could revoke it on this CA when the revocation ran, so your team has to complete this step.\n"
        "Run the commands below on the CA server, or on any host with the Certification Authority tools installed, as a member of the CA's Certificate Managers group (or the CA host's local Administrators):\n"
        "  1. Locate the record and confirm it is still live\n"
        '     certutil -config "CA_CONFIG" -view -restrict "RequestId=REQUEST_ID" -out "RequestId,Request.RequesterName,Certificate.SerialNumber,Certificate.NotAfter,Request.Disposition"\n'
        "     A Disposition of 20 means the certificate is issued and usable.\n"
        "  2. Revoke it. Reason code 1 is key compromise, which is the accurate reason here: the private key was generated outside your control.\n"
        '     certutil -config "CA_CONFIG" -revoke SERIAL_NUMBER 1\n'
        "  3. Publish a fresh CRL so domain members learn of the revocation\n"
        '     certutil -config "CA_CONFIG" -CRL\n'
        "  4. Verify the change took effect\n"
        '     certutil -config "CA_CONFIG" -view -restrict "SerialNumber=SERIAL_NUMBER" -out "Request.Disposition,Request.RevokedReason"\n'
        "     Disposition must now read 21 (revoked).\n"
        "Two caveats worth planning for. The certificate keeps working until the new CRL has replicated to every CRL distribution point published in it, so confirm distribution with certutil -verify -urlfetch against a copy of the certificate. And revocation only stops future authentication: any Kerberos ticket already obtained with the certificate remains valid until it expires under Default Domain Policy > Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Kerberos Policy. If the certificate carried the identity of a privileged or machine account, reset that account's password once the revocation is confirmed."
    ): (
        "Su entidad de certificación emitió este certificado durante la evaluación. Sirve para autenticarse hasta que caduque o se revoque. ADscan no lo revocó porque, cuando intentó la revocación, ninguna de sus cuentas podía revocarlo en esta CA, así que este paso lo tiene que completar su equipo.\n"
        "Ejecute los comandos siguientes en el servidor de la CA, o en cualquier equipo con las herramientas de la entidad de certificación instaladas, como miembro del grupo de administradores de certificados de la CA (o de los administradores locales del servidor de la CA).\n"
        "  1. Localice el registro y confirme que el certificado sigue activo\n"
        '     certutil -config "CA_CONFIG" -view -restrict "RequestId=REQUEST_ID" -out "RequestId,Request.RequesterName,Certificate.SerialNumber,Certificate.NotAfter,Request.Disposition"\n'
        "     Una Disposition de 20 significa que el certificado está emitido y se puede usar.\n"
        "  2. Revóquelo. El código de motivo 1 es el compromiso de la clave, que es el motivo exacto en este caso, porque la clave privada se generó fuera de su control.\n"
        '     certutil -config "CA_CONFIG" -revoke SERIAL_NUMBER 1\n'
        "  3. Publique una CRL nueva para que los miembros del dominio conozcan la revocación\n"
        '     certutil -config "CA_CONFIG" -CRL\n'
        "  4. Compruebe que el cambio se aplicó\n"
        '     certutil -config "CA_CONFIG" -view -restrict "SerialNumber=SERIAL_NUMBER" -out "Request.Disposition,Request.RevokedReason"\n'
        "     Disposition debe mostrar ahora 21 (revocado).\n"
        "Hay dos salvedades que conviene planificar. El certificado sigue funcionando hasta que la nueva CRL se replique en todos los puntos de distribución de CRL que figuran en él, así que confirme la distribución con certutil -verify -urlfetch sobre una copia del certificado. Además, la revocación solo impide autenticaciones futuras. Cualquier ticket de Kerberos ya obtenido con el certificado sigue siendo válido hasta que caduque según Default Domain Policy > Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Kerberos Policy. Si el certificado llevaba la identidad de una cuenta con privilegios o de una cuenta de equipo, restablezca la contraseña de esa cuenta cuando se confirme la revocación."
    ),
}

#: The shared terminal block every report document draws
#: (``adscan_internal/services/report_design/terminal.py``), and the list
#: conjunction it shares with the report templates. A command itself is never
#: translated; this is the copy around it.
_TERMINAL_BLOCK: dict[str, Message] = {
    "list conjunction\u0004and": "y",
    "SQL Server query": "Consulta de SQL Server",
    "{platform} command": "Comando de {platform}",
    "Fill in {tokens} before running it.": "Indique {tokens} antes de ejecutarlo.",
    "ADscan keeps secrets out of these commands on purpose, so type {secrets} yourself.": (
        "ADscan deja a propósito los secretos fuera de estos comandos, así que escriba {secrets} usted mismo."
    ),
}

MESSAGES: dict[str, Message] = {
    **_SEVERITY,
    **_STEP_LABELS,
    **_TIER_LABELS,
    **_COMPROMISE,
    **_CLEANUP_LABELS,
    **_CLEANUP_RUNBOOKS,
    **_TERMINAL_BLOCK,
}
