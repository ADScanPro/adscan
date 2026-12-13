"""Spanish messages: the client sentences the ENGINE composes.

These are not under a reporting package, and that is exactly why they were
missed: the attack-path headline, the affected-asset notes, the contextual
severity rationale, the remediation verb of one graph edge, the safety
abstention note and the post-compromise obligations are all composed in
``adscan_internal/services`` and ``adscan_core/cvss``, and printed verbatim by
the Security Assessment Report, the Playbook, the free report and the web.

Keys are the English source text; see ``adscan_core.reporting.i18n.runtime``
for the table format. One section per source module. Every string passes the
``adscan-writing`` gate and the guards under ``tests/unit/i18n/``.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

#: ``services/attack_path_counts.py`` — the one attack-path headline. A counted
#: route is a real plural in both languages: "9 reachable route(s)" read as a
#: template in a client document.
_PATH_HEADLINE: dict[str, Message] = {
    # " (sampled coverage)" lives in ``lite.py``: the free report wrote it first
    # and one message has one Spanish.
    "domain compromised (control of a Domain Admin proven)": (
        "dominio comprometido (control de un Domain Admin demostrado)"
    ),
    "full domain compromise proven ({n} route validated end-to-end)": {
        "one": "compromiso total del dominio demostrado ({n} ruta validada de principio a fin)",
        "other": "compromiso total del dominio demostrado ({n} rutas validadas de principio a fin)",
    },
    "no attack paths found": "no se encontró ninguna ruta de ataque",
    "{n} reachable route to full domain compromise": {
        "one": "{n} ruta alcanzable hasta el compromiso total del dominio",
        "other": "{n} rutas alcanzables hasta el compromiso total del dominio",
    },
    "{n} route to control of a Tier 0 account with no route on to the domain found": {
        "one": (
            "{n} ruta hasta el control de una cuenta Tier 0, sin ninguna ruta encontrada "
            "que siga hasta el dominio"
        ),
        "other": (
            "{n} rutas hasta el control de una cuenta Tier 0, sin ninguna ruta encontrada "
            "que siga hasta el dominio"
        ),
    },
    (
        "{pct} of standard user accounts ({with_path} of {total}) hold a reachable path to "
        "full domain compromise"
    ): (
        "el {pct} de las cuentas de usuario estándar ({with_path} de {total}) tiene una ruta "
        "alcanzable hasta el compromiso total del dominio"
    ),
}

#: ``services/affected_assets.py`` — the affected-asset list and its notes.
_AFFECTED_ASSETS: dict[str, Message] = {
    " signed in to ": " con sesión iniciada en ",
    "Artifact: {artifact}": "Artefacto: {artifact}",
    "Certification authority: ": "Entidad de certificación: ",
    "Cracked with wordlist: {wordlist}": "Crackeada con el diccionario {wordlist}",
    "File: {file}": "Archivo: {file}",
    "Host: {host}": "Host: {host}",
    "Recovered credential: {credential}": "Credencial recuperada: {credential}",
    "Share: {share}": "Recurso compartido: {share}",
    "Templates: ": "Plantillas: ",
    "Template: ": "Plantilla: ",
    "Share: ": "Recurso compartido: ",
    "Artifact: ": "Artefacto: ",
    "Wordlists tried: ": "Diccionarios utilizados: ",
    (
        "{n} Exchange system mailbox (HealthMailbox and SM_ accounts), reset by Exchange as "
        "part of normal operation"
    ): {
        "one": (
            "{n} buzón de sistema de Exchange (cuentas HealthMailbox y SM_), que Exchange "
            "restablece como parte de su funcionamiento normal"
        ),
        "other": (
            "{n} buzones de sistema de Exchange (cuentas HealthMailbox y SM_), que Exchange "
            "restablece como parte de su funcionamiento normal"
        ),
    },
    "… and {n} more asset: full list in {appendix}": {
        "one": "… y {n} activo más. Lista completa en {appendix}",
        "other": "… y {n} activos más. Lista completa en {appendix}",
    },
}

#: ``services/affected_assets_struct.py`` — the per-asset measured value.
_AFFECTED_ASSET_METRICS: dict[str, Message] = {
    "Last logon": "Último inicio de sesión",
    "Last rotated": "Última rotación",
    "Machine password set": "Contraseña de equipo establecida",
    "Password set": "Contraseña establecida",
    "Recovered credential (redacted)": "Credencial recuperada (oculta)",
    "value never tried, because the scan policy excludes signing in with harvested values": (
        "el valor no se probó nunca, porque la política de análisis excluye iniciar sesión con "
        "valores obtenidos durante la evaluación"
    ),
    "~{days} day ago": {"one": "hace ~{days} día", "other": "hace ~{days} días"},
}

#: ``core/reporting/affected_asset_roles.py`` — the per-account outcome badge.
_ASSET_STATUS: dict[str, Message] = {
    "affected account status\x04attempted": "intentada",
    "affected account status\x04authenticated": "autenticada",
    "affected account status\x04cracked": "descifrada",
    "affected account status\x04exposed": "expuesta",
    "affected account status\x04not cracked": "no descifrada",
    "affected account status\x04recovered another way": "recuperada por otra vía",
    "affected account status\x04tested in part": "prueba incompleta",
    "affected account status\x04unproven": "sin verificar",
}

#: ``core/reporting/affected_asset_roles.py`` — the role chip beside an affected asset.
_ASSET_ROLES: dict[str, Message] = {
    "asset role\x04AS-REP roastable account": "Cuenta vulnerable a AS-REP roasting",
    "asset role\x04Affected domain": "Dominio afectado",
    "asset role\x04Allowed to impersonate": "Puede suplantar",
    "asset role\x04At risk": "En riesgo",
    "asset role\x04CA host": "Servidor de la CA",
    "asset role\x04Can enroll": "Puede inscribirse",
    "asset role\x04Certification authority": "Entidad de certificación",
    "asset role\x04Child domain": "Dominio hijo",
    "asset role\x04Coercible host": "Equipo vulnerable a coerción",
    "asset role\x04Controlled object": "Objeto controlado",
    "asset role\x04Cracked machine account": "Cuenta de equipo crackeada",
    "asset role\x04Authentication captured": "Autenticación capturada",
    "asset role\x04Decommissioned CA": "CA retirada",
    "asset role\x04Delegating account": "Cuenta con delegación",
    "asset role\x04Delegating host": "Equipo con delegación",
    "asset role\x04Forest root domain": "Dominio raíz del bosque",
    "asset role\x04Holds the right": "Tiene el derecho",
    "asset role\x04Relay target": "Destino del relay",
    "asset role\x04Roastable account": "Cuenta vulnerable a roasting",
    "asset role\x04Session host": "Equipo con la sesión",
    "asset role\x04Host or instance reached": "Equipo o instancia alcanzados",
    "asset role\x04Signed-in account": "Cuenta con sesión iniciada",
    "asset role\x04Target service": "Servicio de destino",
    "asset role\x04Vulnerable host": "Equipo vulnerable",
    "asset role\x04Vulnerable template": "Plantilla vulnerable",
}

#: ``services/technique_priority.py`` — the ranked remediation row.
_TECHNIQUE_PRIORITY: dict[str, Message] = {
    "The same change is needed for {n} more holder, named on the attack paths.": {
        "one": (
            "El mismo cambio hace falta en {n} titular más, indicado en las rutas de ataque."
        ),
        "other": (
            "El mismo cambio hace falta en {n} titulares más, indicados en las rutas de ataque."
        ),
    },
}


#: ``services/remediability.py`` — the change that closes ONE graph edge, and
#: why an edge cannot be closed. AD object, group and attribute names stay as
#: the directory and Microsoft Learn write them.
_REMEDIABILITY: dict[str, Message] = {
    " Microsoft does not recommend Credential Guard on domain controllers.": (
        " Microsoft no recomienda Credential Guard en controladores de dominio."
    ),
    (
        "A logon observed at a point in time, not a permission. The change that closes it is "
        "on whatever grants that account the right to log on there."
    ): (
        "Un inicio de sesión observado en un momento concreto, no un permiso. El cambio que lo "
        "cierra está en lo que concede a esa cuenta el derecho de iniciar sesión ahí."
    ),
    "Apply MS17-010 and disable SMBv1.": "Aplique MS17-010 y deshabilite SMBv1.",
    "Apply MS17-010 on {target} and disable SMBv1.": (
        "Aplique MS17-010 en {target} y deshabilite SMBv1."
    ),
    "Apply the Kerberos privilege-attribute security update on {target}.": (
        "Aplique en {target} la actualización de seguridad del atributo de privilegios de Kerberos."
    ),
    "Apply the Kerberos privilege-attribute security update.": (
        "Aplique la actualización de seguridad del atributo de privilegios de Kerberos."
    ),
    "Apply the NTLM message-integrity security update on {target}.": (
        "Aplique en {target} la actualización de seguridad de integridad de mensajes de NTLM."
    ),
    "Apply the NTLM message-integrity security update.": (
        "Aplique la actualización de seguridad de integridad de mensajes de NTLM."
    ),
    "Apply the Netlogon secure-channel security update on {target} and enforce secure RPC.": (
        "Aplique en {target} la actualización de seguridad del canal seguro de Netlogon y exija "
        "RPC seguro."
    ),
    "Apply the Netlogon secure-channel security update.": (
        "Aplique la actualización de seguridad del canal seguro de Netlogon."
    ),
    (
        "Apply the Print Spooler security update on {target} and restrict driver installation to "
        "administrators."
    ): (
        "Aplique en {target} la actualización de seguridad de la cola de impresión y restrinja la "
        "instalación de controladores a los administradores."
    ),
    "Apply the Print Spooler security update.": (
        "Aplique la actualización de seguridad de la cola de impresión."
    ),
    "Apply the SMBv3 compression security update on {target}.": (
        "Aplique en {target} la actualización de seguridad de compresión de SMBv3."
    ),
    "Apply the SMBv3 compression security update.": (
        "Aplique la actualización de seguridad de compresión de SMBv3."
    ),
    (
        "Apply the delegated managed service account security update on {target} and restrict "
        "who may create those objects."
    ): (
        "Aplique en {target} la actualización de seguridad de las cuentas de servicio "
        "administradas delegadas y restrinja quién puede crear esos objetos."
    ),
    "Apply the delegated managed service account security update.": (
        "Aplique la actualización de seguridad de las cuentas de servicio administradas delegadas."
    ),
    (
        "Clear msDS-AllowedToActOnBehalfOfOtherIdentity on {target} so {source} can no longer "
        "impersonate users to it."
    ): (
        "Borre msDS-AllowedToActOnBehalfOfOtherIdentity en {target} para que {source} ya no pueda "
        "suplantar usuarios ante él."
    ),
    (
        "Clear msDS-AllowedToDelegateTo on {source} so it can no longer impersonate users to "
        "{target}."
    ): (
        "Borre msDS-AllowedToDelegateTo en {source} para que ya no pueda suplantar usuarios ante "
        "{target}."
    ),
    "Clear stale sIDHistory values and enable SID filtering.": (
        "Borre los valores obsoletos de sIDHistory y habilite el filtrado de SID."
    ),
    (
        "Clear the attacker-controlled key credential from {target} and revoke the write "
        "permission that allowed it."
    ): (
        "Borre de {target} la credencial de clave que quedó bajo control del atacante y revoque "
        "el permiso de escritura que lo permitió."
    ),
    "Clear the constrained-delegation configuration on the account.": (
        "Borre la configuración de delegación restringida en la cuenta."
    ),
    "Clear the credential from the description of {target} and rotate its password.": (
        "Borre la credencial de la descripción de {target} y rote su contraseña."
    ),
    "Clear the credential from the object description and rotate it.": (
        "Borre la credencial de la descripción del objeto y rótela."
    ),
    "Clear the key credential and revoke the permission that allowed it.": (
        "Borre la credencial de clave y revoque el permiso que lo permitió."
    ),
    "Clear the resource-based delegation configuration on the target.": (
        "Borre la configuración de delegación basada en recursos en el objetivo."
    ),
    (
        "Clear the stale sIDHistory value from {source} and enable SID filtering on the trust "
        "that honours it."
    ): (
        "Borre el valor obsoleto de sIDHistory de {source} y habilite el filtrado de SID en la "
        "relación de confianza que lo respeta."
    ),
    (
        "Close the authentication-coercion surface on {target} and require SMB signing and LDAP "
        "channel binding so a coerced logon cannot be relayed."
    ): (
        "Cierre en {target} la superficie de coerción de autenticación y exija la firma de SMB y "
        "el channel binding de LDAP, para que no se pueda hacer relay de un inicio de sesión "
        "forzado."
    ),
    "Close the coercion surface and require signing and channel binding.": (
        "Cierre la superficie de coerción y exija la firma y el channel binding."
    ),
    (
        "Confirm that {source} needs to be in {target}, and remove it if not. Every member of "
        "{target} controls the domain."
    ): (
        "Confirme que {source} tiene que estar en {target} y quítelo si no es así. Todos los "
        "miembros de {target} controlan el dominio."
    ),
    (
        "Correct the certificate template and certification authority configuration that lets "
        "{source} obtain a certificate for {target}."
    ): (
        "Corrija la plantilla de certificado y la configuración de la entidad de certificación "
        "que permiten a {source} obtener un certificado para {target}."
    ),
    "Every account reads this share on a domain controller: it is how Group Policy and logon scripts reach the domain. The read access is not a permission to remove. What is worth reviewing is what the share holds.": "Todas las cuentas leen este recurso compartido en un controlador de dominio, porque así llegan al dominio las directivas de grupo y los scripts de inicio de sesión. Ese acceso de lectura no es un permiso que haya que quitar. Lo que conviene revisar es lo que contiene el recurso.",
    "Remove the write access {source} holds over the public key infrastructure objects in the directory, which lets it obtain a certificate for {target}.": "Quite el acceso de escritura que {source} tiene sobre los objetos de la infraestructura de clave pública en el directorio, que le permite obtener un certificado para {target}.",
    "Remove the write access to the public key infrastructure objects in the directory.": "Quite el acceso de escritura a los objetos de la infraestructura de clave pública en el directorio.",
    "Remove the management rights {source} holds over the certification authority, which let it obtain a certificate for {target}.": "Quite los derechos de administración que {source} tiene sobre la entidad de certificación, que le permiten obtener un certificado para {target}.",
    "Remove the management rights over the certification authority from every account that does not administer it.": "Quite los derechos de administración sobre la entidad de certificación a toda cuenta que no la administre.",
    "Correct the vulnerable certificate template or certification authority configuration.": (
        "Corrija la plantilla de certificado o la configuración de la entidad de certificación "
        "vulnerables."
    ),
    "Delete the Group Policy preference holding the password and rotate it.": (
        "Elimine la preferencia de directiva de grupo que contiene la contraseña y rótela."
    ),
    (
        "Delete the Group Policy preference holding the password, then rotate the password of "
        "{target}."
    ): (
        "Elimine la preferencia de directiva de grupo que contiene la contraseña y rote después "
        "la contraseña de {target}."
    ),
    (
        "Deploy managed local administrator passwords on {host} so the local account database "
        "yields nothing reusable."
    ): (
        "Despliegue contraseñas administradas de administrador local en {host}, para que la base "
        "de datos de cuentas locales no aporte nada reutilizable."
    ),
    (
        "Deploy managed local administrator passwords so {target} no longer shares its local "
        "administrator password with other hosts."
    ): (
        "Despliegue contraseñas administradas de administrador local para que {target} deje de "
        "compartir su contraseña de administrador local con otros hosts."
    ),
    "Deploy managed, per-host local administrator passwords.": (
        "Despliegue contraseñas de administrador local administradas y distintas por host."
    ),
    (
        "Directory replication is how a domain controller works, and the domain's built-in "
        "administrative groups hold the same rights by design. They cannot be revoked from these "
        "holders. What is worth reviewing is any OTHER principal holding them."
    ): (
        "La replicación del directorio es la forma en que funciona un controlador de dominio, y "
        "los grupos administrativos integrados del dominio tienen esos mismos derechos por "
        "diseño. No se pueden revocar a estos titulares. Lo que conviene revisar es cualquier "
        "OTRA entidad de seguridad que los tenga."
    ),
    (
        "Directory topology. Moving the object to another organisational unit changes where it "
        "lives, not who can reach it."
    ): (
        "Topología del directorio. Mover el objeto a otra unidad organizativa cambia dónde "
        "reside, no quién puede alcanzarlo."
    ),
    (
        "Disable LLMNR, NBT-NS and mDNS by policy, and enforce a password policy that survives "
        "offline cracking for {target}."
    ): (
        "Deshabilite LLMNR, NBT-NS y mDNS por directiva y aplique a {target} una política de "
        "contraseñas que resista el cracking offline."
    ),
    "Disable LLMNR, NBT-NS and mDNS by policy.": (
        "Deshabilite LLMNR, NBT-NS y mDNS por directiva."
    ),
    "Disable guest and anonymous access on {target}.": (
        "Deshabilite en {target} el acceso de invitado y el acceso anónimo."
    ),
    "Disable guest and anonymous access.": (
        "Deshabilite el acceso de invitado y el acceso anónimo."
    ),
    "Disable the Print Spooler service on {target} unless the host prints.": (
        "Deshabilite el servicio de cola de impresión en {target} salvo que el host imprima."
    ),
    "Disable the Print Spooler service where it is not needed.": (
        "Deshabilite el servicio de cola de impresión donde no se necesite."
    ),
    "Disable the WebClient service on {target}.": (
        "Deshabilite el servicio WebClient en {target}."
    ),
    "Disable the WebClient service.": "Deshabilite el servicio WebClient.",
    (
        "Hardening, not a fix on its own. Whoever administers the database server can turn "
        "xp_cmdshell back on, so disabling it does not close this route. The change that "
        "closes it is on how the account reaches the server: its membership of the sysadmin "
        "server role."
    ): (
        "Es bastionado, no una corrección por sí sola. Quien administra el servidor de bases "
        "de datos puede volver a activar xp_cmdshell, así que deshabilitarlo no cierra esta "
        "ruta. El cambio que la cierra está en cómo llega la cuenta al servidor, es decir, en "
        "su pertenencia al rol de servidor sysadmin."
    ),
    (
        "Hardening, not a fix on its own. This account runs commands through the database "
        "server's proxy account. Revoking its EXECUTE permission on xp_cmdshell, or removing "
        "the proxy account, is what closes this route."
    ): (
        "Es bastionado, no una corrección por sí sola. Esta cuenta ejecuta comandos a través "
        "de la cuenta proxy del servidor de bases de datos. Lo que cierra esta ruta es revocar "
        "su permiso EXECUTE sobre xp_cmdshell o quitar la cuenta proxy."
    ),
    (
        "Hardening, not a fix on its own. Removing the impersonation privilege from the SQL "
        "Server service account does not close this step, because the service's stored logon "
        "token can still be recovered. The change that closes the route is earlier, on how "
        "the account reaches the database server."
    ): (
        "Es bastionado, no una corrección por sí sola. Quitar el privilegio de suplantación a "
        "la cuenta de servicio de SQL Server no cierra este paso, porque el token de inicio de "
        "sesión almacenado del servicio se puede seguir recuperando. El cambio que cierra la "
        "ruta está antes, en cómo llega la cuenta al servidor de bases de datos."
    ),
    (
        "Hardening, not a fix on its own. The stored logon token of the SQL Server service "
        "account can be recovered whatever privileges its process holds. The change that "
        "closes the route is earlier, on how the account reaches the database server."
    ): (
        "Es bastionado, no una corrección por sí sola. El token de inicio de sesión almacenado "
        "de la cuenta de servicio de SQL Server se puede recuperar tenga su proceso los "
        "privilegios que tenga. El cambio que cierra la ruta está antes, en cómo llega la "
        "cuenta al servidor de bases de datos."
    ),
    (
        "Drop the linked server that connects {source} to {target}, or restrict the login it maps "
        "to so it is not privileged on the remote instance."
    ): (
        "Elimine el servidor vinculado que conecta {source} con {target}, o restrinja el inicio "
        "de sesión al que se asigna para que no tenga privilegios en la instancia remota."
    ),
    "Drop the linked server, or restrict the login it maps to.": (
        "Elimine el servidor vinculado o restrinja el inicio de sesión al que se asigna."
    ),
    "Empty the DNS administrators group of standing members.": (
        "Deje sin miembros permanentes el grupo de administradores de DNS."
    ),
    "Empty the account operators group of standing members.": (
        "Deje sin miembros permanentes el grupo de operadores de cuentas."
    ),
    "Empty the print operators group of standing members.": (
        "Deje sin miembros permanentes el grupo de operadores de impresión."
    ),
    "Empty the privileged operators group of standing members.": (
        "Deje sin miembros permanentes el grupo de operadores con privilegios."
    ),
    "Empty the schema administrators group of standing members.": (
        "Deje sin miembros permanentes el grupo de administradores del esquema."
    ),
    "Empty the server operators group of standing members.": (
        "Deje sin miembros permanentes el grupo de operadores de servidores."
    ),
    "Empty {source} of standing members; it can load drivers on a domain controller.": (
        "Deje {source} sin miembros permanentes; puede cargar controladores en un controlador de "
        "dominio."
    ),
    "Empty {source} of standing members; it can modify most accounts in the directory.": (
        "Deje {source} sin miembros permanentes; puede modificar la mayoría de las cuentas del "
        "directorio."
    ),
    "Empty {source} of standing members; it can reconfigure services on a domain controller.": (
        "Deje {source} sin miembros permanentes; puede reconfigurar servicios en un controlador "
        "de dominio."
    ),
    (
        "Empty {source} of standing members; its privilege loads attacker code into the DNS "
        "service on a domain controller."
    ): (
        "Deje {source} sin miembros permanentes; su privilegio carga código del atacante en el "
        "servicio DNS de un controlador de dominio."
    ),
    (
        "Empty {source} of standing members; its privilege reaches the domain database in one "
        "step."
    ): (
        "Deje {source} sin miembros permanentes; su privilegio llega a la base de datos del "
        "dominio en un solo paso."
    ),
    "Empty {source} of standing members; schema changes are forest-wide and irreversible.": (
        "Deje {source} sin miembros permanentes; los cambios de esquema afectan a todo el bosque "
        "y son irreversibles."
    ),
    "Enable Credential Guard and stop privileged interactive logons.": (
        "Habilite Credential Guard e impida los inicios de sesión interactivos con cuentas "
        "privilegiadas."
    ),
    (
        "Enable Credential Guard on {host} and stop privileged accounts from logging on to it "
        "interactively."
    ): (
        "Habilite Credential Guard en {host} e impida que las cuentas con privilegios inicien "
        "sesión interactiva en él."
    ),
    "Enable SID filtering and selective authentication on the trust.": (
        "Habilite el filtrado de SID y la autenticación selectiva en la relación de confianza."
    ),
    (
        "Enable SID filtering, and selective authentication where the business allows it, on the "
        "trust between {source} and {target}."
    ): (
        "Habilite el filtrado de SID, y la autenticación selectiva donde el negocio lo permita, "
        "en la relación de confianza entre {source} y {target}."
    ),
    (
        "Exchange grants this to its own security groups, and removing it breaks Exchange. Treat "
        "the Exchange servers and the Exchange security groups as Tier 0."
    ): (
        "Exchange concede esto a sus propios grupos de seguridad, y quitarlo rompe Exchange. "
        "Trate los servidores de Exchange y sus grupos de seguridad como Tier 0."
    ),
    (
        "Inside one forest, whoever controls a child domain can take over the forest root. The "
        "domains share a trust key, and SID filtering cannot apply within a forest, so no "
        "setting closes this step. Protect each child domain to the same standard as the forest "
        "root."
    ): (
        "Dentro de un mismo bosque, quien controla un dominio hijo puede tomar el control de la "
        "raíz del bosque. Los dominios comparten una clave de confianza y el filtrado de SID no "
        "se puede aplicar dentro de un bosque, así que ningún ajuste cierra este paso. Proteja "
        "cada dominio hijo con el mismo nivel que la raíz del bosque."
    ),
    "Keep privileged accounts from signing in to hosts of a lower tier.": (
        "Impida que las cuentas con privilegios inicien sesión en hosts de un tier inferior."
    ),
    (
        "Keep {source} empty; by default it has full control over every account and group that "
        "AdminSDHolder does not protect."
    ): (
        "Mantenga {source} sin miembros; de forma predeterminada tiene control total sobre todas "
        "las cuentas y grupos que AdminSDHolder no protege."
    ),
    "Move the service account to a group managed service account.": (
        "Migre la cuenta de servicio a una cuenta de servicio administrada de grupo."
    ),
    (
        "Move {target} to a group managed service account, or remove its service principal name "
        "if the service no longer needs one."
    ): (
        "Migre {target} a una cuenta de servicio administrada de grupo, o quítele el nombre de "
        "entidad de seguridad de servicio (SPN) si el servicio ya no lo necesita."
    ),
    "Raise LmCompatibilityLevel on {target} so it refuses NTLMv1, and rotate its account password.": (
        "Suba LmCompatibilityLevel en {target} para que rechace NTLMv1 y rote la contraseña de su "
        "cuenta."
    ),
    "Raise LmCompatibilityLevel on {target} so it refuses NTLMv1.": (
        "Suba LmCompatibilityLevel en {target} para que rechace NTLMv1."
    ),
    (
        "Raise LmCompatibilityLevel on {target}, and require LDAP signing and channel binding so "
        "the captured response cannot be relayed."
    ): (
        "Suba LmCompatibilityLevel en {target} y exija la firma de LDAP y el channel binding, "
        "para que no se pueda hacer relay de la respuesta capturada."
    ),
    (
        "Raise LmCompatibilityLevel on {target}, and require SMB signing and LDAP channel binding "
        "so the captured response cannot be relayed."
    ): (
        "Suba LmCompatibilityLevel en {target} y exija la firma de SMB y el channel binding de "
        "LDAP, para que no se pueda hacer relay de la respuesta capturada."
    ),
    "Raise LmCompatibilityLevel so NTLMv1 is refused.": (
        "Suba LmCompatibilityLevel para que se rechace NTLMv1."
    ),
    "Re-enable Kerberos pre-authentication on the account.": (
        "Vuelva a habilitar la preautenticación de Kerberos en la cuenta."
    ),
    "Re-enable Kerberos pre-authentication on {target}.": (
        "Vuelva a habilitar la preautenticación de Kerberos en {target}."
    ),
    "Reassign ownership of the object to an administrative group.": (
        "Reasigne la propiedad del objeto a un grupo administrativo."
    ),
    "Reassign ownership of {target} away from {source} to a Tier 0 administrative group.": (
        "Reasigne la propiedad de {target}, que ahora tiene {source}, a un grupo administrativo "
        "de Tier 0."
    ),
    "Refuse NTLMv1 and require LDAP signing and channel binding.": (
        "Rechace NTLMv1 y exija la firma de LDAP y el channel binding."
    ),
    "Refuse NTLMv1 and require signing and channel binding.": (
        "Rechace NTLMv1 y exija la firma y el channel binding."
    ),
    "Remove full control from the share and NTFS permissions.": (
        "Quite el control total de los permisos del recurso compartido y de NTFS."
    ),
    (
        "Remove the Exchange permission inherited from the domain root. Install the current "
        "Exchange cumulative update and run Setup /PrepareAD, or move Exchange to the split "
        "permissions model."
    ): (
        "Quite el permiso de Exchange heredado de la raíz del dominio. Instale la actualización "
        "acumulativa vigente de Exchange y ejecute Setup /PrepareAD, o migre Exchange al modelo "
        "de permisos divididos."
    ),
    (
        "Remove the Exchange permission inherited from the root of {target}. Install the current "
        "Exchange cumulative update and run Setup /PrepareAD, or move Exchange to the split "
        "permissions model."
    ): (
        "Quite el permiso de Exchange heredado de la raíz de {target}. Instale la actualización "
        "acumulativa vigente de Exchange y ejecute Setup /PrepareAD, o migre Exchange al modelo "
        "de permisos divididos."
    ),
    "Remove the account from the host's Distributed COM Users group.": (
        "Quite la cuenta del grupo Distributed COM Users del host."
    ),
    "Remove the account from the host's Remote Desktop Users group.": (
        "Quite la cuenta del grupo Remote Desktop Users del host."
    ),
    "Remove the account from the host's Remote Management Users group.": (
        "Quite la cuenta del grupo Remote Management Users del host."
    ),
    "Remove the account from the host's local Administrators group.": (
        "Quite la cuenta del grupo local Administrators del host."
    ),
    "Remove the database login mapping.": (
        "Quite la asignación del inicio de sesión de la base de datos."
    ),
    "Remove the group membership that grants this access.": (
        "Quite la pertenencia al grupo que concede este acceso."
    ),
    (
        "Remove the login from the sysadmin server role. If it must stay sysadmin, close the "
        "route further along, on what the database host itself can reach."
    ): (
        "Quite el inicio de sesión del rol de servidor sysadmin. Si debe seguir siendo "
        "sysadmin, cierre la ruta más adelante, en lo que puede alcanzar el propio host de "
        "base de datos."
    ),
    "Remove the login mapping that lets {source} connect to {target}.": (
        "Quite la asignación de inicio de sesión que permite a {source} conectarse a {target}."
    ),
    "Remove the stored credential and rotate the password.": (
        "Quite la credencial almacenada y rote la contraseña."
    ),
    "Remove the stored credential from the file and rotate the password of {target}.": (
        "Quite del archivo la credencial almacenada y rote la contraseña de {target}."
    ),
    "Remove the stored credential from the share and rotate the password of {target}.": (
        "Quite del recurso compartido la credencial almacenada y rote la contraseña de {target}."
    ),
    "Remove write access from the share and NTFS permissions.": (
        "Quite el acceso de escritura de los permisos del recurso compartido y de NTFS."
    ),
    "Remove {source} from the Distributed COM Users group on {target}.": (
        "Quite {source} del grupo Distributed COM Users de {target}."
    ),
    "Remove {source} from the Remote Desktop Users group on {target}.": (
        "Quite {source} del grupo Remote Desktop Users de {target}."
    ),
    "Remove {source} from the Remote Management Users group on {target}.": (
        "Quite {source} del grupo Remote Management Users de {target}."
    ),
    "Remove {source} from the local Administrators group on {target}.": (
        "Quite {source} del grupo local Administrators de {target}."
    ),
    "Remove {source} from the principals allowed to retrieve the managed password of {target}.": (
        "Quite {source} de las entidades de seguridad autorizadas a recuperar la contraseña "
        "administrada de {target}."
    ),
    "Remove {source} from the share and NTFS permissions on {target}.": (
        "Quite {source} de los permisos del recurso compartido y de NTFS en {target}."
    ),
    (
        "Remove {source} from the sysadmin server role on {target}. If that login must stay "
        "sysadmin, close the route further along, on what the database host itself can reach."
    ): (
        "Quite {source} del rol de servidor sysadmin en {target}. Si ese inicio de sesión debe "
        "seguir siendo sysadmin, cierre la ruta más adelante, en lo que puede alcanzar el "
        "propio host de base de datos."
    ),
    "Remove {source} from {target}.": "Quite {source} de {target}.",
    "Remove {source}'s full-control permission from the share and NTFS permissions on {target}.": (
        "Quite el permiso de control total de {source} de los permisos del recurso compartido y "
        "de NTFS en {target}."
    ),
    "Remove {source}'s write permission from the share and NTFS permissions on {target}.": (
        "Quite el permiso de escritura de {source} de los permisos del recurso compartido y de "
        "NTFS en {target}."
    ),
    "Require authenticated LDAP binds on {target}.": (
        "Exija en {target} que los binds de LDAP estén autenticados."
    ),
    "Require authenticated LDAP binds.": "Exija que los binds de LDAP estén autenticados.",
    (
        "Require channel binding and HTTPS on the certificate enrolment endpoint, and disable the "
        "coercion surface on {target}."
    ): (
        "Exija el channel binding y HTTPS en el punto de conexión de inscripción de certificados, "
        "y deshabilite la superficie de coerción en {target}."
    ),
    "Require channel binding on certificate enrolment and close the coercion surface.": (
        "Exija el channel binding en la inscripción de certificados y cierre la superficie de "
        "coerción."
    ),
    "Reset the computer account password and clear the legacy flag.": (
        "Restablezca la contraseña de la cuenta de equipo y borre la marca heredada."
    ),
    "Reset the computer account password and restrict anonymous time synchronisation.": (
        "Restablezca la contraseña de la cuenta de equipo y restrinja la sincronización de hora "
        "anónima."
    ),
    "Reset the computer account password of {target} and clear its pre-Windows 2000 compatibility flag.": (
        "Restablezca la contraseña de la cuenta de equipo de {target} y borre su marca de "
        "compatibilidad con versiones anteriores a Windows 2000."
    ),
    (
        "Reset the computer account password of {target} so it is machine-generated, and restrict "
        "anonymous time synchronisation."
    ): (
        "Restablezca la contraseña de la cuenta de equipo de {target} para que la genere el "
        "propio equipo, y restrinja la sincronización de hora anónima."
    ),
    "Reset the krbtgt account password twice, allowing for replication between the two resets.": (
        "Restablezca dos veces la contraseña de la cuenta krbtgt, dejando que la replicación se "
        "complete entre un restablecimiento y el otro."
    ),
    "Reset the krbtgt account password twice.": (
        "Restablezca dos veces la contraseña de la cuenta krbtgt."
    ),
    "Restrict outbound SMB from the database host.": (
        "Restrinja el tráfico SMB de salida desde el host de base de datos."
    ),
    (
        "Restrict outbound SMB from {target} and remove the permissions that allow arbitrary "
        "directory listing."
    ): (
        "Restrinja el tráfico SMB de salida desde {target} y quite los permisos que permiten "
        "listar directorios arbitrarios."
    ),
    "Restrict which principals may retrieve the managed password.": (
        "Restrinja qué entidades de seguridad pueden recuperar la contraseña administrada."
    ),
    "Revoke ADMINISTER BULK OPERATIONS and bulkadmin membership from {source} on {target}.": (
        "Revoque a {source} el permiso ADMINISTER BULK OPERATIONS y la pertenencia a bulkadmin en "
        "{target}."
    ),
    "Revoke read access to the managed local administrator password.": (
        "Revoque el acceso de lectura a la contraseña administrada de administrador local."
    ),
    "Revoke the IMPERSONATE permission on the database login.": (
        "Revoque el permiso IMPERSONATE sobre el inicio de sesión de la base de datos."
    ),
    "Revoke the IMPERSONATE permission {source} holds on {target}.": (
        "Revoque el permiso IMPERSONATE que {source} tiene sobre {target}."
    ),
    "Revoke the Replicating Directory Changes All right granted to {source} on {target}.": (
        "Revoque el derecho Replicating Directory Changes All concedido a {source} en {target}."
    ),
    "Revoke the Replicating Directory Changes All right on the domain object.": (
        "Revoque el derecho Replicating Directory Changes All sobre el objeto de dominio."
    ),
    "Revoke the Replicating Directory Changes right granted to {source} on {target}.": (
        "Revoque el derecho Replicating Directory Changes concedido a {source} en {target}."
    ),
    "Revoke the Replicating Directory Changes right on the domain object.": (
        "Revoque el derecho Replicating Directory Changes sobre el objeto de dominio."
    ),
    "Revoke the Reset Password permission on the account.": (
        "Revoque el permiso Reset Password sobre la cuenta."
    ),
    "Revoke the Reset Password permission {source} holds on {target}.": (
        "Revoque el permiso Reset Password que {source} tiene sobre {target}."
    ),
    "Revoke the bulk-operations permission from the login.": (
        "Revoque al inicio de sesión el permiso de operaciones masivas."
    ),
    "Revoke the delegated permissions on the target object.": (
        "Revoque los permisos delegados sobre el objeto de destino."
    ),
    (
        "Revoke the directory replication rights (Replicating Directory Changes and Replicating "
        "Directory Changes All) granted to {source} on {target}."
    ): (
        "Revoque los derechos de replicación del directorio (Replicating Directory Changes y "
        "Replicating Directory Changes All) concedidos a {source} en {target}."
    ),
    "Revoke the directory replication rights granted on the domain object.": (
        "Revoque los derechos de replicación del directorio concedidos sobre el objeto de dominio."
    ),
    "Revoke the filtered-set replication right granted to {source} on {target}.": (
        "Revoque el derecho de replicación del conjunto filtrado concedido a {source} en {target}."
    ),
    "Revoke the filtered-set replication right on the domain object.": (
        "Revoque el derecho de replicación del conjunto filtrado sobre el objeto de dominio."
    ),
    "Revoke the local-administrator-password replication permission.": (
        "Revoque el permiso de replicación de la contraseña de administrador local."
    ),
    "Revoke the permission {source} holds to read the local administrator password of {target}.": (
        "Revoque el permiso que {source} tiene para leer la contraseña de administrador local de "
        "{target}."
    ),
    "Revoke the permissions {source} holds on {target}.": (
        "Revoque los permisos que {source} tiene sobre {target}."
    ),
    (
        "Revoke the replication permission {source} holds over the local administrator password "
        "of {target}."
    ): (
        "Revoque el permiso de replicación que {source} tiene sobre la contraseña de "
        "administrador local de {target}."
    ),
    "Revoke the write permission {source} holds on the account-restrictions attributes of {target}.": (
        "Revoque el permiso de escritura que {source} tiene sobre los atributos de restricciones "
        "de cuenta de {target}."
    ),
    "Revoke the write permission {source} holds on the logon-script attribute of {target}.": (
        "Revoque el permiso de escritura que {source} tiene sobre el atributo del script de "
        "inicio de sesión de {target}."
    ),
    "Revoke the write access {source} holds on the altSecurityIdentities attribute of {target}, replace any weak certificate mapping on {target} with a strong one, and enforce full strong certificate binding on every domain controller.": (
        "Revoque el acceso de escritura que {source} tiene sobre el atributo altSecurityIdentities "
        "de {target}, sustituya cualquier mapeo de certificado débil de {target} por uno fuerte y "
        "aplique la vinculación fuerte de certificados completa en cada controlador de dominio."
    ),
    "Revoke write access to altSecurityIdentities, replace weak certificate mappings with strong ones and enforce full strong certificate binding.": (
        "Revoque el acceso de escritura a altSecurityIdentities, sustituya los mapeos de "
        "certificado débiles por fuertes y aplique la vinculación fuerte de certificados completa."
    ),
    "Revoke the write permission {source} holds on the msDS-KeyCredentialLink attribute of {target}.": (
        "Revoque el permiso de escritura que {source} tiene sobre el atributo "
        "msDS-KeyCredentialLink de {target}."
    ),
    "Revoke the write permission {source} holds on the servicePrincipalName attribute of {target}.": (
        "Revoque el permiso de escritura que {source} tiene sobre el atributo "
        "servicePrincipalName de {target}."
    ),
    "Revoke the write-membership permission on the group.": (
        "Revoque el permiso de escritura de la pertenencia al grupo."
    ),
    "Revoke the write-membership permission {source} holds on {target}.": (
        "Revoque el permiso de escritura de pertenencia que {source} tiene sobre {target}."
    ),
    "Revoke write access to the account-restrictions attributes.": (
        "Revoque el acceso de escritura a los atributos de restricciones de cuenta."
    ),
    "Revoke write access to the logon-script attribute.": (
        "Revoque el acceso de escritura al atributo del script de inicio de sesión."
    ),
    "Revoke write access to the msDS-KeyCredentialLink attribute.": (
        "Revoque el acceso de escritura al atributo msDS-KeyCredentialLink."
    ),
    "Revoke write access to the servicePrincipalName attribute.": (
        "Revoque el acceso de escritura al atributo servicePrincipalName."
    ),
    "Rotate the local credential held by {source} so it is not reused in the domain.": (
        "Rote la credencial local que tiene {source} para que no se reutilice en el dominio."
    ),
    "Rotate the password and enforce a stronger password policy.": (
        "Rote la contraseña y aplique una política de contraseñas más exigente."
    ),
    "Rotate the password of {target} and enforce a password policy that rejects the guessed value.": (
        "Rote la contraseña de {target} y aplique una política de contraseñas que rechace el "
        "valor adivinado."
    ),
    "Rotate the password of {target} so it no longer matches a local account credential.": (
        "Rote la contraseña de {target} para que deje de coincidir con la credencial de una "
        "cuenta local."
    ),
    "Rotate the password of {target}; it matches the account name.": (
        "Rote la contraseña de {target}; coincide con el nombre de la cuenta."
    ),
    "Rotate the password of {target}; its hash was recovered from a compromised host.": (
        "Rote la contraseña de {target}; su hash se recuperó de un host comprometido."
    ),
    "Rotate the password so it no longer matches a local credential.": (
        "Rote la contraseña para que deje de coincidir con una credencial local."
    ),
    "Rotate the password; it matches the account name.": (
        "Rote la contraseña; coincide con el nombre de la cuenta."
    ),
    "Rotate the recovered account's password.": (
        "Rote la contraseña de la cuenta recuperada."
    ),
    "Rotate the reused local credential.": "Rote la credencial local reutilizada.",
    "Rotate the reused password.": "Rote la contraseña reutilizada.",
    "Rotate the shared password held by {source}.": (
        "Rote la contraseña compartida que tiene {source}."
    ),
    (
        "Rotate the shared password so {target} no longer reuses the password of another domain "
        "account."
    ): (
        "Rote la contraseña compartida para que {target} deje de reutilizar la contraseña de otra "
        "cuenta del dominio."
    ),
    "Set a password and require one through policy.": (
        "Establezca una contraseña y exíjala por directiva."
    ),
    "Set a password on {target} and require one through policy.": (
        "Establezca una contraseña en {target} y exíjala por directiva."
    ),
    "Stop storing reusable secrets in user credential vaults on {host}.": (
        "Deje de guardar secretos reutilizables en los almacenes de credenciales de usuario de "
        "{host}."
    ),
    "Stop storing reusable secrets in user credential vaults.": (
        "Deje de guardar secretos reutilizables en los almacenes de credenciales de usuario."
    ),
    (
        "Stop {source} from signing in interactively to {host}, so an administrator of that host "
        "cannot run a task in its session."
    ): (
        "Impida que {source} inicie sesión interactiva en {host}, para que un administrador de "
        "ese host no pueda ejecutar una tarea en su sesión."
    ),
    (
        "The group could not be identified in the collected directory data, so no membership "
        "change can be recommended for it."
    ): (
        "El grupo no se pudo identificar en los datos recogidos del directorio, así que no se "
        "puede recomendar ningún cambio de pertenencia para él."
    ),
    (
        "The policy link itself grants nothing. The change that closes it is on the permissions "
        "of the linked Group Policy object."
    ): (
        "El vínculo de la directiva no concede nada por sí mismo. El cambio que lo cierra está en "
        "los permisos del objeto de directiva de grupo vinculado."
    ),
    (
        "The source already controls the domain, so this step adds no exposure of its own. Reduce "
        "who holds that control instead."
    ): (
        "El origen ya controla el dominio, así que este paso no añade exposición propia. Reduzca "
        "en su lugar quién tiene ese control."
    ),
    (
        "The source already holds domain-wide administrative control, so this access follows from "
        "that role rather than from a separate misconfiguration. Reduce who holds the role "
        "instead."
    ): (
        "El origen ya tiene control administrativo sobre todo el dominio, así que este acceso se "
        "deriva de ese rol y no de una configuración incorrecta aparte. Reduzca en su lugar quién "
        "tiene el rol."
    ),
    "The step carries no recognisable relation.": (
        "El paso no indica ninguna relación reconocible."
    ),
    "There is no client-side change that closes this.": (
        "No hay ningún cambio en el lado del cliente que cierre esto."
    ),
    (
        "This domain controller also hosts the certification authority, so it controls the "
        "authority by design. It already controls the domain, and the change is upstream, on "
        "whatever gives control of it."
    ): (
        "Este controlador de dominio aloja además la entidad de certificación, así que la "
        "controla por diseño. Ya controla el dominio, y el cambio está más arriba, en lo que "
        "concede ese control."
    ),
    (
        "This entry is an inheritance placeholder, not a principal. Windows applies it to the "
        "object's owner or to the object itself. Review who owns the object instead."
    ): (
        "Esta entrada es un marcador de herencia, no una entidad de seguridad. Windows la aplica "
        "al propietario del objeto o al objeto mismo. Revise en su lugar quién es el propietario "
        "del objeto."
    ),
    (
        "This is the account's primary group. Active Directory will not remove an account from "
        "its own primary group."
    ): (
        "Este es el grupo principal de la cuenta. Active Directory no quita una cuenta de su "
        "propio grupo principal."
    ),
    (
        "This step runs with administrative access to a domain controller, which already means "
        "control of the domain. Nothing on the domain controller itself closes it. The change is "
        "upstream, on whatever granted that access."
    ): (
        "Este paso se ejecuta con acceso administrativo a un controlador de dominio, lo que ya "
        "supone el control del dominio. Nada en el propio controlador de dominio lo cierra. El "
        "cambio está más arriba, en lo que concedió ese acceso."
    ),
    "Tighten the share and NTFS permissions.": (
        "Ajuste los permisos del recurso compartido y de NTFS."
    ),
    "Turn off the TRUSTWORTHY database property on {target}.": (
        "Desactive la propiedad de base de datos TRUSTWORTHY en {target}."
    ),
    "Turn off the TRUSTWORTHY database property.": (
        "Desactive la propiedad de base de datos TRUSTWORTHY."
    ),
    "Turn off unconstrained delegation and move to constrained delegation.": (
        "Desactive la delegación sin restricciones y pase a la delegación restringida."
    ),
    "Turn off unconstrained delegation on {target} and move the service to constrained delegation.": (
        "Desactive la delegación sin restricciones en {target} y pase el servicio a la delegación "
        "restringida."
    ),
    (
        "Windows creates and maintains this nesting between two built-in groups. It cannot be "
        "removed."
    ): (
        "Windows crea y mantiene este anidamiento entre dos grupos integrados. No se puede quitar."
    ),
    (
        "Windows evaluates membership of this built-in identity at logon. It has no member list "
        "to edit."
    ): (
        "Windows evalúa la pertenencia a esta identidad integrada en el inicio de sesión. No "
        "tiene ninguna lista de miembros que editar."
    ),
    # "the source principal" and "the target object" live in ``step_catalog.py``:
    # the step narratives fill in the same two unresolved endpoints.
    "the signed-in account": "la cuenta con la sesión iniciada",
}


#: ``adscan_core/cvss/contextual_rules.py`` — the contextual severity rationale
#: ("ADscan Analysis" on a finding card) and ``cvss/labels.py``, the two score
#: names. Technique names, ESC ids, AD attribute names and registry flags stay
#: as they are written.
_SEVERITY_RATIONALE: dict[str, Message] = {
    "Another finding of this assessment depends on it, because any domain user can create the computer account that finding needs": (
        "Otro hallazgo de esta evaluación depende de él, porque cualquier usuario del dominio puede crear la "
        "cuenta de equipo que ese hallazgo necesita"
    ),
    # ``finding_confidence.once_confirmed_line``: the grade a held finding
    # carries now and the one it takes once confirmed (PDF, LITE, platform).
    "Rated {severity} on the evidence ADscan could observe, and {confirmed} once confirmed.": (
        "Severidad {severity} según la evidencia que ADscan pudo observar, y {confirmed} "
        "cuando se confirme."
    ),
    # ``finding_confidence.CONFIRMATION_CHECKS``: what the client checks to
    # settle a confirmation-pending finding.
    "ADscan could not read the certificate binding enforcement mode of the domain controllers, which decides whether a weak mapping is accepted. To confirm it, read StrongCertificateBindingEnforcement under HKLM\\SYSTEM\\CurrentControlSet\\Services\\Kdc on every domain controller. A value of 2 refuses the weak mapping, 0 or 1 accepts it, and no value leaves the default of the installed updates in force.": (
        "ADscan no pudo leer el modo de vinculación de certificados de los controladores de dominio, "
        "que decide si se acepta un mapeo débil. Para confirmarlo, lea StrongCertificateBindingEnforcement "
        "en HKLM\\SYSTEM\\CurrentControlSet\\Services\\Kdc en cada controlador de dominio. Un valor de 2 rechaza "
        "el mapeo débil, 0 o 1 lo acepta, y sin valor rige el comportamiento por defecto de las "
        "actualizaciones instaladas."
    ),
    # ``logon_right_note``: the Remote Desktop sign-in right of a domain controller.
    "ADscan read the Remote Desktop sign-in right of this domain controller, and it allows this account.": (
        "ADscan leyó el derecho de inicio de sesión por Escritorio remoto de este controlador de dominio, y permite esta cuenta."
    ),
    "ADscan read the Remote Desktop sign-in right of this domain controller. The Group Policy {gpo} grants it to this account.": (
        "ADscan leyó el derecho de inicio de sesión por Escritorio remoto de este controlador de dominio. La directiva de grupo {gpo} se lo concede a esta cuenta."
    ),
    "This step is a lead, not a proven session: ADscan could not settle whether this domain controller lets the account sign in through Remote Desktop, because {reason}.": (
        "Este paso es una pista, no una sesión demostrada: ADscan no pudo determinar si este controlador de dominio permite a la cuenta iniciar sesión por Escritorio remoto, porque {reason}."
    ),
    "a policy file that could decide it could not be read": (
        "no se pudo leer un archivo de directiva que podría decidirlo"
    ),
    "a policy file that could decide it was not collected": (
        "no se recogió un archivo de directiva que podría decidirlo"
    ),
    "a policy linked to a site could decide it": (
        "una directiva vinculada a un sitio podría decidirlo"
    ),
    "the deciding policy carries a WMI filter, which ADscan does not evaluate": (
        "la directiva que lo decide tiene un filtro WMI, que ADscan no evalúa"
    ),
    "the inheritance settings of the containers were not collected": (
        "no se recogió la configuración de herencia de los contenedores"
    ),
    "the order of the policy links was not collected": (
        "no se recogió el orden de los vínculos de directiva"
    ),
    "the policy files were not read in this scan": (
        "los archivos de directiva no se leyeron en este análisis"
    ),
    "the policy names accounts ADscan could not resolve": (
        "la directiva nombra cuentas que ADscan no pudo resolver"
    ),
    # ``gpo_grant_note`` and the GPO local-access confirmation checks.
    "Part of this access rests on a setting ADscan could not settle (a sign-in right it could not read, a WMI filter, item-level targeting or security filtering), and each step names which one. To confirm it, run gpresult /h on the computer the step names, check that the account is a member of the local group the step names, and for Remote Desktop that Allow log on through Remote Desktop Services lists it and Deny log on through Remote Desktop Services does not.": (
        "Parte de este acceso depende de un ajuste que ADscan no pudo determinar (un derecho de inicio de sesión que no pudo leer, un filtro WMI, la segmentación de elementos o el filtrado de seguridad), y cada paso indica cuál. Para confirmarlo, ejecute gpresult /h en el equipo que indica el paso, compruebe que la cuenta es miembro del grupo local que indica el paso y, para Escritorio remoto, que Allow log on through Remote Desktop Services la incluye y Deny log on through Remote Desktop Services no la nombra."
    ),
    "Part of this access rests on a Group Policy setting ADscan could not settle (a WMI filter, item-level targeting, security filtering or a policy file it could not read), and each step names which one. To confirm it, run gpresult /h on the computer the step names and check that the account is a member of its local Administrators group.": (
        "Parte de este acceso depende de un ajuste de directiva de grupo que ADscan no pudo determinar (un filtro WMI, la segmentación de elementos, el filtrado de seguridad o un archivo de directiva que no pudo leer), y cada paso indica cuál. Para confirmarlo, ejecute gpresult /h en el equipo que indica el paso y compruebe que la cuenta es miembro de su grupo local Administrators."
    ),
    "The Group Policy {gpos} makes this account a member of the local {group} group on this computer.": (
        "La directiva de grupo {gpos} hace a esta cuenta miembro del grupo local {group} en este equipo."
    ),
    "The Group Policy {gpos} makes this account a member of the local {group} group on every computer under {where} ({total}). {folded} of them lead no further and are counted in this step; any other one appears as its own step.": (
        "La directiva de grupo {gpos} hace a esta cuenta miembro del grupo local {group} en todos los equipos de {where} ({total}). {folded} de ellos no conducen a nada más y se cuentan en este paso; cualquier otro aparece como un paso propio."
    ),
    "This step is a lead, not proven: {reason}.": (
        "Este paso es una pista, no está demostrado: {reason}."
    ),
    "the setting uses item-level targeting, which ADscan does not evaluate": (
        "el ajuste usa segmentación de elementos, que ADscan no evalúa"
    ),
    "the policy carries a WMI filter, which ADscan does not evaluate": (
        "la directiva tiene un filtro WMI, que ADscan no evalúa"
    ),
    "the security filtering of the policy could not be read": (
        "no se pudo leer el filtrado de seguridad de la directiva"
    ),
    "a policy file that could change this membership could not be read": (
        "no se pudo leer un archivo de directiva que podría cambiar esta pertenencia"
    ),
    "Restricted Groups and Group Policy Preferences both set this group, and which one applies last was not established": (
        "tanto Grupos restringidos como las Preferencias de directiva de grupo configuran este grupo, y no se determinó cuál se aplica en último lugar"
    ),
    "a Group Policy Preference deletes and recreates this group": (
        "una Preferencia de directiva de grupo elimina y vuelve a crear este grupo"
    ),
    "a policy linked to a site could change it": (
        "una directiva vinculada a un sitio podría cambiarlo"
    ),
    "the sign-in rights of these computers could not be settled": (
        "no se pudieron determinar los derechos de inicio de sesión de estos equipos"
    ),
    "ADscan could not observe the patch level of the issuing certification authority. To confirm it, check that the authority has the November 2024 security update for CVE-2024-49019 installed.": (
        "ADscan no pudo observar el nivel de parches de la entidad de certificación emisora. "
        "Para confirmarlo, compruebe que la entidad tiene instalada la actualización de seguridad "
        "de noviembre de 2024 para CVE-2024-49019."
    ),
    "ADscan Priority": "Prioridad ADscan",
    "CVSS Base": "Base CVSS",
    "Priority": "Prioridad",
    (
        "A Tier 0 account is AS-REP roastable, which needs no credential to request, and no "
        "recovery of its password is recorded in this assessment. The finding becomes Critical "
        "once the password is recovered"
    ): (
        "Una cuenta Tier 0 es vulnerable a AS-REP roasting, que no necesita ninguna credencial "
        "para solicitarse, y en esta evaluación no consta que se haya recuperado su contraseña. "
        "El hallazgo pasa a Crítica en cuanto se recupere la contraseña"
    ),
    (
        "A Tier 0 account is roastable, and no recovery of its password is recorded in this "
        "assessment. The finding becomes Critical once the password is recovered"
    ): (
        "Una cuenta Tier 0 es vulnerable a roasting y en esta evaluación no consta que se haya "
        "recuperado su contraseña. El hallazgo pasa a Crítica en cuanto se recupere la contraseña"
    ),
    (
        "A Tier 0 host answers with NTLMv1. Its response can be cracked offline or relayed, and "
        "on a Tier 0 host that reaches the whole domain, so the exposure is rated High"
    ): (
        "Un host Tier 0 responde con NTLMv1. Su respuesta se puede crackear offline o usar en un "
        "relay, y en un host Tier 0 eso alcanza a todo el dominio, así que la exposición se "
        "califica como Alta"
    ),
    (
        "A Tier 0 host does not enforce LDAP signing or channel binding. Relayed authentication "
        "accepted by the directory can change privileged objects, so the exposure is rated High"
    ): (
        "Un host Tier 0 no aplica la firma de LDAP ni el channel binding. Una autenticación "
        "obtenida por relay que el directorio acepte puede modificar objetos con privilegios, "
        "así que la exposición se califica como Alta"
    ),
    (
        "A Tier 0 host does not require SMB signing. Relayed authentication accepted by a Tier 0 "
        "host can reach privileged access, so the exposure is rated High"
    ): (
        "Un host Tier 0 no exige la firma de SMB. Una autenticación obtenida por relay que un "
        "host Tier 0 acepte puede llegar a un acceso con privilegios, así que la exposición se "
        "califica como Alta"
    ),
    (
        "A Tier 0 host runs an unsupported Windows version. It no longer receives security fixes, "
        "and a flaw on a Tier 0 host reaches the whole domain, so the exposure is rated High"
    ): (
        "Un host Tier 0 ejecuta una versión de Windows sin soporte. Ya no recibe correcciones de "
        "seguridad, y un fallo en un host Tier 0 alcanza a todo el dominio, así que la exposición "
        "se califica como Alta"
    ),
    (
        "A Tier 0 host stores LM password hashes. They include those of privileged accounts and "
        "crack quickly, so the exposure is rated High"
    ): (
        "Un host Tier 0 guarda hashes LM de contraseñas. Incluyen los de cuentas con privilegios "
        "y se crackean rápido, así que la exposición se califica como Alta"
    ),
    "A captured NTLMv1 response was cracked to the machine account hash in this assessment": (
        "En esta evaluación se crackeó una respuesta NTLMv1 capturada hasta obtener el hash de la "
        "cuenta de equipo"
    ),
    (
        "A domain controller answers with NTLMv1. Its response can be cracked offline or relayed, "
        "and on a domain controller that reaches the whole domain, so the exposure is rated High"
    ): (
        "Un controlador de dominio responde con NTLMv1. Su respuesta se puede crackear offline o "
        "usar en un relay, y en un controlador de dominio eso alcanza a todo el dominio, así que "
        "la exposición se califica como Alta"
    ),
    (
        "A domain controller does not enforce LDAP signing or channel binding. Relayed "
        "authentication accepted by the directory can change privileged objects, so the exposure "
        "is rated High"
    ): (
        "Un controlador de dominio no aplica la firma de LDAP ni el channel binding. Una "
        "autenticación obtenida por relay que el directorio acepte puede modificar objetos con "
        "privilegios, así que la exposición se califica como Alta"
    ),
    (
        "A domain controller does not require SMB signing. Relayed authentication accepted by a "
        "domain controller can reach privileged access, so the exposure is rated High"
    ): (
        "Un controlador de dominio no exige la firma de SMB. Una autenticación obtenida por relay "
        "que un controlador de dominio acepte puede llegar a un acceso con privilegios, así que "
        "la exposición se califica como Alta"
    ),
    (
        "A domain controller runs an unsupported Windows version. It no longer receives security "
        "fixes, and a flaw on a domain controller reaches the whole domain, so the exposure is "
        "rated High"
    ): (
        "Un controlador de dominio ejecuta una versión de Windows sin soporte. Ya no recibe "
        "correcciones de seguridad, y un fallo en un controlador de dominio alcanza a todo el "
        "dominio, así que la exposición se califica como Alta"
    ),
    (
        "A domain controller stores LM password hashes. They include those of privileged accounts "
        "and crack quickly, so the exposure is rated High"
    ): (
        "Un controlador de dominio guarda hashes LM de contraseñas. Incluyen los de cuentas con "
        "privilegios y se crackean rápido, así que la exposición se califica como Alta"
    ),
    (
        "A lower-tier principal holds a control right over a Tier-0 object: a direct "
        "privilege-escalation path"
    ): (
        "Una entidad de seguridad de un tier inferior tiene un derecho de control sobre un objeto "
        "Tier 0. Es una ruta directa de escalada de privilegios"
    ),
    (
        "A relay against an unsigned SMB host was carried out in this assessment and produced an "
        "authenticated session"
    ): (
        "En esta evaluación se hizo relay contra un host SMB sin firma y se obtuvo una sesión "
        "autenticada"
    ),
    "A relay to LDAP was carried out in this assessment and changed the directory": (
        "En esta evaluación se hizo relay contra LDAP y se modificó el directorio"
    ),
    "A ticket was cracked in this assessment and its password recovered": (
        "En esta evaluación se crackeó un ticket y se recuperó su contraseña"
    ),
    "AD CS RPC relay/certificate abuse was confirmed": (
        "Se confirmó el abuso de certificados por relay RPC contra AD CS"
    ),
    "AD CS relay/certificate abuse was confirmed": (
        "Se confirmó el abuso de certificados por relay contra AD CS"
    ),
    "AS-REP roasting needs no credential, only an account name, so it is rated above Kerberoasting": (
        "AS-REP roasting no necesita ninguna credencial, solo un nombre de cuenta, así que se "
        "califica por encima de Kerberoasting"
    ),
    (
        "An AS-REP response was cracked in this assessment and its password recovered. Requesting "
        "it needs no credential"
    ): (
        "En esta evaluación se crackeó una respuesta AS-REP y se recuperó su contraseña. "
        "Solicitarla no necesita ninguna credencial"
    ),
    "An NTLMv1 response was cracked or relayed in this assessment": (
        "En esta evaluación se crackeó una respuesta NTLMv1 o se usó en un relay"
    ),
    (
        "An authentication captured on the network segment was cracked in this assessment and its "
        "password recovered"
    ): (
        "En esta evaluación se crackeó una autenticación capturada en el segmento de red y se "
        "recuperó su contraseña"
    ),
    (
        "The authentication of a Tier 0 account was captured on the network segment and its password "
        "recovered in this assessment"
    ): (
        "En esta evaluación se capturó en el segmento de red la autenticación de una cuenta Tier 0 "
        "y se recuperó su contraseña"
    ),
    (
        "The authentication of a Tier 0 account was captured on the network segment, and no recovery "
        "of its password is recorded in this assessment. The finding becomes Critical once the "
        "password is recovered"
    ): (
        "Se capturó en el segmento de red la autenticación de una cuenta Tier 0 y en esta "
        "evaluación no consta que se recuperara su contraseña. El hallazgo pasa a Crítica en cuanto "
        "se recupere la contraseña"
    ),
    (
        "An administrative account's password was recovered: an attacker can authenticate as that "
        "role with no exploit"
    ): (
        "Se recuperó la contraseña de una cuenta administrativa. Un atacante puede autenticarse "
        "con ese rol sin ningún exploit"
    ),
    "Anonymous LDAP bind accepted on DCs. Directory enumeration is available without authentication": (
        "Los controladores de dominio aceptan el bind anónimo de LDAP. La enumeración del "
        "directorio está disponible sin autenticarse"
    ),
    "Autologin credentials decrypted and verified": (
        "Credenciales de inicio de sesión automático descifradas y verificadas"
    ),
    (
        "Autologin credentials enable Tier-0 access. Credential disclosure directly affects "
        "privileged identities"
    ): (
        "Las credenciales de inicio de sesión automático dan acceso Tier 0. La divulgación de "
        "credenciales afecta directamente a identidades con privilegios"
    ),
    (
        "Blank password confirmed via spray: the account has no credential and authentication "
        "succeeds with an empty string"
    ): (
        "Contraseña en blanco confirmada mediante password spraying. La cuenta no tiene ninguna "
        "credencial y la autenticación funciona con una cadena vacía"
    ),
    "Confirmed attack path was enabled by privileged identity sprawl": (
        "La ruta de ataque confirmada fue posible por la proliferación de identidades con "
        "privilegios"
    ),
    "Constrained delegation reaches DC services. An effective DC lateral movement path exists": (
        "La delegación restringida alcanza servicios de un controlador de dominio. Existe una "
        "ruta efectiva de movimiento lateral hacia él"
    ),
    (
        "Constrained delegation reaches Tier-0 services. An effective privileged impersonation "
        "path exists"
    ): (
        "La delegación restringida alcanza servicios Tier 0. Existe una ruta efectiva de "
        "suplantación con privilegios"
    ),
    "Credential exposed in an LDAP attribute belongs to a Tier-0 principal": (
        "La credencial expuesta en un atributo de LDAP pertenece a una entidad de seguridad Tier 0"
    ),
    "Credential material found in DC-relevant share exposure": (
        "Se encontró material de credenciales en la exposición de un recurso compartido relevante "
        "para un controlador de dominio"
    ),
    "Credential material recovered from guest-accessible shares": (
        "Se recuperó material de credenciales de recursos compartidos accesibles como invitado"
    ),
    "Credential recovered from an LDAP attribute and used to authenticate": (
        "Credencial recuperada de un atributo de LDAP y utilizada para autenticarse"
    ),
    (
        "Credentials found in shares belong to or enable Tier-0 access. A direct privileged path "
        "exists"
    ): (
        "Las credenciales encontradas en recursos compartidos pertenecen a Tier 0 o dan acceso a "
        "él. Existe una ruta directa con privilegios"
    ),
    (
        "Cross-tier control right exercised: the higher-tier object was taken over by its "
        "lower-tier holder"
    ): (
        "Se ejerció un derecho de control entre tiers. El titular del tier inferior tomó el "
        "control del objeto del tier superior"
    ),
    "DA session actively harvested: privileged credential confirmed": (
        "Se recolectó de forma activa una sesión de Domain Admin. Credencial con privilegios "
        "confirmada"
    ),
    "DA sessions present on hosts with privileged attack paths": (
        "Hay sesiones de Domain Admin en hosts con rutas de ataque hacia privilegios"
    ),
    "DCSync rights assigned to a non-Tier-0 principal: full domain replication possible": (
        "Derechos de DCSync asignados a una entidad de seguridad que no es Tier 0. Es posible "
        "replicar todo el dominio"
    ),
    "DCSync was executed and credential material was replicated from the DC": (
        "Se ejecutó DCSync y se replicó material de credenciales desde el controlador de dominio"
    ),
    (
        "DFSCoerce + a vulnerable relay target was identified in this workspace. A chain to ADCS "
        "or LDAP-no-signing is materially viable"
    ): (
        "En este workspace se identificaron DFSCoerce y un objetivo de relay vulnerable. Una "
        "cadena hacia ADCS o hacia LDAP sin firma es viable en la práctica"
    ),
    (
        "DFSCoerce primitive against a Domain Controller. No vulnerable relay target was "
        "confirmed in this workspace; chain to ADCS ESC8 or LDAP-no-signing required for impact"
    ): (
        "Primitiva DFSCoerce contra un controlador de dominio. En este workspace no se confirmó "
        "ningún objetivo de relay vulnerable; para que tenga impacto hace falta encadenarla con "
        "ADCS ESC8 o con LDAP sin firma"
    ),
    "DFSCoerce was chained into a confirmed relay/certificate/LDAP abuse outcome": (
        "DFSCoerce se encadenó con un abuso confirmado de relay, de certificados o de LDAP"
    ),
    "Dormant enabled accounts include Tier-0/high-value identities": (
        "Entre las cuentas habilitadas sin actividad hay identidades Tier 0 o de alto valor"
    ),
    "ESC1 abuse confirmed: certificate enrollment with attacker-supplied SAN succeeded": (
        "Abuso de ESC1 confirmado. La inscripción de un certificado con un SAN aportado por el "
        "atacante funcionó"
    ),
    "ESC1 template enables Tier-0 impersonation via SAN-supplied certificate": (
        "La plantilla de ESC1 permite suplantar Tier 0 mediante un certificado con SAN aportado"
    ),
    "ESC10 abuse confirmed: weak certificate mapping enabled authentication bypass": (
        "Abuso de ESC10 confirmado. Una asignación de certificados débil permitió eludir la "
        "autenticación"
    ),
    "ESC10 weak certificate mapping affects Tier-0 authentication": (
        "La asignación de certificados débil de ESC10 afecta a la autenticación de Tier 0"
    ),
    "ESC11 provides a Tier-0 certificate abuse path": (
        "ESC11 aporta una ruta de abuso de certificados hacia Tier 0"
    ),
    "ESC12 CA signing key usable to forge Tier-0 logon certificates": (
        "La clave de firma de la CA de ESC12 se puede usar para falsificar certificados de inicio "
        "de sesión de Tier 0"
    ),
    "ESC13 OID group link reaches a Tier-0 group": (
        "El vínculo de OID a grupo de ESC13 alcanza un grupo Tier 0"
    ),
    "ESC13 abuse confirmed: OID group link granted unintended group membership via certificate": (
        "Abuso de ESC13 confirmado. El vínculo de OID a grupo concedió una pertenencia a grupo no "
        "prevista mediante un certificado"
    ),
    "ESC14 abuse confirmed: weak explicit certificate mapping enabled authentication bypass": (
        "Abuso de ESC14 confirmado. Una asignación explícita de certificados débil permitió "
        "eludir la autenticación"
    ),
    "ESC14 explicit mapping weakness affects Tier-0 authentication": (
        "La debilidad de la asignación explícita de ESC14 afecta a la autenticación de Tier 0"
    ),
    "ESC15 abuse confirmed: schema v1 template injection enabled certificate abuse": (
        "Abuso de ESC15 confirmado. La inyección en una plantilla de esquema v1 permitió el abuso "
        "de certificados"
    ),
    "ESC15 schema v1 template usable for Tier-0 abuse": (
        "La plantilla de esquema v1 de ESC15 se puede usar para abusar de Tier 0"
    ),
    "ESC16 CA-wide extension disabled affects Tier-0 authentication": (
        "La extensión deshabilitada en toda la CA de ESC16 afecta a la autenticación de Tier 0"
    ),
    "ESC16 abuse confirmed: CA-wide security extension disabled enabled certificate abuse": (
        "Abuso de ESC16 confirmado. La extensión de seguridad deshabilitada en toda la CA "
        "permitió el abuso de certificados"
    ),
    "ESC17 abuse confirmed: certificate misuse path validated end-to-end": (
        "Abuso de ESC17 confirmado. La ruta de uso indebido de certificados se validó de "
        "principio a fin"
    ),
    "ESC17 misconfiguration reaches a Tier-0 certificate authentication path": (
        "La configuración incorrecta de ESC17 alcanza una ruta de autenticación con certificado "
        "de Tier 0"
    ),
    "ESC2 'Any Purpose' template usable for Tier-0 client authentication": (
        "La plantilla 'Any Purpose' de ESC2 se puede usar para la autenticación de cliente de "
        "Tier 0"
    ),
    "ESC2 abuse confirmed: 'Any Purpose' EKU certificate issued": (
        "Abuso de ESC2 confirmado. Se emitió un certificado con EKU 'Any Purpose'"
    ),
    (
        "ESC3 abuse confirmed: enrollment-agent certificate used to enroll on behalf of "
        "privileged user"
    ): (
        "Abuso de ESC3 confirmado. Se usó un certificado de agente de inscripción para inscribir "
        "en nombre de un usuario con privilegios"
    ),
    "ESC3 enrollment-agent template enables Tier-0 enrollment-on-behalf-of": (
        "La plantilla de agente de inscripción de ESC3 permite inscribir en nombre de una "
        "identidad Tier 0"
    ),
    "ESC4 abuse confirmed: vulnerable template ACL was modified to enable certificate abuse": (
        "Abuso de ESC4 confirmado. Se modificó la ACL vulnerable de la plantilla para permitir el "
        "abuso de certificados"
    ),
    "ESC4 template ACL grants modification rights affecting Tier-0 enrollment": (
        "La ACL de la plantilla de ESC4 concede derechos de modificación que afectan a la "
        "inscripción de Tier 0"
    ),
    "ESC5 PKI ACL exposure affects Tier-0 trust": (
        "La exposición de la ACL de PKI de ESC5 afecta a la confianza de Tier 0"
    ),
    "ESC5 abuse confirmed: PKI object ACL modification enabled certificate abuse": (
        "Abuso de ESC5 confirmado. La modificación de la ACL de un objeto de PKI permitió el "
        "abuso de certificados"
    ),
    "ESC6 CA flag enables Tier-0 impersonation via SAN injection on any template": (
        "La marca de la CA de ESC6 permite suplantar Tier 0 inyectando un SAN en cualquier "
        "plantilla"
    ),
    "ESC6 abuse confirmed: EDITF_ATTRIBUTESUBJECTALTNAME2 used to inject attacker-supplied SAN": (
        "Abuso de ESC6 confirmado. Se usó EDITF_ATTRIBUTESUBJECTALTNAME2 para inyectar un SAN "
        "aportado por el atacante"
    ),
    "ESC7 CA management rights enable Tier-0 certificate issuance": (
        "Los derechos de administración de la CA de ESC7 permiten emitir certificados de Tier 0"
    ),
    "ESC7 abuse confirmed: CA management rights used to issue privileged certificate": (
        "Abuso de ESC7 confirmado. Se usaron derechos de administración de la CA para emitir un "
        "certificado con privilegios"
    ),
    "ESC8 provides a Tier-0 certificate abuse path": (
        "ESC8 aporta una ruta de abuso de certificados hacia Tier 0"
    ),
    "ESC9 abuse confirmed: no security extension allowed certificate-based authentication bypass": (
        "Abuso de ESC9 confirmado. La ausencia de la extensión de seguridad permitió eludir la "
        "autenticación basada en certificados"
    ),
    "ESC9 template lacks security extension on Tier-0-relevant authentication path": (
        "A la plantilla de ESC9 le falta la extensión de seguridad en una ruta de autenticación "
        "relevante para Tier 0"
    ),
    "Empty-password account access confirmed": (
        "Acceso confirmado a una cuenta con contraseña vacía"
    ),
    "Exposed credentials verified: valid account access confirmed": (
        "Credenciales expuestas verificadas. Acceso válido a la cuenta confirmado"
    ),
    "GPP credentials decrypted and verified": (
        "Credenciales de GPP descifradas y verificadas"
    ),
    (
        "GPP credentials grant Tier-0 access. Trivial decryption yields privileged credential "
        "material"
    ): (
        "Las credenciales de GPP conceden acceso Tier 0. Su descifrado trivial entrega material "
        "de credenciales con privilegios"
    ),
    "Guest-accessible shares on DCs materially raise the chance of policy/secrets exposure": (
        "Los recursos compartidos accesibles como invitado en controladores de dominio elevan de "
        "forma apreciable la probabilidad de exponer directivas o secretos"
    ),
    "Inbound RBCD configured on a Domain Controller object: full DC takeover possible": (
        "RBCD entrante configurada en un objeto de controlador de dominio. Es posible tomar el "
        "control completo del controlador"
    ),
    "Inbound RBCD configured on a Tier-0 computer: direct path to privileged impersonation": (
        "RBCD entrante configurada en un equipo Tier 0. Ruta directa a la suplantación con "
        "privilegios"
    ),
    "KRBTGT secret material was recovered or validated. Golden Ticket persistence is available": (
        "Se recuperó o validó material secreto de KRBTGT. La persistencia por Golden Ticket está "
        "disponible"
    ),
    "KRBTGT/Tier-0 credential exposure affects the Kerberos trust root": (
        "La exposición de credenciales de KRBTGT o de Tier 0 afecta a la raíz de confianza de "
        "Kerberos"
    ),
    (
        "Key credential present on a Domain Controller object: an unauthorised entry here is "
        "standing domain compromise"
    ): (
        "Hay una credencial de clave en un objeto de controlador de dominio. Una entrada no "
        "autorizada aquí es un compromiso permanente del dominio"
    ),
    (
        "Key credential present on a Tier-0 principal: an unauthorised entry here is standing "
        "domain compromise"
    ): (
        "Hay una credencial de clave en una entidad de seguridad Tier 0. Una entrada no "
        "autorizada aquí es un compromiso permanente del dominio"
    ),
    "LAPS attributes readable for DCs. Non-admin principals can retrieve DC local admin secrets": (
        "Los atributos de LAPS de los controladores de dominio son legibles. Entidades de "
        "seguridad sin privilegios administrativos pueden recuperar los secretos de administrador "
        "local de un controlador"
    ),
    "LAPS attributes readable for Tier-0 assets: privileged local admin credential exposure": (
        "Los atributos de LAPS de activos Tier 0 son legibles. Expone credenciales de "
        "administrador local con privilegios"
    ),
    (
        "LAPS not deployed on Domain Controllers. Static local admin credentials on DCs widen the "
        "blast radius of any credential leak; no exposure confirmed yet"
    ): (
        "LAPS no está desplegado en los controladores de dominio. Unas credenciales de "
        "administrador local estáticas en ellos amplían el alcance de cualquier fuga de "
        "credenciales; todavía no se ha confirmado ninguna exposición"
    ),
    "LAPS not deployed on Tier-0 assets. Privileged hosts rely on a static local admin secret": (
        "LAPS no está desplegado en los activos Tier 0. Los hosts con privilegios dependen de un "
        "secreto de administrador local estático"
    ),
    (
        "LSA Protection is off on a Tier 0 host. A local administrator there can read the "
        "credentials of privileged accounts from memory, so the exposure is rated High"
    ): (
        "LSA Protection está desactivada en un host Tier 0. Un administrador local de ese host "
        "puede leer en memoria las credenciales de cuentas con privilegios, así que la exposición "
        "se califica como Alta"
    ),
    (
        "LSA Protection is off on a domain controller. A local administrator there can read the "
        "credentials of the most privileged accounts from memory, so the exposure is rated High"
    ): (
        "LSA Protection está desactivada en un controlador de dominio. Un administrador local de "
        "ese host puede leer en memoria las credenciales de las cuentas con más privilegios, así "
        "que la exposición se califica como Alta"
    ),
    (
        "MAQ abuse confirmed: an attacker added a machine account and used it for RBCD or "
        "ADCS-ESC8 privilege escalation"
    ): (
        "Abuso de MAQ confirmado. Un atacante añadió una cuenta de equipo y la usó para una "
        "escalada de privilegios por RBCD o por ADCS ESC8"
    ),
    (
        "MS-EFSRPC coercion + a vulnerable relay target was identified in this workspace. A chain "
        "to ADCS or LDAP-no-signing is materially viable"
    ): (
        "En este workspace se identificaron la coerción por MS-EFSRPC y un objetivo de relay "
        "vulnerable. Una cadena hacia ADCS o hacia LDAP sin firma es viable en la práctica"
    ),
    (
        "MS-EFSRPC coercion primitive against a Domain Controller. No vulnerable relay target was "
        "confirmed in this workspace; chain to ADCS ESC8 or LDAP-no-signing required for impact"
    ): (
        "Primitiva de coerción por MS-EFSRPC contra un controlador de dominio. En este workspace "
        "no se confirmó ningún objetivo de relay vulnerable; para que tenga impacto hace falta "
        "encadenarla con ADCS ESC8 o con LDAP sin firma"
    ),
    "MS-EFSRPC coercion was chained into a confirmed relay/certificate/LDAP abuse outcome": (
        "La coerción por MS-EFSRPC se encadenó con un abuso confirmado de relay, de certificados "
        "o de LDAP"
    ),
    "Null session accepted on DCs. Unauthenticated domain enumeration expands the attack surface": (
        "Los controladores de dominio aceptan sesiones nulas. La enumeración del dominio sin "
        "autenticarse amplía la superficie de ataque"
    ),
    (
        "PetitPotam coercion + a vulnerable relay target was identified in this workspace (e.g. "
        "ADCS Web Enrollment without EPA, or LDAP without signing/CB). The full chain is "
        "materially viable"
    ): (
        "En este workspace se identificaron la coerción por PetitPotam y un objetivo de relay "
        "vulnerable (por ejemplo, la inscripción web de ADCS sin EPA, o LDAP sin firma ni channel "
        "binding). La cadena completa es viable en la práctica"
    ),
    (
        "PetitPotam coercion primitive against a Domain Controller. No vulnerable relay target "
        "was confirmed in this workspace; chain to ADCS ESC8 or LDAP-no-signing required for "
        "impact"
    ): (
        "Primitiva de coerción por PetitPotam contra un controlador de dominio. En este workspace "
        "no se confirmó ningún objetivo de relay vulnerable; para que tenga impacto hace falta "
        "encadenarla con ADCS ESC8 o con LDAP sin firma"
    ),
    "PetitPotam coercion was chained into a confirmed relay/certificate/LDAP abuse outcome": (
        "La coerción por PetitPotam se encadenó con un abuso confirmado de relay, de certificados "
        "o de LDAP"
    ),
    (
        "PrinterBug + a vulnerable relay target was identified in this workspace. A chain to ADCS "
        "or LDAP-no-signing is materially viable"
    ): (
        "En este workspace se identificaron PrinterBug y un objetivo de relay vulnerable. Una "
        "cadena hacia ADCS o hacia LDAP sin firma es viable en la práctica"
    ),
    (
        "PrinterBug coercion primitive against a Domain Controller. No vulnerable relay target "
        "was confirmed in this workspace; chain to ADCS ESC8 or LDAP-no-signing required for "
        "impact"
    ): (
        "Primitiva de coerción por PrinterBug contra un controlador de dominio. En este workspace "
        "no se confirmó ningún objetivo de relay vulnerable; para que tenga impacto hace falta "
        "encadenarla con ADCS ESC8 o con LDAP sin firma"
    ),
    "PrinterBug coercion was chained into a confirmed relay abuse outcome": (
        "La coerción por PrinterBug se encadenó con un abuso de relay confirmado"
    ),
    (
        "Privileged account with PASSWD_NOTREQD set. A blank or absent credential on a Tier-0 "
        "identity is a direct domain threat"
    ): (
        "Cuenta con privilegios que tiene PASSWD_NOTREQD. Una credencial en blanco o ausente en "
        "una identidad Tier 0 es una amenaza directa para el dominio"
    ),
    (
        "Privileged accounts carry credentials that predate the last policy hardening. Stale "
        "high-value credentials persist under weaker historical requirements"
    ): (
        "Cuentas con privilegios tienen credenciales anteriores al último bastionado de la "
        "directiva. Credenciales obsoletas de alto valor siguen vigentes bajo requisitos "
        "históricos más débiles"
    ),
    "RBCD abuse confirmed: S4U2Self/Proxy chain produced a privileged ticket": (
        "Abuso de RBCD confirmado. La cadena S4U2Self y S4U2Proxy produjo un ticket con "
        "privilegios"
    ),
    (
        "Reversible encryption is set on the Default Domain Password Policy, which covers "
        "privileged accounts unless a fine-grained policy overrides it, so the exposure is rated "
        "High"
    ): (
        "El cifrado reversible está activado en la Default Domain Password Policy, que cubre a "
        "las cuentas con privilegios salvo que una directiva específica la sustituya, así que la "
        "exposición se califica como Alta"
    ),
    (
        "SMBv1 is enabled on a Tier 0 host. A host in the identity control plane that still "
        "accepts SMBv1 is exposed to the SMBv1 exploit family if it is missing patches. Whether a "
        "host is actually vulnerable to MS17-010 is tested separately and reported as its own "
        "finding"
    ): (
        "SMBv1 está habilitado en un host Tier 0. Un host del plano de control de identidad que "
        "siga aceptando SMBv1 queda expuesto a la familia de exploits de SMBv1 si le faltan "
        "parches. Si un host es realmente vulnerable a MS17-010 se comprueba por separado y se "
        "informa como un hallazgo propio"
    ),
    (
        "SMBv1 is enabled on a domain controller. A domain controller that still accepts SMBv1 is "
        "exposed to the SMBv1 exploit family if it is missing patches. Whether a host is actually "
        "vulnerable to MS17-010 is tested separately and reported as its own finding"
    ): (
        "SMBv1 está habilitado en un controlador de dominio. Un controlador de dominio que siga "
        "aceptando SMBv1 queda expuesto a la familia de exploits de SMBv1 si le faltan parches. "
        "Si un host es realmente vulnerable a MS17-010 se comprueba por separado y se informa "
        "como un hallazgo propio"
    ),
    "TGT capture confirmed: pass-the-ticket is viable": (
        "Captura de TGT confirmada. Pass-the-ticket es viable"
    ),
    "The NTLMv1 relay to resource-based constrained delegation was carried out in this assessment": (
        "En esta evaluación se hizo el relay de NTLMv1 hacia la delegación restringida basada en "
        "recursos"
    ),
    "The NTLMv1 relay to shadow credentials was carried out in this assessment": (
        "En esta evaluación se hizo el relay de NTLMv1 hacia Shadow Credentials"
    ),
    (
        "The password of a Tier 0 account was recovered in this assessment from an AS-REP "
        "response, which needs no credential to request"
    ): (
        "En esta evaluación se recuperó la contraseña de una cuenta Tier 0 a partir de una "
        "respuesta AS-REP, que no necesita ninguna credencial para solicitarse"
    ),
    "The password of a roastable Tier 0 account was recovered in this assessment": (
        "En esta evaluación se recuperó la contraseña de una cuenta Tier 0 vulnerable a roasting"
    ),
    "Tier-0 accounts do not require a password. Privileged account takeover risk is extreme": (
        "Hay cuentas Tier 0 que no exigen contraseña. El riesgo de que se tome el control de una "
        "cuenta con privilegios es extremo"
    ),
    "Tier-0 accounts have non-expiring passwords. Stale privileged credentials persist indefinitely": (
        "Hay cuentas Tier 0 con contraseñas que no caducan. Credenciales con privilegios "
        "obsoletas siguen vigentes de forma indefinida"
    ),
    (
        "Unconstrained delegation reachable by Tier-0 principals. The TGT capture path can yield "
        "immediate privileged compromise"
    ): (
        "Hay delegación sin restricciones alcanzable por entidades de seguridad Tier 0. La ruta "
        "de captura de TGT puede dar un compromiso inmediato con privilegios"
    ),
    (
        "WDigest cleartext caching is on on a Tier 0 host. The plaintext passwords of privileged "
        "accounts that sign in there are kept in memory, so the exposure is rated High"
    ): (
        "La caché en texto claro de WDigest está activada en un host Tier 0. Las contraseñas en "
        "texto claro de las cuentas con privilegios que inician sesión ahí quedan en memoria, así "
        "que la exposición se califica como Alta"
    ),
    (
        "WDigest cleartext caching is on on a domain controller. The plaintext passwords of "
        "privileged accounts that sign in there are kept in memory, so the exposure is rated High"
    ): (
        "La caché en texto claro de WDigest está activada en un controlador de dominio. Las "
        "contraseñas en texto claro de las cuentas con privilegios que inician sesión ahí quedan "
        "en memoria, así que la exposición se califica como Alta"
    ),
    "WebDAV on DC-related assets increases relay/coercion path viability": (
        "WebDAV en activos relacionados con un controlador de dominio aumenta la viabilidad de "
        "las rutas de relay y de coerción"
    ),
    "gMSA exposes credentials of a Tier-0 service account": (
        "Una gMSA expone las credenciales de una cuenta de servicio Tier 0"
    ),
    "gMSA password readable on a Domain Controller: direct privileged access": (
        "La contraseña de una gMSA es legible en un controlador de dominio. Acceso directo con "
        "privilegios"
    ),
    "gMSA password retrieved by an unprivileged principal": (
        "Una entidad de seguridad sin privilegios recuperó la contraseña de una gMSA"
    ),
    (
        "krbtgt hash recovered or Golden Ticket usage confirmed. Indefinite domain persistence is "
        "available until rotation"
    ): (
        "Se recuperó el hash de krbtgt o se confirmó el uso de un Golden Ticket. La persistencia "
        "en el dominio es indefinida hasta que se rote"
    ),
}

#: ``services/destructive_action_policy.py`` — the safety abstention a client
#: reads, and the mechanism it names. Never a claim that a control stopped the
#: step, and never a capability-gap confession.
_SAFETY_ABSTENTION: dict[str, Message] = {
    "Not executed for safety": "No ejecutado por seguridad",
    (
        "This attack path is real and exploitable. ADscan deliberately chose not to execute this "
        "step to avoid disrupting production systems."
    ): (
        "Esta ruta de ataque es real y explotable. ADscan decidió deliberadamente no ejecutar "
        "este paso para no interrumpir sistemas en producción."
    ),
    (
        "This step was identified from the environment's configuration and was not exercised "
        "during this engagement."
    ): (
        "Este paso se identificó a partir de la configuración del entorno y no se ejercitó "
        "durante esta evaluación."
    ),
    (
        "Resetting a computer account password would disrupt that host; ADscan does not execute "
        "it."
    ): (
        "Restablecer la contraseña de una cuenta de equipo interrumpiría ese host; ADscan no lo "
        "ejecuta."
    ),
    (
        "Resetting a user's password is disruptive and irreversible, so ADscan only executes it "
        "with explicit operator opt-in."
    ): (
        "Restablecer la contraseña de un usuario es disruptivo e irreversible, así que ADscan "
        "solo lo ejecuta con la autorización explícita del operador."
    ),
    "This technique is disruptive and ADscan does not execute it automatically.": (
        "Esta técnica es disruptiva y ADscan no la ejecuta de forma automática."
    ),
    (
        "The krbtgt account encrypts every Kerberos ticket in the domain. A reset cannot be "
        "undone because its previous key cannot be restored, and a second reset, or one soon "
        "after a reset by your own team, invalidates every ticket in the domain at once. ADscan "
        "does not execute it. Whoever holds this right controls the domain. You can confirm who "
        "holds it by reading the account's ACL with Get-Acl."
    ): (
        "La cuenta krbtgt cifra todos los tickets de Kerberos del dominio. Un restablecimiento no "
        "se puede deshacer, porque su clave anterior no se puede restaurar, y un segundo "
        "restablecimiento, o uno poco después de otro hecho por su propio equipo, invalida de "
        "golpe todos los tickets del dominio. ADscan no lo ejecuta. Quien tiene este derecho "
        "controla el dominio. Puede confirmar quién lo tiene leyendo la ACL de la cuenta con "
        "Get-Acl."
    ),
    (
        "Active Directory generates and rotates the password of a managed service account, and "
        "the services running under it depend on that value. Resetting it would break them, and "
        "the previous value cannot be restored. ADscan does not execute it. You can confirm who "
        "holds this right by reading the account's ACL with Get-Acl."
    ): (
        "Active Directory genera y rota la contraseña de una cuenta de servicio administrada, y "
        "los servicios que se ejecutan con ella dependen de ese valor. Restablecerla los "
        "rompería, y el valor anterior no se puede restaurar. ADscan no lo ejecuta. Puede "
        "confirmar quién tiene este derecho leyendo la ACL de la cuenta con Get-Acl."
    ),
    (
        "This account carries directory synchronization with Entra ID, and the sync service "
        "stores its password. Resetting it would stop synchronization until the service is "
        "reconfigured, and the previous password cannot be restored. ADscan does not execute it. "
        "You can confirm who holds this right by reading the account's ACL with Get-Acl."
    ): (
        "Esta cuenta se encarga de la sincronización del directorio con Entra ID, y el servicio "
        "de sincronización guarda su contraseña. Restablecerla detendría la sincronización hasta "
        "que se reconfigure el servicio, y la contraseña anterior no se puede restaurar. ADscan "
        "no lo ejecuta. Puede confirmar quién tiene este derecho leyendo la ACL de la cuenta con "
        "Get-Acl."
    ),
    (
        "ADscan never resets the password of a computer account, the krbtgt account, a managed "
        "service account or an Entra ID sync account, in any scan policy. Running systems depend "
        "on those passwords and the previous value cannot be put back, so ADscan maps the path "
        "and reports it without running the reset. You can confirm who holds the right by reading "
        "the account's ACL with Get-Acl."
    ): (
        "ADscan nunca restablece la contraseña de una cuenta de equipo, de la cuenta krbtgt, de "
        "una cuenta de servicio administrada ni de una cuenta de sincronización con Entra ID, con "
        "ninguna política de análisis. Hay sistemas en marcha que dependen de esas contraseñas y "
        "el valor anterior no se puede devolver, así que ADscan identifica la ruta y la informa "
        "sin ejecutar el restablecimiento. Puede confirmar quién tiene el derecho leyendo la ACL "
        "de la cuenta con Get-Acl."
    ),
    (
        "Exploiting this domain-controller authentication weakness resets the domain controller's "
        "own machine-account password to an empty value. That severs the controller from the "
        "domain and can take Active Directory offline for every user."
    ): (
        "Explotar esta debilidad de autenticación del controlador de dominio restablece la "
        "contraseña de su propia cuenta de equipo a un valor vacío. Eso desconecta al controlador "
        "del dominio y puede dejar Active Directory fuera de servicio para todos los usuarios."
    ),
    (
        "This technique creates and manipulates a machine account to impersonate a domain "
        "controller. Executing it leaves rogue accounts behind and can disrupt domain "
        "authentication."
    ): (
        "Esta técnica crea y manipula una cuenta de equipo para suplantar a un controlador de "
        "dominio. Ejecutarla deja cuentas no autorizadas en el directorio y puede interrumpir la "
        "autenticación del dominio."
    ),
    (
        "This technique abuses the print spooler service to run code on the target with system "
        "privileges. Executing it can crash the spooler service or the host itself."
    ): (
        "Esta técnica abusa del servicio de cola de impresión para ejecutar código en el objetivo "
        "con privilegios de sistema. Ejecutarla puede tirar el servicio de cola de impresión o el "
        "propio host."
    ),
    (
        "This technique loads attacker-controlled code into the DNS service running on the domain "
        "controller. Executing it can crash DNS and break name resolution across the whole domain."
    ): (
        "Esta técnica carga código controlado por el atacante en el servicio DNS que se ejecuta "
        "en el controlador de dominio. Ejecutarla puede tirar el DNS y romper la resolución de "
        "nombres en todo el dominio."
    ),
    (
        "severed a domain controller from the domain and taken Active Directory offline for every "
        "user"
    ): (
        "desconectado un controlador de dominio del dominio y dejado Active Directory fuera de "
        "servicio para todos los usuarios"
    ),
    "disrupted domain authentication and left rogue machine accounts behind": (
        "interrumpido la autenticación del dominio y dejado cuentas de equipo no autorizadas"
    ),
    "crashed the print spooler service or the host running it": (
        "tirado el servicio de cola de impresión o el host que lo ejecuta"
    ),
    "disrupted name resolution for your production domain": (
        "interrumpido la resolución de nombres de su dominio de producción"
    ),
    "broken the domain membership of the production host whose account password it resets": (
        "roto la pertenencia al dominio del host de producción cuya contraseña de cuenta "
        "restablece"
    ),
    "invalidated Kerberos tickets across the whole domain": (
        "invalidado los tickets de Kerberos de todo el dominio"
    ),
    "broken the services that run under a managed service account": (
        "roto los servicios que se ejecutan con una cuenta de servicio administrada"
    ),
    "stopped directory synchronization with Entra ID": (
        "detenido la sincronización del directorio con Entra ID"
    ),
    "disrupted production services": "interrumpido servicios en producción",
}


#: ``services/post_compromise_obligations.py`` — the custody and containment
#: obligations the proven compromise imposes. Legal-weight prose: what the
#: English makes obligatory stays obligatory, what it recommends stays a
#: recommendation, and every caveat, figure, date and object name is carried
#: over exactly. Commands live in the module's command table and are never
#: translated.
_CUSTODY: dict[str, Message] = {
    # ── shared fragments ─────────────────────────────────────────────────────
    # ── the log-search window ────────────────────────────────────────────────
    # ── custody of the copy ──────────────────────────────────────────────────
    # ── the credential-store copy ────────────────────────────────────────────
    # ── krbtgt ───────────────────────────────────────────────────────────────
    # ── credential rotation ──────────────────────────────────────────────────
    # ── certificates ─────────────────────────────────────────────────────────
    # ── CA signing key copied (AD CS ESC5) ───────────────────────────────────
}


MESSAGES: dict[str, Message] = {
    **_PATH_HEADLINE,
    **_AFFECTED_ASSETS,
    **_AFFECTED_ASSET_METRICS,
    **_ASSET_ROLES,
    **_ASSET_STATUS,
    **_TECHNIQUE_PRIORITY,
    **_REMEDIABILITY,
    **_SEVERITY_RATIONALE,
    **_SAFETY_ABSTENTION,
    **_CUSTODY,
}
