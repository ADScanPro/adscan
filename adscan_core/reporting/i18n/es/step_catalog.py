"""Spanish messages: the runtime copy of the attack-step catalog.

Owned by Task 8b of the report-language plan
(``docs/superpowers/plans/2026-11-17-report-language-es.md``). Keys are the
English messages of ``adscan_internal/services/attack_step_prose.py``: the
clauses the catalog splices into its narratives and remediation
(``{acl_abuse_clause}``, ``{gpp_access_clause}``, the ACL remediation
fragments...), the object nouns behind ``{source_type}`` / ``{target_type}``
(a bare noun the overlays place in parentheses after the name),
the endpoint-posture sentences and the attack-path summary.

Every command, cmdlet, path, GUID, placeholder and AD name is copied from the
English byte for byte (guard 5); only the prose around it is translated.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    (
        "ADscan assesses with high confidence that this host's endpoint protection "
        "interrupted the read: the interruption recurred across every retry and struck only "
        "the credential-bearing stage, which is the signature of endpoint interception rather"
        " than a transient fault. Where more than one product is active, which of them acted "
        "is not determined."
    ): (
        "ADscan evalúa con un alto grado de confianza que la protección de endpoint de este "
        "host interrumpió la lectura. La interrupción se repitió en todos los reintentos y "
        "solo afectó a la fase que contenía credenciales, que es la firma de una intercepción"
        " en el endpoint y no de un fallo transitorio. Si hay más de un producto activo, no "
        "se ha determinado cuál de ellos actuó."
    ),
    (
        "Edit the Group Policy object to add an Immediate Scheduled Task, scoped by "
        "item-level targeting to a single named computer, that runs as SYSTEM on that "
        "computer at its next policy refresh:"
    ): (
        "Edite la directiva de grupo para añadir una tarea programada inmediata, acotada "
        "por segmentación por elementos a un único equipo con nombre, que se ejecuta como "
        "SYSTEM en ese equipo en su próxima actualización de directivas:"
    ),
    (
        "Add the principal you control to {target}, then request a new ticket so the "
        "membership is part of it."
    ): (
        "Añada a {target} la entidad de seguridad que controla y después solicite un ticket "
        "nuevo para que la pertenencia forme parte de él."
    ),
    (
        "Add {target} to Protected Users, and keep Tier 0 accounts out of the organisational "
        "units that ordinary delegation applies to, so a future broad grant cannot reach them"
        " by inheritance."
    ): (
        "Añada {target} a Protected Users y mantenga las cuentas de Tier 0 fuera de las "
        "unidades organizativas a las que se aplica la delegación ordinaria, para que una "
        "futura concesión amplia no pueda alcanzarlas por herencia."
    ),
    "Antivirus ({product}) was active here, recorded as context, not as the cause.": (
        "Había un antivirus ({product}) activo, lo que se registra como contexto y no como la"
        " causa."
    ),
    (
        "Antivirus ({product}) was active on this host with no endpoint detection and "
        "response observed, and the DPAPI master keys and the secrets they protect were "
        "recovered."
    ): (
        "Había un antivirus ({product}) activo en este host sin que se observara detección y "
        "respuesta de endpoint, y las claves maestras de DPAPI y los secretos que protegen se"
        " recuperaron."
    ),
    (
        "Antivirus ({product}) was active on this host with no endpoint detection and "
        "response observed, and the credentials in LSASS were recovered."
    ): (
        "Había un antivirus ({product}) activo en este host sin que se observara detección y "
        "respuesta de endpoint, y las credenciales de LSASS se recuperaron."
    ),
    (
        "Antivirus ({product}) was active on this host with no endpoint detection and "
        "response observed, and the credentials were recovered."
    ): (
        "Había un antivirus ({product}) activo en este host sin que se observara detección y "
        "respuesta de endpoint, y las credenciales se recuperaron."
    ),
    (
        "Apply the matching restriction on the underlying NTFS folder with icacls, removing "
        "the broad Everyone grant and adding read for the same named group, then confirm with"
        " Get-Acl that only the intended accounts remain."
    ): (
        "Aplique la misma restricción en la carpeta NTFS subyacente con icacls, retirando la "
        "concesión amplia a Everyone y añadiendo lectura para el mismo grupo con nombre, y "
        "después compruebe con Get-Acl que solo quedan las cuentas previstas."
    ),
    (
        "Apply the matching restriction on the underlying NTFS folder: $Path = (Get-SmbShare "
        "-Name '{share}').Path; icacls $Path /remove:g Everyone; then grant read to the same "
        "named group on that path, and confirm with Get-Acl $Path that only the intended "
        "accounts remain."
    ): (
        "Aplique la misma restricción en la carpeta NTFS subyacente con $Path = (Get-SmbShare"
        " -Name '{share}').Path; icacls $Path /remove:g Everyone; después conceda lectura al "
        "mismo grupo con nombre en esa ruta y compruebe con Get-Acl $Path que solo quedan las"
        " cuentas previstas."
    ),
    (
        "Audit every object whose DACL grants rights to {target}, and replace the broad grant"
        " with a specific, tier-appropriate group. Verify with dsacls or (Get-Acl "
        '"AD:{target_dn}").Access.'
    ): (
        "Revise todos los objetos cuya DACL concede derechos a {target} y sustituya la "
        "concesión amplia por un grupo concreto y acorde a su tier. Compruébelo con dsacls o "
        'con (Get-Acl "AD:{target_dn}").Access.'
    ),
    (
        "Audit the change: Event ID 5136 records the modified access control list and Event "
        "ID 4662 records the directory-replication access itself. Both require DS Access "
        "auditing to be enabled on the container."
    ): (
        "Audite el cambio. El evento con ID 5136 registra la modificación de la lista de "
        "control de acceso, y el evento con ID 4662 registra el propio acceso de replicación "
        "del directorio. Ambos requieren que la auditoría de acceso a DS esté habilitada en "
        "el contenedor."
    ),
    (
        "Audit the change: Event ID 5136 records the modified access control list and any "
        "subsequent write to msDS-KeyCredentialLink or msDS-"
        "AllowedToActOnBehalfOfOtherIdentity on the object. It requires DS Access auditing to"
        " be enabled on the container."
    ): (
        "Audite el cambio. El evento con ID 5136 registra la modificación de la lista de "
        "control de acceso y cualquier escritura posterior en msDS-KeyCredentialLink o msDS-"
        "AllowedToActOnBehalfOfOtherIdentity del objeto. Requiere que la auditoría de acceso "
        "a DS esté habilitada en el contenedor."
    ),
    (
        "Audit the change: Event ID 5136 records the modified access control list and any "
        "subsequent write to msDS-KeyCredentialLink or servicePrincipalName on the object. It"
        " requires DS Access auditing to be enabled on the container."
    ): (
        "Audite el cambio. El evento con ID 5136 registra la modificación de la lista de "
        "control de acceso y cualquier escritura posterior en msDS-KeyCredentialLink o "
        "servicePrincipalName del objeto. Requiere que la auditoría de acceso a DS esté "
        "habilitada en el contenedor."
    ),
    (
        "Audit the change: Event ID 5136 records the modified access control list on the "
        "object, and Event ID 4728 / 4729 record additions to and removals from the group. "
        "Both require DS Access / account-management auditing to be enabled."
    ): (
        "Audite el cambio. El evento con ID 5136 registra la modificación de la lista de "
        "control de acceso del objeto, y los eventos con ID 4728 / 4729 registran las altas y"
        " bajas de miembros del grupo. Ambos requieren que la auditoría de acceso a DS y de "
        "administración de cuentas esté habilitada."
    ),
    (
        "Audit the change: Event ID 5136 records the modified access control list on the "
        "object. It requires DS Access auditing to be enabled on the container."
    ): (
        "Audite el cambio. El evento con ID 5136 registra la modificación de la lista de "
        "control de acceso del objeto. Requiere que la auditoría de acceso a DS esté "
        "habilitada en el contenedor."
    ),
    (
        "Because {target} is a security group, full control means the holder can add any "
        "principal it chooses (including itself) as a member and inherit every right the "
        "group's membership confers, so leaving the ACE in place restores the takeover: which"
        " is why narrowing it to the exact delegation needed is the fix and auditing it is "
        "not."
    ): (
        "Como {target} es un grupo de seguridad, el control total permite a quien lo tiene "
        "añadir como miembro a cualquier entidad de seguridad que elija (incluida ella misma)"
        " y heredar todos los derechos que confiere la pertenencia al grupo, así que dejar la"
        " ACE en su sitio restablece la toma de control. Por eso la corrección consiste en "
        "reducirla a la delegación exacta que se necesita, y auditarla no basta."
    ),
    (
        "Because {target} is a security group, the abuse is to add a principal the attacker "
        "controls as a member of the group and inherit every right the group's membership "
        "confers, which leads to compromise of the access {target} grants."
    ): (
        "Como {target} es un grupo de seguridad, el abuso consiste en añadir como miembro del"
        " grupo una entidad de seguridad que controla el atacante y heredar todos los "
        "derechos que confiere la pertenencia al grupo, lo que lleva al compromiso del acceso"
        " que concede {target}."
    ),
    (
        "Clear anything already written through the ACE before removing it, or the takeover "
        "survives the fix. Check the three attributes on {target}: `Get-ADObject "
        '"{target_dn}" -Properties msDS-KeyCredentialLink, servicePrincipalName, msDS-'
        "AllowedToActOnBehalfOfOtherIdentity`. A key credential nobody deliberately enrolled,"
        " an unexpected service principal name, or a populated delegation attribute should be"
        ' cleared with `Set-ADObject "{target_dn}" -Clear <attribute>`.'
    ): (
        "Elimine todo lo que ya se haya escrito a través de la ACE antes de retirarla, o la "
        "toma de control sobrevivirá a la corrección. Revise los tres atributos de {target} "
        'con `Get-ADObject "{target_dn}" -Properties msDS-KeyCredentialLink, '
        "servicePrincipalName, msDS-AllowedToActOnBehalfOfOtherIdentity`. Una credencial de "
        "clave que nadie haya registrado de forma deliberada, un nombre de entidad de "
        "seguridad de servicio inesperado o un atributo de delegación con valor deben "
        'vaciarse con `Set-ADObject "{target_dn}" -Clear <attribute>`.'
    ),
    (
        "Clear anything already written through the ACE before removing it, or the takeover "
        "survives the fix. Check the two attributes on {target}: `Get-ADComputer "
        '"{target_dn}" -Properties msDS-KeyCredentialLink, msDS-'
        "AllowedToActOnBehalfOfOtherIdentity`. A key credential nobody deliberately enrolled "
        "or a populated delegation attribute should be cleared with `Set-ADObject "
        '"{target_dn}" -Clear <attribute>`.'
    ): (
        "Elimine todo lo que ya se haya escrito a través de la ACE antes de retirarla, o la "
        "toma de control sobrevivirá a la corrección. Revise los dos atributos de {target} "
        'con `Get-ADComputer "{target_dn}" -Properties msDS-KeyCredentialLink, msDS-'
        "AllowedToActOnBehalfOfOtherIdentity`. Una credencial de clave que nadie haya "
        "registrado de forma deliberada o un atributo de delegación con valor deben vaciarse "
        'con `Set-ADObject "{target_dn}" -Clear <attribute>`.'
    ),
    (
        "Clear anything already written through the ACE before removing it, or the takeover "
        'survives the fix. Read the current members: `Get-ADGroupMember "{target_dn}"` (or '
        '`Get-ADObject "{target_dn}" -Properties member`), then remove any principal that was'
        ' added through the ACE and does not belong with `Remove-ADGroupMember "{target_dn}" '
        "-Members <principal>`."
    ): (
        "Elimine todo lo que ya se haya escrito a través de la ACE antes de retirarla, o la "
        "toma de control sobrevivirá a la corrección. Lea los miembros actuales con `Get-"
        'ADGroupMember "{target_dn}"` (o `Get-ADObject "{target_dn}" -Properties member`) y '
        'después quite con `Remove-ADGroupMember "{target_dn}" -Members <principal>` '
        "cualquier entidad de seguridad que se añadiera a través de la ACE y no deba estar "
        "ahí."
    ),
    (
        "Clear anything already written through the ACE before removing it, or the takeover "
        'survives the fix. Read the domain ACL: `(Get-Acl "AD:\\{target_dn}").Access | Where-'
        "Object {{ $_.ObjectType -in "
        "'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' }}` "
        "(the two GUIDs are the Get-Changes and Get-Changes-All replication rights); anything"
        " granted to a principal other than Domain Admins, Enterprise Admins, Domain "
        'Controllers or SYSTEM should be removed with `dsacls "{target_dn}" /R '
        '"<principal>"`.'
    ): (
        "Elimine todo lo que ya se haya escrito a través de la ACE antes de retirarla, o la "
        "toma de control sobrevivirá a la corrección. Lea la ACL del dominio con `(Get-Acl "
        '"AD:\\{target_dn}").Access | Where-Object {{ $_.ObjectType -in '
        "'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' }}` "
        "(los dos GUID corresponden a los derechos de replicación Get-Changes y Get-Changes-"
        "All). Cualquier concesión a una entidad de seguridad distinta de Domain Admins, "
        "Enterprise Admins, Domain Controllers o SYSTEM debe eliminarse con `dsacls "
        '"{target_dn}" /R "<principal>"`.'
    ),
    (
        "Clear anything already written through the ACE before removing it, or the takeover "
        "survives the fix. Read the writable attributes on {target} appropriate to its object"
        " class (group membership, or the key-credential / servicePrincipalName / delegation "
        "attributes for an account) and clear any value that was not deliberately set with "
        '`Set-ADObject "{target_dn}" -Clear <attribute>`.'
    ): (
        "Elimine todo lo que ya se haya escrito a través de la ACE antes de retirarla, o la "
        "toma de control sobrevivirá a la corrección. Lea los atributos con escritura de "
        "{target} que correspondan a su clase de objeto (la pertenencia al grupo, o los "
        "atributos de credencial de clave, servicePrincipalName y delegación en el caso de "
        'una cuenta) y vacíe con `Set-ADObject "{target_dn}" -Clear <attribute>` cualquier '
        "valor que no se haya definido de forma deliberada."
    ),
    (
        "Close the null-session read at the server, not the individual share: set the "
        "registry value HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\Restr"
        "ictNullSessAccess to 1 with Set-ItemProperty, and remove {share_name}'s name from "
        "the NullSessionShares multi-string value under the same key. Where "
        "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\EveryoneIncludesAnonymous is enabled, set"
        " it back to 0 as well, then confirm with Get-SmbServerConfiguration | Select-Object "
        "RestrictNullSessAccess."
    ): (
        "Cierre la lectura por sesión nula en el servidor y no en el recurso compartido "
        "concreto. Establezca en 1 el valor del registro HKLM:\\SYSTEM\\CurrentControlSet\\Servi"
        "ces\\LanmanServer\\Parameters\\RestrictNullSessAccess con Set-ItemProperty y elimine el"
        " nombre de {share_name} del valor de varias cadenas NullSessionShares de la misma "
        "clave. Si HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\EveryoneIncludesAnonymous está "
        "habilitado, devuélvalo también a 0 y después compruébelo con Get-"
        "SmbServerConfiguration | Select-Object RestrictNullSessAccess."
    ),
    (
        "Correlate this host and timeframe in your own console. A detection there confirms "
        "the control worked as intended; its absence means the read was interrupted without "
        "being recorded, which is itself a gap worth investigating."
    ): (
        "Correlacione este host y esta franja horaria en su propia consola. Una detección "
        "allí confirma que el control funcionó como se esperaba, y su ausencia significa que "
        "la lectura se interrumpió sin quedar registrada, lo que en sí mismo es una carencia "
        "que conviene investigar."
    ),
    (
        "Disable the built-in Guest account so guest logon cannot be used as a workaround for"
        " the removed grant: Get-LocalUser -Name Guest | Disable-LocalUser, then confirm with"
        " Get-LocalUser -Name Guest that Enabled reads False."
    ): (
        "Deshabilite la cuenta integrada Guest para que el inicio de sesión como invitado no "
        "pueda usarse para eludir la concesión retirada. Hágalo con Get-LocalUser -Name Guest"
        " | Disable-LocalUser y después compruebe con Get-LocalUser -Name Guest que Enabled "
        "vale False."
    ),
    (
        "Endpoint detection and response ({product}) was active here, recorded as context, "
        "not as the cause."
    ): (
        "Había una solución de detección y respuesta de endpoint ({product}) activa, lo que "
        "se registra como contexto y no como la causa."
    ),
    (
        "Endpoint detection and response ({product}) was active on this host, and the DPAPI "
        "master keys and the secrets they protect were recovered regardless."
    ): (
        "Había una solución de detección y respuesta de endpoint ({product}) activa en este "
        "host, y aun así las claves maestras de DPAPI y los secretos que protegen se "
        "recuperaron."
    ),
    (
        "Endpoint detection and response ({product}) was active on this host, and the "
        "credentials in LSASS were recovered regardless."
    ): (
        "Había una solución de detección y respuesta de endpoint ({product}) activa en este "
        "host, y aun así las credenciales de LSASS se recuperaron."
    ),
    (
        "Endpoint detection and response ({product}) was active on this host, and the "
        "credentials were recovered regardless."
    ): (
        "Había una solución de detección y respuesta de endpoint ({product}) activa en este "
        "host, y aun así las credenciales se recuperaron."
    ),
    (
        "Endpoint protection was active here (endpoint detection and response ({product}) "
        "alongside antivirus), recorded as context, not as the cause."
    ): (
        "Había protección de endpoint activa (detección y respuesta de endpoint ({product}) "
        "junto con antivirus), lo que se registra como contexto y no como la causa."
    ),
    (
        "Endpoint protection was active on this host (endpoint detection and response "
        "({product}) alongside antivirus), and the DPAPI master keys and the secrets they "
        "protect were recovered regardless."
    ): (
        "Había protección de endpoint activa en este host (detección y respuesta de endpoint "
        "({product}) junto con antivirus), y aun así las claves maestras de DPAPI y los "
        "secretos que protegen se recuperaron."
    ),
    (
        "Endpoint protection was active on this host (endpoint detection and response "
        "({product}) alongside antivirus), and the credentials in LSASS were recovered "
        "regardless."
    ): (
        "Había protección de endpoint activa en este host (detección y respuesta de endpoint "
        "({product}) junto con antivirus), y aun así las credenciales de LSASS se "
        "recuperaron."
    ),
    (
        "Endpoint protection was active on this host (endpoint detection and response "
        "({product}) alongside antivirus), and the credentials were recovered regardless."
    ): (
        "Había protección de endpoint activa en este host (detección y respuesta de endpoint "
        "({product}) junto con antivirus), y aun así las credenciales se recuperaron."
    ),
    (
        "Full control in one ACE carries the object's most sensitive writes: for a group "
        "adding members, for a user a password reset / Shadow Credentials / "
        "servicePrincipalName, for a computer Shadow Credentials or resource-based "
        "constrained delegation, for the domain object the replication rights that authorise "
        "a replication of every secret. Leaving any one of them in place restores the "
        "takeover, which is why narrowing it to the exact delegation needed is the fix and "
        "auditing it is not."
    ): (
        "El control total en una sola ACE incluye las escrituras más sensibles del objeto, "
        "que son añadir miembros en un grupo, el restablecimiento de contraseña, las Shadow "
        "Credentials o servicePrincipalName en un usuario, las Shadow Credentials o la "
        "delegación restringida basada en recursos en un equipo, y los derechos de "
        "replicación que autorizan a replicar todos los secretos en el objeto de dominio. "
        "Dejar cualquiera de ellas en su sitio restablece la toma de control, por lo que la "
        "corrección consiste en reducirla a la delegación exacta que se necesita, y auditarla"
        " no basta."
    ),
    (
        "Full control over the domain object carries the write needed to grant the two "
        "directory-replication rights (DS-Replication-Get-Changes and DS-Replication-Get-"
        "Changes-All) that authorise a replication of every secret in the directory, krbtgt "
        "included, so leaving the ACE in place restores full domain compromise: which is why "
        "narrowing it is the fix and auditing it is not."
    ): (
        "El control total sobre el objeto de dominio incluye la escritura necesaria para "
        "conceder los dos derechos de replicación del directorio (DS-Replication-Get-Changes "
        "y DS-Replication-Get-Changes-All) que autorizan a replicar todos los secretos del "
        "directorio, incluido krbtgt, así que dejar la ACE en su sitio restablece el "
        "compromiso total del dominio. Por eso la corrección consiste en reducirla, y "
        "auditarla no basta."
    ),
    (
        "GenericAll carries key-credential write (Shadow Credentials: a certificate the "
        "machine account can then authenticate with) and msDS-"
        "AllowedToActOnBehalfOfOtherIdentity write (resource-based constrained delegation) in"
        " one ACE, so either one left in place restores the takeover: which is why narrowing "
        "it is the fix and auditing it is not."
    ): (
        "GenericAll incluye en una sola ACE la escritura de credenciales de clave (Shadow "
        "Credentials, un certificado con el que la cuenta de equipo puede autenticarse "
        "después) y la escritura de msDS-AllowedToActOnBehalfOfOtherIdentity (delegación "
        "restringida basada en recursos), así que dejar cualquiera de las dos en su sitio "
        "restablece la toma de control. Por eso la corrección consiste en reducirla, y "
        "auditarla no basta."
    ),
    (
        "GenericAll carries password reset, key-credential write (Shadow Credentials), "
        "servicePrincipalName write and script-path write in one ACE, so any one of them left"
        " in place restores the takeover: which is why narrowing it is the fix and auditing "
        "it is not."
    ): (
        "GenericAll incluye en una sola ACE el restablecimiento de contraseña, la escritura "
        "de credenciales de clave (Shadow Credentials), la escritura de servicePrincipalName "
        "y la escritura de la ruta del script, así que dejar cualquiera de ellas en su sitio "
        "restablece la toma de control. Por eso la corrección consiste en reducirla, y "
        "auditarla no basta."
    ),
    (
        "GenericWrite is a takeover because the attributes it covers depend on the object's "
        "class: the `member` attribute for a group, msDS-KeyCredentialLink / "
        "servicePrincipalName / msDS-AllowedToActOnBehalfOfOtherIdentity for a user or "
        "computer, the replication rights for the domain object. Several of them hand over "
        "the object on their own. Grant only the specific attribute the delegation needs, "
        "never a broad write."
    ): (
        "GenericWrite permite apoderarse del objeto porque los atributos que cubre dependen "
        "de su clase, el atributo `member` en un grupo, msDS-KeyCredentialLink / "
        "servicePrincipalName / msDS-AllowedToActOnBehalfOfOtherIdentity en un usuario o un "
        "equipo, y los derechos de replicación en el objeto de dominio. Varios de ellos "
        "entregan el objeto por sí solos. Conceda solo el atributo concreto que necesita la "
        "delegación, nunca una escritura amplia."
    ),
    (
        "GenericWrite is a takeover because three of the attributes it covers each hand over "
        "the account on their own: msDS-KeyCredentialLink (a certificate the account can then"
        " authenticate with), servicePrincipalName (which exposes the account's password hash"
        " to offline cracking), and msDS-AllowedToActOnBehalfOfOtherIdentity (which lets "
        "another host impersonate any user to this one). A scoped grant such as `dsacls "
        '"{target_dn}" /G "{netbios_domain}\\<group>:WP;description"` gives the delegation its'
        " attribute and none of those."
    ): (
        "GenericWrite permite apoderarse de la cuenta porque tres de los atributos que cubre "
        "la entregan cada uno por sí solo. Son msDS-KeyCredentialLink (un certificado con el "
        "que la cuenta puede autenticarse después), servicePrincipalName (que expone el hash "
        "de la contraseña de la cuenta a un cracking offline) y msDS-"
        "AllowedToActOnBehalfOfOtherIdentity (que permite que otro host suplante a cualquier "
        'usuario ante este). Una concesión acotada como `dsacls "{target_dn}" /G '
        '"{netbios_domain}\\<group>:WP;description"` da a la delegación su atributo y ninguno '
        "de esos."
    ),
    (
        "GenericWrite over a computer is a takeover because two of the attributes it covers "
        "each hand over the host on their own: msDS-KeyCredentialLink (Shadow Credentials: a "
        "certificate the machine account can authenticate with) and msDS-"
        "AllowedToActOnBehalfOfOtherIdentity (which lets another host impersonate any user to"
        ' this one). A scoped grant such as `dsacls "{target_dn}" /G '
        '"{netbios_domain}\\<group>:WP;servicePrincipalName"` gives the delegation its '
        "attribute and none of those."
    ): (
        "GenericWrite sobre un equipo permite apoderarse de él porque dos de los atributos "
        "que cubre entregan el host cada uno por sí solo. Son msDS-KeyCredentialLink (Shadow "
        "Credentials, un certificado con el que la cuenta de equipo puede autenticarse) y "
        "msDS-AllowedToActOnBehalfOfOtherIdentity (que permite que otro host suplante a "
        'cualquier usuario ante este). Una concesión acotada como `dsacls "{target_dn}" /G '
        '"{netbios_domain}\\<group>:WP;servicePrincipalName"` da a la delegación su atributo y'
        " ninguno de esos."
    ),
    (
        "GenericWrite over a security group is a takeover because it covers the `member` "
        "attribute: the holder writes itself (or any principal it controls) into the group "
        "and inherits every right the group's membership confers. A scoped grant such as "
        '`dsacls "{target_dn}" /G "{netbios_domain}\\<group>:WP;description"` gives the '
        "delegation an attribute it needs and not `member`."
    ): (
        "GenericWrite sobre un grupo de seguridad permite apoderarse de él porque cubre el "
        "atributo `member`. Quien lo tiene se escribe a sí mismo (o a cualquier entidad de "
        "seguridad que controle) en el grupo y hereda todos los derechos que confiere la "
        'pertenencia. Una concesión acotada como `dsacls "{target_dn}" /G '
        '"{netbios_domain}\\<group>:WP;description"` da a la delegación un atributo que '
        "necesita y no `member`."
    ),
    (
        "GenericWrite over the domain object is a takeover because it lets the holder write "
        "the directory-replication rights (DS-Replication-Get-Changes and -Get-Changes-All) "
        "that authorise a replication of every secret. Grant only the specific administrative"
        " task genuinely required, never a broad write."
    ): (
        "GenericWrite sobre el objeto de dominio permite apoderarse de él porque deja a quien"
        " lo tiene escribir los derechos de replicación del directorio (DS-Replication-Get-"
        "Changes y -Get-Changes-All) que autorizan a replicar todos los secretos. Conceda "
        "solo la tarea administrativa concreta que realmente se necesita, nunca una escritura"
        " amplia."
    ),
    (
        "Grant the principal you control the two directory replication rights on the domain "
        "object, then replicate the domain secrets with them."
    ): (
        "Conceda a la entidad de seguridad que controla los dos derechos de replicación del "
        "directorio sobre el objeto de dominio y después replique con ellos los secretos del "
        "dominio."
    ),
    (
        "If the affected share is not required for unauthenticated access, remove it entirely"
        " with Remove-SmbShare; where it must remain reachable, restrict it to named accounts"
        " with Grant-SmbShareAccess after revoking the broad grant."
    ): (
        "Si el recurso compartido afectado no necesita acceso sin autenticar, elimínelo por "
        "completo con Remove-SmbShare. Si debe seguir accesible, restrínjalo a cuentas con "
        "nombre con Grant-SmbShareAccess después de revocar la concesión amplia."
    ),
    (
        "If {share_ref} is not required for unauthenticated access, remove it entirely with "
        "Remove-SmbShare -Name '{share}' -Force; where it must remain reachable, restrict it "
        "to named accounts with Grant-SmbShareAccess -Name '{share}' -AccountName "
        "{authorized_group} -AccessRight Read -Force after revoking the broad grant, "
        "substituting the group that needs it for the fill-in."
    ): (
        "Si {share_ref} no necesita acceso sin autenticar, elimínelo por completo con Remove-"
        "SmbShare -Name '{share}' -Force. Si debe seguir accesible, restrínjalo a cuentas con"
        " nombre con Grant-SmbShareAccess -Name '{share}' -AccountName {authorized_group} "
        "-AccessRight Read -Force después de revocar la concesión amplia, sustituyendo el "
        "valor de relleno por el grupo que lo necesita."
    ),
    "If {target} is a group, add the principal you control as a member.": "Si {target} es un grupo, añada como miembro la entidad de seguridad que controla.",
    (
        "If {target} is a user or computer, write a key credential to it (Shadow Credentials)"
        " and authenticate as it with PKINIT."
    ): (
        "Si {target} es un usuario o un equipo, escriba en él una credencial de clave (Shadow"
        " Credentials) y autentíquese como él con PKINIT."
    ),
    (
        "Keep ordinary delegation off the domain head and the Domain Controllers "
        "organisational unit, so a future broad grant cannot reach the domain object by "
        "inheritance."
    ): (
        "Mantenga la delegación ordinaria fuera de la raíz del dominio y de la unidad "
        "organizativa Domain Controllers, para que una futura concesión amplia no pueda "
        "alcanzar el objeto de dominio por herencia."
    ),
    (
        "Keep {target} out of the organisational units that ordinary delegation applies to, "
        "and block ACL inheritance on the containers that hold your privileged groups, so a "
        "future broad grant cannot reach the group by inheritance."
    ): (
        "Mantenga {target} fuera de las unidades organizativas a las que se aplica la "
        "delegación ordinaria y bloquee la herencia de ACL en los contenedores que alojan sus"
        " grupos con privilegios, para que una futura concesión amplia no pueda alcanzar el "
        "grupo por herencia."
    ),
    (
        "Keep {target} out of the organisational units that ordinary delegation applies to, "
        "so a future broad grant cannot reach it by inheritance."
    ): (
        "Mantenga {target} fuera de las unidades organizativas a las que se aplica la "
        "delegación ordinaria, para que una futura concesión amplia no pueda alcanzarlo por "
        "herencia."
    ),
    (
        "Keep {target} out of the organisational units that ordinary delegation applies to, "
        "so a future broad grant cannot reach the host by inheritance."
    ): (
        "Mantenga {target} fuera de las unidades organizativas a las que se aplica la "
        "delegación ordinaria, para que una futura concesión amplia no pueda alcanzar el host"
        " por herencia."
    ),
    (
        "No change is required at this step: {source} is part of the domain's Tier 0 control "
        "plane, so this relationship is how Active Directory is built rather than a "
        "misconfiguration. When this step sits inside a longer chain, the exposure belongs to"
        " the earlier step that lets a lower-privileged principal take control of {source}. "
        "Remediate there."
    ): (
        "En este paso no hace falta ningún cambio. {source} forma parte del plano de control "
        "de Tier 0 del dominio, así que esta relación es parte de cómo está construido Active"
        " Directory y no un error de configuración. Cuando este paso está dentro de una "
        "cadena más larga, la exposición corresponde al paso anterior, el que permite que una"
        " entidad de seguridad con menos privilegios tome el control de {source}. Corríjalo "
        "allí."
    ),
    "No endpoint protection was observed here.": "No se observó protección de endpoint.",
    (
        "No endpoint protection was observed on this host, and the DPAPI master keys and the "
        "secrets they protect were recovered."
    ): (
        "No se observó protección de endpoint en este host, y las claves maestras de DPAPI y "
        "los secretos que protegen se recuperaron."
    ),
    (
        "No endpoint protection was observed on this host, and the credentials in LSASS were "
        "recovered."
    ): (
        "No se observó protección de endpoint en este host, y las credenciales de LSASS se "
        "recuperaron."
    ),
    (
        "No endpoint protection was observed on this host, and the credentials were "
        "recovered."
    ): (
        "No se observó protección de endpoint en este host, y las credenciales se "
        "recuperaron."
    ),
    (
        "Normally SYSVOL needs an authenticated domain user to read, but here the file sat on"
        " {where}, exposed to an anonymous SMB null session, so the value stored for {target}"
        " was recovered before any authentication, with no credential at all."
    ): (
        "Normalmente leer SYSVOL requiere un usuario autenticado del dominio, pero aquí el "
        "fichero estaba en {where}, expuesto a una sesión SMB nula anónima, así que el valor "
        "almacenado para {target} se recuperó antes de cualquier autenticación y sin ninguna "
        "credencial."
    ),
    (
        "Normally SYSVOL needs an authenticated domain user to read, but here the file sat on"
        " {where}, reachable over an SMB guest session that required no real domain "
        "credential, so the value stored for {target} was recovered with no account at all."
    ): (
        "Normalmente leer SYSVOL requiere un usuario autenticado del dominio, pero aquí el "
        "fichero estaba en {where}, accesible mediante una sesión SMB de invitado que no "
        "exigía ninguna credencial real del dominio, así que el valor almacenado para "
        "{target} se recuperó sin ninguna cuenta."
    ),
    (
        "Remove the credential-bearing file from {share_ref}, or replace it with a version "
        "that carries no secret, once the access path below is closed."
    ): (
        "Elimine el fichero que contiene la credencial y que está en {share_ref}, o "
        "sustitúyalo por una versión que no contenga ningún secreto, una vez cerrada la vía "
        "de acceso indicada a continuación."
    ),
    (
        "Remove the credential-less grant on the affected share: revoke both the 'Everyone' "
        "and the 'Guest' (or 'Guests') entries from the share ACL with Revoke-SmbShareAccess,"
        " and from the underlying NTFS folder's DACL with icacls /remove:g, since either one "
        "left in place still lets the guest logon through. Confirm with Get-SmbShareAccess "
        "and Get-Acl that neither principal remains on either ACL."
    ): (
        "Retire la concesión sin credencial del recurso compartido afectado. Revoque las "
        "entradas 'Everyone' y 'Guest' (o 'Guests') de la ACL del recurso compartido con "
        "Revoke-SmbShareAccess y de la DACL de la carpeta NTFS subyacente con icacls "
        "/remove:g, ya que cualquiera de las dos que quede sigue dejando pasar el inicio de "
        "sesión como invitado. Compruebe con Get-SmbShareAccess y Get-Acl que ninguna de las "
        "dos entidades de seguridad queda en ninguna de las ACL."
    ),
    (
        "Remove the credential-less grant on {share_ref}: run Get-SmbShareAccess -Name "
        "'{share}' to list the current grantees, then revoke both broad entries with Revoke-"
        "SmbShareAccess -Name '{share}' -AccountName 'Everyone' -Force and Revoke-"
        "SmbShareAccess -Name '{share}' -AccountName 'Guest' -Force (repeat for 'Guests' if "
        "that group carries the grant instead), so neither principal keeps read. Apply the "
        "same removal on the underlying NTFS folder: $Path = (Get-SmbShare -Name "
        "'{share}').Path; icacls $Path /remove:g Everyone; icacls $Path /remove:g Guest; Get-"
        "Acl $Path | Format-List, confirming that neither Everyone nor Guest/Guests remains "
        "on either ACL."
    ): (
        "Retire la concesión sin credencial en {share_ref}. Ejecute Get-SmbShareAccess -Name "
        "'{share}' para listar los concesionarios actuales y después revoque las dos entradas"
        " amplias con Revoke-SmbShareAccess -Name '{share}' -AccountName 'Everyone' -Force y "
        "Revoke-SmbShareAccess -Name '{share}' -AccountName 'Guest' -Force (repítalo para "
        "'Guests' si es ese grupo el que tiene la concesión), para que ninguna de las dos "
        "entidades de seguridad conserve la lectura. Aplique la misma retirada en la carpeta "
        "NTFS subyacente con $Path = (Get-SmbShare -Name '{share}').Path; icacls $Path "
        "/remove:g Everyone; icacls $Path /remove:g Guest; Get-Acl $Path | Format-List, y "
        "compruebe que ni Everyone ni Guest/Guests quedan en ninguna de las ACL."
    ),
    (
        "Restrict the affected share to the accounts that actually need it: review the "
        "current grants with Get-SmbShareAccess, revoke the broad grant to Everyone (and "
        "Authenticated Users, if present) with Revoke-SmbShareAccess, then grant only the "
        "specific group that needs it with Grant-SmbShareAccess."
    ): (
        "Restrinja el recurso compartido afectado a las cuentas que realmente lo necesitan. "
        "Revise las concesiones actuales con Get-SmbShareAccess, revoque la concesión amplia "
        "a Everyone (y a Authenticated Users, si existe) con Revoke-SmbShareAccess y después "
        "conceda acceso solo al grupo concreto que lo necesita con Grant-SmbShareAccess."
    ),
    (
        "Restrict {share_ref} to the accounts that actually need it: review the current "
        "grants with Get-SmbShareAccess -Name '{share}', revoke the broad grant with Revoke-"
        "SmbShareAccess -Name '{share}' -AccountName 'Everyone' -Force (and 'Authenticated "
        "Users' if present), then grant only the specific group that needs it with Grant-"
        "SmbShareAccess -Name '{share}' -AccountName {authorized_group} -AccessRight Read "
        "-Force, substituting that group for the fill-in."
    ): (
        "Restrinja {share_ref} a las cuentas que realmente lo necesitan. Revise las "
        "concesiones actuales con Get-SmbShareAccess -Name '{share}', revoque la concesión "
        "amplia con Revoke-SmbShareAccess -Name '{share}' -AccountName 'Everyone' -Force (y "
        "'Authenticated Users', si existe) y después conceda acceso solo al grupo concreto "
        "que lo necesita con Grant-SmbShareAccess -Name '{share}' -AccountName "
        "{authorized_group} -AccessRight Read -Force, sustituyendo el valor de relleno por "
        "ese grupo."
    ),
    (
        "Rotate {target} immediately and treat it as compromised: it was exposed for an "
        "unknown length of time with no way to confirm who else read it."
    ): (
        "Cambie la contraseña de {target} de inmediato y trátela como comprometida. Estuvo "
        "expuesta durante un tiempo desconocido y no hay forma de confirmar quién más la "
        "leyó."
    ),
    (
        "SYSVOL is readable by every authenticated domain user by design, so any account with"
        " domain credentials, in this path {source}, can retrieve and decrypt the value "
        "stored for {target}."
    ): (
        "Por diseño, cualquier usuario autenticado del dominio puede leer SYSVOL, así que "
        "cualquier cuenta con credenciales del dominio, en esta ruta {source}, puede obtener "
        "y descifrar el valor almacenado para {target}."
    ),
    "Starting from {source}, an attacker can reach {target} in {n} step.": {
        "one": "Partiendo de {source}, un atacante puede llegar a {target} en {n} paso.",
        "other": "Partiendo de {source}, un atacante puede llegar a {target} en {n} pasos.",
    },
    (
        'Sweep for the same exposure elsewhere: `(Get-Acl "AD:\\{target_dn}").Access | Where-'
        "Object {{ $_.ActiveDirectoryRights -match 'GenericAll|WriteDacl|GenericWrite' -and "
        "$_.AccessControlType -eq 'Allow' }}` lists every principal that can write the domain"
        " object; anything other than Domain Admins, Enterprise Admins or SYSTEM is the same "
        "finding under a different principal."
    ): (
        'Busque la misma exposición en otros puntos. `(Get-Acl "AD:\\{target_dn}").Access | '
        "Where-Object {{ $_.ActiveDirectoryRights -match 'GenericAll|WriteDacl|GenericWrite' "
        "-and $_.AccessControlType -eq 'Allow' }}` lista todas las entidades de seguridad que"
        " pueden escribir el objeto de dominio, y cualquiera distinta de Domain Admins, "
        "Enterprise Admins o SYSTEM es el mismo hallazgo con otra entidad de seguridad."
    ),
    (
        'Sweep for the same exposure elsewhere: `(Get-Acl "AD:\\{target_dn}").Access | Where-'
        "Object {{ $_.ActiveDirectoryRights -match 'GenericWrite|WriteProperty|GenericAll' "
        "-and $_.AccessControlType -eq 'Allow' }}` lists every principal that can write this "
        "group; anything other than Domain Admins, Enterprise Admins or SYSTEM is the same "
        "finding under a different principal."
    ): (
        'Busque la misma exposición en otros puntos. `(Get-Acl "AD:\\{target_dn}").Access | '
        "Where-Object {{ $_.ActiveDirectoryRights -match "
        "'GenericWrite|WriteProperty|GenericAll' -and $_.AccessControlType -eq 'Allow' }}` "
        "lista todas las entidades de seguridad que pueden escribir este grupo, y cualquiera "
        "distinta de Domain Admins, Enterprise Admins o SYSTEM es el mismo hallazgo con otra "
        "entidad de seguridad."
    ),
    (
        'Sweep for the same exposure elsewhere: `(Get-Acl "AD:\\{target_dn}").Access | Where-'
        "Object {{ $_.ActiveDirectoryRights -match 'GenericWrite|WriteProperty|GenericAll' "
        "-and $_.AccessControlType -eq 'Allow' }}` lists every principal that can write this "
        "object; anything other than Domain Admins, Enterprise Admins or SYSTEM is the same "
        "finding under a different principal."
    ): (
        'Busque la misma exposición en otros puntos. `(Get-Acl "AD:\\{target_dn}").Access | '
        "Where-Object {{ $_.ActiveDirectoryRights -match "
        "'GenericWrite|WriteProperty|GenericAll' -and $_.AccessControlType -eq 'Allow' }}` "
        "lista todas las entidades de seguridad que pueden escribir este objeto, y cualquiera"
        " distinta de Domain Admins, Enterprise Admins o SYSTEM es el mismo hallazgo con otra"
        " entidad de seguridad."
    ),
    (
        "Sweep for the same exposure elsewhere: `Get-ADObject -LDAPFilter '(msDS-"
        "KeyCredentialLink=*)' -Properties msDS-KeyCredentialLink | Select-Object "
        "DistinguishedName` lists every object carrying a key credential, which on a domain "
        "that does not use Windows Hello for Business should be close to empty."
    ): (
        "Busque la misma exposición en otros puntos. `Get-ADObject -LDAPFilter '(msDS-"
        "KeyCredentialLink=*)' -Properties msDS-KeyCredentialLink | Select-Object "
        "DistinguishedName` lista todos los objetos con una credencial de clave, y en un "
        "dominio que no usa Windows Hello para empresas esa lista debería estar casi vacía."
    ),
    (
        "The DPAPI-protected secret read did not complete on this host; the cause was not "
        "conclusively determined."
    ): (
        "La lectura de secretos protegidos por DPAPI no se completó en este host, y la causa "
        "no se ha determinado de forma concluyente."
    ),
    (
        "The LSASS credential read did not complete on this host; the cause was not "
        "conclusively determined."
    ): (
        "La lectura de credenciales de LSASS no se completó en este host, y la causa no se ha"
        " determinado de forma concluyente."
    ),
    (
        "The abuse depends on {target}'s object class: a group is taken over by adding a "
        "controlled principal as a member; a user by resetting its password or adding Shadow "
        "Credentials; a computer by adding Shadow Credentials or resource-based constrained "
        "delegation; the domain object by granting DCSync replication rights. Any of these "
        "leads to compromise of {target}."
    ): (
        "El abuso depende de la clase de objeto de {target}. Un grupo se toma añadiendo como "
        "miembro una entidad de seguridad controlada, un usuario restableciendo su contraseña"
        " o añadiendo Shadow Credentials, un equipo añadiendo Shadow Credentials o delegación"
        " restringida basada en recursos, y el objeto de dominio concediendo derechos de "
        "replicación para DCSync. Cualquiera de estas vías lleva al compromiso de {target}."
    ),
    "The credentials were recovered via the inline registry read (no disk artifact).": (
        "Las credenciales se recuperaron mediante la lectura del registro en línea (sin "
        "ningún artefacto en disco)."
    ),
    (
        "The credentials were recovered via the registry hive export method (the hive was "
        "written to disk during the read)."
    ): (
        "Las credenciales se recuperaron mediante el método de exportación del subárbol del "
        "registro (el subárbol se escribió en disco durante la lectura)."
    ),
    (
        "The file sat on {where}, reachable over an SMB guest session: an unknown username "
        "with a blank password that the target mapped to the built-in Guest account, so a "
        "password read there with no valid domain credential {confirm}."
    ): (
        "El fichero estaba en {where}, accesible mediante una sesión SMB de invitado, es "
        "decir, con un nombre de usuario desconocido y una contraseña en blanco que el "
        "destino asignó a la cuenta integrada Guest, así que una contraseña leída allí sin "
        "ninguna credencial válida del dominio {confirm}."
    ),
    (
        "The file sat on {where}, reachable over an anonymous SMB null session, so a password"
        " read there before any authentication, with no credential at all, {confirm}."
    ): (
        "El fichero estaba en {where}, accesible mediante una sesión SMB nula anónima, así "
        "que una contraseña leída allí antes de cualquier autenticación y sin ninguna "
        "credencial {confirm}."
    ),
    "The path abuses {technique}.": "La ruta abusa de {technique}.",
    "The path chains {first} and {second}.": "La ruta encadena {first} y {second}.",
    "The path chains {head}, and {last}.": "La ruta encadena {head} y {last}.",
    (
        "The pipe used for this read was repeatedly interrupted while retrieving credential "
        "material, for a cause not conclusively determined."
    ): (
        "La canalización usada para esta lectura se interrumpió repetidamente mientras se "
        "obtenía material de credenciales, por una causa que no se ha determinado de forma "
        "concluyente."
    ),
    (
        "The pipe used for this read was repeatedly interrupted while retrieving credential "
        "material, with {product} active on this host throughout."
    ): (
        "La canalización usada para esta lectura se interrumpió repetidamente mientras se "
        "obtenía material de credenciales, con {product} en funcionamiento en este host "
        "durante todo el proceso."
    ),
    (
        "The registry-protected credential read did not complete on this host. Antivirus "
        "({product}) was active throughout, and the pipe carrying the read was repeatedly "
        "interrupted while retrieving credential material."
    ): (
        "La lectura de credenciales protegidas por el registro no se completó en este host. "
        "Había un antivirus ({product}) activo durante todo el proceso, y la canalización que"
        " transportaba la lectura se interrumpió repetidamente mientras se obtenía material "
        "de credenciales."
    ),
    (
        "The registry-protected credential read did not complete on this host. Endpoint "
        "detection and response ({product}) was active throughout, and the pipe carrying the "
        "read was repeatedly interrupted while retrieving credential material."
    ): (
        "La lectura de credenciales protegidas por el registro no se completó en este host. "
        "Había una solución de detección y respuesta de endpoint ({product}) activa durante "
        "todo el proceso, y la canalización que transportaba la lectura se interrumpió "
        "repetidamente mientras se obtenía material de credenciales."
    ),
    (
        "The registry-protected credential read did not complete on this host. Endpoint "
        "protection was active throughout (endpoint detection and response ({product}) "
        "alongside antivirus), and the pipe carrying the read was repeatedly interrupted "
        "while retrieving credential material."
    ): (
        "La lectura de credenciales protegidas por el registro no se completó en este host. "
        "Había protección de endpoint activa durante todo el proceso (detección y respuesta "
        "de endpoint ({product}) junto con antivirus), y la canalización que transportaba la "
        "lectura se interrumpió repetidamente mientras se obtenía material de credenciales."
    ),
    (
        "The registry-protected credential read did not complete on this host; the cause was "
        "not conclusively determined."
    ): (
        "La lectura de credenciales protegidas por el registro no se completó en este host, y"
        " la causa no se ha determinado de forma concluyente."
    ),
    (
        "The source can edit {target} and add an Immediate Scheduled Task that runs as "
        "SYSTEM on every computer the policy applies to, which takes over each of those "
        "computers. When the policy reaches a domain controller, that is full domain "
        "compromise."
    ): (
        "El origen puede editar {target} y añadir una tarea programada inmediata que se "
        "ejecuta como SYSTEM en cada equipo al que se aplica la directiva, lo que toma el "
        "control de cada uno de esos equipos. Cuando la directiva alcanza un controlador de "
        "dominio, eso es el compromiso total del dominio."
    ),
    (
        "The source can grant itself the directory-replication rights (DS-Replication-Get-"
        "Changes and DS-Replication-Get-Changes-All) on the domain object and then chain a "
        "DCSync to replicate every secret in the directory, krbtgt included, which leads to "
        "full domain compromise."
    ): (
        "El origen puede concederse los derechos de replicación del directorio (DS-"
        "Replication-Get-Changes y DS-Replication-Get-Changes-All) sobre el objeto de dominio"
        " y encadenar después un DCSync para replicar todos los secretos del directorio, "
        "incluido krbtgt, lo que lleva al compromiso total del dominio."
    ),
    (
        "The source can reset the target's password, add Shadow Credentials (msDS-"
        "KeyCredentialLink) to obtain a PKINIT certificate, or set a servicePrincipalName to "
        "make the account kerberoastable, any of which leads to full compromise of {target}."
    ): (
        "El origen puede restablecer la contraseña del destino, añadir Shadow Credentials "
        "(msDS-KeyCredentialLink) para obtener un certificado PKINIT o definir un "
        "servicePrincipalName para hacer la cuenta vulnerable a Kerberoasting, y cualquiera "
        "de estas vías lleva al compromiso total de {target}."
    ),
    (
        "The source can write Shadow Credentials (msDS-KeyCredentialLink) to obtain a "
        "certificate and authenticate as {target}, or configure resource-based constrained "
        "delegation to impersonate a privileged user to it, either of which leads to full "
        "compromise of {target}."
    ): (
        "El origen puede escribir Shadow Credentials (msDS-KeyCredentialLink) para obtener un"
        " certificado y autenticarse como {target}, o configurar la delegación restringida "
        "basada en recursos para suplantar ante él a un usuario con privilegios, y cualquiera"
        " de las dos vías lleva al compromiso total de {target}."
    ),
    (
        "This attack path ends at a step ADscan deliberately did not execute, because running"
        " it would disrupt production. Only that final act was declined, so the exposure "
        "stands."
    ): (
        "Esta ruta de ataque termina en un paso que ADscan decidió no ejecutar porque hacerlo"
        " alteraría el entorno de producción. Solo se renunció a ese acto final, así que la "
        "exposición se mantiene."
    ),
    (
        "This attack path had part of its chain validated by live execution, but was not run "
        "end-to-end."
    ): (
        "Parte de la cadena de esta ruta de ataque se validó con una ejecución real, pero no "
        "se recorrió de principio a fin."
    ),
    "This attack path is a theoretical route derived from configuration analysis.": "Esta ruta de ataque es una ruta teórica derivada del análisis de la configuración.",
    (
        "This attack path passes through a step ADscan deliberately did not execute, because "
        "running it would disrupt production, so the hops beyond that point were not walked."
    ): (
        "Esta ruta de ataque pasa por un paso que ADscan decidió no ejecutar porque hacerlo "
        "alteraría el entorno de producción, así que los saltos posteriores a ese punto no se"
        " recorrieron."
    ),
    "This attack path targets an avenue your environment's configuration already closes.": "Esta ruta de ataque apunta a una vía que la configuración de su entorno ya cierra.",
    'This attack path was mapped from configuration analysis and not run end to end, since one step was detected but not exercised in this assessment.': 'Esta ruta de ataque deriva del análisis de la configuración y no se ejecutó entera porque un paso se detectó sin ejercitarse en esta evaluación.',
    (
        "This attack path was not assessed in this engagement: no reachable surface was "
        "available to test the avenue."
    ): (
        "Esta ruta de ataque no se evaluó, porque en esta evaluación no había ninguna "
        "superficie alcanzable con la que probar la vía."
    ),
    "This attack path was probed but not fully executed in the engagement window.": (
        "Esta ruta de ataque se sondeó, pero no llegó a ejecutarse por completo en la ventana"
        " de la evaluación."
    ),
    "This attack path was successfully exploited during active testing.": "Esta ruta de ataque se explotó con éxito durante las pruebas activas.",
    "This attack path was withheld from live execution as a safety precaution.": "Esta ruta de ataque no se ejecutó en el entorno real por seguridad, como precaución.",
    "This path targets {target}.": "Esta ruta apunta a {target}.",
    (
        "Use the Delegation of Control wizard to grant only the specific administrative task "
        "genuinely required on the domain object, never full control."
    ): (
        "Use el asistente para delegación de control para conceder sobre el objeto de dominio"
        " solo la tarea administrativa concreta que realmente se necesita, nunca el control "
        "total."
    ),
    (
        'Use the Delegation of Control wizard, or a scoped ACE such as `dsacls "{target_dn}" '
        '/G "{netbios_domain}\\<delegatedGroup>:WP;member"` (write to the `member` attribute '
        "only) when managing this group's membership is genuinely delegated."
    ): (
        "Use el asistente para delegación de control, o una ACE acotada como `dsacls "
        '"{target_dn}" /G "{netbios_domain}\\<delegatedGroup>:WP;member"` (escritura solo en '
        "el atributo `member`), cuando la gestión de la pertenencia a este grupo esté "
        "realmente delegada."
    ),
    (
        'Use the Delegation of Control wizard, or a scoped ACE such as `dsacls "{target_dn}" '
        '/G "{netbios_domain}\\<delegatedGroup>:WP;servicePrincipalName"` when only service-'
        "principal management is genuinely delegated."
    ): (
        "Use el asistente para delegación de control, o una ACE acotada como `dsacls "
        '"{target_dn}" /G "{netbios_domain}\\<delegatedGroup>:WP;servicePrincipalName"`, '
        "cuando solo esté realmente delegada la gestión de los nombres de entidad de "
        "seguridad de servicio."
    ),
    (
        'Use the Delegation of Control wizard, or a scoped ACE such as `dsacls "{target_dn}" '
        '/G "{netbios_domain}\\<helpdeskGroup>:CA;Reset Password"` when password reset is '
        "genuinely required."
    ): (
        "Use el asistente para delegación de control, o una ACE acotada como `dsacls "
        '"{target_dn}" /G "{netbios_domain}\\<helpdeskGroup>:CA;Reset Password"`, cuando el '
        "restablecimiento de contraseñas sea realmente necesario."
    ),
    (
        "Use the Delegation of Control wizard, or a scoped, attribute-level ACE, so only the "
        "specific delegation the principal needs is granted, never full control."
    ): (
        "Use el asistente para delegación de control, o una ACE acotada a nivel de atributo, "
        "para conceder solo la delegación concreta que necesita la entidad de seguridad, "
        "nunca el control total."
    ),
    (
        "Where PKINIT is not available, configure resource-based constrained delegation from "
        "an account you control to {target} instead, then request a service ticket to the "
        "host as a privileged user."
    ): (
        "Si PKINIT no está disponible, configure en su lugar la delegación restringida basada"
        " en recursos desde una cuenta que controle hacia {target} y después solicite un "
        "ticket de servicio para el host como un usuario con privilegios."
    ),
    (
        "Where PKINIT is not available, reset the password of {target} instead. This changes "
        "the account's real password, so agree it with the account owner first."
    ): (
        "Si PKINIT no está disponible, restablezca en su lugar la contraseña de {target}. "
        "Esto cambia la contraseña real de la cuenta, así que acuérdelo antes con su titular."
    ),
    (
        "Write a key credential to {target} (Shadow Credentials) and authenticate as it with "
        "PKINIT. The tool removes the key it added once it has recovered the account's NT "
        "hash."
    ): (
        "Escriba una credencial de clave en {target} (Shadow Credentials) y autentíquese como"
        " él con PKINIT. La herramienta elimina la clave que añadió una vez recuperado el "
        "hash NT de la cuenta."
    ),
    "a member of {source}": "un miembro de {source}",
    "a network share": "un recurso compartido de red",
    "a non-standard SMB share": "un recurso compartido SMB no estándar",
    "a privileged account": "una cuenta con privilegios",
    "an unprivileged foothold": "un foothold sin privilegios",
    "authenticated as {target}": "permitió autenticarse como {target}",
    "commands run through the SQL Server service": "los comandos se ejecutan a través del servicio de SQL Server",
    "enabling a DCSync of the entire directory": "lo que permite un DCSync de todo el directorio",
    "enabling code execution as SYSTEM on every computer the policy applies to": (
        "lo que permite ejecutar código como SYSTEM en cada equipo al que se aplica la "
        "directiva"
    ),
    "enabling takeover by adding a controlled principal to the group": (
        "lo que permite tomar el control añadiendo al grupo una entidad de seguridad "
        "controlada"
    ),
    "enabling takeover of the target object": "lo que permite tomar el control del objeto de destino",
    "enabling takeover via Shadow Credentials or resource-based constrained delegation": (
        "lo que permite tomar el control mediante Shadow Credentials o delegación restringida"
        " basada en recursos"
    ),
    "enabling takeover via a password reset, Shadow Credentials or a servicePrincipalName": (
        "lo que permite tomar el control mediante un restablecimiento de contraseña, Shadow "
        "Credentials o un servicePrincipalName"
    ),
    "endpoint protection": "protección de endpoint",
    "object noun\x04computer": "equipo",
    "object noun\x04domain": "dominio",
    "object noun\x04Group Policy object": "objeto de directiva de grupo",
    "object noun\x04group": "grupo",
    "object noun\x04principal": "entidad de seguridad",
    "object noun\x04privileged account": "cuenta con privilegios",
    "object noun\x04user": "usuario",
    "the SQL Server service account": "la cuenta de servicio de SQL Server",
    "the account that holds the right": "la cuenta que tiene el derecho",
    "the affected certificate template": "la plantilla de certificado afectada",
    "the affected share": "el recurso compartido afectado",
    (
        "the attacker enables xp_cmdshell (and disables it again afterward), then runs "
        "commands"
    ): (
        "el atacante habilita xp_cmdshell (y lo vuelve a deshabilitar después) y ejecuta "
        "comandos"
    ),
    "the certificate authority": "la entidad de certificación",
    "the certificate template": "la plantilla de certificado",
    "the connecting login": "el inicio de sesión que se conecta",
    "the domain": "el dominio",
    "the domain controller": "el controlador de dominio",
    "the scan account": "la cuenta del análisis",
    "the service": "el servicio",
    "the source principal": "la entidad de seguridad de origen",
    "the target object": "un objeto de destino no identificado",
    "the target principal": "la entidad de seguridad de destino",
    "the {share} share": "el recurso compartido {share}",
    "this principal": "esta entidad de seguridad",
    "this share": "este recurso compartido",
    "was confirmed against {target} by spraying it": "se confirmó contra {target} mediante password spraying",
    "was confirmed as the current password of {target} by comparing it offline with the credential already recovered for that account, without a sign-in": (
        "se confirmó como la contraseña actual de {target} al compararla sin conexión con la credencial ya "
        "obtenida de esa cuenta, sin iniciar sesión"
    ),
    "xp_cmdshell is already enabled on the host, so commands run directly": (
        "xp_cmdshell ya está habilitado en el host, así que los comandos se ejecutan "
        "directamente"
    ),
    (
        "{source} is a member of {target} because Windows assigns that membership "
        "automatically at logon; {target} has no editable member list, so the membership "
        "itself cannot be removed. Remediate the earlier step instead: scope what {target} is"
        " GRANTED. Tighten the ACL or the world-readable attribute the chain abused so that "
        "{target} no longer confers that access (for example, restrict read permission on the"
        " account attribute that leaked a credential to a named, tier-appropriate group)."
    ): (
        "{source} es miembro de {target} porque Windows asigna esa pertenencia "
        "automáticamente al iniciar sesión. {target} no tiene una lista de miembros editable,"
        " así que la propia pertenencia no se puede eliminar. Corrija en su lugar el paso "
        "anterior y limite lo que se CONCEDE a {target}. Restrinja la ACL o el atributo "
        "legible por cualquiera del que abusó la cadena, para que {target} deje de conferir "
        "ese acceso (por ejemplo, limite a un grupo con nombre y acorde a su tier el permiso "
        "de lectura sobre el atributo de la cuenta que filtró una credencial)."
    ),
    (
        "{source} located the file while browsing SMB shares it already had authenticated "
        "access to, and the password read there {confirm}, readable to any account holding "
        "the same share permission."
    ): (
        "{source} localizó el fichero al recorrer recursos compartidos SMB a los que ya tenía"
        " acceso autenticado, y la contraseña leída allí {confirm}, algo que puede leer "
        "cualquier cuenta con el mismo permiso sobre el recurso compartido."
    ),
}
