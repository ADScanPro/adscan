"""Spanish overlays of the attack-step catalog: relations ``adcsesc1`` to ``getchangesinfilteredset``.

Owned by Task 8a of the report-language plan
(``docs/superpowers/plans/2026-11-17-report-language-es.md``); the relations
this module translates are the ones ``CHUNK_OF`` (``__init__.py``) assigns to
``"narratives_a"``. Shapes, keyed by relation (``_src``: the ``source_digest`` of each
English field, as ``scripts/i18n_stale.py --skeleton`` prints them):

    NARRATIVES = {"genericall": {"_src": {...}, "long": "...", "short": "...",
                                 "remediation": ["..."]}}
    VERIFICATIONS = {"genericall": {"_src": {...}, "verify": [{"intro": "..."}],
                                    "exploit": [{"intro": "..."}],
                                    "references": [{"title": "..."}]}}
    ENTRY_FIELDS = {"genericall": {"_src": {...}, "description": "...",
                                   "remediation_effort": "..."}}

Lists are positional and a command never appears. ``{source}``-style
placeholders and ``<TOKEN>`` fill-ins stay exactly as in English.
"""

from __future__ import annotations

from typing import Any

NARRATIVES: dict[str, dict[str, Any]] = {
    "adcsesc1": {
        "_src": {
            "long": "6573950ffc46",
            "short": "4598bceec0f9",
            "remediation": "678135e88015",
        },
        "long": "ADCS ESC1. La plantilla de certificado {template} permite a {source} ({source_type}) "
        "solicitar certificados en los que el propio solicitante indica el nombre alternativo "
        "del firmante (SAN). Si indica en el SAN un usuario con privilegios (por ejemplo, un "
        "Domain Admin), el atacante obtiene un certificado que lo autentica como ese usuario "
        "mediante PKINIT, lo que supone el compromiso total de {target}.",
        "short": "{source} puede inscribirse en la plantilla de certificado mal configurada {template} "
        "y suplantar a cualquier usuario del dominio.",
        "remediation": [
            "Deshabilite 'Enrollee supplies subject' en la plantilla {template} o exija la "
            "aprobación del administrador de certificados para la inscripción.",
            "Limite los permisos de inscripción en {template} a las identidades "
            "autorizadas.",
            "No confíe en la vinculación segura de certificados para cerrar esta vía. La "
            "aplicación completa de KB5014754 se configura en los controladores de dominio, "
            "y una solicitud que indica su propio firmante también puede incluir el SID de la "
            "cuenta que suplanta, con lo que cumple la vinculación segura. Mantenga la "
            "aplicación completa en los controladores de dominio como defensa en profundidad, "
            "pero solo el cambio en la plantilla descrito arriba elimina ESC1.",
        ],
    },
    "adcsesc10": {
        "_src": {
            "long": "cc0305c25a46",
            "short": "fe947e5f2f09",
            "remediation": "dd9580d752c6",
        },
        "long": "ADCS ESC10 aprovecha una asignación débil entre certificado y cuenta configurada en "
        "los controladores de dominio. Puede tratarse del valor del registro de asignación "
        "por UPN (CertificateMappingMethods con el bit de UPN activo) o de "
        "StrongCertificateBindingEnforcement por debajo de Full. Con una asignación débil, un "
        "DC autentica un certificado comparando un campo de nombre en lugar del enlace seguro "
        "por SID. {source} ({source_type}), que puede inscribirse en la plantilla de "
        "autenticación de cliente {template} y controlar o modificar el userPrincipalName de "
        "una víctima (o hacerlo coincidir con el UPN de una cuenta con privilegios), obtiene "
        "un certificado que el DC asigna después a esa víctima. Así se autentica como ella y "
        "compromete {target}. ESC10 es el equivalente en la asignación del DC de la marca de "
        "plantilla que explota ESC9.",
        "short": "Un controlador de dominio usa una asignación débil de certificados, por lo que un "
        "certificado que {source} obtiene de la plantilla {template} puede asignarse a una "
        "cuenta con privilegios a través de su UPN.",
        "remediation": [
            "Establezca StrongCertificateBindingEnforcement en 2 (cumplimiento total) en "
            "todos los controladores de dominio, según KB5014754, para que la "
            "autenticación con certificado exija el enlace seguro por SID.",
            "Quite los métodos de asignación débiles del valor del registro "
            "CertificateMappingMethods de SCHANNEL para que un certificado no pueda "
            "asignarse solo por UPN o por correo electrónico.",
            "Limite quién puede modificar userPrincipalName en los objetos de usuario "
            "(audite GenericWrite / GenericAll) para que un atacante no pueda apuntar el "
            "UPN de una víctima a una cuenta con privilegios.",
            "Limite la inscripción en {template} a las identidades autorizadas y exija la "
            "aprobación del administrador de certificados cuando sea viable.",
        ],
    },
    "adcsesc11": {
        "_src": {
            "long": "067a25fa4573",
            "short": "82ea70039e9c",
            "remediation": "4a0d640964d9",
        },
        "long": "ADCS ESC11 es el equivalente de ESC8 en la interfaz RPC. La CA expone el protocolo "
        "ICertPassage Remote Protocol (MS-ICPR) por RPC y, cuando no exige "
        "IF_ENFORCEENCRYPTICERTREQUEST (privacidad de paquetes), puede hacerse relay de la "
        "autenticación de un solicitante al punto de conexión RPC para inscribir un "
        "certificado en nombre de la víctima. Igual que en ESC8, forzar la autenticación de "
        "un controlador de dominio y hacer relay de ella a la CA produce un certificado para "
        "la cuenta de equipo del DC, que después se autentica y replica el directorio. El "
        "resultado es el compromiso total del dominio {target}. El relay solo necesita una "
        "credencial de dominio válida cualquiera, por lo que funciona también entre bosques.",
        "short": "La interfaz RPC ICertPassage de la CA no exige el cifrado de paquetes, por lo que "
        "puede hacerse relay hacia ella de la autenticación de un equipo forzado mediante "
        "coerción para obtener un certificado como ese equipo.",
        "remediation": [
            "Habilite el cifrado de las solicitudes RPC en la CA. Active la marca de "
            "interfaz IF_ENFORCEENCRYPTICERTREQUEST (certutil -setreg CA\\InterfaceFlags "
            "+IF_ENFORCEENCRYPTICERTREQUEST) y reinicie el servicio de certificados para "
            "que se rechacen las solicitudes sin cifrar recibidas por relay.",
            "Exija la firma SMB y priorice Kerberos sobre NTLM para que la cadena de "
            "coerción y relay no tenga ninguna autenticación que capturar.",
            "Bastione los desencadenantes de coerción (Print Spooler, EFSRPC, "
            "DFS) en los controladores de dominio para que no se pueda forzar a una "
            "cuenta de equipo a autenticarse ante un atacante.",
            "Supervise en la CA las solicitudes de certificado procedentes de equipos "
            "inesperados, en particular los certificados emitidos para cuentas de "
            "equipo.",
        ],
    },
    "adcsesc12": {
        "_src": {
            "long": "6709ce85ebd4",
            "short": "78185e5a038f",
            "remediation": "023c24586040",
        },
        "long": "ADCS ESC12 afecta a una entidad de certificación cuya clave privada reside en un "
        "Yubico YubiHSM2 a través de YubiHSM Key Storage Provider. El proveedor se autentica "
        "ante el HSM con la contraseña de una clave de autenticación guardada en texto claro "
        "en el registro del servidor de la CA (HKLM\\SOFTWARE\\Yubico\\YubiHSM, valor "
        "AuthKeysetPassword) y no comprueba qué cuenta lo invoca. Un administrador de "
        "{source}, o cualquier cuenta capaz de leer ese valor del registro, puede por tanto "
        "usar la clave de firma de la CA sin exportarla nunca, volviendo a asociar el "
        "certificado de la CA con la clave del HSM y firmando un certificado a nombre de "
        "cualquier entidad de seguridad. Todos los controladores de dominio confían en ese "
        "certificado para el inicio de sesión, de modo que la ruta alcanza {target} y el "
        "compromiso total del dominio. El HSM sigue impidiendo que se copie la clave, pero no "
        "impide que la use quien controle el servidor de la CA. ADscan informa de esto a "
        "partir de dos lecturas del registro de solo lectura hechas por un administrador "
        "demostrado del servidor de la CA y nunca lee la contraseña almacenada.",
        "short": "ADCS ESC12. La entidad de certificación guarda su clave privada en un YubiHSM2, "
        "pero la contraseña que usa el proveedor de almacenamiento de claves para acceder al "
        "HSM se almacena en texto claro en {source}, de modo que quien administre ese "
        "servidor puede firmar certificados con la clave de la CA.",
        "remediation": [
            "Limite a SYSTEM la lectura de HKLM\\SOFTWARE\\Yubico\\YubiHSM (y de su copia "
            "en Wow6432Node) en el servidor de la CA, retirando a Administrators y a "
            "cualquier otra entidad de seguridad, para que la contraseña almacenada no "
            "pueda leerse desde una sesión interactiva o remota.",
            "Trate el servidor de la CA como Tier 0. Reserve la administración local y el "
            "inicio de sesión interactivo o remoto a los administradores de PKI y elimine "
            "cualquier ruta de administrador local hacia él que haya identificado esta "
            "evaluación.",
            "Una vez reducido el acceso, rote la clave de autenticación del YubiHSM que "
            "usa el proveedor y actualice el valor almacenado, para que deje de servir "
            "una contraseña que ya se haya leído.",
            "Audite la lectura de la clave del registro de YubiHSM (una SACL que genere "
            "el Event 4663) y el uso remoto del registro contra el servidor de la CA "
            "(Event 5145 sobre la canalización winreg).",
        ],
    },
    "adcsesc13": {
        "_src": {
            "long": "83aeb2846a7d",
            "short": "d24a7714144c",
            "remediation": "ee3aa47502da",
        },
        "long": "ADCS ESC13 aprovecha una directiva de emisión vinculada a un grupo de Active "
        "Directory mediante el atributo msDS-OIDToGroupLink. Cuando una plantilla de "
        "certificado incluye el OID de esa directiva de emisión, un certificado emitido a "
        "partir de ella convierte a la cuenta que se autentica en miembro del grupo vinculado "
        "mientras dure ese inicio de sesión. El SID del grupo se inserta en el PAC de "
        "Kerberos aunque la cuenta no sea miembro real. {source} ({source_type}), con derechos "
        "de inscripción en {template} y sin aprobación del administrador de certificados, se "
        "inscribe y se autentica mediante PKINIT para obtener un TGT cuyo PAC lleva el SID "
        "del grupo vinculado. Si ese grupo tiene privilegios, el atacante obtiene sus "
        "derechos y puede alcanzar {target}. La elevación existe solo en ese ticket, por lo "
        "que debe usarse directamente en lugar de volver a autenticarse con la contraseña de "
        "la cuenta.",
        "short": "La plantilla de certificado {template} tiene el OID de una directiva de emisión "
        "vinculado a un grupo, por lo que un certificado que obtiene {source} produce un "
        "ticket de inicio de sesión cuyo PAC lleva los privilegios de ese grupo.",
        "remediation": [
            "Quite el valor msDS-OIDToGroupLink del objeto OID de la directiva de emisión "
            "salvo que se necesite a propósito la pertenencia a grupos mediante "
            "certificado, y no vincule nunca una directiva de emisión a un grupo con "
            "privilegios.",
            "Limite la inscripción en {template} a las identidades autorizadas y exija la "
            "aprobación del administrador de certificados para que una entidad de "
            "seguridad con pocos privilegios no pueda obtener el certificado que otorga "
            "el grupo.",
            "Audite todas las directivas de emisión en busca de vínculos a grupos "
            "(Get-ADObject sobre el contenedor de OID) y trate cualquier vínculo a un "
            "grupo de Tier 0 como un hallazgo crítico.",
            "Habilite la auditoría de emisión de ADCS (Event IDs 4886 / 4887) para que "
            "quede registrada la inscripción en la plantilla afectada.",
        ],
    },
    "adcsesc14": {
        "_src": {
            "long": "d6975c571a03",
            "short": "4bf347cab0a9",
            "remediation": "e74eca1ca189",
        },
        "long": "ADCS ESC14 aprovecha una asignación explícita débil de certificados mediante el "
        "atributo altSecurityIdentities, combinada con una plantilla que exige un firmante "
        "basado en el SAN (UPN o correo electrónico). Cuando una cuenta víctima tiene una "
        "asignación altSecurityIdentities débil (o cuando un atacante que puede escribir ese "
        "atributo añade una que apunta a un certificado que puede obtener), un certificado "
        "queda asignado a esa cuenta sin el enlace seguro por SID. {source} ({source_type}), "
        "que puede inscribirse en {template} (plantilla que exige asignación basada en el "
        "SAN, no requiere aprobación del administrador de certificados y admite la "
        "inscripción de una entidad de seguridad ajena al Tier 0), obtiene un certificado que "
        "un controlador de dominio asigna después a una víctima con privilegios. Así se "
        "autentica como ella y alcanza {target}.",
        "short": "La plantilla de certificado {template} depende de una asignación débil basada en el "
        "SAN (altSecurityIdentities), por lo que un certificado que obtiene {source} puede "
        "asignarse a una cuenta con privilegios.",
        "remediation": [
            "Sustituya las asignaciones altSecurityIdentities débiles por una forma "
            "segura (X509:<SKI> o el par emisor y número de serie) y elimine de todas las "
            "cuentas las asignaciones basadas solo en el firmante, en emisor y firmante o "
            "en el correo electrónico.",
            "Establezca StrongCertificateBindingEnforcement = 2 en los controladores de "
            "dominio, según KB5014754, para que se rechacen las asignaciones explícitas "
            "débiles.",
            "Limite la escritura del atributo altSecurityIdentities (audite GenericWrite "
            "/ WriteProperty en los objetos de usuario) para que un atacante no pueda "
            "añadirse una asignación en su propio beneficio.",
            "Limite la inscripción en {template} y exija la aprobación del administrador "
            "de certificados cuando sea viable.",
        ],
    },
    "adcsesc15": {
        "_src": {
            "long": "b3132330264e",
            "short": "b3543e5624cc",
            "remediation": "18f8d262512c",
        },
        "long": "ADCS ESC15 (también llamado EKUwu, CVE-2024-49019) aprovecha una plantilla de "
        "certificado de la versión de esquema 1 que permite al solicitante indicar el "
        "firmante (ENROLLEE_SUPPLIES_SUBJECT). En una plantilla V1, la entidad de "
        "certificación respeta las directivas de aplicación que el solicitante inserta en la "
        "solicitud, por encima del EKU configurado en la plantilla. {source} ({source_type}), "
        "con derechos de inscripción en {template} y sin aprobación del administrador de "
        "certificados, lo aprovecha de una de las dos formas documentadas. Método A (Schannel "
        "/ Pass-the-Certificate). Se inserta una directiva de aplicación Client "
        "Authentication, se indica a la víctima en el nombre alternativo del firmante y "
        "después se presenta el certificado emitido en un enlace LDAPS (SASL EXTERNAL) como "
        "la víctima. Es la vía con menos dependencias (un certificado, una plantilla, sin "
        "agente de inscripción). No puede usar PKINIT porque el EKU del certificado sigue "
        "siendo Server Authentication, así que la identidad se acredita por Schannel. Método "
        "B (en nombre de otro). Se inserta una directiva de aplicación Certificate Request "
        "Agent, se usa el certificado emitido como agente de inscripción para solicitar un "
        "segundo certificado en nombre de la víctima a una plantilla de autenticación de "
        "cliente y después se autentica ese segundo certificado mediante PKINIT. Cualquiera "
        "de las dos vías compromete {target}.",
        "short": "La plantilla de esquema V1 {template} permite a {source} indicar el firmante E "
        "insertar directivas de aplicación, de modo que puede solicitar un certificado "
        "válido para la autenticación de cliente y suplantar a cualquier usuario.",
        "remediation": [
            "Aplique en la CA la actualización de Microsoft para CVE-2024-49019, de modo "
            "que la CA ignore las directivas de aplicación que el atacante incluya en las "
            "solicitudes.",
            "Migre {template} de la versión de esquema 1 a una plantilla de la versión 2 "
            "o 3, o deshabilite la marca enrollee-supplies-subject para que el atacante "
            "no pueda controlar el firmante.",
            "Limite la inscripción en {template} a las identidades autorizadas y exija la "
            "aprobación del administrador de certificados cuando sea viable.",
            "Aplique la asignación segura de certificados en los controladores de "
            "dominio, según KB5014754, para que un certificado emitido indebidamente no "
            "pueda asignarse a una cuenta con privilegios.",
        ],
    },
    "adcsesc16": {
        "_src": {
            "long": "4ef7407b5a5a",
            "short": "0db5f7dadc4c",
            "remediation": "4bf1cfec4e33",
        },
        "long": "ADCS ESC16 es una debilidad que afecta a toda la CA. La entidad de certificación "
        "está configurada para omitir la extensión de seguridad de SID "
        "szOID_NTDS_CA_SECURITY_EXT en todos los certificados que emite (el OID de la "
        "extensión 1.3.6.1.4.1.311.25.2 figura en la DisableExtensionList de la CA). Sin esa "
        "extensión, un controlador de dominio no puede enlazar un certificado a una cuenta "
        "por SID y recurre a una asignación más débil basada en el nombre, y lo hace para "
        "toda la CA y no para una sola plantilla. {source} ({source_type}) puede entonces "
        "obtener un certificado (de cualquier plantilla de autenticación en la que pueda "
        "inscribirse) y, junto con un atributo de nombre que controle o una asignación débil "
        "en el DC, conseguir que se asigne a una víctima con privilegios. Así se autentica "
        "como ella y compromete {target}. ESC16 es ESC9 llevado del ámbito de la plantilla al "
        "de la CA.",
        "short": "La CA omite la extensión de seguridad de SID en todos los certificados que emite, "
        "por lo que un certificado que obtiene {source} puede asignarse a una cuenta con "
        "privilegios mediante una asignación débil basada en el nombre.",
        "remediation": [
            "Vuelva a habilitar la extensión de seguridad de SID en la CA quitando el OID "
            "1.3.6.1.4.1.311.25.2 de la lista de deshabilitadas (certutil -setreg "
            "CA\\DisableExtensionList -1.3.6.1.4.1.311.25.2) y reinicie el servicio de "
            "certificados para que los certificados nuevos incluyan el enlace seguro por "
            "SID.",
            "Establezca StrongCertificateBindingEnforcement en 2 (cumplimiento total) en "
            "los controladores de dominio, según KB5014754, mientras se vuelven a emitir "
            "los certificados.",
            "Vuelva a emitir los certificados emitidos mientras la extensión estaba "
            "suprimida, ya que no pueden asignarse de forma segura.",
            "Confirme la corrección con certutil -getreg CA\\DisableExtensionList y "
            "volcando un certificado recién emitido para comprobar que contiene la "
            "extensión de SID.",
        ],
    },
    "adcsesc17": {
        "_src": {
            "long": "25a787f369af",
            "short": "fc0fbd321d83",
            "remediation": "b6020b5a8776",
        },
        "long": "ADCS ESC17 abarca las plantillas de certificado que permiten a un atacante obtener "
        "un certificado apto para Server Authentication de forma que facilita la "
        "suplantación, el relay o el abuso de TLS posteriores. En la práctica, la plantilla "
        "combina derechos de inscripción peligrosos con el control del firmante, de modo que "
        "{source} ({source_type}) puede solicitar un certificado en el que los clientes confían "
        "como identidad de un servidor. Ese certificado puede usarse después para suplantar "
        "la infraestructura ante la que se autentican los clientes, para montar un punto de "
        "conexión TLS o LDAPS falso desde el que situarse como adversario en medio, o para "
        "apoyar cadenas de relay, capturando o reutilizando material de autenticación y "
        "avanzando hacia {target}. A diferencia de las ESC de autenticación de cliente, este "
        "es un abuso de la identidad de servidor, así que su impacto es la suplantación de "
        "equipos y la interceptación de credenciales y no un inicio de sesión directo por "
        "PKINIT.",
        "short": "{source} puede obtener un certificado de Server Authentication de la plantilla "
        "{template} y usarlo para suplantar un servicio de confianza, montar un punto de "
        "conexión TLS falso o apoyar una cadena de relay.",
        "remediation": [
            "Limite la inscripción en las plantillas de Server Authentication como "
            "{template} a las cuentas de servicio y administradores concretos que deban "
            "solicitarlas, y retire los derechos de inscripción a los grupos amplios.",
            "Deshabilite la marca enrollee-supplies-subject en las plantillas de "
            "autenticación de servidor cuando no sea imprescindible, para que el atacante "
            "no pueda controlar el firmante.",
            "Exija la aprobación del administrador de certificados de la CA en las "
            "plantillas de autenticación de servidor para que nunca se emita un "
            "certificado automáticamente a una entidad de seguridad corriente.",
            "Exija el channel binding de LDAP y la firma SMB, y priorice Kerberos sobre "
            "NTLM, para que un certificado de autenticación de servidor falso no pueda "
            "aprovecharse para hacer relay o interceptar.",
        ],
    },
    "adcsesc2": {
        "_src": {
            "long": "0948ca2a0378",
            "short": "68b7bb633aeb",
            "remediation": "8f993d57d53d",
        },
        "long": "ADCS ESC2 aprovecha una plantilla de certificado cuyo uso mejorado de clave es el OID "
        "Any Purpose (2.5.29.37.0) o está vacío. Un certificado sin restricción de uso puede "
        "presentarse para la autenticación de cliente, de modo que {source} ({source_type}) (con "
        "derechos de inscripción en {template} y sin aprobación del administrador de "
        "certificados ni exigencia de firma de un agente de inscripción) puede solicitar un "
        "certificado y usarlo después para iniciar sesión con otra identidad. A diferencia de "
        "ESC1, el solicitante no indica el firmante. La escalada depende de cómo se asigne "
        "después el certificado a una cuenta (por ejemplo, combinado con una asignación débil "
        "entre certificado y cuenta), lo que permite al atacante avanzar hacia {target}.",
        "short": "{source} puede inscribirse en la plantilla de certificado {template}, que concede el "
        "EKU Any Purpose (o ningún EKU), por lo que el certificado emitido sirve para "
        "autenticarse como cualquier usuario.",
        "remediation": [
            "Quite el EKU Any Purpose de {template} y asigne solo los usos mejorados de "
            "clave concretos que la plantilla necesite de verdad. Una plantilla usada para "
            "autenticación debe llevar un conjunto de EKU restringido, nunca Any Purpose "
            "ni una lista de EKU vacía.",
            "Exija la aprobación del administrador de certificados de la CA (active la "
            "marca de inscripción CT_FLAG_PEND_ALL_REQUESTS) para que nunca se emita "
            "automáticamente un certificado de esta plantilla.",
            "Limite los permisos de inscripción en {template} a las identidades que deban "
            "solicitarla y retire los derechos de inscripción a grupos amplios como Domain "
            "Users y Authenticated Users.",
            "Aplique en los controladores de dominio el cumplimiento de la asignación "
            "segura de certificados de KB5014754 para que un certificado no pueda "
            "asignarse sin aviso a una cuenta con más privilegios.",
        ],
    },
    "adcsesc3": {
        "_src": {
            "long": "59592083122f",
            "short": "24f3b770173a",
            "remediation": "0a2bdcb10e51",
        },
        "long": "ADCS ESC3 aprovecha una plantilla de certificado que incluye el EKU Certificate "
        "Request Agent (1.3.6.1.4.1.311.20.2.1). El ataque tiene dos partes. Primero, "
        "{source} ({source_type}) se inscribe en la plantilla de agente (tiene derechos de "
        "inscripción, no se exige aprobación del administrador de certificados ni firma de un "
        "agente de inscripción) y recibe un certificado de agente de inscripción. Después, el "
        "atacante usa ese certificado de agente para firmar conjuntamente una solicitud en una "
        "segunda plantilla que permite la inscripción en nombre de otro, y obtiene un "
        "certificado de autenticación de cliente para un objetivo con privilegios. Al "
        "autenticarse con ese certificado mediante PKINIT suplanta al objetivo y compromete "
        "{target}.",
        "short": "{source} puede inscribirse en la plantilla de agente de inscripción {template}, "
        "obtener un certificado Certificate Request Agent y solicitar después certificados en "
        "nombre de cualquier otro usuario.",
        "remediation": [
            "Limite la inscripción en la plantilla de agente de inscripción {template} a "
            "un grupo reducido y aprobado expresamente de operadores de gestión de "
            "certificados, y retire los derechos de inscripción a Domain Users y "
            "Authenticated Users.",
            "Exija la aprobación del administrador de certificados de la CA en {template} "
            "para que nunca se emita automáticamente un certificado de agente de "
            "inscripción.",
            "En la CA, configure las restricciones de agentes de inscripción (Restricted "
            "Enrollment Agents, en la pestaña Enrollment Agents de las propiedades de la "
            "CA) para que un certificado de agente solo pueda inscribirse en un conjunto "
            "definido de plantillas y de entidades de seguridad objetivo.",
            "Audite todas las plantillas que aceptan la firma de un agente de inscripción "
            "y quite la capacidad de inscripción en nombre de otro donde no se necesite.",
        ],
    },
    "adcsesc4": {
        "_src": {
            "long": "29fa28103e84",
            "short": "892179bc2619",
            "remediation": "5e36db936624",
        },
        "long": "ADCS ESC4 es una debilidad del plano de control. {source} ({source_type}) tiene un "
        "derecho equivalente a escritura (GenericAll, GenericWrite, WriteDacl, WriteOwner u "
        "Owns) sobre el objeto de plantilla de certificado {template}. Cualquiera de ellos "
        "permite al atacante modificar los atributos de la plantilla (por ejemplo, habilitar "
        "ENROLLEE_SUPPLIES_SUBJECT, añadir un EKU de autenticación de cliente, concederse "
        "derechos de inscripción y quitar la marca de aprobación del administrador de "
        "certificados), lo que convierte la plantilla en la condición de ESC1. Después el "
        "atacante se inscribe, indica un firmante con privilegios y se autentica con el "
        "certificado emitido para comprometer {target}. Basta con el acceso de escritura sobre "
        "la plantilla, sin que haga falta ninguna marca previa en ella.",
        "short": "{source} tiene acceso de escritura sobre la plantilla de certificado {template}, por "
        "lo que puede reescribir su configuración hasta reproducir un error de configuración "
        "de tipo ESC1 e inscribirse después para suplantar a un usuario con privilegios.",
        "remediation": [
            "Retire los derechos de escritura excesivos sobre {template}. Con dsacls o "
            "Set-Acl sobre el objeto de plantilla, revoque GenericAll / GenericWrite / "
            "WriteDacl / WriteOwner a cualquier entidad de seguridad ajena al Tier 0 para "
            "que solo los administradores de PKI puedan modificarla.",
            "Asigne como propietario de la plantilla un grupo de administración de PKI de "
            "Tier 0 en lugar de un usuario corriente o un grupo demasiado amplio.",
            "Tras retirar los derechos, revise {template} en busca de cambios de tipo ESC1 "
            "que el atacante haya podido aplicar ya (enrollee-supplies-subject, EKU de "
            "autenticación de cliente añadido, aprobación relajada) y restaure la "
            "configuración segura prevista.",
            "Audite las ACL de todas las plantillas de certificado y contenedores de PKI "
            "con Get-Acl / dsacls y trate el acceso de escritura sobre plantillas como un "
            "privilegio de Tier 0.",
        ],
    },
    "adcsesc5": {
        "_src": {
            "long": "babd66d188fb",
            "short": "04bdcf860313",
            "remediation": "77ac4eaacdb3",
        },
        "long": "ADCS ESC5 abarca el control a nivel de escritura (GenericAll, GenericWrite, "
        "WriteDacl, WriteOwner u Owns) sobre los objetos de PKI de alto valor en los que se "
        "apoya la confianza en los certificados. Son el NTAuthStore (que enumera las CA de "
        "confianza para la autenticación de clientes del dominio), los objetos Root CA y AIA "
        "CA y el propio objeto de la CA empresarial. {source} ({source_type}), con uno de esos "
        "derechos sobre {target}, puede por ejemplo publicar en NTAuth una CA que controle el "
        "atacante para que los certificados que emita sean de confianza para el inicio de "
        "sesión, o reconfigurar de otro modo la CA para obtener certificados de autenticación "
        "de identidades con privilegios. Como estos objetos gobiernan toda la cadena de "
        "confianza de la PKI, comprometer uno equivale a controlar la autenticación basada en "
        "certificados en todo el dominio.",
        "short": "{source} tiene acceso de escritura sobre un objeto de la infraestructura de PKI "
        "({target}), lo que le permite manipular la configuración de confianza de la CA y "
        "falsificar certificados o hacer que se confíe en certificados controlados por el "
        "atacante.",
        "remediation": [
            "Restrinja la ACL del objeto de PKI afectado ({target}) para que solo los "
            "administradores de PKI de Tier 0 tengan acceso de escritura. Use dsacls / "
            "Set-Acl para revocar GenericAll / GenericWrite / WriteDacl / WriteOwner a "
            "todas las demás entidades de seguridad.",
            "Revise el objeto NTAuthCertificates de la partición de configuración del "
            "bosque, quite de ese objeto cualquier certificado de CA que no deba ser de "
            "confianza para la autenticación del dominio y ejecute después certutil -pulse "
            "en cada controlador de dominio. Borrar un certificado de la copia local de "
            "NTAuth de un servidor no cambia el objeto, y un controlador de dominio sigue "
            "confiando en él hasta que se actualiza su propia copia.",
            "Asigne como propietario de cada contenedor de PKI (NTAuthStore, Root CA, AIA, "
            "Enterprise CA) un grupo de Tier 0 y trate estos objetos como parte del plano "
            "de control de identidades.",
            "Habilite la auditoría en los contenedores de PKI para que cualquier cambio "
            "futuro en su ACL o en su contenido quede registrado y genere una alerta.",
        ],
    },
    "adcsesc6": {
        "_src": {
            "long": "aa730ee44cfe",
            "short": "32758827247e",
            "remediation": "57f04d73fe26",
        },
        "long": "ADCS ESC6 es un error de configuración que afecta a toda la CA. La entidad de "
        "certificación tiene EDITF_ATTRIBUTESUBJECTALTNAME2 habilitado en sus marcas de "
        "directiva, lo que permite a un solicitante indicar un nombre alternativo del firmante "
        "(SAN) arbitrario como atributo de la solicitud, sea cual sea la configuración de la "
        "plantilla. Eso convierte a ESC6 en la práctica en un ESC1 que afecta a TODAS las "
        "plantillas de autenticación que emite la CA y no solo a una plantilla concreta mal "
        "configurada. {source} ({source_type}), con derechos de inscripción en cualquier "
        "plantilla de autenticación de cliente sin aprobación del administrador de "
        "certificados, solicita un certificado indicando un UPN con privilegios en el atributo "
        "SAN y después se autentica con él mediante PKINIT para comprometer {target}.",
        "short": "La CA tiene activa la marca EDITF_ATTRIBUTESUBJECTALTNAME2, por lo que {source} "
        "puede solicitar un certificado a una plantilla de autenticación e insertar un nombre "
        "alternativo del firmante arbitrario para suplantar a cualquier usuario.",
        "remediation": [
            "Deshabilite la marca EDITF_ATTRIBUTESUBJECTALTNAME2 en la CA y reinicie el "
            "servicio de certificados. Ejecute certutil -config '<ca_host>\\<ca_name>' "
            "-setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 y después "
            "Restart-Service certsvc.",
            "Confirme después que la marca está desactivada con certutil -getreg "
            "policy\\EditFlags y compruebe que las solicitudes nuevas ya no pueden indicar "
            "un SAN arbitrario.",
            "Aplique la asignación segura de certificados en los controladores de dominio "
            "como parte del despliegue de KB5014754 para que se rechace un certificado mal "
            "asignado aunque llegue a emitirse.",
            "Revise los certificados emitidos mientras la marca estuvo activa y revoque "
            "los que lleven un nombre alternativo del firmante inesperado.",
        ],
    },
    "adcsesc7": {
        "_src": {
            "long": "3ee4816beb42",
            "short": "3f4c1f9868f2",
            "remediation": "44948720742a",
        },
        "long": "ADCS ESC7 abarca a una entidad de seguridad con derechos de administración de la CA "
        "sobre el objeto de la CA empresarial. {source} ({source_type}) tiene ManageCA, "
        "ManageCertificates o ambos sobre {target}. Con ManageCA, el atacante puede cambiar la "
        "directiva de la CA, por ejemplo habilitando EDITF_ATTRIBUTESUBJECTALTNAME2 (lo que "
        "convierte toda la CA en ESC6) o volviendo a añadir una plantilla vulnerable. Con "
        "ManageCertificates (administrador o responsable de certificados), el atacante puede "
        "aprobar una solicitud que quedó pendiente, así que puede presentar una solicitud para "
        "una identidad con privilegios en una plantilla sujeta a aprobación y aprobarla él "
        "mismo. Cualquiera de las dos vías produce un certificado de autenticación para una "
        "cuenta con privilegios y compromete el dominio.",
        "short": "{source} tiene derechos de administración de la CA (ManageCA / ManageCertificates) "
        "sobre la CA empresarial {target}, lo que le permite reconfigurarla o aprobar su "
        "propia solicitud para obtener un certificado con privilegios.",
        "remediation": [
            "Retire los derechos Manage CA e Issue and Manage Certificates a todas las "
            "entidades de seguridad ajenas al Tier 0 sobre {target}. Ajústelos en la "
            "pestaña Security de la CA en certsrv.msc (o con certutil -setreg "
            "CA\\Security) para que solo los conserven los administradores de PKI.",
            "Separe el rol de administrador de certificados (responsable) de los usuarios "
            "corrientes y limítelo a un grupo dedicado y supervisado.",
            "Como salvaguarda alternativa, una vez que los dos roles estén en cuentas "
            "distintas, habilite la separación de roles en {target} (el ajuste "
            "RoleSeparationEnabled de la CA, que se aplica al reiniciar Certificate "
            "Services). La CA rechaza entonces cualquier cuenta que tenga a la vez CA "
            "Administrator y Certificate Manager, de modo que una misma cuenta no puede "
            "convertir ManageCA en la emisión de un certificado. La corrección principal "
            "sigue siendo retirar ManageCA a quien no deba tenerlo.",
            "Revise las marcas de directiva de la CA (certutil -getreg policy\\EditFlags) "
            "en busca de cualquier cambio que haya podido hacer un atacante con ManageCA, "
            "en particular EDITF_ATTRIBUTESUBJECTALTNAME2, y reviértalo.",
            "Habilite el registro de auditoría de la CA (certutil -setreg CA\\AuditFilter "
            "127; Restart-Service certsvc) para que queden registrados los futuros eventos "
            "de configuración de la CA y de aprobación de solicitudes.",
        ],
    },
    "adcsesc8": {
        "_src": {
            "long": "543e89590070",
            "short": "f7826efbc299",
            "remediation": "c6aedb352ded",
        },
        "long": "ADCS ESC8 aprovecha la interfaz de inscripción web por HTTP de la CA (certsrv o el "
        "servicio web de inscripción de certificados), que de forma predeterminada acepta la "
        "autenticación NTLM sin channel binding. Cualquier entidad de seguridad capaz de "
        "capturar o forzar la autenticación NTLM de una víctima (normalmente un controlador de "
        "dominio forzado mediante un desencadenante printer-bug / EFSRPC) hace relay de esa "
        "autenticación al punto de conexión de inscripción web y solicita un certificado de "
        "autenticación de cliente como la víctima. Un certificado para la cuenta de equipo de "
        "un controlador de dominio puede usarse después para autenticarse y replicar el "
        "directorio, por lo que ESC8 lleva directamente al compromiso del dominio {target}. El "
        "relay solo exige que la víctima tenga una credencial de dominio válida cualquiera, "
        "por lo que funciona también entre bosques.",
        "short": "La CA expone un punto de conexión de inscripción web por HTTP, por lo que puede "
        "hacerse relay hacia él de la autenticación de un equipo forzado mediante coerción "
        "para obtener un certificado para ese equipo (incluido un controlador de dominio).",
        "remediation": [
            "Exija la firma SMB y, donde sea posible, deshabilite NTLM en favor de "
            "Kerberos para que la cadena de coerción y relay no tenga ninguna "
            "autenticación que capturar.",
            "Exija la firma LDAP y el channel binding en los controladores de dominio para "
            "que tampoco pueda hacerse relay de una autenticación forzada hacia el "
            "directorio.",
            "Reduzca las cuentas que pueden ser objeto de coerción bastionando los desencadenantes de coerción (Print Spooler, EFSRPC, DFS) en los "
            "controladores de dominio y servidores.",
            "Para el propio punto de conexión de inscripción web, aplique la corrección "
            "indicada para el transporte exacto por el que esta ruta hizo el relay, que "
            "figura en el detalle Web Enrollment Transport de este hallazgo.",
        ],
    },
    "adcsesc9": {
        "_src": {
            "long": "10fa1b6dc514",
            "short": "f1be768c0edd",
            "remediation": "2864ca549cba",
        },
        "long": "ADCS ESC9 aprovecha una plantilla de certificado cuyo msPKI-Enrollment-Flag incluye "
        "CT_FLAG_NO_SECURITY_EXTENSION, que indica a la CA que NO incruste la extensión de "
        "seguridad de SID szOID_NTDS_CA_SECURITY_EXT en el certificado emitido. Sin esa "
        "extensión, el controlador de dominio recurre a una asignación débil entre certificado "
        "y cuenta basada en el nombre. {source} ({source_type}), con derechos de inscripción en "
        "la plantilla de autenticación de cliente {template} y sin aprobación del "
        "administrador de certificados, puede inscribir un certificado (normalmente tras "
        "modificar el UPN de una cuenta que controla, o combinado con una primitiva de shadow "
        "credentials o de restablecimiento de contraseña) que un DC asigna después a una "
        "víctima con privilegios. Así se autentica como ella y compromete {target}.",
        "short": "La plantilla de certificado {template} tiene la marca CT_FLAG_NO_SECURITY_EXTENSION, "
        "por lo que un certificado que obtiene {source} omite el enlace por SID y puede "
        "asignarse a una cuenta con privilegios.",
        "remediation": [
            "Quite la marca CT_FLAG_NO_SECURITY_EXTENSION de {template} para que los "
            "certificados emitidos lleven la extensión de SID szOID_NTDS_CA_SECURITY_EXT y "
            "queden enlazados de forma segura a la cuenta que se inscribe.",
            "Establezca StrongCertificateBindingEnforcement en 2 (cumplimiento total) en "
            "los controladores de dominio, según KB5014754, para que se rechace en la "
            "autenticación un certificado sin la extensión de SID.",
            "Limite la inscripción en {template} y retírela de los grupos amplios para que "
            "una entidad de seguridad con pocos privilegios no pueda solicitarla.",
            "Proteja las vías de escritura que permiten a un atacante cambiar el UPN de "
            "una víctima o añadir una credencial de clave (la combinación de la que "
            "depende ESC9) auditando GenericWrite / GenericAll en los objetos de "
            "usuario.",
        ],
    },
    "addkeycredentiallink": {
        "_src": {
            "long": "1f75e3220fe8",
            "short": "9c5230cd4ee7",
            "remediation": "e2ede09bab83",
        },
        "long": "AddKeyCredentialLink permite a {source} escribir una entrada nueva de "
        "msDS-KeyCredentialLink en {target}. Después {source} se autentica como "
        "{target} mediante PKINIT con el certificado que controla el atacante y "
        "obtiene un TGT y el hash NT de {target} sin tocar la contraseña.",
        "short": "{source} puede asociar a {target} una clave respaldada por un "
        "certificado y autenticarse como esa cuenta mediante PKINIT.",
        "remediation": [
            "Retire a {source} los derechos de escritura sobre "
            "msDS-KeyCredentialLink en {target}.",
            "Despliegue la regla de auditoría de KeyCredentialLink y genere "
            "una alerta ante el Event ID 5136 con el atributo "
            "msDS-KeyCredentialLink.",
        ],
    },
    "addmember": {
        "_src": {
            "long": "1442e4613ea7",
            "short": "1a1a5191e9cd",
            "remediation": "4de007fd2fe4",
        },
        "long": "AddMember sobre el grupo {target} permite a {source} añadir como miembro a cualquier "
        "entidad de seguridad, incluida su propia cuenta. El atacante hereda de inmediato "
        "cualquier privilegio concedido a {target}, a menudo a través de cadenas de grupos "
        "anidados.",
        "short": "{source} puede añadirse a {target} y heredar todos los privilegios del grupo.",
        "remediation": [
            "Retire a {source} el derecho extendido AddMember sobre {target}.",
            "Audite los cambios recientes de pertenencia a grupos mediante los Event ID "
            "4728/4732/4756.",
        ],
    },
    "addself": {
        "_src": {
            "long": "7c505b6cdd22",
            "short": "60889e1d2cde",
            "remediation": "0b2325d95af2",
        },
        "long": "AddSelf permite a {source} añadir su propia cuenta (pero no otras) al grupo {target}. "
        "Tras incorporarse, {source} hereda todos los privilegios de {target}, a menudo una vía "
        "rápida hacia Tier 0 a través de cadenas de grupos anidados.",
        "short": "{source} puede unirse directamente al grupo {target}.",
        "remediation": [
            "Retire a {source} el derecho extendido AddSelf sobre {target}."
        ],
    },
    "adminto": {
        "_src": {
            "long": "44a0efbecd61",
            "short": "f591836e5b0c",
            "remediation": "c3697173f6fa",
        },
        "long": "Pertenecer al grupo de administradores locales de un equipo permite a una cuenta "
        "ejecutar código en él como SYSTEM. {source} ({source_type}), administrador local de "
        "{target}, puede autenticarse por SMB en los recursos compartidos ADMIN$/C$, instalar e "
        "iniciar un servicio, programar una tarea o usar WMI/DCOM para ejecutar comandos como "
        "NT AUTHORITY\\SYSTEM. Desde SYSTEM puede leer los secretos de SAM y LSA, volcar las "
        "credenciales en caché de LSASS y robar los tokens de cualquier otro usuario con sesión "
        "iniciada, lo que convierte una sola relación de administración en un foothold para el "
        "movimiento lateral por el dominio. El derecho se concede por pertenencia explícita al "
        "grupo Administrators local del equipo o mediante un grupo de dominio anidado en él (a "
        "menudo un grupo de 'administradores de estaciones de trabajo' de amplio alcance "
        "distribuido por GPO), y por eso un solo grupo demasiado amplio puede exponer cientos "
        "de equipos a la vez.",
        "short": "{source} tiene derechos de administrador local en {target}, por lo que puede iniciar "
        "sesión, ejecutar código como SYSTEM y recoger todas las credenciales en caché de ese "
        "equipo.",
        "remediation": [
            "Enumere los administradores locales efectivos del equipo y retire a todas las "
            "entidades de seguridad que no los necesiten. Para enumerarlos, use "
            "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { "
            "Get-LocalGroupMember -Group 'Administrators' }.",
            "Sustituya los grupos amplios de 'administradores de todas las estaciones de "
            "trabajo' distribuidos por GPO por grupos de alcance reducido para cada tier, "
            "de modo que un solo grupo no pueda hacer a una cuenta administradora de "
            "cientos de equipos. Audite el anidamiento con Get-ADGroupMember -Recursive.",
            "Despliegue LAPS para que cada equipo tenga una contraseña de Administrator "
            "local única y rotada, lo que elimina la vía de movimiento lateral por un "
            "administrador local compartido.",
            "Aplique la separación por tiers (ESAE). Los administradores de Tier 0 nunca "
            "deben iniciar sesión en equipos de Tier 1 o Tier 2, para que sus credenciales "
            "nunca queden en caché donde pueda alcanzarlas el compromiso de un servidor "
            "miembro. Supervise los Event ID 4624/4672 en busca de inicios de sesión con "
            "privilegios en equipos inesperados.",
        ],
    },
    "allextendedrights": {
        "_src": {
            "long": "ebf5f0c637b3",
            "short": "b81f56b1395f",
            "remediation": "54123c3a9b6b",
        },
        "long": "Los derechos extendidos son los derechos especiales de control de acceso que "
        "AD define además de la lectura y escritura corrientes, cada uno identificado "
        "por un GUID de derecho. Entre ellos están Reset Password, los derechos "
        "DS-Replication-Get-Changes(-All) que hacen posible DCSync, el derecho de "
        "lectura de ms-Mcs-AdmPwd (LAPS) y otros. AllExtendedRights concede TODO el "
        "conjunto de una vez. Por eso, cuando {source} ({source_type}) tiene "
        "AllExtendedRights sobre {target}, tiene todos esos derechos a la vez. Puede "
        "restablecer la contraseña del usuario objetivo, leer la contraseña LAPS del "
        "equipo objetivo o (si el objetivo es el objeto de dominio) ejecutar DCSync. "
        "Es una de las ACE más peligrosas que pueden encontrarse sobre un objeto "
        "sensible, porque reúne muchas técnicas de escalada distintas en una sola "
        "concesión, y suele introducirla una delegación demasiado amplia (por "
        "ejemplo, una delegación para el soporte técnico aplicada a un ámbito "
        "demasiado alto). El paso siguiente concreto depende del tipo del objetivo, "
        "pero en todos los casos AllExtendedRights sobre un objeto con privilegios es "
        "una vía directa para controlarlo.",
        "short": "{source} tiene All-Extended-Rights sobre {target}, un superconjunto de los "
        "derechos de control de acceso que incluye el restablecimiento de "
        "contraseña, la lectura de LAPS y DCSync, así que puede controlar {target} "
        "por completo.",
        "remediation": [
            "Enumere las ACE que conceden All-Extended-Rights sobre el objeto y "
            "retire las que no correspondan a un administrador necesario. Para "
            'enumerarlas, use (Get-Acl "AD:{target_dn}").Access | Where-Object { '
            "$_.ActiveDirectoryRights -match 'ExtendedRight' -and $_.ObjectType "
            "-eq '00000000-0000-0000-0000-000000000000' }.",
            'Revoque la ACE demasiado amplia con dsacls (dsacls "{target_dn}" /R '
            '"{source_identity}") y, donde de verdad se necesite una delegación, '
            "sustitúyala por el derecho extendido concreto que haga falta (por "
            "ejemplo, solo Reset Password) en lugar de todo el conjunto.",
            "Localice el origen de la delegación (una ACE AllExtendedRights "
            "aplicada en una OU o en la raíz del dominio suele proceder de un "
            "asistente de delegación ejecutado en un ámbito demasiado alto) y "
            "reduzca su ámbito a la OU más acotada y al derecho de mínimo "
            "privilegio.",
            "Audite el Event ID 5136 para los cambios de ACL en objetos de Tier 0 "
            "y genere una alerta ante cualquier concesión nueva de "
            "AllExtendedRights a una entidad de seguridad no administrativa.",
        ],
    },
    "allowedtoact": {
        "_src": {
            "long": "0d1b1834a6bf",
            "short": "a7082b2a0850",
            "remediation": "fbaeed8a00ea",
        },
        "long": "La delegación restringida basada en recursos (RBCD) de {target} incluye a "
        "{source} en msDS-AllowedToActOnBehalfOfOtherIdentity. Un atacante que controle "
        "{source} puede solicitar tickets S4U2Self + S4U2Proxy para suplantar a cualquier "
        "usuario (incluidos los Domain Admins) ante {target}, lo que supone el compromiso "
        "total del equipo.",
        "short": "{source} puede suplantar a cualquier usuario ante {target}.",
        "remediation": [
            "Vacíe msDS-AllowedToActOnBehalfOfOtherIdentity en {target} (o elimine la "
            "entrada indebida).",
            "Audite las escrituras en msDS-AllowedToActOnBehalfOfOtherIdentity (Event "
            "5136) como eventos de severidad alta.",
        ],
    },
    "allowedtodelegate": {
        "_src": {
            "long": "889a3c6a17cf",
            "short": "dbec8ac63599",
            "remediation": "352b866b4af5",
        },
        "long": "{source} tiene configurada la delegación restringida de Kerberos hacia "
        "servicios de {target} (msDS-AllowedToDelegateTo). Un atacante que controle "
        "{source} puede solicitar tickets como cualquier usuario del dominio "
        "(incluidos los administradores de Tier 0) para servicios de {target}, lo que "
        "supone su compromiso total.",
        "short": "{source} puede suplantar a cualquier usuario (incluidos los Domain Admins) "
        "ante {target}.",
        "remediation": [
            "Quite los servicios de msDS-AllowedToDelegateTo en {source} o "
            "sustitúyalos por delegación restringida basada en recursos.",
            "Añada las cuentas sensibles al grupo Protected Users o márquelas con "
            "'Account is sensitive and cannot be delegated'.",
        ],
    },
    "asreproasting": {
        "_src": {
            "long": "4824038bf2f5",
            "short": "f509c2c18e72",
            "remediation": "f906eb42659f",
        },
        "long": "ASREPRoasting tiene como objetivo las cuentas, en esta ruta {target}, que tienen "
        "deshabilitada la preautenticación de Kerberos (marca DONT_REQ_PREAUTH). "
        "Cualquier atacante no autenticado (incluido {source}) puede solicitar un mensaje "
        "AS-REP cifrado con la clave derivada de la contraseña de la cuenta y crackearlo "
        "offline. Si se consigue, se obtienen las credenciales completas de {target}.",
        "short": "{target} tiene deshabilitada la preautenticación, por lo que {source} puede "
        "solicitar un AS-REP y crackearlo offline.",
        "remediation": [
            "Habilite la preautenticación de Kerberos para {target} (quite "
            "DONT_REQ_PREAUTH de userAccountControl).",
            "Exija contraseñas seguras en las cuentas que deban mantener "
            "deshabilitada la preautenticación.",
            "Supervise el Event ID 4768 con tipo de preautenticación 0 en busca de "
            "solicitudes anómalas.",
        ],
    },
    "backupoperatorescalation": {
        "_src": {
            "long": "74552f13b8fc",
            "short": "776db1921f18",
            "remediation": "6ccb85433986",
        },
        "long": "El grupo Backup Operators tiene concedido SeBackupPrivilege para que "
        "sus miembros puedan hacer copia de seguridad de cualquier archivo con "
        "independencia de su ACL, lo que por diseño incluye los subárboles del "
        "registro y la base de datos ntds.dit de un controlador de dominio. En "
        "esta ruta el privilegio pertenece a {actor}, y esa cuenta puede "
        "convertirlo en robo de credenciales de dos maneras. Puede leer en "
        "remoto los subárboles SECURITY, SYSTEM y SAM y recuperar las cuentas "
        "SAM locales y los secretos LSA, incluida la clave de la propia cuenta "
        "de equipo del controlador de dominio. También puede crear una "
        "instantánea del volumen del sistema, leer ntds.dit de esa instantánea "
        "junto con el subárbol SYSTEM y extraer offline todos los hashes de "
        "credenciales del dominio. El privilegio omite a propósito la ACL de "
        "los archivos, así que no hace falta ningún otro error de "
        "configuración aparte de la propia pertenencia al grupo. Por eso "
        "Backup Operators se trata como un grupo de Tier 0 con capacidad de "
        "escalada, ya que pertenecer a él deja a un paso conocido de controlar "
        "el dominio.",
        "short": "La pertenencia a Backup Operators concede a {actor} "
        "SeBackupPrivilege, que permite a esa cuenta leer los subárboles del "
        "registro del controlador de dominio (SAM, SECURITY, SYSTEM) y la "
        "base de datos NTDS, y recuperar material de credenciales que llega "
        "hasta la cuenta de equipo del DC y los secretos del dominio.",
        "remediation": [
            "Audite la pertenencia a Backup Operators con "
            "Get-ADGroupMember -Identity 'Backup Operators' -Recursive y "
            "retire todas las cuentas que no sean una identidad de "
            "servicio de copia de seguridad dedicada y supervisada. Los "
            "administradores interactivos y las cuentas de usuario no "
            "deben estar en este grupo.",
            "Si el software de copia de seguridad necesita de verdad "
            "SeBackupPrivilege, limítelo a una única cuenta de servicio "
            "dedicada que se ejecute solo en el servidor de copias, nunca "
            "a un administrador compartido o interactivo, y documente esa "
            "cuenta como equivalente a Tier 0.",
            "Restrinja el derecho de usuario 'Back up files and "
            "directories' mediante directiva de grupo (Computer "
            "Configuration > Policies > Windows Settings > Security "
            "Settings > Local Policies > User Rights Assignment) para que "
            "en los controladores de dominio solo la entidad de servicio "
            "prevista tenga SeBackupPrivilege.",
            "Genere alertas ante el uso con privilegios de este derecho. "
            "Supervise el Event ID 4672 (privilegios especiales asignados "
            "al iniciar sesión) para la identidad de Backup Operators y el "
            "Event ID 4663 para el acceso al directorio NTDS y a los "
            "subárboles SAM/SECURITY/SYSTEM, de modo que se investigue "
            "cualquier lectura de subárboles o de ntds.dit fuera de la "
            "ventana de copias programada.",
        ],
    },
    "canpsremote": {
        "_src": {
            "long": "fa30ac7a1b9a",
            "short": "9f8ef610635d",
            "remediation": "f779f2c4cac2",
        },
        "long": "Windows Remote Management (WinRM/PowerShell Remoting) permite a {source} "
        "({source_type}) abrir una sesión remota de PowerShell en {target} y ejecutar comandos en "
        "él. El acceso se concede por pertenencia al grupo Remote Management Users o por "
        "derechos de administrador local, y el código se ejecuta con el privilegio de la "
        "cuenta que se conecta, lo que equivale a control total con capacidad de SYSTEM "
        "cuando esa cuenta es administrador local. Como WinRM es el protocolo autorizado de "
        "administración remota (puertos 5985/5986), la actividad parece una operación "
        "normal, y precisamente por eso es un canal preferido para el movimiento lateral. "
        "Un atacante que consigue una sesión remota puede cargar herramientas en memoria, "
        "recoger credenciales en caché y saltar al siguiente equipo sin dejar un servicio "
        "ni un binario como hacen técnicas más ruidosas.",
        "short": "{source} puede ejecutar PowerShell en remoto en {target} por WinRM, ejecutando "
        "código con el privilegio con el que llega a través de un canal de administración "
        "legítimo.",
        "remediation": [
            "Audite el grupo Remote Management Users del equipo y retire las entidades "
            "de seguridad que no necesiten PowerShell remoto. Para enumerarlo, use "
            "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { "
            "Get-LocalGroupMember -Group 'Remote Management Users' }.",
            "Restrinja el permiso del punto de conexión de PowerShell "
            "(Get-PSSessionConfiguration | Set-PSSessionConfiguration) al grupo de "
            "administración concreto y priorice las configuraciones de sesión "
            "restringidas (JEA) que solo exponen los cmdlets que necesita cada rol.",
            "Limite con el firewall del equipo qué equipos de origen pueden llegar a "
            "TCP 5985/5986 y exija HTTPS (5986) para que las credenciales y el tráfico "
            "de la comunicación remota vayan cifrados de extremo a extremo.",
            "Habilite el registro de bloques de script y de módulos de PowerShell "
            "(Event ID 4104) y el log operativo de WinRM para que quede registrada la "
            "ejecución remota, y aplique la separación por tiers para que las cuentas "
            "de Tier 0 nunca se conecten en remoto a servidores miembro.",
        ],
    },
    "canrdp": {
        "_src": {
            "long": "e85fd92efa32",
            "short": "24dbe32a15ba",
            "remediation": "41c82d2fa2f6",
        },
        "long": "La pertenencia al grupo Remote Desktop Users (o los derechos de administrador local) "
        "permite a {source} ({source_type}) establecer una sesión RDP interactiva en {target}. Un "
        "inicio de sesión interactivo tiene más alcance que uno de red. La cuenta obtiene un "
        "escritorio completo, sus credenciales quedan en caché en LSASS mientras dura la sesión, "
        "y los tokens y secretos en caché de cualquier otro usuario con sesión interactiva "
        "quedan expuestos a quien llegue a SYSTEM en ese equipo. RDP es un canal de "
        "administración autorizado, así que el tráfico en sí pasa desapercibido. El riesgo está "
        "en quién puede llegar a él y con qué privilegio entra. Si no se exige el modo "
        "Restricted Admin, las credenciales interactivas son recuperables, lo que convierte un "
        "solo foothold por RDP en un punto de partida para el robo de credenciales y el "
        "movimiento lateral posterior.",
        "short": "{source} puede abrir una sesión interactiva de Escritorio remoto en {target} y obtener "
        "un escritorio activo desde el que ejecutar herramientas y adentrarse más en la red.",
        "remediation": [
            "Revise el grupo Remote Desktop Users del equipo y retire las entidades de "
            "seguridad que no necesiten acceso interactivo. Para enumerarlo, use "
            "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { "
            "Get-LocalGroupMember -Group 'Remote Desktop Users' }.",
            "Exija Network Level Authentication y, para el RDP administrativo, habilite el "
            "modo Restricted Admin (Set-ItemProperty "
            "'HKLM:\\System\\CurrentControlSet\\Control\\Lsa' -Name DisableRestrictedAdmin "
            "-Value 0) para que las credenciales no queden recuperables en la sesión.",
            "Limite qué equipos de origen pueden llegar a TCP 3389 con una regla de firewall "
            "del equipo o de segmentación de red, para que RDP no quede expuesto de forma "
            "amplia en todo el entorno.",
            "Añada las cuentas de alto valor al grupo Protected Users y aplique la "
            "separación por tiers para que las credenciales de Tier 0 nunca se usen por RDP "
            "en servidores miembro. Supervise los Event ID 4624 (tipo de inicio de sesión "
            "10) y 4778 para las sesiones RDP interactivas.",
        ],
    },
    "certighost": {
        "_src": {
            "long": "a223f9dd06a7",
            "short": "0326bf02f4d9",
            "remediation": "f1439eedacea",
        },
        "long": "Certighost (CVE-2026-54121) aprovecha el mecanismo de reserva de la entidad de "
        "certificación que busca el controlador de dominio del cliente (chase fallback). "
        "Cuando una solicitud de certificado no puede asociarse a un equipo conocido, una "
        "entidad de certificación sin el parche lee los atributos de solicitud cdc "
        "(controlador de dominio del cliente) y rmd (objeto de equipo remoto) que aporta el "
        "solicitante y contacta con el equipo indicado como si fuera un controlador de "
        "dominio real, sin comprobar que lo es. {source} ({source_type}), con solo "
        "credenciales de dominio corrientes, dirige la entidad de certificación {target} "
        "hacia un equipo controlado por el atacante que presenta una identidad de "
        "controlador de dominio falsificada, y recibe un certificado que lo autentica como "
        "un controlador de dominio. Al autenticarse con ese certificado mediante Kerberos "
        "PKINIT obtiene un ticket como la cuenta de equipo del controlador de dominio, que "
        "tiene derechos de replicación del directorio y permite extraer todas las "
        "credenciales del dominio. La vía solo es viable cuando la entidad de certificación "
        "tiene habilitado el chase fallback (EDITF_ENABLECHASECLIENTDC) y su servidor no ha "
        "recibido la actualización de julio de 2026 que añade la validación del controlador "
        "de dominio. ADscan informa de esta exposición a partir de un análisis de solo "
        "lectura de la configuración y del nivel de parches, sin solicitar ningún "
        "certificado ni modificar el entorno.",
        "short": "La entidad de certificación {target} confía en un controlador de dominio indicado "
        "por el solicitante, por lo que {source} puede obtener un certificado que lo "
        "autentica como un controlador de dominio y tomar el control del dominio.",
        "remediation": [
            "Aplique la actualización de seguridad de Microsoft de julio de 2026 en el "
            "servidor de la entidad de certificación para que el chase fallback "
            "compruebe que el equipo indicado es un controlador de dominio auténtico "
            "antes de confiar en él.",
            "Deshabilite el chase fallback en la entidad de certificación quitando la "
            "marca de directiva EDITF_ENABLECHASECLIENTDC y reiniciando el servicio de "
            "la CA (certutil -setreg policy\\EditFlags -EDITF_ENABLECHASECLIENTDC y "
            "después net stop certsvc y net start certsvc), salvo que una dependencia "
            "operativa lo exija de verdad, y confirme el cambio con certutil -getreg "
            "policy\\EditFlags.",
            "Aplique la asignación segura de certificados en los controladores de "
            "dominio (StrongCertificateBindingEnforcement, según KB5014754) para que un "
            "certificado emitido indebidamente no pueda asignarse a la cuenta de un "
            "controlador de dominio.",
            "Supervise la emisión de certificados de controlador de dominio solicitados "
            "por entidades de seguridad que no son controladores de dominio (Event ID "
            "4886 y 4887 en la CA) y revise la actividad de las cuentas de equipo y de "
            "Kerberos (4741, 4768, 4769) en busca de suplantaciones.",
        ],
    },
    "coerceandrelayntlmtoadcs": {
        "_src": {
            "long": "dcd13ba8ab5c",
            "short": "4fc58bcb0c97",
            "remediation": "42d534e76799",
        },
        "long": "Esta es la cadena completa de coerción y relay contra los Servicios "
        "de certificados de Active Directory. Primero, {source} ({source_type}) "
        "fuerza a {target} a autenticarse ante un listener controlado por el "
        "atacante mediante cualquier primitiva de coerción (MS-EFSRPC / "
        "PetitPotam, MS-RPRN / PrinterBug o MS-DFSNM / DFSCoerce). La víctima "
        "se autentica con su cuenta de equipo y, como el punto de conexión de "
        "inscripción web (ESC8) o RPC ICPR (ESC11) de la CA acepta NTLM sin "
        "channel binding, se hace relay de esa autenticación directamente a la "
        "CA y se usa para solicitar un certificado de autenticación de cliente "
        "como la víctima. Cuando la víctima forzada es un controlador de "
        "dominio, el certificado resultante autentica la cuenta de equipo del "
        "DC y permite la replicación del directorio, una vía directa al "
        "compromiso de {target}. El relay solo necesita una identidad de "
        "dominio válida, por lo que funciona también entre bosques.",
        "short": "{source} fuerza a {target} a autenticarse, hace relay de esa "
        "autenticación al punto de conexión de inscripción de la CA y obtiene "
        "un certificado para la víctima, que puede llegar a ser un "
        "controlador de dominio.",
        "remediation": [
            "Cierre el destino del relay. Quite la inscripción web por "
            "HTTP de ADCS, exija HTTPS con Extended Protection for "
            "Authentication en cualquier sitio de inscripción y habilite "
            "el cifrado de las solicitudes RPC en la CA (bastionado de ESC8 "
            "/ ESC11).",
            "Exija la firma SMB en todo el entorno y la firma LDAP junto "
            "con el channel binding en los controladores de dominio para "
            "que se rechace la autenticación recibida por relay.",
            "Reduzca la superficie de coerción. Deshabilite Print Spooler "
            "en los servidores que no imprimen y aplique las indicaciones "
            "de Microsoft sobre la coerción por EFSRPC (KB5005413).",
            "Priorice Kerberos sobre NTLM, y deshabilite NTLM cuando sea "
            "viable, para que una autenticación forzada no produzca nada "
            "de lo que se pueda hacer relay.",
        ],
    },
    "crossorgtgtdelegation": {
        "_src": {
            "long": "25a20a4a69b6",
            "short": "f8b45e1c2c6b",
            "remediation": "ee657ffdd5f0",
        },
        "long": "Una relación de confianza de bosque configurada con delegación de TGT "
        "entre organizaciones (la marca CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION) "
        "hace que una entidad de seguridad que se autentica desde el bosque de "
        "confianza deje un TGT REENVIABLE que puede cruzar el límite de la "
        "relación de confianza. Desde un bosque de confianza comprometido, "
        "{source} lo aprovecha. Fuerza a un controlador de dominio del bosque QUE "
        "CONFÍA a autenticarse ante un servicio cuya clave posee, captura el TGT "
        "reenviado que lleva esa autenticación forzada y usa después ese ticket "
        "para actuar como el DC del bosque que confía, incluida la replicación de "
        "su directorio (DCSync). El resultado elimina la frontera entre los dos "
        "bosques, y un compromiso limitado a un bosque se convierte en el control "
        "del otro. Es una escalada entre bosques de severidad alta porque se "
        "suele dar por hecho que las relaciones de confianza de bosque son un "
        "límite de seguridad, y la delegación de TGT a través de ellas anula esa "
        "suposición. Los requisitos son el control del bosque de confianza, la "
        "marca de delegación activa en la relación de confianza y la capacidad de "
        "forzar a un DC del bosque que confía a autenticarse de vuelta.",
        "short": "{source} escala a través de una relación de confianza de bosque "
        "abusando de la delegación de TGT entre organizaciones. Captura un TGT "
        "reenviable que cruza el límite de la relación de confianza y replica el "
        "bosque que confía como su DC.",
        "remediation": [
            "Audite todas las relaciones de confianza de bosque y deshabilite "
            "la delegación de TGT donde esté activa. Use Get-ADTrust -Filter "
            "* | Select-Object Name, TGTDelegation y después Set-ADTrust "
            "-Identity <trust> -TGTDelegation $false para que los tickets "
            "reenviables dejen de cruzar el límite de la relación de "
            "confianza.",
            "Habilite el filtrado de SID (cuarentena) en la relación de "
            "confianza salvo que una necesidad de negocio concreta y "
            "documentada lo impida, para que se eliminen los SID insertados "
            "desde el bosque de confianza. Use netdom trust <trusting> "
            "/domain:<trusted> /quarantine:yes.",
            "Añada las cuentas de alto valor a Protected Users y active "
            "'Account is sensitive and cannot be delegated' para que sus "
            "tickets nunca sean reenviables a través de la relación de "
            "confianza.",
            "Supervise en los DC los Event ID 4768/4769 en los que intervenga "
            "la cuenta del DC de otro bosque y las solicitudes de replicación "
            "(Event 4662) de una entidad de seguridad que se autentica a "
            "través de la relación de confianza.",
        ],
    },
    "dcsync": {
        "_src": {
            "long": "7be50d6e4a45",
            "short": "d6046e7060fb",
            "remediation": "7a3370582da7",
        },
        "long": "{source} tiene los derechos extendidos Replicating Directory Changes y Replicating "
        "Directory Changes All sobre el dominio, lo que significa que puede obtener los hashes "
        "de contraseña de cualquier cuenta mediante el protocolo DRSUAPI (DCSync). Extraer el "
        "hash de krbtgt da la capacidad persistente de forjar Golden Tickets y el compromiso "
        "total del dominio.",
        "short": "{source} puede replicar los secretos del dominio y extraer el hash de krbtgt.",
        "remediation": [
            "Retire a {source} los derechos extendidos DS-Replication-Get-Changes y "
            "DS-Replication-Get-Changes-All sobre el dominio.",
            "Limite estos derechos a los DC y a las cuentas de servicio de replicación "
            "aprobadas.",
            "Genere alertas ante DCSync con el Event ID 4662 con los GUID de replicación "
            "procedentes de orígenes que no son DC.",
        ],
    },
    "dfscoerce": {
        "_src": {
            "long": "f0e671d284b1",
            "short": "071b36d9d91a",
            "remediation": "bf8e7f81ae12",
        },
        "long": "DFSCoerce aprovecha el protocolo Distributed File System Namespace Management "
        "(MS-DFSNM), que el servicio DFS Namespace expone en los controladores de dominio a "
        "través de la canalización con nombre \\PIPE\\netdfs. Sus métodos NetrDfsAddStdRoot y "
        "NetrDfsRemoveStdRoot reciben un nombre de servidor y, cuando se indica un equipo "
        "controlado por el atacante, {target} se conecta a él y se autentica con su cuenta de "
        "equipo. {source} ({source_type}) invoca el método contra {target} y captura esa "
        "autenticación, de la que después se hace relay (lo clásico es hacia ADCS ESC8, o "
        "hacia LDAP para RBCD) para escalar hacia {target}. DFSCoerce tiene valor porque el "
        "servicio DFSNM se ejecuta de forma predeterminada en los controladores de dominio y, "
        "a diferencia del spooler, no se puede deshabilitar sin más sin romper DFS.",
        "short": "{source} puede forzar a {target} a autenticarse ante un equipo elegido por el "
        "atacante mediante el protocolo DFS Namespace Management (MS-DFSNM) y capturar las "
        "credenciales del equipo víctima o hacer relay de ellas.",
        "remediation": [
            "Como el servicio DFS Namespace no puede deshabilitarse en un controlador de "
            "dominio sin romper DFS, céntrese en bloquear el relay. Habilite la firma SMB "
            "en todo el entorno y exija la firma LDAP junto con el channel binding en los "
            "controladores de dominio.",
            "Priorice Kerberos sobre NTLM y, donde sea posible, deshabilite NTLM para que "
            "la autenticación forzada de un equipo no ofrezca nada de lo que hacer relay.",
            "Quite la inscripción web por HTTP de ADCS y habilite Extended Protection for "
            "Authentication en cualquier punto de conexión de inscripción que quede, para "
            "cerrar el destino habitual del relay.",
            "Despliegue filtros RPC para limitar el acceso a la interfaz MS-DFSNM a los "
            "equipos de administración autorizados cuando sea viable.",
        ],
    },
    "dumpdpapi": {
        "_src": {
            "long": "77330ed31e4f",
            "short": "46eb338e386d",
            "remediation": "a8c17318d24f",
        },
        "long": "Data Protection API (DPAPI) es lo que Windows usa para cifrar en reposo los secretos "
        "de cada usuario, como las contraseñas guardadas en los navegadores, las credenciales "
        "de las conexiones RDP, las claves Wi-Fi y todo lo almacenado mediante el "
        "Administrador de credenciales. Los secretos de cada usuario están protegidos por una "
        "clave maestra de DPAPI, que a su vez se deriva de la contraseña del usuario (o, en "
        "las cuentas de dominio, puede recuperarse mediante la clave de copia de seguridad de "
        "DPAPI del dominio que guarda el DC). Un atacante con acceso administrativo en "
        "{target} puede recoger del perfil de usuario las claves maestras cifradas y los "
        "blobs de credenciales y descifrarlos, ya sea conociendo la contraseña del usuario, "
        "extrayendo la clave maestra de LSASS mientras el usuario tiene la sesión iniciada o, "
        "lo más grave, usando la clave de copia de seguridad de DPAPI del dominio para "
        "descifrar los secretos DPAPI de CUALQUIER usuario del dominio. El resultado son "
        "credenciales de aplicaciones y servicios en texto claro, invisibles para las "
        "defensas basadas en hashes. El requisito es ser administrador del equipo que "
        "contiene el perfil (o tener la clave de copia de seguridad del dominio para la vía "
        "que abarca todo el dominio).",
        "short": "Con acceso de administrador en {target}, un atacante recupera las claves maestras "
        "de DPAPI y descifra los secretos de usuario que protege DPAPI, como las contraseñas "
        "guardadas de los navegadores y de RDP, las credenciales del Administrador de "
        "credenciales y otros.",
        "remediation": [
            "Proteja la clave de copia de seguridad de DPAPI del dominio. Está almacenada "
            "en los controladores de dominio y descifra los secretos DPAPI de todos los "
            "usuarios del dominio, así que trate su exposición como un compromiso de "
            "credenciales de todo el dominio y restrinja el acceso de nivel DA a los DC.",
            "Evite en lo posible guardar secretos recuperables en almacenes protegidos "
            "con DPAPI. Deshabilite por directiva el guardado de contraseñas en los "
            "navegadores y priorice un gestor de secretos corporativo para las "
            "credenciales de servicio.",
            "Aplique la separación por tiers y Protected Users para que la clave maestra "
            "de DPAPI de un usuario con privilegios no esté presente en LSASS en los "
            "servidores miembro que puede alcanzar el compromiso de un administrador "
            "local.",
            "Supervise el Event ID 4662 para las lecturas del objeto de clave de copia de "
            "seguridad de DPAPI del dominio (BCKUPKEY) y el Event 4663 para el acceso a "
            "las carpetas de perfil Protect\\, y genere una alerta ante la exportación de "
            "la clave de copia de seguridad fuera de las ventanas de cambios.",
        ],
    },
    "dumplsa": {
        "_src": {
            "long": "b336d06ad3e2",
            "short": "fe34f5a2646c",
            "remediation": "b0b1f48f6389",
        },
        "long": "La Autoridad de seguridad local guarda un conjunto de secretos persistentes en el "
        "subárbol del registro SECURITY. Incluye las contraseñas en texto claro de los "
        "servicios configurados para ejecutarse con una cuenta de dominio, las claves de equipo "
        "de DPAPI, las credenciales de inicio de sesión automático y la propia clave de la "
        "cuenta de equipo. Un atacante que llega a SYSTEM en {target} puede leer los subárboles "
        "SECURITY y SYSTEM y descifrar offline estos secretos LSA. Es una fuente distinta de la "
        "memoria del proceso LSASS. Los secretos LSA están en disco, en el registro, y "
        "sobreviven a los reinicios, de modo que proporcionan credenciales persistentes de "
        "cuentas de servicio y de equipo aunque ningún usuario interesante tenga la sesión "
        "iniciada. Una contraseña de cuenta de servicio recuperada suele ser una credencial de "
        "dominio que abre más movimiento lateral, y la clave de la cuenta de equipo permite "
        "acciones de Kerberos como el propio equipo. El requisito es el acceso administrativo "
        "(SYSTEM) en el objetivo.",
        "short": "Con SYSTEM en {target}, un atacante lee los secretos LSA del subárbol del registro "
        "SECURITY y recupera las contraseñas de las cuentas de servicio, las credenciales en "
        "caché y la propia clave de la cuenta de equipo.",
        "remediation": [
            "Inventaríe los servicios que se ejecutan con cuentas de dominio en el equipo "
            "(Get-CimInstance Win32_Service | Where-Object { $_.StartName -like '*\\*' }) y "
            "mígrelos a cuentas de servicio administradas de grupo (gMSA), cuyas "
            "contraseñas gestiona el dominio y nunca se almacenan como secretos LSA "
            "recuperables.",
            "Rote la contraseña de todas las cuentas de servicio que se hayan configurado "
            "alguna vez en un equipo al que pueda llegar un atacante, y trate los valores "
            "expuestos como comprometidos.",
            "Restrinja los derechos de administrador local en los servidores miembro y "
            "aplique la separación por tiers para que un atacante no pueda llegar a SYSTEM "
            "y leer el subárbol SECURITY.",
            "Supervise los Event ID 4656/4663 para las solicitudes de identificador y de "
            "acceso a los subárboles del registro SECURITY y SYSTEM y el Event 4688 para "
            "las herramientas que los leen, y genere una alerta ante el acceso remoto al "
            "registro fuera de las ventanas de cambios.",
        ],
    },
    "dumplsass": {
        "_src": {
            "long": "fda60c04bfae",
            "short": "e3c610be85ef",
            "remediation": "3a53a931dd03",
        },
        "long": "El Servicio de subsistema de autoridad de seguridad local (lsass.exe) guarda en "
        "memoria el material de credenciales de todas las sesiones del equipo, es decir, "
        "hashes NTLM, TGT y claves de Kerberos y (según la configuración) contraseñas en "
        "texto claro. Un atacante que llega a SYSTEM en {target} puede leer la memoria de ese "
        "proceso y extraer esas credenciales, con lo que obtiene al instante los secretos de "
        "cualquier usuario con privilegios que haya iniciado sesión allí. Es el salto clásico "
        "que convierte un equipo en muchos. Si se vuelca LSASS en un servidor miembro en el "
        "que se ha autenticado hace poco un administrador del dominio, se obtienen las "
        "credenciales de ese administrador. Un EDR moderno en modo de bloqueo intercepta las "
        "lecturas directas de LSASS, así que en un equipo supervisado este paso puede quedar "
        "bloqueado o generar alertas ruidosas. Hay alternativas más seguras que no tocan "
        "LSASS, como leer los secretos LSA del registro, DPAPI offline u obtener material de "
        "gMSA/LAPS desde el directorio. El requisito es el acceso administrativo (SYSTEM) en "
        "el objetivo.",
        "short": "Con SYSTEM en {target}, un atacante lee la memoria del proceso LSASS y recupera las "
        "contraseñas en texto claro, los hashes NTLM y los tickets de Kerberos de todas las "
        "cuentas con sesión iniciada.",
        "remediation": [
            "Habilite la protección de LSA (RunAsPPL) mediante GPO (Computer "
            "Configuration > Policies > Administrative Templates > System > Local "
            "Security Authority) para que LSASS se ejecute como proceso protegido y las "
            "herramientas de administración corrientes no puedan leer su memoria.",
            "Despliegue Credential Guard en los equipos compatibles (compruébelo con "
            "Get-CimInstance Win32_DeviceGuard) para que los hashes NTLM y las claves de "
            "Kerberos queden aislados en un entorno seguro virtualizado fuera de LSASS.",
            "Aplique la separación por tiers y añada las cuentas de Tier 0 a Protected "
            "Users para que las credenciales con privilegios nunca queden en caché en "
            "LSASS en servidores miembro donde podría leerlas el compromiso de un "
            "administrador local.",
            "Restrinja los derechos de administrador local y supervise los Event ID "
            "4656/4663 para los identificadores de acceso al proceso lsass.exe con "
            "derechos de lectura, que son la firma del volcado de credenciales.",
        ],
    },
    "dumpsam": {
        "_src": {
            "long": "231e2d362962",
            "short": "4b2440515103",
            "remediation": "63746e5a8b48",
        },
        "long": "La base de datos del Administrador de cuentas de seguridad guarda los hashes de "
        "contraseña de las cuentas LOCALES del equipo y reside en el subárbol del registro SAM, "
        "cifrada con una clave que se compone a partir del subárbol SYSTEM. Un atacante que "
        "llega a SYSTEM en {target} puede leer ambos subárboles y recuperar esos hashes "
        "offline. Los hashes no son credenciales de dominio, así que no ofrecen una ruta "
        "directa al directorio. Su valor está en la reutilización. Cuando la contraseña de "
        "administrador local se estableció desde una misma imagen o un mismo script, el mismo "
        "hash autentica en todos los equipos creados de la misma forma, y como NTLM acepta "
        "directamente el hash no hace falta crackear nada antes. Eso convierte una estación de "
        "trabajo comprometida en acceso administrativo a toda una flota, que es la vía habitual "
        "para pasar de un único foothold a un alcance amplio. Windows LAPS elimina la "
        "reutilización al dar a cada equipo una contraseña distinta y rotada. El requisito es "
        "el acceso administrativo (SYSTEM) en el objetivo.",
        "short": "Con SYSTEM en {target}, un atacante lee la base de datos SAM y recupera los hashes de "
        "contraseña de todas las cuentas LOCALES de ese equipo, incluido el Administrator "
        "integrado.",
        "remediation": [
            "Despliegue Windows LAPS para que cada equipo tenga una contraseña de "
            "administrador local distinta y rotada automáticamente, y confirme la cobertura "
            "de cada equipo con Get-LapsADPassword -Identity <computer>. Así, un hash "
            "recuperado abre un solo equipo y no toda la flota.",
            "Audite las cuentas locales que existen en el equipo (Get-LocalUser | "
            "Select-Object Name, Enabled, PasswordLastSet), deshabilite las que nadie usa y "
            "mantenga deshabilitado el Administrator integrado donde no se necesite.",
            "Deje LocalAccountTokenFilterPolicy en su valor predeterminado para que las "
            "cuentas locales no puedan autenticarse en remoto, lo que quita valor de "
            "reutilización a un hash local recuperado incluso donde se comparta.",
            "Restrinja los derechos de administrador local en servidores miembro y "
            "estaciones de trabajo, deshabilite Remote Registry donde no se necesite y "
            "audite los Event ID 4656/4663 para las solicitudes de identificador y de "
            "acceso a los subárboles del registro SAM y SYSTEM.",
        ],
    },
    "executedcom": {
        "_src": {
            "long": "87b57d6fe428",
            "short": "0e91284fd41d",
            "remediation": "a8cfbaf03cd5",
        },
        "long": "COM distribuido permite a un equipo crear y controlar objetos COM en otro. Varios "
        "objetos incluidos en Windows (por ejemplo, la clase MMC20.Application o los "
        "objetos ShellWindows/ShellBrowserWindow) exponen métodos que acaban iniciando un "
        "proceso, de modo que una cuenta con derechos de administrador local en {target} "
        "(aquí {source}) puede invocar uno de esos métodos a través del punto de conexión "
        "DCE/RPC y hacer que lance un comando por ella. La ejecución por DCOM no instala "
        "ningún servicio (a diferencia de la vía clásica de PsExec) y sus firmas RPC "
        "generan alertas con menos frecuencia, lo que la convierte en una primitiva de "
        "movimiento lateral más discreta en equipos con un EDR que vigila la creación de "
        "servicios. El requisito es el mismo que para la mayoría de las ejecuciones de "
        "código en servidores miembro, es decir, acceso administrativo en el objetivo, "
        "accesible por RPC (TCP 135 más el intervalo de puertos dinámicos).",
        "short": "{source} puede provocar la ejecución remota de código en {target} a través de un "
        "objeto DCOM, ejecutando comandos por un canal RPC con menos huella que la "
        "instalación de un servicio.",
        "remediation": [
            "Retire los derechos de administrador local innecesarios en el equipo (el "
            "requisito para la ejecución por DCOM). Para enumerarlos, use "
            "Invoke-Command -ComputerName {target_hostname} -ScriptBlock { "
            "Get-LocalGroupMember -Group 'Administrators' }.",
            "Restrinja los permisos de inicio y activación de DCOM mediante dcomcnfg "
            "(Component Services > DCOM Config) para que solo las identidades "
            "necesarias puedan activar objetos COM en remoto, y quite "
            "Everyone/Authenticated Users de Remote Launch/Remote Activation donde "
            "aparezcan.",
            "Restrinja la exposición de RPC. Limite con reglas de firewall del equipo y "
            "segmentación de red qué equipos de origen pueden llegar a TCP 135 y al "
            "intervalo RPC dinámico.",
            "Supervise el Event ID 4688 (creación de procesos) en busca de procesos "
            "hijo anómalos de dllhost.exe / mmc.exe / explorer.exe en los servidores, "
            "que son la firma de la ejecución mediante DCOM, y correlaciónelo con los "
            "inicios de sesión de red del Event 4624.",
        ],
    },
    "forcechangepassword": {
        "_src": {
            "long": "a07a3f3dc6cc",
            "short": "57a499ac03e8",
            "remediation": "fd013eb15d3b",
        },
        "long": "El derecho extendido User-Force-Change-Password permite a {source} "
        "establecer una contraseña nueva en {target} sin conocer la actual. El "
        "atacante restablece la contraseña y se autentica directamente como "
        "{target}, con lo que toma el control total de la cuenta.",
        "short": "{source} puede restablecer la contraseña de {target} sin conocer la "
        "anterior.",
        "remediation": [
            "Retire a {source} el derecho extendido User-Force-Change-Password "
            "sobre {target}.",
            "Revise los derechos delegados de restablecimiento de contraseñas. "
            "Solo deben concederse al personal de soporte técnico o al que "
            "corresponda según el tier.",
        ],
    },
    "genericall": {
        "_src": {
            "long": "6743fde9464f",
            "short": "42b77df5f852",
            "remediation": "c498f1432981",
        },
        "long": "GenericAll concede a {source} ({source_type}) control total de lectura y escritura "
        "sobre {target} ({target_type}). {acl_abuse_clause}",
        "short": "{source} ({source_type}) tiene control total sobre {target} ({target_type}).",
        "remediation": [
            "Retire la ACE GenericAll que tiene {source} sobre {target} (nombre distintivo "
            "`{target_dn}`). Enumere lo que tiene actualmente "
            '{source} sobre él con `(Get-Acl "AD:\\{target_dn}").Access | Where-Object '
            "IdentityReference -like '*{source_identity}*'` y después elimine esas "
            'entradas con `dsacls "{target_dn}" /R '
            '"{netbios_domain}\\{source_identity}"`. Antes, la entrada muestra '
            "ActiveDirectoryRights=GenericAll, AccessControlType=Allow. Después, la "
            "misma consulta no devuelve nada para esa entidad de seguridad.",
            "Vuelva a conceder solo los derechos que la delegación necesita de verdad, "
            "nunca el control total. {acl_full_control_rationale} "
            "{acl_scoped_grant_example}",
            "Confirme que ninguna otra entidad de seguridad tiene un control equivalente "
            'sobre el mismo objeto con `(Get-Acl "AD:\\{target_dn}").Access | '
            "Where-Object { $_.ActiveDirectoryRights -match "
            "'GenericAll|WriteDacl|WriteOwner' -and $_.AccessControlType -eq 'Allow' }`. "
            "Cualquier resultado distinto de Domain Admins, Enterprise Admins o SYSTEM "
            "es el mismo hallazgo con otra entidad de seguridad.",
            "{acl_inheritance_hardening}",
            "Audite el cambio. El Event ID 5136 registra la modificación de la lista de "
            "control de acceso del objeto y el Event ID 4662 registra el propio acceso "
            "al objeto. Ambos requieren que la auditoría de DS Access esté habilitada en "
            "el contenedor.",
        ],
    },
    "genericwrite": {
        "_src": {
            "long": "03fed2e2a4a0",
            "short": "f5c8bca8822c",
            "remediation": "22b719bedc02",
        },
        "long": "GenericWrite permite a {source} ({source_type}) modificar la mayoría de los "
        "atributos de {target} ({target_type}). {acl_abuse_clause}",
        "short": "{source} puede modificar los atributos de {target} ({target_type}), "
        "{acl_abuse_short}.",
        "remediation": [
            "Retire la ACE GenericWrite que tiene {source} sobre {target} (nombre distintivo "
            "`{target_dn}`). Enumere lo que tiene actualmente "
            '{source} sobre él con `(Get-Acl "AD:\\{target_dn}").Access | Where-Object '
            "IdentityReference -like '*{source_identity}*'` y después elimine esas "
            'entradas con `dsacls "{target_dn}" /R '
            '"{netbios_domain}\\{source_identity}"`. Antes, la entrada muestra '
            "ActiveDirectoryRights=GenericWrite (o WriteProperty sobre todos los "
            "atributos). Después, la misma consulta no devuelve nada para esa entidad "
            "de seguridad.",
            "Vuelva a conceder solo los atributos concretos que necesita la "
            "delegación, en lugar de acceso de escritura al objeto. "
            "{genericwrite_attr_rationale}",
            "{genericwrite_written_check}",
            "{genericwrite_residue_sweep}",
            "{genericwrite_audit}",
        ],
    },
    "getchanges": {
        "_src": {
            "long": "3171dc70ce3f",
            "short": "7e7a922dcc61",
            "remediation": "70aa68797e3f",
        },
        "long": "DCSync aprovecha el protocolo de replicación del directorio (MS-DRSR) que usan los "
        "controladores de dominio para sincronizarse entre sí. Una entidad de seguridad con "
        "los derechos de control de acceso de replicación puede pedir a un DC que le "
        "replique datos de cuentas como si fuera otro DC, y recibir material de credenciales "
        "sin tocar directamente el archivo ntds.dit. DS-Replication-Get-Changes es el "
        "PRIMERO de los dos derechos que, combinados, lo hacen posible. Por sí solo autoriza "
        "la replicación de los atributos estándar de los objetos, pero no la de los "
        "atributos secretos. Se vuelve peligroso cuando {source} ({source_type}) tiene TAMBIÉN "
        "DS-Replication-Get-Changes-All sobre {target} (el objeto de dominio), ya que la "
        "pareja permite que la solicitud de replicación obtenga atributos secretos como los "
        "hashes de contraseña. Normalmente este derecho solo lo tienen los controladores de "
        "dominio, Domain Admins y Enterprise Admins, así que encontrarlo concedido a "
        "cualquier otra entidad de seguridad en el objeto raíz del dominio es un error de "
        "configuración grave.",
        "short": "{source} tiene el derecho DS-Replication-Get-Changes sobre {target}. Por sí solo "
        "es parcial, pero combinado con Get-Changes-All permite que DCSync replique "
        "secretos.",
        "remediation": [
            "Enumere todas las entidades de seguridad con derechos de replicación sobre "
            "el objeto de dominio y retire las que no sean un controlador de dominio. "
            "Para enumerarlas, use (Get-Acl "
            '"AD:$((Get-ADDomain).DistinguishedName)").Access | Where-Object { '
            "$_.ObjectType -in "
            "'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' "
            "}.",
            "Revoque la ACE delegada con dsacls en el objeto raíz del dominio (dsacls "
            '"{target_dn}" /R "{source_identity}") para que solo el grupo integrado '
            "Domain Controllers, Domain Admins y Enterprise Admins conserven Get-Changes "
            "/ Get-Changes-All.",
            "Investigue cómo se delegó el derecho (una GPO mal configurada, una "
            "ejecución demasiado amplia del asistente de delegación o una cuenta de "
            "sincronización heredada) y corrija el origen para que no vuelva a "
            "aplicarse.",
            "Habilite la auditoría de acceso al servicio de directorio y genere una "
            "alerta ante el Event ID 4662 con la máscara de acceso de replicación "
            "procedente de cualquier entidad de seguridad que no sea un controlador de "
            "dominio, ya que esa es la firma de DCSync.",
        ],
    },
    "getchangesall": {
        "_src": {
            "long": "cf474b4102f7",
            "short": "220897caa336",
            "remediation": "c0c462269929",
        },
        "long": "DS-Replication-Get-Changes-All es el SEGUNDO derecho de control de acceso de "
        "replicación de la pareja de DCSync, y el decisivo. Mientras que Get-Changes por "
        "sí solo autoriza la replicación de los atributos corrientes, Get-Changes-All es "
        "el que autoriza la replicación de los atributos SECRETOS (unicodePwd, las claves "
        "NTLM y Kerberos y las credenciales suplementarias) de cualquier cuenta del "
        "dominio, incluida krbtgt. Cuando {source} ({source_type}) tiene este derecho sobre "
        "{target} (el objeto de dominio) junto con Get-Changes, puede emitir una "
        "solicitud de replicación por MS-DRSR y recibir todos los hashes de credenciales "
        "del directorio sin volcar ntds.dit en disco. Extraer de esos datos la clave de "
        "krbtgt supone el compromiso total y persistente del dominio (Golden Tickets). "
        "Este derecho solo debe existir en los controladores de dominio, Domain Admins y "
        "Enterprise Admins, así que su presencia en cualquier otra entidad de seguridad "
        "es el hallazgo de ACL de máxima severidad en el objeto raíz del dominio.",
        "short": "{source} tiene DS-Replication-Get-Changes-All sobre {target}, el derecho que "
        "habilita los atributos SECRETOS en la replicación, de modo que junto con "
        "Get-Changes permite un DCSync completo de los hashes de contraseña.",
        "remediation": [
            "Enumere todas las entidades de seguridad con Get-Changes-All sobre el "
            "objeto de dominio y retire las que no sean un controlador de dominio. "
            "Para enumerarlas, use (Get-Acl "
            '"AD:$((Get-ADDomain).DistinguishedName)").Access | Where-Object { '
            "$_.ObjectType -eq '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' }.",
            'Revoque la ACE indebida con dsacls (dsacls "{target_dn}" /R '
            '"{source_identity}") para que la replicación de atributos secretos quede '
            "limitada a los controladores de dominio, Domain Admins y Enterprise "
            "Admins.",
            "Como este derecho permite extraer krbtgt, trate cualquier exposición "
            "pasada como un compromiso total del dominio. Tras retirar la ACE, cambie "
            "dos veces la contraseña de la cuenta krbtgt (dejando el intervalo de "
            "replicación entre ambos cambios) para invalidar cualquier Golden Ticket "
            "forjado.",
            "Genere una alerta ante el Event ID 4662 con la máscara de acceso de "
            "replicación procedente de cualquier entidad de seguridad que no sea un "
            "DC, y corrija el origen de la delegación (GPO, asistente de delegación o "
            "cuenta heredada) que concedió el derecho.",
        ],
    },
    "getchangesinfilteredset": {
        "_src": {
            "long": "860c177e9ba6",
            "short": "6436ec72a889",
            "remediation": "cf7909fcc5ba",
        },
        "long": "El conjunto de atributos filtrados (Filtered Attribute Set, FAS) es un "
        "grupo de atributos confidenciales que los controladores de dominio NO "
        "replican a los controladores de dominio de solo lectura (RODC) y "
        "que un DCSync corriente (Get-Changes + "
        "Get-Changes-All) no devuelve necesariamente. "
        "DS-Replication-Get-Changes-In-Filtered-Set es el derecho de control de "
        "acceso adicional que autoriza la replicación de ese conjunto filtrado. "
        "Tiene importancia porque en el FAS pueden residir secretos "
        "confidenciales (en particular el atributo de la contraseña LAPS de "
        "administrador local y otros atributos personalizados sensibles). "
        "Cuando {source} ({source_type}) tiene este derecho sobre {target} además "
        "de los derechos de replicación estándar, su DCSync puede obtener "
        "también los atributos filtrados, lo que amplía la exposición de "
        "secretos más allá de los hashes de cuenta corrientes. Igual que los "
        "otros dos derechos de replicación, está pensado solo para los "
        "controladores de dominio, así que delegarlo en cualquier otra entidad "
        "de seguridad es un error de configuración que debe corregirse.",
        "short": "{source} tiene DS-Replication-Get-Changes-In-Filtered-Set sobre "
        "{target}, un derecho de replicación adicional que expone datos del "
        "conjunto de atributos filtrados (por ejemplo, LAPS) que algunos "
        "directorios protegen del DCSync corriente.",
        "remediation": [
            "Enumere todas las entidades de seguridad a las que se ha "
            "concedido DS-Replication-Get-Changes-In-Filtered-Set sobre el "
            "objeto de dominio y retire las que no sean un controlador de "
            "dominio. Para enumerarlas, use (Get-Acl "
            '"AD:$((Get-ADDomain).DistinguishedName)").Access | '
            "Where-Object { $_.ObjectType -eq "
            "'89e95b76-444d-4c62-991a-0facbeda640c' }.",
            "Revoque la ACE delegada con dsacls en el objeto raíz del "
            "dominio para que el derecho de replicación del conjunto "
            "filtrado quede limitado a los controladores de dominio, junto "
            "con los otros dos derechos de replicación.",
            "Como el conjunto filtrado puede contener LAPS y otros "
            "atributos confidenciales, rote las contraseñas locales "
            "gestionadas por LAPS que quedaron expuestas mientras el "
            "derecho estuvo mal configurado (Reset-AdmPwdPassword / "
            "Reset-LapsPassword).",
            "Audite el Event ID 4662 en busca de accesos de replicación de "
            "entidades de seguridad que no son DC y corrija el origen de la "
            "delegación que concedió el derecho.",
        ],
    },
}

VERIFICATIONS: dict[str, dict[str, Any]] = {
    "adcsesc1": {
        "_src": {
            "verify": "ac5835fb6dc1",
            "exploit": "3f74efd2ff44",
            "references": "8c5bc5eb7431",
        },
        "verify": [
            {
                "intro": "Lea la marca de nombre y los usos de clave de {template}."
                " CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT junto con Client Authentication"
                " significa que el solicitante decide qué identidad lleva el certificado.",
                "fixed_when": "La plantilla ya no permite al solicitante indicar el sujeto junto con la"
                " autenticación de cliente.",
            },
            {
                "intro": "Enumere quién puede inscribirse en {template}. El GUID corresponde al"
                " derecho extendido Certificate-Enrollment, de modo que cada entrada"
                " Allow es una entidad de seguridad que puede solicitar este certificado.",
                "fixed_when": "Solo las identidades autorizadas tienen permiso de inscripción sobre la"
                " plantilla.",
            },
            {
                "intro": "Enumere las plantillas y entidades de certificación vulnerables con la"
                " cuenta del análisis. La consulta es de solo lectura y no solicita"
                " ningún certificado.",
                "fixed_when": "La plantilla ya no figura como vulnerable.",
            },
        ],
        "exploit": [
            {
                "intro": "Solicite a {template} un certificado que indique {impersonated_user}"
                " como firmante. Se incrusta el SID para que lo acepte un controlador de"
                " dominio que aplique la asignación segura de certificados.",
                "fixed_when": "Se rechaza cualquier solicitud que indique otra identidad como sujeto.",
            },
            {
                "intro": "Autentíquese con el certificado emitido. El controlador de dominio"
                " devuelve un ticket para {impersonated_user} y la herramienta recupera"
                " su hash NT.",
            },
        ],
        "references": [{"title": "Plantillas de certificado (The Hacker Recipes)"}],
    },
    "adcsesc10": {
        "_src": {
            "verify": "a018ad528991",
            "exploit": "ae6ba0f03578",
            "references": "a79c797c00fe",
        },
        "verify": [
            {
                "intro": "Confirme que el DC usa una asignación débil de certificados, es decir, "
                "que el método de asignación por UPN está habilitado y no se aplica el "
                "enlace seguro. StrongCertificateBindingEnforcement debería valer 2 "
                "(Full) y CertificateMappingMethods no debería habilitar la asignación "
                "débil por UPN o correo electrónico."
            },
            {
                "intro": "La enumeración de ADCS de solo lectura informa de la debilidad de "
                "asignación del DC (no se modifica nada)"
            },
        ],
        "exploit": [
            {"intro": "Enumere ADCS y la configuración de asignación de los DC."},
            {
                "intro": "Tras modificar el UPN de la víctima, inscríbase y autentíquese como "
                "ella."
            },
        ],
        "references": [{"title": "Plantillas de certificado (The Hacker Recipes)"}],
    },
    "adcsesc11": {
        "_src": {
            "verify": "4dee8e3a5eed",
            "exploit": "05df4ac1edbe",
            "references": "c80cdf90de8f",
            "gaps": "4855c9cebe64",
        },
        "verify": [
            {
                "intro": "Confirme que la CA exige el cifrado RPC en las solicitudes de"
                " inscripción. La marca de interfaz IF_ENFORCEENCRYPTICERTREQUEST debería"
                " estar activa. Si falta, el punto de conexión ICPR acepta solicitudes"
                " sin cifrar recibidas por relay.",
                "fixed_when": "Las marcas de interfaz de la CA exigen cifrado RPC, así que el punto"
                " ICPR rechaza las solicitudes sin cifrar.",
            },
            {
                "intro": "La enumeración de ADCS de solo lectura informa del estado de cifrado de"
                " ICPR en la CA (no se realiza ningún relay)",
                "fixed_when": "La enumeración de ADCS ya no indica que el punto ICPR acepte solicitudes"
                " sin cifrar.",
            },
        ],
        "exploit": [
            {
                "intro": "Confirme que el punto de conexión RPC de la CA acepta solicitudes sin"
                " cifrar (ESC11)",
            },
            {
                "intro": "Haga relay de la autenticación forzada al punto de conexión RPC (ICPR)"
                " de la CA.",
                "fixed_when": "Una autenticación retransmitida ya no llega al punto ICPR para obtener"
                " un certificado.",
            },
            {
                "intro": "La marca de interfaz sigue desactivada y el punto ICPR aún acepta"
                " solicitudes sin cifrar. El bloqueo solo cubre ciertas ubicaciones de"
                " red, así que la exposición depende de la posición de red.",
            },
        ],
        "gaps": [
            {"reason": "Un bloqueo de relay en red no se refleja en la configuración de la CA."
                " Confirme la regla de cortafuegos o segmentación fuera de banda."},
        ],
        "references": [{"title": "Puntos de conexión sin firma (The Hacker Recipes)"}],
    },
    "adcsesc12": {
        "_src": {
            "verify": "14554f7eb9c2",
            "exploit": "3e6e6999483a",
            "references": "cb172c80c19d",
        },
        "verify": [
            {
                "intro": "En el servidor de la CA, lea qué proveedor de almacenamiento de claves "
                "guarda la clave de {ca_name}. Un proveedor llamado YubiHSM Key Storage "
                "Provider indica que la clave de la CA reside en un YubiHSM2."
            },
            {
                "intro": "En el servidor de la CA, confirme que la contraseña del proveedor está "
                "guardada en el registro y vea quién puede leerla, sin mostrar la "
                "contraseña."
            },
            {
                "intro": "Lea en remoto el proveedor de almacenamiento de claves de {ca_name} "
                "como administrador del servidor de la CA. Solo se lee la "
                "configuración."
            },
        ],
        "exploit": [
            {
                "intro": "Como administrador del servidor de la CA, lea la contraseña del HSM "
                "almacenada."
            },
            {
                "intro": "Importe el certificado de la CA en su propio almacén de certificados y "
                "asócielo a la clave del HSM. A partir de ahí la clave de la CA firma "
                "cualquier certificado que se le pida, para cualquier entidad de "
                "seguridad."
            },
        ],
        "references": [
            {"title": "ESC12, acceso a una CA de AD CS con YubiHSM desde una shell"},
            {"title": "Entidad de certificación (The Hacker Recipes)"},
        ],
    },
    "adcsesc13": {
        "_src": {
            "verify": "d794eaab2050",
            "exploit": "4772574e9c41",
            "references": "a79c797c00fe",
        },
        "verify": [
            {
                "intro": "Busque los OID de directivas de emisión vinculados a un grupo y confirme"
                " que {template} hace referencia a uno de ellos. Después confirme que el"
                " atributo msPKI-Certificate-Policy de {template} incluye ese OID.",
                "fixed_when": "La plantilla ya no referencia un OID de directiva de emisión enlazado a"
                " un grupo.",
            },
            {
                "intro": "Enumeración de ADCS de solo lectura que confirma el vínculo entre OID y"
                " grupo en {template} (no se solicita ningún certificado)",
                "fixed_when": "La plantilla ya no aparece marcada como ESC13.",
            },
        ],
        "exploit": [
            {
                "intro": "Enumere ADCS y confirme el vínculo entre OID y grupo en la plantilla.",
            },
            {
                "intro": "Inscríbase en la plantilla ESC13 y use PKINIT para obtener un TGT que"
                " lleve el SID del grupo vinculado.",
                "fixed_when": "El certificado emitido ya no genera un ticket con el SID del grupo enlazado.",
            },
        ],
        "references": [{"title": "Plantillas de certificado (The Hacker Recipes)"}],
    },
    "adcsesc14": {
        "_src": {
            "verify": "6bbf50ee05d0",
            "exploit": "588db71cc1bc",
            "references": "a79c797c00fe",
        },
        "verify": [
            {
                "intro": "Enumere las cuentas que tienen una asignación explícita de certificado y"
                " compruebe si cada valor tiene una forma débil. Las formas débiles (solo"
                " firmante, emisor y firmante, correo electrónico) son explotables. Solo"
                " X509:<SKI> o la extensión de SID son seguras.",
                "fixed_when": "Ninguna cuenta tiene un mapeo explícito débil de certificado y solo"
                " quedan mapeos por SKI o extensión SID.",
            },
            {
                "intro": "Enumeración de ADCS de solo lectura que muestra la exposición a ESC14"
                " sin solicitar ningún certificado.",
                "fixed_when": "La enumeración de ADCS ya no detecta la exposición de mapeo débil ESC14.",
            },
            {
                "intro": "Liste quién puede inscribirse en la plantilla afectada. Limitar la"
                " inscripción a los administradores que la necesitan cierra una vía para"
                " obtener certificados válidos para el mapeo débil.",
            },
        ],
        "exploit": [
            {
                "intro": "Enumere ADCS y confirme la plantilla con asignación por SAN y la"
                " asignación altSecurityIdentities débil.",
            },
            {
                "intro": "Cuando la víctima tenga (o se le pueda asignar) una asignación"
                " altSecurityIdentities débil, inscríbase y autentíquese como ella.",
                "fixed_when": "Un certificado ya no se asocia con la víctima mediante un mapeo"
                " explícito débil.",
            },
            {
                "intro": "El mapeo débil sigue activo y cualquier certificado compatible aún"
                " autentica como la víctima. Restringir la inscripción en esa plantilla"
                " reduce una vía para conseguirlo, pero no elimina el mapeo.",
            },
        ],
        "references": [{"title": "Plantillas de certificado (The Hacker Recipes)"}],
    },
    "adcsesc15": {
        "_src": {
            "verify": "3d021abca268",
            "exploit": "e759932a8de1",
            "references": "a79c797c00fe",
        },
        "verify": [
            {
                "intro": "Confirme que {template} es de la versión de esquema 1 y permite al"
                " solicitante indicar el firmante. Schema-Version 1 junto con el bit"
                " ENROLLEE_SUPPLIES_SUBJECT (0x1) es la condición de EKUwu.",
                "fixed_when": "La plantilla ya no tiene esquema versión 1 con el indicador de sujeto"
                " proporcionado por el solicitante activo.",
            },
            {
                "intro": "Enumeración de ADCS de solo lectura que confirma que {template} está"
                " marcada como ESC15 (no se solicita ningún certificado)",
                "fixed_when": "La plantilla ya no aparece marcada como ESC15.",
            },
        ],
        "exploit": [
            {
                "intro": "Enumere ADCS y confirme la plantilla V1 que permite al solicitante"
                " indicar el firmante.",
            },
            {
                "intro": "Método A (Schannel / Pass-the-Certificate). Solicite un certificado que"
                " inserte la directiva de aplicación Client Authentication y el UPN de la"
                " víctima, después establezca con él un enlace LDAPS y tome el control"
                " por LDAP (por ejemplo, concediendo DCSync).",
            },
            {
                "intro": "Método B (agente de inscripción en nombre de otro). Solicite un"
                " certificado de agente de inscripción, úselo para inscribirse en nombre"
                " de la víctima y después use PKINIT.",
                "fixed_when": "La inscripción en nombre de terceros con esta plantilla ya no devuelve"
                " un ticket para la víctima.",
            },
        ],
        "references": [{"title": "Plantillas de certificado (The Hacker Recipes)"}],
    },
    "adcsesc16": {
        "_src": {
            "verify": "0f53f1ce4bde",
            "exploit": "e753a108adb4",
            "references": "a8c3c7354eea",
        },
        "verify": [
            {
                "intro": (
                    "Confirme si la CA suprime la extensión de seguridad de SID, que es lo que hace "
                    "el OID 1.3.6.1.4.1.311.25.2 en DisableExtensionList. Ejecute el comando contra "
                    "la CA. Una coincidencia significa que ningún certificado emitido lleva la "
                    "vinculación fuerte por SID."
                )
            },
            {
                "intro": "La enumeración de ADCS de solo lectura informa de la falta de la "
                "extensión de SID en toda la CA (no se solicita ningún certificado)"
            },
        ],
        "exploit": [
            {
                "intro": "Enumere ADCS. ESC16 aparece como la falta de la extensión de SID en "
                "toda la CA."
            },
            {
                "intro": "Con una víctima cuyo nombre se pueda controlar o con asignación débil, "
                "inscríbase y autentíquese como ella."
            },
        ],
        "references": [{"title": "Entidades de certificación (The Hacker Recipes)"}],
    },
    "adcsesc17": {
        "_src": {
            "verify": "f2ba912ca2ea",
            "exploit": "6068cb19b733",
            "references": "a79c797c00fe",
        },
        "verify": [
            {
                "intro": "Confirme que {template} concede Server Authentication y que una entidad "
                "de seguridad ajena al Tier 0 con control del firmante puede inscribirse "
                "en ella. Después revise la ACL de inscripción de la plantilla en busca "
                "de derechos demasiado amplios."
            },
            {
                "intro": "Enumeración de ADCS de solo lectura que confirma que {template} expone "
                "una superficie de inscripción de autenticación de servidor (no se "
                "solicita ningún certificado)"
            },
        ],
        "exploit": [
            {
                "intro": "Enumere ADCS y confirme que es posible inscribirse en la plantilla de "
                "autenticación de servidor."
            },
            {
                "intro": "Solicite un certificado de autenticación de servidor para la identidad "
                "de un servicio objetivo. El certificado emitido se usa después para "
                "suplantar el servicio o montar un punto de conexión TLS falso (fuera "
                "de banda)."
            },
        ],
        "references": [{"title": "Plantillas de certificado (The Hacker Recipes)"}],
    },
    "adcsesc2": {
        "_src": {
            "verify": "8619c04dc5a9",
            "exploit": "cecc313ed2e6",
            "references": "8c5bc5eb7431",
        },
        "verify": [
            {
                "intro": "Lea los usos de clave de {template}. El uso Any Purpose (2.5.29.37.0), o"
                " la ausencia de usos, hace que el certificado sea válido para la"
                " autenticación de cliente y para solicitar certificados en nombre de"
                " otros.",
                "fixed_when": "La plantilla ya no incluye el uso Any Purpose ni un uso vacío. No"
                " permite autenticar ni solicitar certificados en nombre de terceros.",
            },
            {
                "intro": "Enumere quién puede inscribirse en {template}. El GUID corresponde al"
                " derecho extendido Certificate-Enrollment, de modo que cada entrada"
                " Allow es una entidad de seguridad que puede solicitar este certificado.",
                "fixed_when": "Solo las identidades autorizadas tienen permiso de inscripción sobre la"
                " plantilla.",
            },
            {
                "intro": "Enumere las plantillas y entidades de certificación vulnerables con la"
                " cuenta del análisis. La consulta es de solo lectura y no solicita"
                " ningún certificado.",
                "fixed_when": "La plantilla ya no figura como vulnerable.",
            },
        ],
        "exploit": [
            {
                "intro": "Solicite un certificado a {template}.",
            },
            {
                "intro": "Úselo como agente de inscripción para solicitar un certificado User en"
                " nombre de {impersonated_user}.",
            },
            {
                "intro": "Autentíquese con el certificado emitido. El controlador de dominio"
                " devuelve un ticket para {impersonated_user} y la herramienta recupera"
                " su hash NT.",
                "fixed_when": "La autenticación con un certificado de esta plantilla ya no devuelve un"
                " ticket para otra identidad.",
            },
        ],
        "references": [{"title": "Plantillas de certificado (The Hacker Recipes)"}],
    },
    "adcsesc3": {
        "_src": {
            "verify": "0732921708ee",
            "exploit": "422ffe1f1492",
            "references": "8c5bc5eb7431",
        },
        "verify": [
            {
                "intro": "Lea los usos de clave de {template}. El uso Certificate Request Agent"
                " (1.3.6.1.4.1.311.20.2.1) sin aprobación del administrador de"
                " certificados permite a cualquier solicitante pedir certificados en"
                " nombre de otros usuarios.",
                "fixed_when": "La plantilla ya no incluye el uso Certificate Request Agent sin"
                " aprobación de administrador.",
            },
            {
                "intro": "Enumere quién puede inscribirse en {template}. El GUID corresponde al"
                " derecho extendido Certificate-Enrollment, de modo que cada entrada"
                " Allow es una entidad de seguridad que puede solicitar este certificado.",
                "fixed_when": "Solo las identidades autorizadas tienen permiso de inscripción sobre la"
                " plantilla.",
            },
            {
                "intro": "Enumere las plantillas y entidades de certificación vulnerables con la"
                " cuenta del análisis. La consulta es de solo lectura y no solicita"
                " ningún certificado.",
                "fixed_when": "La plantilla ya no figura como vulnerable.",
            },
        ],
        "exploit": [
            {
                "intro": "Solicite a {template} un certificado de agente de inscripción.",
            },
            {
                "intro": "Úselo para solicitar un certificado User en nombre de {impersonated_user}.",
            },
            {
                "intro": "Autentíquese con el certificado emitido. El controlador de dominio"
                " devuelve un ticket para {impersonated_user} y la herramienta recupera"
                " su hash NT.",
                "fixed_when": "La autenticación con un certificado de esta plantilla ya no devuelve un"
                " ticket para otra identidad.",
            },
        ],
        "references": [{"title": "Plantillas de certificado (The Hacker Recipes)"}],
    },
    "adcsesc4": {
        "_src": {
            "verify": "dddec2569840",
            "exploit": "e2b14164505b",
            "references": "896959dc4a0f",
        },
        "verify": [
            {
                "intro": "Enumere los derechos de escritura sobre {template}. Una entrada de"
                " control total, escritura, WriteDacl o WriteOwner para una entidad de"
                " seguridad no administrativa le permite reconfigurar la plantilla hasta"
                " hacerla explotable.",
                "fixed_when": "Ninguna identidad no administrativa tiene permisos de escritura,"
                " WriteDacl ni WriteOwner sobre la plantilla.",
            },
            {
                "intro": "Enumere las plantillas y entidades de certificación vulnerables con la"
                " cuenta del análisis. La consulta es de solo lectura y no solicita"
                " ningún certificado.",
                "fixed_when": "La plantilla ya no figura como vulnerable.",
            },
        ],
        "exploit": [
            {
                "intro": "Reescriba {template} con una configuración vulnerable, guardando antes"
                " la original en un archivo.",
            },
            {
                "intro": "Solicite a {template} un certificado que indique {impersonated_user}"
                " como firmante. Se incrusta el SID para que lo acepte un controlador de"
                " dominio que aplique la asignación segura de certificados.",
            },
            {
                "intro": "Autentíquese con el certificado emitido. El controlador de dominio"
                " devuelve un ticket para {impersonated_user} y la herramienta recupera"
                " su hash NT.",
                "fixed_when": "La autenticación con un certificado de esta plantilla ya no devuelve un"
                " ticket para otra identidad.",
            },
            {
                "intro": "Restaure la configuración original de la plantilla.",
            },
        ],
        "references": [{"title": "Controles de acceso (The Hacker Recipes)"}],
    },
    "adcsesc5": {
        "_src": {
            "verify": "98234acf6192",
            "exploit": "95d3f087d6ae",
            "references": "896959dc4a0f",
            "gaps": "3b4f55775494",
        },
        "verify": [
            {
                "intro": (
                    "Enumere los derechos de escritura sobre el objeto NTAuthCertificates. El "
                    "acceso de escritura de una entidad de seguridad no administrativa le permite "
                    "hacer que el dominio confíe en una entidad de certificación que controla."
                ),
                "fixed_when": (
                    "Se ha eliminado el permiso de escritura no administrativo sobre el objeto "
                    "NTAuthCertificates."
                ),
            },
            {
                "intro": (
                    "Enumere las entidades de certificación en las que el dominio confía "
                    "actualmente para el inicio de sesión."
                ),
                "fixed_when": (
                    "El almacén NTAuth solo incluye las autoridades en las que la organización "
                    "confía de forma deliberada."
                ),
            },
            {
                "intro": (
                    "Enumere las plantillas y entidades de certificación vulnerables con la "
                    "cuenta del análisis. La consulta es de solo lectura y no solicita ningún "
                    "certificado."
                ),
                "fixed_when": "La enumeración de ADCS ya no detecta la exposición de escritura ESC5.",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "Publique en el almacén NTAuth una entidad de certificación que controle, "
                    "para que los certificados que firme se acepten para el inicio de sesión en "
                    "el dominio. Retírela después."
                ),
            },
            {
                "intro": "Falsifique un certificado para {impersonated_user} firmado por esa entidad.",
            },
            {
                "intro": (
                    "Autentíquese con el certificado emitido. El controlador de dominio devuelve "
                    "un ticket para {impersonated_user} y la herramienta recupera su hash NT."
                ),
                "fixed_when": (
                    "El dominio ya no acepta un certificado falsificado por una autoridad no "
                    "autorizada para iniciar sesión."
                ),
            },
            {
                "intro": (
                    "La auditoría registra los cambios de ACL, pero no los bloquea, y endurecer "
                    "el equipo no revoca el permiso de escritura. Confirme que ese permiso ya no "
                    "existe."
                ),
            },
            {
                "intro": (
                    "Publicada la CA maliciosa en NTAuth, se falsifica un certificado de usuario "
                    "privilegiado firmado por ella. Al autenticarse con él, endurecer y auditar "
                    "el equipo por sí solos no eliminan el compromiso persistente."
                ),
            },
        ],
        "references": [
            {
                "title": "Controles de acceso (The Hacker Recipes)",
            },
        ],
        "gaps": [
            {
                "reason": (
                    "Ninguna consulta al directorio confirma el bastionado del equipo de la "
                    "CA ni la auditoría. Confirme ambos puntos en el equipo de la CA y en la "
                    "política de auditoría."
                ),
            },
        ],
    },
    "adcsesc6": {
        "_src": {
            "verify": "e52fd9fbfe1b",
            "exploit": "6a6c2c99a9d1",
            "references": "06fad64003a4",
        },
        "verify": [
            {
                "intro": "Lea las marcas de directiva de {ca_name} en el servidor de la entidad."
                " EDITF_ATTRIBUTESUBJECTALTNAME2 permite a cualquier solicitante añadir"
                " una identidad arbitraria a cualquier certificado que pida.",
                "fixed_when": "Las marcas de política de la CA ya no incluyen"
                " EDITF_ATTRIBUTESUBJECTALTNAME2, así que el solicitante no puede indicar"
                " su propio SAN.",
            },
            {
                "intro": "Enumere las plantillas y entidades de certificación vulnerables con la"
                " cuenta del análisis. La consulta es de solo lectura y no solicita"
                " ningún certificado.",
                "fixed_when": "La enumeración de ADCS ya no muestra la marca ESC6 en la autoridad.",
            },
            {
                "intro": "Confirme que todos los controladores de dominio exigen el enlace fuerte"
                " de certificados. En modo Full se rechaza cualquier certificado cuyo SAN"
                " no coincida con la cuenta.",
            },
        ],
        "exploit": [
            {
                "intro": "Solicite un certificado a cualquier plantilla de autenticación de"
                " cliente, añadiendo {impersonated_user} como nombre alternativo del"
                " firmante.",
            },
            {
                "intro": "Autentíquese con el certificado emitido. El controlador de dominio"
                " devuelve un ticket para {impersonated_user} y la herramienta recupera"
                " su hash NT.",
                "fixed_when": "Una solicitud con un SAN arbitrario ya no emite un certificado válido"
                " para autenticarse como otra identidad.",
            },
            {
                "intro": "La marca EDITF sigue activa y la autoridad aún acepta el SAN indicado."
                " El certificado emitido incluye el SID y puede superar el enlace fuerte,"
                " así que confirme si esa identidad aún inicia sesión.",
            },
        ],
        "references": [{"title": "Entidad de certificación (The Hacker Recipes)"}],
    },
    "adcsesc7": {
        "_src": {
            "verify": "f81d409b1b93",
            "exploit": "e5d5004faec9",
            "references": "06fad64003a4",
            "gaps": "f9dde09bf459",
        },
        "verify": [
            {
                "intro": "Lea la configuración de seguridad de {ca_name} en el servidor de la"
                " entidad. Manage CA o Manage Certificates en manos de una entidad de"
                " seguridad no administrativa le permite aprobar sus propias solicitudes.",
                "fixed_when": "La seguridad de la CA ya no concede Manage CA ni Manage Certificates al"
                " principal no administrativo.",
            },
            {
                "intro": "Enumere las plantillas y entidades de certificación vulnerables con la"
                " cuenta del análisis. La consulta es de solo lectura y no solicita"
                " ningún certificado.",
                "fixed_when": "La enumeración de ADCS ya no detecta el permiso de gestión ESC7.",
            },
        ],
        "exploit": [
            {
                "intro": "Con Manage CA, convierta en responsable de certificados a la entidad de"
                " seguridad que controla.",
            },
            {
                "intro": "Habilite la plantilla SubCA en la entidad.",
            },
            {
                "intro": "Solicite un certificado SubCA a nombre de {impersonated_user}. La"
                " entidad lo deniega y muestra un identificador de solicitud, que aprueba"
                " el siguiente comando.",
            },
            {
                "intro": "Apruebe la solicitud denegada como responsable de certificados y después"
                " recupere el certificado emitido.",
            },
            {
                "intro": "Autentíquese con el certificado emitido. El controlador de dominio"
                " devuelve un ticket para {impersonated_user} y la herramienta recupera"
                " su hash NT.",
                "fixed_when": "La cadena de autoaprobación entre oficial y SubCA ya no emite un"
                " certificado utilizable, y la separación de roles también la rompe.",
            },
            {
                "intro": "El principal conserva el permiso de gestión y aún puede aprobar"
                " solicitudes dentro del alcance permitido. Confirme si la CA todavía"
                " emite el certificado.",
            },
        ],
        "gaps": [
            {"reason": "Las restricciones de administradores de certificados no se leen desde"
                " fuera de la CA. Confirme esta restricción en la consola de la CA."},
        ],
        "references": [{"title": "Entidad de certificación (The Hacker Recipes)"}],
    },
    "adcsesc8": {
        "_src": {
            "verify": "7192cd72bf11",
            "exploit": "1e4de3186ee3",
            "references": "da3b30f34d31",
            "gaps": "08b07196bce2",
        },
        "verify": [
            {
                "intro": "En el servidor de la entidad de certificación, compruebe si la"
                " inscripción web está instalada y se sirve por HTTP sin cifrar. Ese"
                " punto de conexión acepta una autenticación recibida por relay, ya sea"
                " NTLM o, cuando NTLM está deshabilitado, Kerberos.",
                "fixed_when": "La inscripción web ya no está instalada en el equipo de la CA o ya no se"
                " sirve por HTTP sin cifrar.",
            },
            {
                "intro": "Enumere las plantillas y entidades de certificación vulnerables con la"
                " cuenta del análisis. La consulta es de solo lectura y no solicita"
                " ningún certificado.",
                "fixed_when": "La enumeración de ADCS ya no detecta un punto de inscripción web"
                " vulnerable a relay.",
            },
        ],
        "exploit": [
            {
                "intro": "Espere una autenticación entrante y haga relay de ella al punto de"
                " conexión de inscripción web de {ca_name}, solicitando un certificado de"
                " controlador de dominio.",
            },
            {
                "intro": "Desde otra shell, haga que el controlador de dominio se autentique ante"
                " su listener.",
            },
            {
                "intro": "Autentíquese con el certificado obtenido por relay como la cuenta de"
                " equipo del controlador de dominio.",
                "fixed_when": "Una autenticación retransmitida ya no alcanza la inscripción web para"
                " obtener un certificado de controlador de dominio.",
            },
            {
                "intro": "El punto de inscripción web sigue activo aunque Extended Protection"
                " rechaza el relay NTLM. Confirme si aún emite certificados sobre el"
                " enlace protegido.",
            },
        ],
        "gaps": [
            {"reason": "Ninguna consulta externa fiable confirma Extended Protection for"
                " Authentication en la inscripción web. Confirme esta opción en IIS en el"
                " equipo de la CA."},
        ],
        "references": [{"title": "Puntos de conexión sin firma (The Hacker Recipes)"}],
    },
    "adcsesc9": {
        "_src": {
            "verify": "bf087d5ce85d",
            "exploit": "b6e1927282e3",
            "references": "a79c797c00fe",
            "gaps": "658d8b4a73a1",
        },
        "verify": [
            {
                "intro": "Confirme que {template} activa CT_FLAG_NO_SECURITY_EXTENSION (0x80000 en"
                " msPKI-Enrollment-Flag) y concede la autenticación de cliente.",
                "fixed_when": "La plantilla ya no tiene CT_FLAG_NO_SECURITY_EXTENSION, así que los"
                " certificados emitidos incluyen la extensión de seguridad SID.",
            },
            {
                "intro": "Confirme que StrongCertificateBindingEnforcement se aplica en los DC"
                " (KB5014754)",
            },
            {
                "intro": "Enumeración de ADCS de solo lectura que confirma que {template} está"
                " marcada como ESC9 (no se solicita ningún certificado)",
                "fixed_when": "La enumeración de ADCS ya no marca la plantilla como ESC9.",
            },
        ],
        "exploit": [
            {
                "intro": "Enumere ADCS y confirme la plantilla con NO_SECURITY_EXTENSION.",
            },
            {
                "intro": "Con control del UPN de una víctima, inscríbase y autentíquese como ella.",
                "fixed_when": "Un certificado de esta plantilla ya no permite autenticarse como otra"
                " cuenta suplantando su UPN.",
            },
            {
                "intro": "La marca sigue en la plantilla y cualquier principal con inscripción y"
                " escritura de UPN puede abusar de ella. Además, la contención solo"
                " aguanta con enlace fuerte en modo Full en todos los controladores de"
                " dominio.",
            },
        ],
        "gaps": [
            {"reason": "La plantilla mantiene la marca y ninguna consulta sobre ella confirma la"
                " contención. Confirme que la inscripción está restringida y bloqueada la"
                " escritura de UPN en la víctima."},
        ],
        "references": [{"title": "Plantillas de certificado (The Hacker Recipes)"}],
    },
    "addkeycredentiallink": {
        "_src": {
            "verify": "dde13cbfbf55",
            "exploit": "357892a800b1",
            "references": "523c2fbbe9b9",
        },
        "verify": [
            {
                "intro": "Lea la ACL de {target} y quédese con las entradas de "
                "escritura que tiene {source}. El acceso de escritura a "
                "msDS-KeyCredentialLink, o el control total, le permite "
                "añadir una clave propia e iniciar sesión como la cuenta."
            },
            {
                "intro": "Lea las mismas entradas con la cuenta del análisis. La "
                "consulta es de solo lectura."
            },
        ],
        "exploit": [
            {
                "intro": "Añada una credencial de clave a {target}, autentíquese como "
                "esa cuenta con PKINIT y recupere su hash NT. La herramienta "
                "quita después la clave que añadió."
            }
        ],
        "references": [{"title": "Shadow Credentials (The Hacker Recipes)"}],
    },
    "addmember": {
        "_src": {
            "verify": "ad31a789570f",
            "exploit": "4631586b7e1a",
            "references": "a573c994d128",
        },
        "verify": [
            {
                "intro": "Lea la ACL de {target} y quédese con las entradas que conceden acceso "
                "de escritura a su atributo member. Una entrada Allow para {source} "
                "significa que puede añadir a cualquiera al grupo."
            },
            {
                "intro": "Lea las mismas entradas con la cuenta del análisis. La consulta es de "
                "solo lectura."
            },
        ],
        "exploit": [
            {
                "intro": "Añada a {target} la entidad de seguridad que controla y solicite "
                "después un ticket nuevo para que incluya la pertenencia."
            }
        ],
        "references": [{"title": "AddMember (The Hacker Recipes)"}],
    },
    "addself": {
        "_src": {
            "verify": "e64a75b1b3f9",
            "exploit": "4488bb5baad1",
            "references": "a573c994d128",
        },
        "verify": [
            {
                "intro": "Lea la ACL de {target} y quédese con las entradas de escritura validada "
                "sobre su atributo member. Una entrada Allow para {source} significa que "
                "puede añadirse al grupo."
            },
            {
                "intro": "Lea las mismas entradas con la cuenta del análisis. La consulta es de "
                "solo lectura."
            },
        ],
        "exploit": [
            {
                "intro": "Añada {source} a {target} y solicite después un ticket nuevo para que "
                "incluya la pertenencia."
            }
        ],
        "references": [{"title": "AddMember (The Hacker Recipes)"}],
    },
    "adminto": {
        "_src": {
            "verify": "8b9a6ca101ce",
            "exploit": "3c5a6ecd5681",
            "references": "2557b7e234a8",
            "gaps": "b9d8593e384f",
        },
        "verify": [
            {
                "intro": (
                    "Enumere el grupo Administrators local de {target} y expanda los grupos de "
                    "dominio anidados para ver quién es administrador en la práctica."
                ),
                "fixed_when": (
                    "El principal entre tiers ya no es miembro del grupo local Administrators del "
                    "equipo."
                ),
            },
            {
                "intro": "Rastree un grupo de dominio anidado en Administrators local mediante GPO.",
            },
            {
                "intro": (
                    "Confirme la relación de administración sin volcar nada. El indicador "
                    "'Pwn3d!' solo aparece cuando la cuenta es administrador local."
                ),
                "fixed_when": "El principal ya no tiene acceso de administrador local en el equipo.",
            },
        ],
        "exploit": [
            {
                "intro": (
                    "Demuestre la administración local ejecutando un comando por WMI, el "
                    "transporte más discreto (registra el Event 4688)."
                ),
            },
            {
                "intro": (
                    "La misma prueba mediante un servicio SCM, que se ejecuta como SYSTEM y es "
                    "más ruidoso (registra el Event 7045)."
                ),
            },
            {
                "intro": (
                    "Confirme la administración y extraiga secretos desde una comprobación de "
                    "bajo ruido. Un indicador 'Pwn3d!' == administrador local."
                ),
                "fixed_when": "El principal ya no puede autenticarse como administrador local en el equipo.",
            },
            {
                "intro": (
                    "Reducir Administrators acota el grupo, pero el principal entre tiers "
                    "mantiene administración local si sigue dentro. Confirme si aún se autentica "
                    "como administrador."
                ),
            },
        ],
        "references": [{"title": "Movimiento lateral (The Hacker Recipes)"}],
        "gaps": [
            {
                "reason": (
                    "Una sola lectura no confirma esta reducción. Revise local Administrators "
                    "frente a la lista aprobada y confirme la salida del principal entre tiers."
                ),
            },
        ],
    },
    "allextendedrights": {
        "_src": {
            "verify": "120990d40d10",
            "exploit": "871f74502f76",
            "references": "969cb82d3fd6",
        },
        "verify": [
            {
                "intro": "Enumere las ACE que conceden All-Extended-Rights (ObjectType "
                "con el GUID todo a ceros y el bit ExtendedRight) sobre el "
                "objeto."
            },
            {
                "intro": "Análisis de ACL de solo lectura de quién tiene derechos "
                "extendidos sobre el objeto."
            },
        ],
        "exploit": [
            {
                "intro": "Objetivo USUARIO. Restablezca la contraseña mediante el "
                "derecho extendido."
            },
            {
                "intro": "Objetivo EQUIPO. Lea su contraseña LAPS de administrador "
                "local."
            },
            {
                "intro": "Objetivo, el objeto de DOMINIO. El conjunto incluye los "
                "derechos de replicación (DCSync)"
            },
        ],
        "references": [{"title": "DACL (The Hacker Recipes)"}],
    },
    "allowedtoact": {
        "_src": {
            "verify": "4ca6d4e12d1f",
            "exploit": "afa26e81b7a4",
            "references": "b558e190cd87",
        },
        "verify": [
            {
                "intro": "Lea la lista de delegación basada en recursos de {target}. Una "
                "entrada para {source} le permite suplantar a cualquier usuario ante "
                "el equipo."
            },
            {
                "intro": "Lea la misma lista con la cuenta del análisis. La consulta es de "
                "solo lectura."
            },
        ],
        "exploit": [
            {
                "intro": "Solicite un ticket de servicio para {target} como "
                "{impersonated_user} a través de la delegación que tiene {source}."
            },
            {
                "intro": "Use el ticket que guardó el comando anterior para abrir los "
                "recursos compartidos del equipo como {impersonated_user}."
            },
        ],
        "references": [
            {"title": "Delegación restringida basada en recursos (The Hacker Recipes)"}
        ],
    },
    "allowedtodelegate": {
        "_src": {
            "verify": "55787f9a3181",
            "exploit": "ea8468ddbd39",
            "references": "335104939e57",
        },
        "verify": [
            {
                "intro": "Enumere los servicios a los que {source} puede delegar. Un "
                "valor de msDS-AllowedToDelegateTo que nombre a {target} es el "
                "hallazgo, y el bit 0x1000000 de userAccountControl (transición "
                "de protocolo) le permite suplantar a cualquier usuario sin el "
                "ticket de ese usuario."
            },
            {
                "intro": "Enumere todas las delegaciones del dominio con la cuenta del "
                "análisis. La consulta es de solo lectura."
            },
        ],
        "exploit": [
            {
                "intro": "Con transición de protocolo (la marca "
                "TrustedToAuthForDelegation), solicite directamente un ticket de "
                "servicio para {target} como {impersonated_user}. Use uno de los "
                "servicios que figuran en msDS-AllowedToDelegateTo. El ejemplo usa "
                "el servicio de archivos compartidos."
            },
            {
                "intro": "Use el ticket que guardó el comando anterior para abrir los "
                "recursos compartidos del equipo como {impersonated_user}."
            },
            {
                "intro": "Sin transición de protocolo (solo Kerberos), la cadena directa "
                "se rechaza, así que primero consiga una cuenta de equipo que "
                "controle (cupo de cuentas de equipo)."
            },
            {
                "intro": "Conceda a esa cuenta delegación basada en recursos sobre la "
                "propia cuenta delegante, escribiendo su atributo "
                "msDS-AllowedToActOnBehalfOfOtherIdentity."
            },
            {
                "intro": "En el primer salto, como esa cuenta, obtenga un ticket "
                "reenviable de {impersonated_user} hacia el propio servicio de la "
                "cuenta delegante."
            },
            {
                "intro": "En el segundo salto, como la cuenta delegante, use ese ticket "
                "reenviable como ticket adicional para alcanzar el servicio "
                "delegado en {target_hostname}."
            },
        ],
        "references": [{"title": "Delegación restringida (The Hacker Recipes)"}],
    },
    "asreproasting": {
        "_src": {
            "verify": "d5df940eb88b",
            "exploit": "82d6e4fa1216",
            "references": "46f34b294fb9",
        },
        "verify": [
            {
                "intro": "Compruebe si {target} tiene deshabilitada la preautenticación de "
                "Kerberos. True significa que el controlador de dominio entrega "
                "datos cifrados con la clave de la cuenta a cualquiera que los "
                "pida."
            },
            {
                "intro": "Enumere todas las cuentas del dominio con la preautenticación "
                "deshabilitada."
            },
            {
                "intro": "Pida al controlador de dominio la respuesta de autenticación de "
                "{target} sin ninguna credencial. Si devuelve un hash, queda "
                "demostrado que la preautenticación está desactivada, y no se "
                "modifica nada."
            },
        ],
        "exploit": [
            {
                "intro": "Recoja en un archivo la respuesta de todas las cuentas con la "
                "preautenticación deshabilitada."
            },
            {"intro": "Crackee las respuestas offline con hashcat en modo 18200."},
            {
                "intro": "Desde un equipo Windows unido al dominio, recoja la respuesta de "
                "autenticación de {target} como un hash crackeable."
            },
        ],
        "references": [{"title": "AS-REP roasting (The Hacker Recipes)"}],
    },
    "backupoperatorescalation": {
        "_src": {
            "verify": "d76a645abbd3",
            "exploit": "b00a399a6f22",
            "references": "845c800967b8",
        },
        "verify": [
            {
                "intro": "Enumere quién pertenece a Backup Operators (de forma "
                "recursiva, para detectar grupos anidados) y confirme que "
                "la entidad de seguridad tiene realmente "
                "SeBackupPrivilege en un DC."
            },
            {
                "intro": "En el controlador de dominio, compruebe el token de "
                "privilegios efectivo."
            },
            {"intro": "Si hace falta, revise directamente el objeto de grupo."},
            {
                "intro": "Enumeración de solo lectura por LDAP de la pertenencia a "
                "Backup Operators, sin ejercer ningún privilegio."
            },
        ],
        "exploit": [
            {
                "intro": "Vía 1 - volcado remoto de subárboles del registro "
                "(recupera las cuentas SAM locales + los secretos LSA, "
                "incl. la clave de la cuenta de equipo del DC)"
            },
            {"intro": "El mismo volcado remoto, autenticándose solo con Kerberos."},
            {
                "intro": (
                    "La vía 2 lee ntds.dit a través de una instantánea de volumen. En el DC, "
                    "SeBackupPrivilege permite a la cuenta copiar archivos saltándose su ACL. El "
                    "archivo de script de diskshadow crea una instantánea del volumen del sistema y "
                    "la expone como letra de unidad."
                )
            },
            {
                "intro": "Extraiga offline todos los hashes del dominio a partir de los archivos copiados.",
            },
        ],
        "references": [{"title": "NTDS (The Hacker Recipes)"}],
    },
    "canpsremote": {
        "_src": {
            "verify": "25fe8f94938f",
            "exploit": "3866f446887a",
            "references": "2557b7e234a8",
        },
        "verify": [
            {
                "intro": "Enumere quién puede conectarse por WinRM, es decir, el grupo local "
                "Remote Management Users y los administradores locales."
            },
            {
                "intro": "Confirme que el servicio WinRM está escuchando y revise la ACL del "
                "punto de conexión."
            },
            {
                "intro": "Comprobación no destructiva de que la cuenta tiene permitida una "
                "sesión WinRM (no se ejecuta ningún comando)"
            },
        ],
        "exploit": [
            {
                "intro": "Confirme el acceso por WinRM y la ejecución de comandos. 'Pwn3d!' == "
                "ejecución remota permitida."
            },
            {"intro": "Abra en su lugar una shell remota interactiva."},
        ],
        "references": [{"title": "Movimiento lateral (The Hacker Recipes)"}],
    },
    "canrdp": {
        "_src": {
            "verify": "8910045f0670",
            "exploit": "bade429d8fc0",
            "references": "2557b7e234a8",
        },
        "verify": [
            {
                "intro": "Enumere quién puede iniciar sesión por RDP, es decir, el grupo local "
                "Remote Desktop Users y cualquier miembro de los administradores locales."
            },
            {
                "intro": "Confirme que el servicio RDP está habilitado y compruebe si se exige NLA."
            },
            {
                "intro": "Comprobación no destructiva de que la cuenta tiene permitido un inicio de "
                "sesión RDP interactivo (no se abre ninguna sesión)"
            },
        ],
        "exploit": [
            {
                "intro": "Confirme que RDP es accesible y que la cuenta puede iniciar sesión de "
                "forma interactiva. 'Pwn3d!' == inicio de sesión interactivo permitido."
            },
            {"intro": "Abra la sesión desde un equipo Linux."},
        ],
        "references": [{"title": "Movimiento lateral (The Hacker Recipes)"}],
    },
    "certighost": {
        "_src": {
            "verify": "f9cf2598cba9",
            "exploit": "358c590797e2",
            "references": "8e6ed56c383b",
        },
        "verify": [
            {
                "intro": "Confirme si la entidad de certificación tiene habilitado el chase "
                "fallback y si su servidor tiene la actualización de julio de 2026. "
                "Ejecútelo en el servidor de la CA o contra él. Si aparece "
                "EDITF_ENABLECHASECLIENTDC, el mecanismo está activo."
            },
            {
                "intro": "Enumeración de ADCS de solo lectura que lee las EditFlags de la CA (no "
                "se solicita ningún certificado)"
            },
        ],
        "exploit": [
            {
                "intro": (
                    "Confirmación de solo lectura en el servidor de la CA, sin solicitar ningún "
                    "certificado. EDITF_ENABLECHASECLIENTDC en las marcas de directiva indica que el "
                    "mecanismo de búsqueda alternativa está activo. La explotación, reservada al "
                    "laboratorio, inserta los atributos de solicitud cdc y rmd para que la CA busque "
                    "un equipo del atacante que actúa como DC, y después usa PKINIT para llegar a "
                    "DCSync. La prueba de concepto pública está enlazada en las referencias."
                )
            }
        ],
        "references": [{"title": "Certighost"}],
    },
    "coerceandrelayntlmtoadcs": {
        "_src": {
            "verify": "e9e93dd8c311",
            "exploit": "e0e4035a4d07",
            "references": "c80cdf90de8f",
        },
        "verify": [
            {
                "intro": (
                    "Confirme las dos mitades del ataque, el punto de conexión de inscripción de la "
                    "CA susceptible de relay y la superficie de coerción accesible. En la CA, "
                    "compruebe si la inscripción web se sirve por HTTP sin cifrar."
                )
            },
            {
                "intro": "Para la defensa frente al relay, confirme que se exigen "
                "la firma SMB y el channel binding de LDAP."
            },
            {
                "intro": "Enumere los puntos de conexión de inscripción de la CA y "
                "los métodos de coerción del objetivo (solo lectura, sin "
                "completar ningún relay)"
            },
        ],
        "exploit": [
            {
                "intro": "1) Inicie el relay hacia el punto de conexión de "
                "inscripción de la CA, solicitando una plantilla de DC."
            },
            {
                "intro": "2) Fuerce al objetivo (con EFSRPC / RPRN / DFSNM) a "
                "autenticarse ante el relay."
            },
            {
                "intro": "3) Autentíquese con el certificado emitido para "
                "recuperar un TGT / hash NT."
            },
        ],
        "references": [{"title": "Puntos de conexión sin firma (The Hacker Recipes)"}],
    },
    "crossorgtgtdelegation": {
        "_src": {
            "verify": "df4590b19c07",
            "exploit": "421138f75f3c",
            "references": "de1320a8bba9",
        },
        "verify": [
            {
                "intro": (
                    "Revise si la relación de confianza de bosque tiene delegación de TGT (una "
                    "relación de confianza con la delegación habilitada es la exposición). "
                    "TGTDelegation = True en una relación de confianza de bosque entrante o "
                    "bidireccional es la marca."
                )
            },
            {
                "intro": "Enumeración de solo lectura de las relaciones de confianza "
                "de bosque y de sus atributos."
            },
        ],
        "exploit": [
            {
                "intro": (
                    "Fuerce a un DC del bosque que confía a autenticarse, capture su TGT reenviable "
                    "y replique con él el bosque que confía."
                )
            }
        ],
        "references": [{"title": "Relaciones de confianza (The Hacker Recipes)"}],
    },
    "dcsync": {
        "_src": {
            "verify": "4abe9e96d900",
            "exploit": "23486f990692",
            "references": "cc4eca558d44",
        },
        "verify": [
            {
                "intro": "Enumere todas las entidades de seguridad que tienen los dos derechos de"
                " replicación sobre el objeto de dominio (Get-Changes y Get-Changes-All)."
                " Cualquiera que no sea un controlador de dominio, Domain Admins,"
                " Enterprise Admins o Administrators puede copiar todos los hashes de"
                " contraseña del dominio.",
                "fixed_when": "Solo los controladores de dominio y las cuentas de replicación"
                " autorizadas tienen Get-Changes y Get-Changes-All en la raíz del"
                " dominio.",
            },
            {
                "intro": "Lea los derechos de replicación sobre el objeto de dominio con la cuenta"
                " del análisis. La consulta es de solo lectura.",
                "fixed_when": "La DACL del dominio ya no muestra los derechos de DCSync en la entidad"
                " del hallazgo.",
            },
        ],
        "exploit": [
            {
                "intro": "Replique el secreto de krbtgt como {source} a través del servicio de"
                " replicación del directorio. La misma solicitud devuelve el hash de"
                " cualquier cuenta.",
            },
            {
                "intro": "La misma replicación desde un equipo Windows, con una sesión como {source}.",
                "fixed_when": "La petición de replicación de la entidad queda rechazada y no puede"
                " volcar ningún hash.",
            },
            {
                "intro": "Rotar krbtgt dos veces y monitorizar no revoca el permiso de"
                " replicación. La entidad aún puede volcar todos los hashes, así que"
                " confirme si la replicación funciona.",
            },
        ],
        "references": [{"title": "DCSync (The Hacker Recipes)"}],
    },
    "dfscoerce": {
        "_src": {
            "verify": "077f16a4d3f2",
            "exploit": "39a9eb464423",
            "references": "3d00314942ae",
        },
        "verify": [
            {
                "intro": "Confirme que el servicio DFS Namespace está presente en el objetivo (la "
                "superficie de coerción) y que se aplican las mitigaciones contra el "
                "relay. La interfaz DFSNM no puede deshabilitarse sin más en un DC, así "
                "que la defensa consiste en bloquear el relay y no la coerción."
            },
            {
                "intro": "Enumere si el objetivo sigue exponiendo los métodos de coerción de "
                "DFSNM (simulación, sin relay)"
            },
        ],
        "exploit": [
            {
                "intro": "Fuerce al objetivo, por MS-DFSNM, a autenticarse ante su listener."
            },
            {"intro": "La misma coerción con la prueba de concepto independiente."},
            {
                "intro": "Combínelo con un relay (por ejemplo, hacia la inscripción web de ADCS, "
                "ESC8)"
            },
        ],
        "references": [{"title": "MS-DFSNM (The Hacker Recipes)"}],
    },
    "dumpdpapi": {
        "_src": {
            "verify": "4c23a872caa8",
            "exploit": "15c70a04ab52",
            "references": "74ba50b2fe9f",
        },
        "verify": [
            {
                "intro": "Confirme que la cuenta es administrador local (el requisito) y localice "
                "las claves maestras de DPAPI y los blobs de credenciales en un perfil "
                "de usuario. La clave de copia de seguridad de DPAPI del dominio reside "
                "en el DC y está protegida a nivel de DA."
            },
            {
                "intro": "Confirme el acceso de administrador sobre el equipo que contiene el "
                "perfil (indicador de solo lectura, sin descifrar nada) 'Pwn3d!' == "
                "DPAPI accesible."
            },
        ],
        "exploit": [
            {
                "intro": "Recupere la clave de copia de seguridad de DPAPI del dominio (requiere "
                "derechos de nivel DA en el DC)"
            },
            {
                "intro": "Descifre la clave maestra de un usuario y después un blob de "
                "credenciales o del almacén."
            },
        ],
        "references": [{"title": "DPAPI (The Hacker Recipes)"}],
    },
    "dumplsa": {
        "_src": {
            "verify": "cf8b827fe928",
            "exploit": "0371d6edb849",
            "references": "419234086e56",
        },
        "verify": [
            {
                "intro": "Confirme que la cuenta es administrador local (el requisito) y revise qué "
                "servicios se ejecutan con una cuenta de dominio (cuyas contraseñas se "
                "almacenan como secretos LSA)"
            },
            {
                "intro": "Confirme el acceso de administrador sobre el equipo (indicador de solo "
                "lectura, sin volcado) 'Pwn3d!' == puede volcar LSA."
            },
        ],
        "exploit": [
            {
                "intro": "Lea en remoto los secretos LSA (recupera las claves de las cuentas de "
                "servicio + de equipo)"
            },
            {"intro": "La misma lectura remota, autenticándose solo con Kerberos."},
        ],
        "references": [{"title": "Secretos de SAM y LSA (The Hacker Recipes)"}],
    },
    "dumplsass": {
        "_src": {
            "verify": "d9a174937c21",
            "exploit": "a1191e04e5d1",
            "references": "f3466142e627",
        },
        "verify": [
            {
                "intro": "Confirme que la cuenta es administrador local (el requisito) y "
                "compruebe si LSASS está protegido (RunAsPPL) y si Credential Guard está "
                "habilitado. Ambos bastionan esta vía."
            },
            {
                "intro": "Confirme el acceso de administrador sobre el equipo (indicador de solo "
                "lectura, sin volcado) 'Pwn3d!' == puede volcar LSASS."
            },
        ],
        "exploit": [
            {
                "intro": "Vuelque LSASS y analice las credenciales en remoto (requiere SYSTEM) "
                "(o bien obtenga un volcado y analícelo offline con un analizador de "
                "LSASS)"
            }
        ],
        "references": [{"title": "LSASS (The Hacker Recipes)"}],
    },
    "dumpsam": {
        "_src": {
            "verify": "c54b80f637c5",
            "exploit": "c16000f63855",
            "references": "419234086e56",
        },
        "verify": [
            {
                "intro": "Confirme que la cuenta es administrador local (el requisito) y compruebe "
                "si la contraseña de administrador local del equipo está gestionada y es "
                "única."
            },
            {
                "intro": "Confirme el acceso de administrador sobre el equipo (indicador de solo "
                "lectura, sin volcado) 'Pwn3d!' == puede volcar SAM."
            },
        ],
        "exploit": [
            {
                "intro": "Lea en remoto los subárboles SAM + SYSTEM y extraiga los hashes "
                "locales."
            },
            {"intro": "La misma lectura remota, autenticándose solo con Kerberos."},
        ],
        "references": [{"title": "Secretos de SAM y LSA (The Hacker Recipes)"}],
    },
    "executedcom": {
        "_src": {
            "verify": "5c8b91409483",
            "exploit": "cb5153521bfb",
            "references": "fc35d1e981ea",
        },
        "verify": [
            {
                "intro": "Confirme que la cuenta es administrador local (el requisito) y revise "
                "la ACL de inicio y activación de DCOM en el objetivo."
            },
            {
                "intro": "Revise los valores predeterminados de DCOM y los permisos por AppID "
                "con la interfaz DCOM Config. Component Services > Computers > My "
                "Computer > COM Security."
            },
            {
                "intro": "Confirme el alcance de ejecución remota de código sobre el objetivo "
                "(indicador de administrador), solo lectura. 'Pwn3d!' == puede "
                "ejecutar."
            },
        ],
        "exploit": [
            {
                "intro": "Ejecute un comando a través de un objeto DCOM en el objetivo "
                "(requiere administrador)"
            },
            {"intro": "La misma ejecución mediante el objeto ShellWindows, autenticándose con Kerberos."},
        ],
        "references": [{"title": "DCOM (The Hacker Recipes)"}],
    },
    "forcechangepassword": {
        "_src": {
            "verify": "34fe02e1ad93",
            "exploit": "9e28c48eac15",
            "references": "53971ac4e8f7",
        },
        "verify": [
            {
                "intro": "Lea la ACL de {target} y quédese con las entradas "
                "User-Force-Change-Password. Una entrada Allow para {source} "
                "significa que puede establecer una contraseña nueva sin "
                "conocer la actual. Esta comprobación no modifica nada."
            },
            {
                "intro": "Lea la misma entrada con la cuenta del análisis. La consulta "
                "es de solo lectura."
            },
        ],
        "exploit": [
            {
                "intro": "Establezca una contraseña nueva en {target}. Esto cambia la "
                "contraseña real de la cuenta, así que acuérdelo antes con su "
                "propietario."
            },
            {"intro": "El mismo restablecimiento por SAMR."},
        ],
        "references": [{"title": "ForceChangePassword (The Hacker Recipes)"}],
    },
    "genericall": {
        "_src": {"verify": "58556bbde54f", "references": "52bfad405ce3"},
        "verify": [
            {
                "intro": "Lea la ACL de {target} y quédese con las entradas que tiene {source}. "
                "Una entrada Allow con GenericAll es el hallazgo."
            },
            {
                "intro": "Lea las mismas entradas con la cuenta del análisis. La consulta es de "
                "solo lectura."
            },
        ],
        "references": [{"title": "Abuso de DACL (The Hacker Recipes)"}],
    },
    "genericwrite": {
        "_src": {"verify": "f0521eb3d5dd", "references": "52bfad405ce3"},
        "verify": [
            {
                "intro": "Lea la ACL de {target} y quédese con las entradas que tiene "
                "{source}. Una entrada Allow con GenericWrite, o WriteProperty sobre "
                "todos los atributos, es el hallazgo."
            },
            {
                "intro": "Lea las mismas entradas con la cuenta del análisis. La consulta es "
                "de solo lectura."
            },
        ],
        "references": [{"title": "Abuso de DACL (The Hacker Recipes)"}],
    },
    "getchanges": {
        "_src": {
            "verify": "d3537aa33adb",
            "exploit": "5ab8c2c08226",
            "references": "05e911cfb376",
        },
        "verify": [
            {
                "intro": "Lea la ACL del objeto raíz del dominio y enumere todas las entidades "
                "de seguridad a las que se ha concedido el derecho de replicación "
                "Get-Changes. Solo deberían aparecer los DC, DA y EA. (GUID "
                "1131f6aa-... = DS-Replication-Get-Changes)"
            },
            {
                "intro": "Enumere quién tiene los derechos de replicación sobre el objeto de "
                "dominio (análisis de ACL de solo lectura)"
            },
        ],
        "exploit": [
            {
                "intro": "Con los derechos de replicación, replique los secretos de una cuenta "
                "concreta."
            },
            {"intro": "Replique todo el directorio en lugar de una sola cuenta."},
        ],
        "references": [{"title": "DCSync (The Hacker Recipes)"}],
    },
    "getchangesall": {
        "_src": {
            "verify": "84a1fad839aa",
            "exploit": "c234b99e1f0a",
            "references": "05e911cfb376",
        },
        "verify": [
            {
                "intro": "Enumere las entidades de seguridad a las que se ha concedido el "
                "derecho de replicación Get-Changes-All en el objeto raíz del "
                "dominio. Solo deberían aparecer los DC, DA y EA. (GUID 1131f6ad-... "
                "= DS-Replication-Get-Changes-All)"
            },
            {
                "intro": "Enumere quién tiene el derecho Get-Changes-All sobre el objeto de "
                "dominio (análisis de ACL de solo lectura)"
            },
        ],
        "exploit": [
            {
                "intro": "DCSync completo del directorio (con los dos derechos presentes)"
            },
            {"intro": "(limitado a krbtgt para obtener la clave de un Golden Ticket)"},
        ],
        "references": [{"title": "DCSync (The Hacker Recipes)"}],
    },
    "getchangesinfilteredset": {
        "_src": {
            "verify": "762c2c95ef65",
            "exploit": "adb76841c751",
            "references": "05e911cfb376",
        },
        "verify": [
            {
                "intro": "Enumere quién tiene el derecho "
                "Get-Changes-In-Filtered-Set en el objeto raíz del "
                "dominio. Solo deberían tenerlo los controladores de "
                "dominio. (GUID 89e95b76-... = "
                "DS-Replication-Get-Changes-In-Filtered-Set)"
            },
            {
                "intro": "Análisis de ACL de solo lectura de quién tiene el derecho "
                "de replicación del conjunto filtrado sobre el objeto de "
                "dominio."
            },
        ],
        "exploit": [
            {
                "intro": "Con todos los derechos de replicación, un volcado del "
                "directorio también puede devolver los atributos del "
                "conjunto filtrado (por ejemplo, LAPS) junto con los "
                "hashes de cuenta. (El atributo de contraseña de LAPS "
                "queda expuesto al mismo alcance de replicación)"
            }
        ],
        "references": [{"title": "DCSync (The Hacker Recipes)"}],
    },
}

ENTRY_FIELDS: dict[str, dict[str, Any]] = {
    "adcsesc1": {
        "_src": {"description": "642c7cca865f", "remediation_effort": "168d3d121f33"},
        "description": "Inscribirse en una plantilla explotable y autenticarse como el objetivo",
        "remediation_effort": "Deshabilite CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT en la plantilla de "
        "certificado o limite la inscripción a grupos de seguridad con "
        "privilegios concretos.",
    },
    "adcsesc10": {
        "_src": {"description": "55f69fa8b9ce", "remediation_effort": "ac83b3769bcd"},
        "description": "Ruta de escalada de privilegios ADCS ESC10",
        "remediation_effort": "Establezca StrongCertificateBindingEnforcement=2 en todos los DC. "
        "Quite el modo de compatibilidad del registro. Puede afectar a la "
        "autenticación heredada basada en certificados.",
    },
    "adcsesc11": {
        "_src": {"description": "3ea9544af36d", "remediation_effort": "9c8f93bfa418"},
        "description": "Ruta de escalada de privilegios ADCS ESC11",
        "remediation_effort": (
            "Active la marca IF_ENFORCEENCRYPTICERTREQUEST en la CA para que su interfaz de "
            "inscripción por RPC (ICPR) solo acepte solicitudes cifradas, y reinicie después el "
            "servicio de certificados."
        ),
    },
    "adcsesc12": {
        "_src": {"description": "274218e3f3fe", "remediation_effort": "e46b39fe8bec"},
        "description": "ADCS ESC12, la clave privada de una CA guardada en un YubiHSM2 cuyo proveedor "
        "de almacenamiento de claves conserva la contraseña en texto claro en el "
        "servidor de la CA",
        "remediation_effort": "Limite a SYSTEM la lectura de la clave del registro de YubiHSM en el "
        "servidor de la CA, reserve la administración local y el inicio de "
        "sesión interactivo en ese servidor a los administradores de PKI y rote "
        "la clave de autenticación del HSM una vez reducido el acceso.",
    },
    "adcsesc13": {
        "_src": {"description": "327d855d352d", "remediation_effort": "74ea4370e427"},
        "description": "Ruta de pertenencia efectiva a un grupo vinculado mediante ADCS ESC13",
        "remediation_effort": "Quite el vínculo de grupo del OID de la directiva de emisión de la "
        "plantilla o limite los derechos de inscripción para impedir que se "
        "adquiera la pertenencia al grupo sin autorización.",
    },
    "adcsesc14": {
        "_src": {"description": "4bc2c1c21527", "remediation_effort": "ce3f5e2fbd6d"},
        "description": "Ruta de escalada de privilegios ADCS ESC14",
        "remediation_effort": "Quite de altSecurityIdentities las asignaciones explícitas de "
        "certificado débiles y exija el enlace seguro de certificados.",
    },
    "adcsesc15": {
        "_src": {"description": "32da892d300c", "remediation_effort": "d1b848bfa853"},
        "description": "Ruta de escalada de privilegios ADCS ESC15",
        "remediation_effort": "Actualice la plantilla de certificado a la versión de esquema 2 o "
        "superior, que exige especificar el EKU de forma explícita y evita el "
        "abuso de autenticación de la versión de esquema 1.",
    },
    "adcsesc16": {
        "_src": {"description": "2981f1b5de25", "remediation_effort": "ca3ade25c405"},
        "description": "Ruta de escalada de privilegios ADCS ESC16",
        "remediation_effort": "Vuelva a habilitar szOID_NTDS_CA_SECURITY_EXT en la CA y exija el "
        "enlace seguro de certificados en los controladores de dominio.",
    },
    "adcsesc17": {
        "_src": {"description": "754442fb5c7a", "remediation_effort": "bfb98a8aada9"},
        "description": "Ruta de escalada de privilegios ADCS ESC17",
        "remediation_effort": "Limite la inscripción en las plantillas de Server Authentication y "
        "deshabilite los nombres de firmante indicados por el solicitante "
        "cuando no sean imprescindibles.",
    },
    "adcsesc2": {
        "_src": {"description": "d15801f11558", "remediation_effort": "d4c6575f4bca"},
        "description": "Ruta de escalada de privilegios ADCS ESC2",
        "remediation_effort": "Quite de la plantilla el EKU Any Purpose o los derechos de emisión de "
        "la CA. Habilite la aprobación del administrador de certificados de la "
        "CA para la emisión.",
    },
    "adcsesc3": {
        "_src": {"description": "ee2e57be2c1d", "remediation_effort": "f39ab76127b4"},
        "description": "Usar un certificado de agente de inscripción para solicitar certificados de "
        "suplantación",
        "remediation_effort": "Quite los derechos de agente de inscripción de la plantilla o limítelos "
        "a una cuenta dedicada de agente de inscripción con auditoría y flujo de "
        "aprobación.",
    },
    "adcsesc4": {
        "_src": {"description": "756b12460c07", "remediation_effort": "0ed52fa36ce1"},
        "description": "Modificar los permisos o la configuración de la plantilla para abusar de ella",
        "remediation_effort": "Retire los permisos GenericWrite/WriteDACL/WriteOwner que tengan "
        "entidades de seguridad sin privilegios sobre el objeto de AD de la "
        "plantilla de certificado.",
    },
    "adcsesc5": {
        "_src": {"description": "e9e7447f9b34", "remediation_effort": "d76f16515d76"},
        "description": "Ruta de escalada de privilegios ADCS ESC5",
        "remediation_effort": "Restrinja los permisos de ACL sobre los objetos de CA y los "
        "contenedores de PKI en AD. Retire el acceso de escritura sin "
        "privilegios a los objetos de configuración de la CA.",
    },
    "adcsesc6": {
        "_src": {"description": "426bfc6d6962", "remediation_effort": "a4428b0ac793"},
        "description": "Ruta de escalada de privilegios ADCS ESC6",
        "remediation_effort": "Quite la marca EDITF_ATTRIBUTESUBJECTALTNAME2 de la CA con certutil. "
        "Requiere reiniciar el servicio de la CA y hacer pruebas. Puede afectar "
        "a las aplicaciones que dependen de esta marca.",
    },
    "adcsesc7": {
        "_src": {"description": "2cda513f57e7", "remediation_effort": "d6d0d146dfe9"},
        "description": "Ruta de escalada de privilegios ADCS ESC7",
        "remediation_effort": "Retire los derechos ManageCA o ManageCertificates a las entidades de "
        "seguridad sin privilegios. Audite las asignaciones de los roles de "
        "responsable y administrador de certificados de la CA.",
    },
    "adcsesc8": {
        "_src": {"description": "4e7d94da8e8a", "remediation_effort": "57d5e4850338"},
        "description": "Ruta de escalada de privilegios ADCS ESC8",
        "remediation_effort": "Exija HTTPS en todos los puntos de conexión de inscripción web de la "
        "CA. Habilite Extended Protection for Authentication (EPA) en IIS. "
        "Deshabilite la inscripción por HTTP. Puede requerir reconfigurar IIS y "
        "la CA.",
    },
    "adcsesc9": {
        "_src": {"description": "d58890109c0d", "remediation_effort": "98865ab83609"},
        "description": "Ruta de escalada de privilegios ADCS ESC9",
        "remediation_effort": "Despliegue KB5014754 y establezca StrongCertificateBindingEnforcement=2 "
        "en todos los DC. Limite el acceso de escritura a los atributos de UPN. "
        "Requiere pruebas exhaustivas antes del cumplimiento total.",
    },
    "addkeycredentiallink": {
        "_src": {"description": "d36d6258446d", "remediation_effort": "06e49f6b4269"},
        "description": "Escribir msDS-KeyCredentialLink para añadir shadow credentials",
        "remediation_effort": "Retire a las entidades de seguridad sin privilegios el "
        "acceso de escritura al atributo msDS-KeyCredentialLink. "
        "Evita el abuso de Shadow Credentials / PKINIT.",
    },
    "addmember": {
        "_src": {"description": "2c28bace19b0", "remediation_effort": "c0c8f08d4e85"},
        "description": "Añadir miembros arbitrarios al grupo objetivo",
        "remediation_effort": "Retire los derechos AddMember sobre el grupo objetivo a las entidades "
        "de seguridad sin privilegios. Supervise los cambios de pertenencia en "
        "los grupos con privilegios.",
    },
    "addself": {
        "_src": {"description": "f2822e2b32d0", "remediation_effort": "2b7ed3a69aad"},
        "description": "Añadirse a un grupo controlado gracias a una ACL permisiva",
        "remediation_effort": "Retire el derecho Self-Membership sobre el grupo objetivo a las "
        "entidades de seguridad sin privilegios.",
    },
    "adminto": {
        "_src": {"description": "a510a02bba56", "remediation_effort": "3727c09c8543"},
        "description": "Acceso administrativo de una entidad de seguridad a un equipo",
        "remediation_effort": "Retire los derechos de administrador local a las cuentas sin privilegios "
        "en los equipos objetivo. Despliegue LAPS para gestionar las contraseñas "
        "de administrador local. Implante un modelo de acceso por tiers (PAW para "
        "las tareas de administración).",
    },
    "allextendedrights": {
        "_src": {"description": "14d458cec66c", "remediation_effort": "6cc437690701"},
        "description": "Derechos extendidos amplios sobre un objeto del directorio",
        "remediation_effort": "Audite y retire las concesiones de AllExtendedRights a "
        "entidades de seguridad sin privilegios. Sustitúyalas solo por "
        "delegaciones de derechos extendidos concretos.",
    },
    "allowedtoact": {
        "_src": {"description": "ece5aecb1e2f", "remediation_effort": "0f656a915110"},
        "description": "Ruta de ataque por delegación restringida basada en recursos",
        "remediation_effort": "Quite o vacíe el atributo msDS-AllowedToActOnBehalfOfOtherIdentity "
        "del objeto de equipo objetivo. Limite el acceso de escritura a este "
        "atributo.",
    },
    "allowedtodelegate": {
        "_src": {"description": "89ab70e94319", "remediation_effort": "2cbd872347bd"},
        "description": "Abusar de las rutas AllowedToDelegate para suplantar a usuarios ante "
        "servicios delegados",
        "remediation_effort": "Audite msDS-AllowedToDelegateTo y quite los SPN delegados "
        "innecesarios. Limite la transición de protocolo "
        "(TrustedToAuthForDelegation) a los servicios que la necesiten. "
        "Marque las cuentas con privilegios y sensibles con 'Account is "
        "sensitive and cannot be delegated'.",
    },
    "asreproasting": {
        "_src": {"description": "bfa8da742d2b", "remediation_effort": "9f1ef6ad1395"},
        "description": "Crackear offline el material AS-REP de usuarios sin preautenticación",
        "remediation_effort": "Habilite la preautenticación de Kerberos en todas las cuentas "
        "(UF_DONT_REQUIRE_PREAUTH no debe estar activo).",
    },
    "backupoperatorescalation": {
        "_src": {"description": "93b002ecd178", "remediation_effort": "90b61b024afa"},
        "description": "Compromiso del dominio mediante Backup Operators, con "
        "extracción remota de subárboles del registro → hash de la "
        "cuenta de equipo del DC",
        "remediation_effort": "Retire las pertenencias innecesarias a Backup Operators "
        "y acote los privilegios de copia de seguridad.",
    },
    "blankpassword": {
        "_src": {"description": "2cad95c1c101", "remediation_effort": "abb6fef50dba"},
        "description": "Vector de entrada por contraseña en blanco",
        "remediation_effort": "Prohíba las contraseñas en blanco en todas las cuentas de dominio "
        "y exija la validación de la directiva de contraseñas durante el "
        "aprovisionamiento y la revisión de cuentas.",
    },
    "canpsremote": {
        "_src": {"description": "3fd0f9ff1dca", "remediation_effort": "7755e32cccc0"},
        "description": "Capacidad de ejecución remota de comandos por WinRM/PowerShell",
        "remediation_effort": "Quite a la entidad de seguridad del grupo Remote Management Users en "
        "los equipos objetivo. Restrinja el acceso por WinRM mediante GPO y "
        "reglas de firewall.",
    },
    "canrdp": {
        "_src": {"description": "416f6739955e", "remediation_effort": "1582d181d737"},
        "description": "Capacidad de inicio de sesión interactivo por RDP",
        "remediation_effort": "Quite a la entidad de seguridad del grupo Remote Desktop Users en los "
        "equipos objetivo. Restrinja el acceso por RDP mediante GPO y reglas de "
        "firewall.",
    },
    "certighost": {
        "_src": {"description": "ea425a92871f", "remediation_effort": "57debd0d08ba"},
        "description": "Certighost (CVE-2026-54121). El chase fallback de la entidad de "
        "certificación confía en un controlador de dominio indicado por el "
        "solicitante, lo que permite a un usuario corriente obtener un certificado "
        "que lo autentica como un controlador de dominio",
        "remediation_effort": "Aplique la actualización de julio de 2026 en el servidor de la "
        "entidad de certificación y deshabilite el chase fallback quitando la "
        "marca de directiva EDITF_ENABLECHASECLIENTDC. Después reinicie el "
        "servicio de la CA.",
    },
    "coerceandrelayntlmtoadcs": {
        "_src": {"description": "569c371fd8c0", "remediation_effort": "41581f01090a"},
        "description": "Forzar la autenticación NTLM y hacer relay de ella a los "
        "puntos de conexión de ADCS",
        "remediation_effort": "Habilite EPA en todos los puntos de conexión HTTP de "
        "ADCS. Exija HTTPS. Bloquee las técnicas de coerción en "
        "el firewall (deshabilite los servicios RPC vulnerables "
        "en los DC).",
    },
    "computerpre2k": {
        "_src": {"description": "d925529aa5b0", "remediation_effort": "194c73ca6856"},
        "description": "Vector de entrada por la contraseña Pre2k de una cuenta de equipo",
        "remediation_effort": "Rote las contraseñas de las cuentas de equipo, elimine los "
        "secretos heredados de tipo pre-Windows 2000 y revise el "
        "aprovisionamiento de cuentas de equipo en busca de contraseñas "
        "predecibles basadas en el nombre del equipo.",
    },
    "crackntlmv1": {
        "_src": {"description": "866b35d5dd7e", "remediation_effort": "9f96ce59edcf"},
        "description": "Crackeo offline de NTLMv1. Un usuario del dominio fuerza al equipo víctima, "
        "captura su respuesta NTLMv1 y la crackea offline para recuperar el hash NT "
        "de la cuenta de equipo de la víctima. Es la vía de NTLMv1 más universal, "
        "independiente de que el relay sea viable, de la firma LDAP, del channel binding"
        ", de ADCS o del número de DC.",
        "remediation_effort": "Deshabilite NTLMv1 (LmCompatibilityLevel ≥ 3) mediante GPO y elimine "
        "los vectores de coerción de autenticación. A diferencia de las vías "
        "de relay, la firma LDAP y el channel binding NO mitigan esta. Solo "
        "la cierra deshabilitar el propio NTLMv1 (el crackeo es offline).",
    },
    "crossorgtgtdelegation": {
        "_src": {"description": "efaae783723e", "remediation_effort": "99989eb76ff0"},
        "description": "Escalar a través de una relación de confianza de bosque hacia el "
        "bosque que confía, abusando de la delegación de TGT de Kerberos "
        "entre organizaciones. Un TGT reenviable del bosque que confía se "
        "delega a través del límite de la relación de confianza y puede "
        "capturarse desde un bosque de confianza comprometido",
        "remediation_effort": "Deshabilite la delegación de TGT en la relación de "
        "confianza de bosque para que los TGT dejen de reenviarse a "
        "través del límite del bosque, salvo que una aplicación "
        "documentada exija expresamente la delegación entre "
        "bosques. Confirme el estado de delegación de la relación "
        "de confianza con el módulo ActiveDirectory de RSAT "
        "(Get-ADTrust) y, donde la delegación a través del límite "
        "sea realmente necesaria, migre a delegación restringida o "
        "a delegación restringida basada en recursos limitada a "
        "servicios concretos. Añada los controladores de dominio y "
        "las cuentas de Tier 0 de ambos bosques al grupo Protected "
        "Users para que sus tickets nunca sean reenviables, sea "
        "cual sea la configuración de la relación de confianza.",
    },
    "dcsync": {
        "_src": {"description": "71d90ec98662", "remediation_effort": "c149145be8d6"},
        "description": "Replicar en remoto los secretos de AD desde un controlador de dominio",
        "remediation_effort": "Retire los permisos GetChanges (DS-Replication-Get-Changes) y "
        "GetChangesAll (DS-Replication-Get-Changes-All) sobre el objeto de "
        "contexto de nomenclatura del dominio a todas las entidades de seguridad "
        "que no sean los controladores de dominio y los grupos integrados "
        "Administrators, Domain Admins y Enterprise Admins.",
    },
    "dfscoerce": {
        "_src": {"description": "ff082957a4ac", "remediation_effort": "0582979d19b0"},
        "description": "Forzar la autenticación de un equipo mediante el comportamiento del punto de "
        "conexión DFS",
        "remediation_effort": "Bloquee con el firewall las llamadas RPC de MS-DFSNM a los DC. "
        "Habilite EPA en los servicios objetivo (LDAP, ADCS) para evitar el "
        "relay. Aplique los parches disponibles para la coerción por DFS-R.",
    },
    "dnsadminabuse": {
        "_src": {"description": "d5608dd85a2f", "remediation_effort": "e71cfd906b2c"},
        "description": "Posible ruta de compromiso del dominio mediante el abuso de DNSAdmins",
        "remediation_effort": "Retire las pertenencias innecesarias a DNSAdmins y bastione los procedimientos de administración de DNS.",
    },
    "domainpassreuse": {
        "_src": {"description": "ba89f7e60959", "remediation_effort": "b3abbb4f1ef3"},
        "description": "Movimiento a través de la reutilización de credenciales de cuentas de "
        "dominio que comparten el mismo secreto",
        "remediation_effort": "Exija contraseñas aleatorias y únicas para cada usuario del "
        "dominio y rote todas las cuentas del grupo que reutiliza la "
        "contraseña.",
    },
    "domainpassreusesource": {
        "_src": {"description": "d91c3443209c", "remediation_effort": "7fbd333a4344"},
        "description": "Entidad de seguridad de origen de la reutilización de contraseñas "
        "o hashes entre usuarios del dominio",
        "remediation_effort": "Elimine la reutilización de contraseñas entre cuentas de "
        "dominio y exija secretos únicos por identidad.",
    },
    "dumpdpapi": {
        "_src": {"description": "3f3854d79c39", "remediation_effort": "5ffa768ac078"},
        "description": "Extracción de credenciales a partir de material protegido con DPAPI",
        "remediation_effort": "Retire los accesos de administrador local innecesarios. Reduzca al "
        "mínimo el uso de credenciales protegidas con DPAPI en los servidores. "
        "Habilite en el EDR la detección del abuso de DPAPI.",
    },
    "dumplsa": {
        "_src": {"description": "e9500824c8aa", "remediation_effort": "53e808e80492"},
        "description": "Extracción de credenciales de los secretos LSA",
        "remediation_effort": "Restrinja el acceso de administrador local o SYSTEM al equipo. Los "
        "secretos LSA residen en el subárbol del registro HKLM\\SECURITY y "
        "cualquier entidad de seguridad con nivel SYSTEM puede leerlos. "
        "RunAsPPL/LSA Protection NO se aplica aquí (protege la memoria del "
        "proceso LSASS y no el registro). Reste valor a lo que se almacena. Use "
        "gMSA en lugar de cuentas de servicio con privilegios, reduzca los "
        "inicios de sesión en caché (CachedLogonsCount) y rote los secretos de "
        "equipo, de servicio y de krbtgt ante una sospecha de compromiso. "
        "Deshabilite Remote Registry donde no se necesite. La lectura en sí no "
        "puede impedirse del todo, así que la detección es imprescindible. Audite "
        "los reg save/export de HKLM\\SECURITY y el acceso a objetos de "
        "HKLM\\SECURITY\\Policy\\Secrets, y despliegue la detección de volcado de "
        "credenciales del EDR.",
    },
    "dumplsass": {
        "_src": {"description": "0caaa0b97c18", "remediation_effort": "6cf652bb5460"},
        "description": "Extracción de credenciales de la memoria de LSASS",
        "remediation_effort": "Habilite Credential Guard. Habilite la protección de LSA (RunAsPPL). "
        "Despliegue un EDR que detecte y bloquee el volcado de LSASS.",
    },
    "dumpsam": {
        "_src": {"description": "424ca9b625e1", "remediation_effort": "096047c65c85"},
        "description": "Extracción de hashes de cuentas locales de la base de datos SAM",
        "remediation_effort": "Impida que los hashes de las cuentas locales sirvan en varios equipos. "
        "Exija contraseñas de administrador local únicas con Windows LAPS, para "
        "que un hash recuperado abra un solo equipo, y configure la directiva de "
        "restricción remota de UAC (LocalAccountTokenFilterPolicy en su valor "
        "predeterminado) para que las cuentas locales no puedan autenticarse en "
        "remoto. Deshabilite o cambie el nombre de las cuentas locales que no se "
        "usen y mantenga deshabilitado el Administrator integrado donde no se "
        "necesite. La lectura en sí no puede impedirse del todo desde una sesión "
        "SYSTEM, así que restrinja los derechos de administrador local, "
        "deshabilite Remote Registry donde no se necesite y audite el acceso a "
        "objetos de los subárboles del registro SAM y SYSTEM.",
    },
    "executedcom": {
        "_src": {"description": "d567307f4d0c", "remediation_effort": "5e207527b690"},
        "description": "Capacidad de ejecución remota de comandos por DCOM",
        "remediation_effort": "Retire los permisos de DCOM a las entidades de seguridad sin "
        "privilegios mediante DCOMCNFG o bastionando las ACL del "
        "registro en los equipos objetivo.",
    },
    "extractrodckrbtgtsecret": {
        "_src": {"description": "f0fd16c90279", "remediation_effort": "1fa735163bc1"},
        "description": "Extraer del RODC comprometido el secreto krbtgt propio de ese "
        "RODC",
        "remediation_effort": "Impida el acceso no autorizado a los equipos RODC y "
        "supervise de cerca la actividad de extracción de memoria "
        "o de LSA en los RODC.",
    },
    "forcechangepassword": {
        "_src": {"description": "81470941db57", "remediation_effort": "f324c9aed3b8"},
        "description": "Restablecer la contraseña de la cuenta objetivo sin conocer la "
        "actual",
        "remediation_effort": "Retire de la ACL del usuario objetivo el derecho "
        "ForceChangePassword (derecho extendido "
        "User-Force-Change-Password) a las entidades de seguridad sin "
        "privilegios.",
    },
    "forgerodcgoldenticket": {
        "_src": {"description": "3c9f03aff5cc", "remediation_effort": "d4f73b25d2a3"},
        "description": "Forjar un Golden Ticket de RODC reutilizable a partir del "
        "material krbtgt recuperado de ese RODC",
        "remediation_effort": "Rote el material krbtgt de los RODC afectados e investigue "
        "la creación no autorizada de tickets de Kerberos.",
    },
    "fullcontrolshare": {
        "_src": {"description": "194ab82418d5", "remediation_effort": "7c0a63139504"},
        "description": "La entidad de seguridad tiene control total sobre un recurso "
        "compartido SMB de red",
        "remediation_effort": "Retire los permisos FullControl del recurso compartido a las "
        "cuentas no administrativas. Aplique ACL de recurso compartido "
        "de mínimo privilegio y audítelas con los Event ID 5140/5145.",
    },
    "genericall": {
        "_src": {"description": "87a9997591d7", "remediation_effort": "d1c6da9b9e39"},
        "description": "Control total del objeto sobre la entidad de seguridad u objeto objetivo",
        "remediation_effort": "Para cada objeto afectado que figura en los pasos de remediación de "
        "cada ruta y en el apéndice de activos afectados, retire la ACE "
        "GenericAll con privilegios excesivos. Lea la ACL del objeto con "
        "`Get-Acl` o `dsacls`, identifique la entrada de control total de la "
        "entidad de seguridad indebida y elimínela. Cuando la entidad de "
        "seguridad necesite de forma legítima derechos delegados, vuelva a "
        "conceder solo los derechos concretos y acotados que exige la "
        "delegación mediante el asistente Delegation of Control o una ACE de "
        "ámbito reducido, nunca el control total. Audite periódicamente las "
        "ACL de los objetos de alto valor para que no reaparezcan concesiones "
        "de control total innecesarias. El nombre distintivo exacto del objeto "
        "y la entidad de seguridad que debe retirarse en cada hallazgo figuran "
        "en los pasos de remediación de cada ruta.",
    },
    "genericwrite": {
        "_src": {"description": "7d0f7d1fff9e", "remediation_effort": "5deaaeb7b442"},
        "description": "Permisos de escritura sobre los atributos del objeto objetivo",
        "remediation_effort": "Para cada objeto afectado que figura en los pasos de remediación de "
        "cada ruta y en el apéndice de activos afectados, retire la ACE "
        "GenericWrite con privilegios excesivos. Lea la ACL del objeto con "
        "`Get-Acl` o `dsacls`, localice la entrada de escritura de la "
        "entidad de seguridad indebida y elimínela. Si la entidad de "
        "seguridad necesita escribir de forma legítima, vuelva a conceder "
        "solo los atributos concretos que exige la delegación con una ACE de "
        "escritura de propiedad acotada, en lugar de acceso de escritura a "
        "todo el objeto. Hay tres atributos que por sí solos entregan la "
        "cuenta, msDS-KeyCredentialLink, servicePrincipalName y "
        "msDS-AllowedToActOnBehalfOfOtherIdentity. Vacíe cualquier valor ya "
        "escrito en esos tres antes de retirar la ACE, o la toma de control "
        "sobrevivirá a la corrección. El nombre distintivo exacto del objeto "
        "y la entidad de seguridad que debe retirarse en cada hallazgo "
        "figuran en los pasos de remediación de cada ruta.",
    },
    "getchanges": {
        "_src": {"description": "5e820c028d88", "remediation_effort": "3be3e29143f6"},
        "description": "Derecho de replicación parcial, que combinado con GetChangesAll permite "
        "DCSync",
        "remediation_effort": "Retire el permiso DS-Replication-Get-Changes sobre el objeto de "
        "dominio a las cuentas que no son DC.",
    },
    "getchangesall": {
        "_src": {"description": "796e79783207", "remediation_effort": "85f663aec47f"},
        "description": "Derecho de replicación extendido, que combinado con GetChanges permite "
        "DCSync",
        "remediation_effort": "Retire el permiso DS-Replication-Get-Changes-All sobre el objeto "
        "de dominio a las cuentas que no son DC.",
    },
    "getchangesinfilteredset": {
        "_src": {"description": "3b7d89fbbe00", "remediation_effort": "f54a3986520f"},
        "description": "Derecho de replicación sobre los datos del conjunto de "
        "atributos filtrados",
        "remediation_effort": "Retire el permiso "
        "DS-Replication-Get-Changes-In-Filtered-Set sobre el "
        "objeto de dominio a las cuentas que no son DC.",
    },
}
