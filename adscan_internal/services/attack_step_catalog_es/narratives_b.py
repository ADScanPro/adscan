"""Spanish overlays of the attack-step catalog: relations ``gpppassword`` to ``zerologon``.

Owned by Task 8b of the report-language plan
(``docs/superpowers/plans/2026-11-17-report-language-es.md``); the relations
this module translates are the ones ``CHUNK_OF`` (``__init__.py``) assigns to
``"narratives_b"``. Shapes, keyed by relation (``_src``: the ``source_digest`` of each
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
 'poisoncapturentlmv2crack': {'_src': {'long': '61a1171d7b3d',
                                       'short': '96cad7d961d4',
                                       'remediation': 'bfd7f163f59e'},
                              'long': 'Un equipo del segmento de red pidió a la red local que resolviera un '
                                      'nombre mediante LLMNR, NBT-NS o mDNS, que aceptan la respuesta de '
                                      'cualquier equipo. Al responder desde el mismo segmento, el equipo se '
                                      'autenticó como {target}, y la respuesta NetNTLMv2 capturada se puede '
                                      'crackear offline hasta obtener la contraseña de {target}. No hace '
                                      'falta ninguna cuenta ni ningún permiso, solo una posición en el '
                                      'segmento donde se difundió la petición.',
                              'short': 'La autenticación de {target} se capturó respondiendo a una consulta '
                                       'de nombre difundida en el segmento de red, sin ninguna cuenta.',
                              'remediation': ['Desactive LLMNR (directiva de grupo: Turn off multicast name '
                                              'resolution = Enabled) y desactive NetBIOS sobre TCP/IP y mDNS '
                                              'en todos los equipos.',
                                              'Cambie la contraseña de {target} y asígnele una frase de '
                                              'contraseña larga que resista el cracking offline.',
                                              'Exigir la firma SMB impide que una autenticación capturada se '
                                              'use en un relay, pero no evita la captura ni el cracking '
                                              'offline.']},
 'gpppassword': {'_src': {'long': '36d0262d47da', 'short': '744f4061a013', 'remediation': 'da59bc487c64'},
                 'long': 'Las preferencias de directiva de grupo (Group Policy Preferences, GPP) permiten a '
                         'los administradores distribuir contraseñas de cuentas locales a los equipos del '
                         'dominio mediante ficheros XML (Groups.xml, Services.xml, ScheduledTasks.xml, '
                         'DataSources.xml, Printers.xml, Drives.xml) almacenados en SYSVOL. La contraseña se '
                         'guarda en un campo cpassword cifrado con AES-256, pero Microsoft publicó la clave '
                         'estática de cifrado en su documentación, así que el valor se descifra sin '
                         'necesidad de fuerza bruta. {gpp_access_clause} La actualización MS14-025 de '
                         'Microsoft (2014) impidió usar GPP para definir contraseñas NUEVAS, pero no eliminó '
                         'ni invalidó los ficheros creados antes del parche, de modo que un Groups.xml '
                         'antiguo que siga en SYSVOL sigue siendo explotable de forma indefinida.',
                 'short': '{source} puede leer en SYSVOL un XML de preferencias de directiva de grupo cuyo '
                          'campo cpassword está cifrado con una clave que Microsoft publicó, así que la '
                          'credencial almacenada para {target} se crackea offline.',
                 'remediation': ['Localice y elimine de SYSVOL todos los ficheros XML de GPP que contengan '
                                 'un campo cpassword (Groups.xml, Services.xml, ScheduledTasks.xml, '
                                 'DataSources.xml, Printers.xml, Drives.xml).',
                                 'Compruebe que MS14-025 (KB2962486) está instalada en todos los '
                                 'controladores de dominio, para que las preferencias de directiva de grupo '
                                 'ya no puedan usarse para definir una contraseña nueva.',
                                 'Cambie la contraseña de todas las cuentas cuya contraseña haya estado '
                                 'alguna vez en un fichero GPP. El valor expuesto debe considerarse '
                                 'comprometido de forma permanente, aunque ya no esté en SYSVOL.',
                                 'Revise los objetos de directiva de grupo en busca de cualquier '
                                 'distribución de credenciales basada en GPP que quede (tareas programadas, '
                                 'unidades asignadas, orígenes de datos) y migre esos casos a cuentas de '
                                 'servicio administradas de grupo o a contraseñas locales gestionadas por '
                                 'LAPS.']},
 'hassession': {'_src': {'long': 'b27d0f2ae333', 'short': '6417d2eb0e61', 'remediation': 'f6a79d6867f9'},
                'long': 'Cuando una cuenta con privilegios inicia sesión en un host de menor confianza que '
                        'ella (una cuenta de Tier 0 en un servidor de Tier 1 o en una estación de trabajo de '
                        'Tier 2, o un administrador de servidores de Tier 1 en una estación de trabajo de '
                        'Tier 2), su sesión de inicio y sus credenciales en caché permanecen en ese host '
                        'mientras dura la sesión. Si un atacante ya tiene derechos de administrador en ese '
                        'host, puede suplantar a esa cuenta sin conocer nunca su contraseña. Para ello '
                        'registra una tarea programada cuya entidad de seguridad es la sesión interactiva de '
                        'la cuenta, y cuando la tarea se ejecuta lo hace como esa cuenta. Así, el compromiso '
                        'de un host de un tier inferior se convierte en control de la cuenta de tier '
                        'superior que tuviera la sesión abierta en él, que es precisamente por lo que una '
                        'sesión que cruza la frontera de tiers hacia abajo vulnera el modelo de '
                        'administración por tiers. La sesión se descubre enumerando los usuarios con sesión '
                        'iniciada en el host, y el abuso requiere administración local y que la interfaz RPC '
                        'del Programador de tareas sea accesible en el destino.',
                'short': 'Una cuenta de un tier superior tiene una sesión activa en un host de un tier '
                         'inferior, así que un atacante con administración en ese host puede suplantarla '
                         'programando una tarea en su sesión, o leer sus credenciales de la memoria, y '
                         'heredar sus privilegios.',
                'remediation': ['Aplique la separación por tiers (ESAE). Una cuenta de un tier superior '
                                'nunca debe iniciar sesión de forma interactiva en un host de un tier '
                                'inferior (una cuenta de Tier 0 en un host de Tier 1 o Tier 2, o un '
                                'administrador de Tier 1 en una estación de trabajo de Tier 2), para que su '
                                'sesión y sus credenciales en caché nunca queden donde pueda alcanzarlas el '
                                'compromiso de un tier inferior.',
                                'Añada las cuentas de tier superior expuestas al grupo Protected Users, que '
                                'impide el almacenamiento en caché de sus credenciales y su delegación en '
                                'los hosts que usan.',
                                "Configure mediante GPO los derechos de usuario 'Deny log on locally' y "
                                "'Deny log on through Remote Desktop Services' para los grupos de tier "
                                'superior en los hosts de tier inferior, y vincule el inicio de sesión con '
                                'privilegios a silos de directivas de autenticación, de modo que una cuenta '
                                'de tier superior solo pueda obtener un TGT de Kerberos desde hosts de su '
                                'mismo tier.',
                                'Supervise los eventos con ID 4698 (creación de tarea programada) y '
                                '4624/4672 (inicio de sesión con privilegios) en los hosts de tier inferior. '
                                'Una tarea registrada en la sesión de otra cuenta, o un inicio de sesión de '
                                'tier superior en un host de tier inferior, debe investigarse de '
                                'inmediato.']},
 'hasshadowcredentials': {'_src': {'long': 'f6e47a1c93a7',
                                   'short': 'de287ebb8184',
                                   'remediation': '13a711137393'},
                          'long': 'El atributo msDS-KeyCredentialLink guarda credenciales de clave pública '
                                  'que se usan en la autenticación Kerberos basada en certificados (PKINIT), '
                                  'el mecanismo en el que se apoya Windows Hello para empresas. Cuando un '
                                  'objeto ya tiene una entrada de shadow credential en {target}, quien '
                                  'controle la clave privada correspondiente puede autenticarse como '
                                  '{target} mediante PKINIT y, con la técnica U2U / UnPAC-the-hash, '
                                  'recuperar el hash NT de {target}, todo ello sin conocer ni restablecer la '
                                  'contraseña de la cuenta y sin dejar rastro de un restablecimiento de '
                                  'contraseña. Las entradas legítimas de Windows Hello para empresas las '
                                  'escribe un controlador de dominio. Una credencial de clave añadida por '
                                  'una entidad de seguridad que no es un controlador de dominio, o presente '
                                  'donde Windows Hello para empresas no está desplegado, es la huella de un '
                                  'atacante que ha plantado (o encontrado) una shadow credential para '
                                  'mantener el acceso como esa cuenta. Como sobrevive a un cambio de '
                                  'contraseña, es también una primitiva de persistencia. Mientras la '
                                  'credencial de clave siga ahí, la cuenta puede suplantarse hasta que se '
                                  'limpie el atributo. El requisito para el abuso es poseer la clave privada '
                                  'que corresponde a una entrada presente en {target}.',
                          'short': '{target} ya tiene una credencial de clave (msDS-KeyCredentialLink), así '
                                   'que un atacante que controle la clave privada correspondiente puede '
                                   'autenticarse por PKINIT como {target} y recuperar su hash NT sin su '
                                   'contraseña.',
                          'remediation': ['Enumere todos los objetos que tienen una credencial de clave y '
                                          'revise cada entrada frente a su despliegue de Windows Hello para '
                                          'empresas con Get-ADObject -LDAPFilter '
                                          "'(msDS-KeyCredentialLink=*)' -Properties msDS-KeyCredentialLink.",
                                          'Elimine las entradas inesperadas, es decir, las escritas por una '
                                          'entidad de seguridad que no es un controlador de dominio o las '
                                          'presentes donde Windows Hello para empresas no está desplegado, '
                                          'con Set-ADObject -Identity <DN> -Clear msDS-KeyCredentialLink. '
                                          'Después restablezca la contraseña de la cuenta afectada, porque '
                                          'la shadow credential era una vía de autenticación alternativa.',
                                          'Limite la escritura de msDS-KeyCredentialLink en objetos de '
                                          'usuario y de equipo a los controladores de dominio y al servicio '
                                          'de aprovisionamiento de Windows Hello para empresas, y retire '
                                          'cualquier ACE de escritura delegada que una entidad de seguridad '
                                          'que no es un controlador de dominio tenga sobre el atributo.',
                                          'Active la auditoría de acceso a DS sobre msDS-KeyCredentialLink '
                                          '(evento con ID 5136) en la directiva Default Domain Controllers y '
                                          'genere una alerta ante cualquier escritura que proceda de una '
                                          'entidad de seguridad que no sea un controlador de dominio.']},
 'kerberoasting': {'_src': {'long': '6511f30a3cd0', 'short': '09a142afce31', 'remediation': 'f852ccaa122e'},
                   'long': 'Kerberoasting permite que {source} ({source_type}) solicite un ticket de '
                           'servicio de Kerberos (TGS-REP) para la cuenta de servicio {target}. Como el '
                           'ticket está cifrado con el hash NTLM de la cuenta de destino, un atacante puede '
                           'extraerlo y lanzar sin conexión un ataque de fuerza bruta contra contraseñas '
                           'débiles. Una vez crackeada la contraseña, el atacante suplanta por completo a '
                           '{target}.',
                   'short': '{source} puede solicitar tickets de servicio para {target} y crackear offline '
                            'el TGS-REP para recuperar la contraseña de la cuenta de servicio.',
                   'remediation': ['Imponga contraseñas seguras y aleatorias (25 caracteres o más) o migre '
                                   'la cuenta a una cuenta de servicio administrada de grupo (gMSA).',
                                   'Configure la cuenta de servicio para usar solo cifrado AES '
                                   '(msDS-SupportedEncryptionTypes) y deshabilite RC4 donde sea posible.',
                                   'Supervise el evento de Windows con ID 4769 con '
                                   'ticket_encryption_type=0x17 (RC4) para detectar intentos de roasting.']},
 'kerberoskeylist': {'_src': {'long': '653f2bad6e19', 'short': '5e97471786b6', 'remediation': 'bd0353fabace'},
                     'long': 'Un controlador de dominio de solo lectura (RODC) '
                             'comprometido (o el control de una cuenta krbtgt propia de un RODC) permite a '
                             'un atacante forjar un golden ticket limitado a ese RODC. El ataque Kerberos '
                             'Key List abusa después de una función legítima del protocolo. Presentando ese '
                             'ticket, {source} ({source_type}) envía una solicitud Key List (un '
                             'KERB-KEY-LIST-REQ) a un controlador de dominio con escritura, que devuelve la '
                             'clave a largo plazo (el hash NT) de la cuenta de destino {target}. Así se '
                             'recupera material de credenciales sin una solicitud de replicación del '
                             'directorio (DCSync), por lo que puede funcionar donde no se tienen los '
                             'derechos de replicación, y solo funciona cuando existe material de clave AES '
                             'para la cuenta krbtgt del RODC que se abusa. El resultado es el hash NT de una '
                             'cuenta, utilizable para pass-the-hash o para cracking offline, y si el '
                             'destino es una cuenta con privilegios supone una escalada directa. El '
                             'requisito es controlar el secreto krbtgt de un RODC y poder alcanzar un '
                             'controlador de dominio con escritura.',
                     'short': 'Con un golden ticket de RODC forjado, {source} envía una solicitud Kerberos '
                              'Key List a un controlador de dominio con escritura y recupera el hash NT de '
                              '{target} sin DCSync.',
                     'remediation': ['Refuerce la directiva de replicación de contraseñas de cada RODC. '
                                     'Mantenga mínima la lista de permitidos y no permita nunca que un RODC '
                                     'almacene en caché secretos de cuentas de Tier 0 '
                                     '(Get-ADDomainControllerPasswordReplicationPolicy -Identity <RODC> '
                                     '-Allowed / -Denied).',
                                     'Trate un RODC comprometido como el compromiso de todas las cuentas '
                                     'cuyo secreto podía almacenar en caché. Tras cualquier compromiso de un '
                                     'RODC, cambie las contraseñas de esas cuentas y la de la cuenta krbtgt '
                                     'propia del RODC (msDS-KrbTgtLink).',
                                     'Proteja física y lógicamente los RODC con el mismo nivel que las '
                                     'cuentas que almacenan en caché. Un RODC de una sucursal que almacena '
                                     'en caché cuentas con privilegios es una exposición de Tier 0.',
                                     'Supervise en los controladores de dominio con escritura las '
                                     'solicitudes Key List (evento con ID 4769 para la cuenta de destino '
                                     'asociado a un ticket limitado a un RODC) e investigue cualquiera que '
                                     'no proceda de un RODC legítimo.']},
 'memberof': {'_src': {'long': 'f1209bf1d80d', 'short': '98603e7aab8a', 'remediation': '68b39d8b8091'},
              'long': '{source} es miembro directo o anidado de {target}. Todos los privilegios de {target}, '
                      'incluidas las relaciones de ruta de ataque que parten de él, los hereda {source}.',
              'short': '{source} es miembro de {target} y hereda sus privilegios.',
              'remediation': ['Quite {source} de {target} si la pertenencia no es estrictamente necesaria, '
                              "con Remove-ADGroupMember -Identity '{target_identity}' -Members "
                              "'{source_identity}'.",
                              'Si la pertenencia SÍ es necesaria, limite en su lugar lo que {target} puede '
                              'alcanzar. Revise todos los objetos cuya DACL concede derechos a {target} y '
                              'restrinja la concesión excesiva a un grupo con nombre propio y acorde a su '
                              'tier, para que la relación de ataque heredada deje de existir.',
                              'Revise periódicamente la pertenencia a grupos (eventos con ID 4728/4729/4756) '
                              'y aplique las fronteras del modelo de tiers.']},
 'ms17-010': {'_src': {'long': 'fb0499a7dc8a', 'short': '9ca6aaac3601', 'remediation': '51fbb7e7975e'},
              'long': 'MS17-010 (EternalBlue) es un conjunto de vulnerabilidades de ejecución remota de '
                      'código en el servidor SMBv1 de Microsoft. Una secuencia manipulada de paquetes SMBv1 '
                      'provoca una corrupción de memoria del pool en srv.sys, lo que permite a un atacante '
                      'sin autenticar en la red ejecutar código arbitrario en contexto de kernel (SYSTEM) en '
                      'el destino {target}. {source} ({source_type}) solo necesita acceso de red a TCP 445 '
                      'con SMBv1 habilitado, sin ninguna credencial. Es el exploit que usaron WannaCry y '
                      'NotPetya. Como el exploit corrompe memoria del kernel, puede bloquear el destino (una '
                      'pantalla azul) si falla, lo que lo hace disruptivo contra sistemas en producción. '
                      'Sigue presente allí donde no se ha retirado el SMBv1 heredado.',
              'short': '{source} puede explotar un fallo de corrupción de memoria de SMBv1 en {target} para '
                       'ejecutar código en remoto como SYSTEM sin autenticarse.',
              'remediation': ['Deshabilite y elimine SMBv1 en todos los hosts '
                              '(Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol; '
                              'Set-SmbServerConfiguration -EnableSMB1Protocol $false). Así se retira el '
                              'protocolo vulnerable en lugar de limitarse a parchearlo.',
                              'Aplique la actualización de seguridad MS17-010 (KB4013389 y sus paquetes '
                              'acumulativos) en cualquier sistema que deba conservar SMBv1 de forma '
                              'temporal.',
                              'Restrinja SMB (TCP 445) en el perímetro de red y entre segmentos, para que '
                              'los hosts heredados no sean accesibles desde redes no confiables.',
                              'Inventaríe y retire los sistemas heredados que aún necesitan SMBv1, ya que un '
                              'solo host sin parchear sigue siendo un punto de entrada con capacidad de '
                              'propagación como gusano.']},
 'mssql_linked_server_lateral': {'_src': {'long': 'd6a3d4620b4e',
                                          'short': 'df4c2b6d3901',
                                          'remediation': '9e0764945cda'},
                                 'long': 'Hay un servidor vinculado de SQL Server configurado desde {source} '
                                         'hacia {target}, así que un inicio de sesión autenticado en '
                                         '{source} puede ejecutar instrucciones Transact-SQL en {target} a '
                                         'través de la asignación de inicios de sesión del servidor '
                                         'vinculado. La asignación ejecuta esas instrucciones en {target} '
                                         'como {execution_identity}. Quien opera de forma efectiva en '
                                         '{target} es esa cuenta, no el usuario que llegó a {source}. Si esa '
                                         'cuenta tiene privilegios en {target}, esto ofrece una vía de '
                                         'movimiento lateral hacia {target}, y si las llamadas a '
                                         'procedimientos remotos salientes están habilitadas se extiende a '
                                         'la ejecución nativa de comandos en el host remoto. La capacidad '
                                         'está configurada y es alcanzable, pero aún no se ha ejercitado.',
                                 'short': 'Un servidor vinculado desde {source} permite que un inicio de '
                                          'sesión en {source} ejecute Transact-SQL en {target} con la '
                                          'asignación de inicios de sesión del servidor vinculado.',
                                 'remediation': ['Revise los servidores vinculados configurados en {source} '
                                                 'y elimine los que ya no sean necesarios.',
                                                 'Donde un servidor vinculado sea necesario, asigne su '
                                                 'inicio de sesión a una cuenta dedicada con pocos '
                                                 'privilegios en lugar de a un inicio de sesión compartido o '
                                                 'administrativo, y evite suplantar el contexto de seguridad '
                                                 'de quien realiza la llamada.',
                                                 'Deshabilite las llamadas a procedimientos remotos '
                                                 'salientes (RPC Out) en el servidor vinculado salvo que un '
                                                 'proceso de negocio dependa de ellas.']},
 'mssql_seimpersonate_escalation': {'_src': {'long': '3a61440977d0',
                                             'short': 'ba5ec8964da2',
                                             'remediation': '41037e180637'},
                                    'long': 'La cuenta de servicio de SQL Server se ejecuta por defecto con '
                                            'SeImpersonatePrivilege, que permite suplantar un token que se '
                                            'le entregue. En cuanto {source} tiene sysadmin en la instancia '
                                            'MSSQL de {target}, puede cargar un ensamblado CLR (.NET) '
                                            'directamente en la memoria de SQL Server como un literal '
                                            'hexadecimal (no se escribe ningún fichero en disco, lo que '
                                            'esquiva el antivirus que actúa en la escritura) y usarlo para '
                                            "lanzar una coerción de tipo 'potato' (por ejemplo, una coerción "
                                            'local de RPCSS o de DCOM/BITS) que produce un token de SYSTEM, '
                                            'que SeImpersonate le permite asumir. El resultado es NT '
                                            'AUTHORITY\\SYSTEM en el servidor de bases de datos, es decir, '
                                            'control total del host, obtención de credenciales y uso de la '
                                            'cuenta de equipo para acciones en el dominio. Es la ruta '
                                            'clásica de MSSQL a SYSTEM y depende de que la cuenta de '
                                            'servicio de SQL siga teniendo SeImpersonatePrivilege (la '
                                            'variante de robo de tokens cubre el caso en que se ha '
                                            'retirado). El requisito es tener sysadmin en la instancia de '
                                            'SQL Server.',
                                    'short': '{source} escala de sysadmin de MSSQL en {target} a NT '
                                             'AUTHORITY\\SYSTEM abusando del SeImpersonatePrivilege de la '
                                             'cuenta de servicio de SQL. Un código cargado en la memoria '
                                             'de SQL Server obtiene un token de SYSTEM, que la cuenta de '
                                             'servicio puede después asumir.',
                                    'remediation': ['Cierre primero la entrada. Reduzca al mínimo la pertenencia a '
                                                    'sysadmin de SQL (revise sys.server_role_members), '
                                                    'revoque EXECUTE sobre xp_cmdshell en la base de datos '
                                                    'master a todo inicio de sesión que no administre el '
                                                    'servidor y retire la credencial proxy de xp_cmdshell '
                                                    'donde no se necesite (EXEC '
                                                    'sp_xp_cmdshell_proxy_account NULL;).',
                                                    'Mantenga deshabilitados xp_cmdshell y la integración '
                                                    'CLR salvo que se necesiten de forma explícita (EXEC '
                                                    "sp_configure 'xp_cmdshell',0; EXEC sp_configure 'clr "
                                                    "enabled',0; RECONFIGURE;), para que una cuenta que "
                                                    'llega al servidor no pueda lanzar comandos del sistema '
                                                    'operativo ni cargar un ensamblado en memoria.',
                                                    'Retirar SeImpersonatePrivilege de la cuenta de servicio '
                                                    'de SQL Server no cierra esta ruta por sí solo, porque el token '
                                                    'de inicio de sesión almacenado del servicio se puede '
                                                    'seguir recuperando para llegar a SYSTEM. Ejecute el '
                                                    'servicio con una cuenta de servicio administrada de '
                                                    'grupo con pocos privilegios y una sesión de inicio '
                                                    'aislada, y mantenga el host de base de datos con todos '
                                                    'los parches para cerrar las primitivas de coerción '
                                                    'local.',
                                                    'Supervise los eventos con ID 4688 (creación de procesos '
                                                    'con la cuenta de servicio de SQL) y 7045, y las '
                                                    'entradas del log de errores de SQL sobre cambios de '
                                                    'configuración de CLR o xp_cmdshell, que indican que se '
                                                    'está preparando la escalada.']},
 'mssql_token_theft_escalation': {'_src': {'long': '15b10b0d7926',
                                           'short': '128d1b90b32e',
                                           'remediation': '8fcd86b11bb0'},
                                  'long': 'En cuanto {source} tiene sysadmin en la instancia MSSQL de '
                                          '{target}, puede ejecutar comandos del sistema operativo como la '
                                          'cuenta de servicio de SQL Server. La escalada local habitual a '
                                          'SYSTEM se apoya en el SeImpersonatePrivilege de la cuenta de '
                                          "servicio (una técnica 'potato'), pero los administradores a veces "
                                          'retiran ese privilegio como medida de bastionado. Esta técnica '
                                          'escala igualmente. En lugar de necesitar SeImpersonate, recupera '
                                          'un token con privilegios de una sesión de inicio compartida en el '
                                          'host (el enfoque de Forshaw de 2020 basado en tokens de sesiones '
                                          'de inicio compartidas) y lo suplanta para llegar a NT '
                                          'AUTHORITY\\SYSTEM. SYSTEM en el servidor de bases de datos supone '
                                          'el control total del host, con lectura de sus secretos LSA, '
                                          'volcado de credenciales en caché y uso de su cuenta de equipo '
                                          'para acciones posteriores en el dominio. Es una ruta de escalada '
                                          'distinta precisamente porque sobrevive al bastionado habitual de '
                                          "'hemos retirado SeImpersonate del servicio de SQL'. El requisito "
                                          'es tener sysadmin (o un foothold equivalente de ejecución de '
                                          'código) en la instancia de SQL Server.',
                                  'short': 'Aunque se haya retirado SeImpersonatePrivilege del proceso de '
                                           'SQL Server, {source} escala a NT AUTHORITY\\SYSTEM en {target} '
                                           'recuperando un token de una sesión de inicio compartida.',
                                  'remediation': ['Ejecute el servicio de SQL Server con una cuenta de '
                                                  'servicio administrada de grupo con pocos privilegios y '
                                                  'mantenga deshabilitado xp_cmdshell (EXEC sp_configure '
                                                  "'xp_cmdshell',0; RECONFIGURE;), para que un foothold de "
                                                  'sysadmin no pueda lanzar desde el principio comandos del '
                                                  'sistema operativo como la cuenta de servicio.',
                                                  'Limite al mínimo la pertenencia al rol de servidor '
                                                  'sysadmin de SQL. Revísela (SELECT p.name FROM '
                                                  'sys.server_role_members r JOIN sys.server_principals p ON '
                                                  'r.member_principal_id = p.principal_id) y retire los '
                                                  'inicios de sesión de aplicación o de servicio que no la '
                                                  'necesiten.',
                                                  'Como esta ruta sobrevive a la retirada de SeImpersonate, '
                                                  'aísle además el host de SQL. Aplique la separación por '
                                                  'tiers para que en el servidor de bases de datos no exista '
                                                  'ninguna sesión de inicio con privilegios de la que un '
                                                  'atacante pueda robar un token, y aplique los últimos '
                                                  'parches del sistema operativo.',
                                                  'Supervise en el host de SQL los eventos con ID 4688 '
                                                  '(creación de procesos con la cuenta de servicio de SQL), '
                                                  '7045 (instalación de servicios) y 5145 (acceso a recursos '
                                                  'compartidos), además de las entradas del log de errores '
                                                  'de SQL sobre cambios de configuración de xp_cmdshell.']},
 'mssql_trustworthy_db_escalation': {'_src': {'long': '86f63e20f95c',
                                              'short': 'cff64e9c679d',
                                              'remediation': '70ad0036d6ea'},
                                     'long': 'Cuando la propiedad TRUSTWORTHY de una base de datos está '
                                             'activada y la base de datos pertenece a un inicio de sesión '
                                             'miembro del rol de servidor sysadmin, desaparece la frontera '
                                             'de seguridad entre la base de datos y la instancia. {source}, '
                                             'con derechos db_owner en esa base de datos (o capacidad para '
                                             "ejecutar EXECUTE AS USER = 'dbo'), puede suplantar al usuario "
                                             'dbo. Como dbo se asigna al inicio de sesión propietario con '
                                             'sysadmin y TRUSTWORTHY permite que el contexto de suplantación '
                                             'pase al ámbito del servidor, el contexto suplantado tiene '
                                             'sysadmin efectivo sobre toda la instancia. Con sysadmin '
                                             'efectivo, {source} puede añadirse al rol sysadmin, habilitar '
                                             'xp_cmdshell y ejecutar comandos del sistema operativo en '
                                             '{target}. La escalada se confirma en la práctica cuando '
                                             "IS_SRVROLEMEMBER('sysadmin') devuelve 1 dentro del contexto de "
                                             'suplantación. Se trata de un fallo de configuración '
                                             '(TRUSTWORTHY más un propietario sysadmin) y no de un error del '
                                             'protocolo. La corrección consiste en eliminar una de las dos '
                                             'condiciones. El requisito es tener db_owner (o equivalente) en '
                                             'una base de datos que cumpla ambas condiciones.',
                                     'short': 'Una base de datos TRUSTWORTHY propiedad de un sysadmin en '
                                              '{target} permite que {source}, con derechos db_owner, '
                                              'suplante a dbo y obtenga sysadmin efectivo de SQL mediante '
                                              'EXECUTE AS.',
                                     'remediation': ['Desactive TRUSTWORTHY en todas las bases de datos que '
                                                     'no lo necesiten estrictamente (ALTER DATABASE <db> SET '
                                                     'TRUSTWORTHY OFF;). Basta con esto para romper la '
                                                     'escalada, y la mayoría de las bases de datos nunca lo '
                                                     'necesitan.',
                                                     'Donde TRUSTWORTHY sea realmente necesario, cambie el '
                                                     'propietario de la base de datos a un inicio de sesión '
                                                     'con pocos privilegios que NO sea miembro del rol '
                                                     'sysadmin (ALTER AUTHORIZATION ON DATABASE::<db> TO '
                                                     '<low_priv_login>;), para que suplantar a dbo no '
                                                     'otorgue derechos a nivel de servidor.',
                                                     'Revise las dos condiciones a la vez en toda la '
                                                     'instancia con SELECT d.name, d.is_trustworthy_on, '
                                                     'sp.name FROM sys.databases d JOIN '
                                                     'sys.server_principals sp ON d.owner_sid = sp.sid WHERE '
                                                     'd.is_trustworthy_on = 1; y corrija cada fila.',
                                                     'Mantenga deshabilitado xp_cmdshell y reduzca al mínimo '
                                                     'las concesiones de db_owner. Supervise el log de '
                                                     'errores de SQL y Extended Events en busca de llamadas '
                                                     'ALTER SERVER ROLE / sp_addsrvrolemember que indiquen '
                                                     'que se está usando la escalada.']},
 'nopac': {'_src': {'long': '676440c92bb4', 'short': 'a9a8c68cd5a0', 'remediation': '05ab20eb1cb3'},
           'long': 'noPac encadena dos fallos de Kerberos, CVE-2021-42278 (suplantación de sAMAccountName) y '
                   'CVE-2021-42287 (confusión de tickets en el KDC). Por defecto cualquier usuario '
                   'autenticado puede crear cuentas de equipo (ms-DS-MachineAccountQuota vale 10). {source} '
                   '({source_type}) crea una cuenta de equipo y cambia su sAMAccountName para que coincida '
                   "con el nombre de un controlador de dominio, pero sin el '$' final. Solicita un TGT para "
                   'ese nombre y después elimina o renombra la cuenta. Cuando presenta el TGT para obtener '
                   'un ticket de servicio S4U2self, el KDC no encuentra el nombre exacto y prueba añadiendo '
                   "'$', con lo que lo resuelve al controlador de dominio real y emite un ticket de servicio "
                   'cuyo PAC identifica a quien lo solicita como el controlador de dominio. El atacante usa '
                   'ese ticket para actuar con privilegios de controlador de dominio contra {target}, '
                   'normalmente para replicar secretos del directorio. Como la técnica manipula y elimina '
                   'cuentas del dominio, ADscan informa de la exposición pero no la ejecuta.',
           'short': '{source} crea una cuenta de equipo, la renombra para suplantar a un controlador de '
                    'dominio y solicita un ticket de servicio que da acceso de nivel de administrador del '
                    'dominio a {target}.',
           'remediation': ['Aplique en todos los controladores de dominio las actualizaciones acumulativas '
                           'de noviembre de 2021 (KB5008102, KB5008380, KB5008602), que corrigen '
                           'CVE-2021-42278 y CVE-2021-42287.',
                           (
                               "Establezca ms-DS-MachineAccountQuota en 0 para que los usuarios "
                               "normales no puedan crear la cuenta de equipo de la que depende el "
                               "ataque (Set-ADDomain -Identity <domain> -Replace "
                               "@{'ms-DS-MachineAccountQuota'=0}), y delegue la creación de equipos "
                               "en un grupo de administración definido."
                           ),
                           'Audite la creación de cuentas de equipo y los cambios de sAMAccountName (eventos '
                           'con ID 4741 y 4781) para detectar un intento de suplantación.',
                           'Añada las cuentas con privilegios a Protected Users y supervise anomalías en '
                           'tickets de Kerberos (eventos con ID 4768 / 4769) que hagan referencia a cuentas '
                           'de equipo renombradas.']},
 'ntlmv1enabled': {'_src': {'remediation': '9abac5ab7f8d'},
                   'remediation': ['Revise LmCompatibilityLevel en todo el parque (reg query '
                                   'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v LmCompatibilityLevel).',
                                   "Configure mediante GPO 'Network security: LAN Manager authentication "
                                   "level' con el valor 'Send NTLMv2 response only. Refuse LM & NTLM'.",
                                   'Deshabilite el uso de NTLMv1 como alternativa y supervise el evento con '
                                   'ID 4624 con Authentication Package = NTLM V1.']},
 'owns': {'_src': {'long': '3c2e7a5d6588', 'short': 'ea60d6476c31', 'remediation': '93b93f41f4d9'},
          'long': 'En Active Directory, el propietario de un objeto tiene de forma implícita los derechos '
                  'WRITE_DAC y READ_CONTROL con independencia de la DACL del objeto, así que siempre puede '
                  'leer y reescribir los permisos del propio objeto. Por eso, cuando {source} '
                  '({source_type}) es propietario de {target}, puede concederse cualquier derecho explícito '
                  'que quiera (FullControl / GenericAll) editando la DACL y, a partir de ahí, aplicar la '
                  'técnica que ese derecho habilita, ya sea restablecer la contraseña de un usuario, '
                  'configurar RBCD en un equipo, añadir una credencial de clave para PKINIT o, si el destino '
                  'es el objeto de dominio, concederse los derechos de replicación para DCSync. La propiedad '
                  'equivale en la práctica a GenericAll, pero es fácil pasarla por alto porque no figura '
                  'como una ACE en la DACL. Es el campo de propietario del descriptor de seguridad. Una '
                  'propiedad inesperada sobre un objeto sensible (un usuario con privilegios, un equipo, una '
                  'unidad organizativa o la raíz del dominio) es un hallazgo de control directo.',
          'short': '{source} es el PROPIETARIO de {target}, y el propietario de un objeto siempre puede '
                   'reescribir su DACL, así que la propiedad equivale a un control total implícito sobre '
                   '{target}.',
          'remediation': ['Lea el propietario del objeto y, si no es el correcto, devuélvalo a la entidad de '
                          'seguridad administrativa adecuada. Use Set-Acl sobre la ruta de AD tras definir '
                          'el propietario con '
                          "$acl.SetOwner([System.Security.Principal.NTAccount]'{netbios_domain}\\Domain "
                          'Admins\'), o bien dsacls "{target_dn}" /takeownership.',
                          'Investigue cómo se adquirió la propiedad. Un objeto creado por una cuenta con '
                          'pocos privilegios pertenece por defecto a esa cuenta, y el origen habitual es una '
                          'ACE de Creator Owner o un derecho de creación delegado en la unidad organizativa '
                          'padre. Corrija la delegación para que los objetos nuevos pertenezcan a un grupo '
                          'administrativo.',
                          'En los contenedores sensibles, defina el propietario predeterminado en la unidad '
                          'organizativa padre y habilite la herencia, para que los objetos nuevos '
                          'pertenezcan al grupo administrativo previsto y no a quien ejecutó el asistente.',
                          'Revise periódicamente la propiedad de los usuarios con privilegios, los equipos, '
                          'las unidades organizativas y la raíz del dominio, y genere alertas ante '
                          'modificaciones del campo de propietario de objetos de Tier 0 (evento con ID '
                          '5136).']},
 'passwordinshare': {'_src': {'long': '91b687a31dad', 'short': '01a76bc0f906', 'remediation': '98ddc30b2da8'},
                     'long': 'Los ficheros que se dejan en recursos compartidos de red, como exportaciones '
                             'de configuración, scripts de despliegue, copias de seguridad y documentación '
                             'antigua, contienen con frecuencia credenciales en texto claro, claves de API o '
                             'cadenas de conexión que quedaron ahí durante el aprovisionamiento o la '
                             'resolución de incidencias. A diferencia de un almacén de secretos gestionado, '
                             'rara vez se revisa lo que se acumula en un recurso compartido con el tiempo, '
                             'así que una credencial que se dejó ahí hace años puede seguir vigente y '
                             'utilizable hoy. {share_secret_access_clause}',
                     'short': '{actor} recuperó una credencial almacenada en un fichero de un recurso '
                              'compartido SMB. {share_secret_access_clause}',
                     'remediation': ['{share_secret_access_removal}',
                                     '{share_secret_account_hardening}',
                                     '{share_secret_file_removal}',
                                     '{share_secret_rotation}']},
 'passwordspray': {'_src': {'long': '42159ae2d763', 'short': '966d5fe8eb90', 'remediation': '2ca0e0d3c547'},
                   'long': 'Probar contraseñas por fuerza bruta contra una sola cuenta la bloquea en pocos '
                           'intentos. El password spraying invierte el planteamiento. Se prueba una única '
                           'contraseña candidata (una estación y un año como Summer2024!, un valor como '
                           'Welcome1, el nombre de la empresa o una contraseña vacía o predeterminada) '
                           'contra toda la lista de usuarios, y cada cuenta se prueba una sola vez por '
                           'ronda. Como las rondas se espacian para respetar el lockoutThreshold y la '
                           'ventana de observación del dominio, badPwdCount nunca sube lo suficiente para '
                           'bloquear ninguna cuenta, así que el ataque pasa desapercibido desde el punto de '
                           'vista de cada usuario. En un directorio grande casi siempre hay al menos una '
                           'cuenta cuyo titular eligió una contraseña débil o una predeterminada que nunca '
                           'cambió, lo que convierte el password spraying en un vector de entrada fiable '
                           'para un atacante sin autenticar o con pocos privilegios. El único requisito es '
                           'una lista válida de nombres de usuario, y obtenerla cuesta poco, porque una '
                           'enumeración LDAP anónima o autenticada del directorio devuelve todos los '
                           'sAMAccountName. En esta ruta, {actor} usa ese foothold contra {target}.',
                   'short': 'El password spraying prueba UNA contraseña habitual contra MUCHAS cuentas sin '
                            'superar el umbral de bloqueo, así que una sola contraseña débil o '
                            'predeterminada en cualquier parte del dominio da un foothold sin bloquear a '
                            'nadie.',
                   'remediation': ['Imponga una directiva de contraseñas fuerte y prohíba las contraseñas '
                                   'habituales y estacionales. Donde esté disponible Azure AD Password '
                                   'Protection (o una lista local de contraseñas prohibidas), despliéguelo '
                                   'para rechazar valores como Welcome1 y Summer2024!, y revise la '
                                   'configuración actual con Get-ADDefaultDomainPasswordPolicy.',
                                   'Configure mediante GPO una directiva de bloqueo de cuentas razonable '
                                   '(Computer Configuration > Policies > Windows Settings > Security '
                                   'Settings > Account Policies > Account Lockout Policy), con un umbral de '
                                   'bloqueo y una ventana de observación lo bastante larga para frenar el '
                                   'password spraying, ajustada frente a la denegación de servicio por '
                                   'bloqueo para que un ataque no pueda bloquear sin esfuerzo todo el '
                                   'directorio.',
                                   'Exija autenticación multifactor en todos los servicios accesibles desde '
                                   'el exterior (VPN, correo web, acceso remoto, puntos de federación), para '
                                   'que una contraseña adivinada no baste por sí sola para acceder.',
                                   'Supervise los eventos de seguridad 4625 (inicio de sesión fallido) y '
                                   '4771 (fallo de preautenticación de Kerberos) en busca de la firma del '
                                   'password spraying (muchas cuentas de destino distintas, un solo origen, '
                                   'una contraseña, todo dentro de una ventana de observación) y genere '
                                   'alertas sobre ese patrón en lugar de sobre el recuento de fallos por '
                                   'cuenta.']},
 'petitpotam': {'_src': {'long': '00358b296746', 'short': 'ea687693fa0e', 'remediation': 'b566f43979f6'},
                'long': 'PetitPotam abusa del protocolo remoto del sistema de cifrado de archivos '
                        '(MS-EFSRPC). Su método EfsRpcOpenFileRaw y otros relacionados reciben una ruta de '
                        'fichero, y cuando esa ruta apunta a una UNC controlada por el atacante '
                        '(\\\\attacker\\share\\file), el equipo atacado {target} se conecta de vuelta y se '
                        'autentica con su propia cuenta de equipo. {source} ({source_type}) invoca el método '
                        'de coerción contra {target} (originalmente a través de la canalización con nombre '
                        '\\PIPE\\lsarpc, accesible incluso sin autenticar en los primeros hosts sin '
                        'parchear) y captura la autenticación entrante. Después hace relay de esa '
                        'autenticación de la cuenta de equipo, en el caso clásico hacia un punto de '
                        'inscripción web de AD CS (ESC8), para obtener un certificado de la víctima. Si la '
                        'víctima es un controlador de dominio, el caso más grave, una primitiva de coerción '
                        'se convierte en el compromiso del dominio.',
                'short': '{source} puede forzar a {target} a autenticarse en un host elegido por el atacante '
                         'a través de MS-EFSRPC, y capturar las credenciales del equipo víctima o hacer '
                         'relay de ellas.',
                'remediation': ['Aplique las actualizaciones de Windows vigentes que corrigen la coerción '
                                'por EFSRPC y siga la guía de Microsoft en KB5005413 para protegerse frente '
                                'a ataques de relay NTLM.',
                                'Habilite la firma SMB en todo el parque y exija la firma LDAP junto con el '
                                'channel binding en los controladores de dominio, para que no se pueda hacer '
                                'relay de una autenticación forzada.',
                                'Despliegue filtros RPC que bloqueen la interfaz MS-EFSRPC desde redes no '
                                'confiables (netsh rpc filter) donde no se necesite la administración remota '
                                'de EFS.',
                                'Donde sea viable, deshabilite NTLM en favor de Kerberos, para que una '
                                'autenticación forzada no deje nada de lo que hacer relay, y retire la '
                                'inscripción web HTTP de AD CS (el destino de relay habitual).']},
 'printerbug': {'_src': {'long': '11947a69711c', 'short': '2e7ebe26f080', 'remediation': 'de5fe49ff2e3'},
                'long': 'PrinterBug abusa del protocolo remoto del sistema de impresión (MS-RPRN). Su método '
                        'RpcRemoteFindFirstPrinterChangeNotificationEx permite que un cliente pida a un '
                        'servidor de impresión que le notifique los cambios de impresión en una ruta UNC. '
                        'Cuando esa ruta la controla el atacante (\\\\attacker\\...), el servidor de '
                        'impresión {target} se conecta de vuelta y se autentica con su cuenta de equipo. '
                        'Cualquier host con el servicio Cola de impresión (Print Spooler) es explotable, y '
                        'ese servicio está habilitado por defecto en muchos servidores, incluidos los '
                        'controladores de dominio. {source} ({source_type}) provoca la llamada de vuelta '
                        'contra {target} a través de la canalización con nombre \\PIPE\\spoolss y captura la '
                        'autenticación de la cuenta de equipo. Después hace relay de ella (por ejemplo hacia '
                        'AD CS con ESC8, o hacia LDAP para configurar la delegación restringida basada en '
                        'recursos) para escalar hacia {target}.',
                'short': '{source} puede forzar a {target} a autenticarse en un host elegido por el atacante '
                         'a través del protocolo remoto del sistema de impresión (MS-RPRN), y capturar las '
                         'credenciales del equipo víctima o hacer relay de ellas.',
                'remediation': ['Deshabilite el servicio Cola de impresión en todos los servidores que no '
                                'necesiten imprimir, sobre todo en los controladores de dominio, con '
                                'Set-Service -Name Spooler -StartupType Disabled; Stop-Service Spooler.',
                                'Donde el servicio de cola de impresión deba seguir en marcha, despliegue la '
                                "GPO 'Allow Print Spooler to accept client connections' con el valor "
                                'Disabled para bloquear las notificaciones de impresión remotas.',
                                'Habilite la firma SMB y exija la firma LDAP junto con el channel binding, '
                                'para que no se pueda hacer relay de una autenticación forzada de una cuenta '
                                'de equipo.',
                                'Priorice Kerberos frente a NTLM y retire la inscripción web HTTP de AD CS, '
                                'para que los destinos de relay habituales no estén disponibles.']},
 'printnightmare': {'_src': {'long': '0e67ac814b39', 'short': '58b3c8c29422', 'remediation': 'c99e5ffd2573'},
                    'long': 'PrintNightmare (CVE-2021-34527, junto con CVE-2021-1675) es un fallo del '
                            'servicio Cola de impresión (Print Spooler) de Windows. El método '
                            'RpcAddPrinterDriverEx no valida correctamente que quien añade un controlador de '
                            'impresora tenga el privilegio necesario, así que un usuario autenticado puede '
                            "hacer que el servicio cargue una DLL arbitraria como 'controlador' desde una "
                            'ruta local o remota. Como el servicio se ejecuta como SYSTEM, el código cargado '
                            'se ejecuta con todos los privilegios locales. Supone una escalada de '
                            'privilegios local en el host y ejecución remota de código cuando se ataca el '
                            'servicio vulnerable a través de la red. {source} ({source_type}) explota el '
                            'servicio de cola de impresión de {target} para ejecutar código como SYSTEM, y '
                            'en un controlador de dominio eso es el compromiso inmediato del dominio. Cargar '
                            'un controlador en un servicio SYSTEM en funcionamiento es disruptivo y puede '
                            'desestabilizar el host, así que ADscan informa de la exposición pero no la '
                            'ejecuta.',
                    'short': '{source} puede abusar de la Cola de impresión de {target} para cargar un '
                             'controlador proporcionado por el atacante y ejecutar código como SYSTEM, u '
                             'obtener ejecución de código en un servicio de cola de impresión remoto.',
                    'remediation': ['Deshabilite el servicio Cola de impresión en todos los servidores que '
                                    'no necesiten imprimir, sobre todo en los controladores de dominio '
                                    '(Set-Service -Name Spooler -StartupType Disabled; Stop-Service '
                                    'Spooler).',
                                    'Aplique las actualizaciones de seguridad de CVE-2021-34527 e imponga la '
                                    'GPO de restricciones de Point and Print para que solo los '
                                    'administradores puedan instalar controladores de impresora '
                                    '(RestrictDriverInstallationToAdministrators = 1).',
                                    'Donde el servicio de cola de impresión deba seguir en marcha, bloquee '
                                    "las conexiones remotas con la GPO 'Allow Print Spooler to accept client "
                                    "connections' con el valor Disabled.",
                                    'Supervise los eventos de carga de controladores del servicio de cola de '
                                    'impresión (Microsoft-Windows-PrintService, evento con ID 316), que '
                                    'indican que se ha añadido un controlador inesperado.']},
 'privilegedgroupcontrol': {'_src': {'long': '8e79ed8f304d',
                                     'short': '92868de7cc83',
                                     'remediation': '4baa7d8e8e2b'},
                            'long': 'Algunas pertenencias a grupos SON en sí el compromiso, y no queda '
                                    'ningún paso de explotación una vez dentro del grupo. Cuando {source} '
                                    '({source_type}) pertenece a un grupo de control con privilegios '
                                    'terminal (Domain Admins, Enterprise Admins, BUILTIN\\Administrators u '
                                    'otro grupo cuyos derechos controlan directamente {target}), la propia '
                                    'pertenencia otorga el control. Un administrador del dominio ya puede '
                                    'actuar contra cualquier objeto del dominio, así que no hay ningún '
                                    'ataque aparte que ejecutar. Esta relación existe en el grafo para hacer '
                                    'explícito ese control en lugar de dejarlo implícito, y registra que la '
                                    'ruta ha llegado a una entidad de seguridad cuya pertenencia a grupos ya '
                                    'controla el destino. El riesgo no es una técnica que detectar sino una '
                                    'pertenencia que justificar. Cada miembro de un grupo así equivale en la '
                                    'práctica a Tier 0 dentro del ámbito que controla el grupo, por lo que '
                                    'una pertenencia inesperada o anidada a estos grupos es en sí el '
                                    'hallazgo. La remediación consiste en higiene de pertenencias, no en '
                                    'parchear un protocolo.',
                            'short': '{source} es miembro de un grupo con privilegios terminal que controla '
                                     'directamente {target}, así que tiene ese control por pertenencia sin '
                                     'necesidad de ninguna técnica adicional.',
                            'remediation': ['Revise la pertenencia recursiva de cada grupo con privilegios '
                                            'terminal y retire las cuentas que no necesiten una pertenencia '
                                            "permanente, con Get-ADGroupMember -Identity 'Domain Admins' "
                                            '-Recursive (repítalo para Enterprise Admins, Schema Admins y '
                                            'BUILTIN\\Administrators).',
                                            'Elimine los grupos anidados dentro de los grupos de Tier 0, '
                                            'para que un único grupo de un tier inferior no pueda otorgar de '
                                            'forma silenciosa derechos de Domain Admin. Los grupos con '
                                            'privilegios solo deben contener cuentas de administración '
                                            'dedicadas y revisadas una a una.',
                                            'Adopte un acceso con privilegios just-in-time o limitado en el '
                                            'tiempo (Privileged Access Management), para que las cuentas se '
                                            'añadan a los grupos de Tier 0 solo mientras dure una tarea y la '
                                            'pertenencia permanente quede casi vacía.',
                                            'Proteja los grupos con el mecanismo AdminSDHolder / SDProp y '
                                            'genere alertas ante los eventos con ID 4728/4756 (miembro '
                                            'añadido a un grupo global o universal con seguridad habilitada) '
                                            'en cualquier grupo de Tier 0.']},
 'raisechild': {'_src': {'long': 'c34637e94e04', 'short': 'fd02fddc41d1', 'remediation': '26d2b5a2e0d1'},
                'long': 'Dentro de un mismo bosque, un dominio secundario y su dominio primario comparten la '
                        'clave de confianza entre territorios, y el bosque es una única frontera de '
                        'seguridad. Por eso, el compromiso total de un dominio secundario proporciona el '
                        'material necesario para hacerse con la raíz del bosque. {source}, tras comprometer '
                        'el dominio secundario (y obtener su clave krbtgt), forja un TGT entre territorios '
                        'y, como el filtrado de SID no se aplica dentro de un bosque, inyecta el SID de '
                        'Enterprise Admins de la raíz del bosque en el campo de historial de SID del ticket. '
                        'Cuando se presenta al dominio primario, ese ticket se acepta como el de un miembro '
                        'de Enterprise Admins, lo que otorga el control de la raíz del bosque y, con él, de '
                        'todo el bosque. Es la escalada canónica de dominio secundario a primario mediante '
                        'historial de SID. No es un error de configuración que se pueda parchear sino una '
                        'propiedad estructural del modelo de confianza del bosque, y precisamente por eso la '
                        'verdadera frontera de seguridad es el bosque y no el dominio, y cada dominio '
                        'secundario debe administrarse con el mismo nivel de exigencia que la raíz. El '
                        'requisito es el compromiso total del dominio secundario (su clave krbtgt).',
                'short': '{source} escala desde un dominio secundario comprometido a la raíz del bosque '
                         'forjando un ticket entre territorios que inyecta el historial de SID con '
                         'privilegios de la raíz del bosque, usando la clave de confianza compartida del '
                         'bosque.',
                'remediation': ['Administre cada dominio secundario con el mismo nivel de exigencia de Tier '
                                '0 que la raíz del bosque. La frontera de seguridad es el bosque y no el '
                                'dominio, así que el compromiso de un dominio secundario es el compromiso '
                                'del bosque, y no hay ninguna ACL ni configuración de confianza que los '
                                'separe.',
                                'Tras cualquier sospecha de compromiso de un dominio secundario, restablezca '
                                'dos veces la contraseña de krbtgt de ese dominio y trate la raíz del bosque '
                                'como posiblemente comprometida. Cambie también las credenciales de Tier 0 '
                                'de la raíz del bosque y su krbtgt.',
                                'Reduzca al mínimo el número de dominios del bosque, porque cada dominio '
                                'secundario adicional es una ruta más hacia la raíz. Valore consolidar en un '
                                'único dominio donde el modelo de varios dominios no sea necesario.',
                                'Supervise en los controladores de dominio de la raíz del bosque los tickets '
                                'entre territorios (eventos con ID 4768/4769) que lleven historial de SID de '
                                'Enterprise Admins y la replicación (evento 4662) iniciada por una entidad '
                                'de seguridad de un dominio secundario.']},
 'readgmsapassword': {'_src': {'long': '9ee067bb3bdb',
                               'short': '9bacd7847be6',
                               'remediation': '6ff4831f9047'},
                      'long': 'ReadGMSAPassword permite que {source} lea el atributo msDS-ManagedPassword de '
                              'la cuenta de servicio administrada de grupo {target}, lo que le da el blob de '
                              'la contraseña actual. Después, {source} deriva el hash NT y suplanta '
                              'directamente a {target}.',
                      'short': '{source} puede obtener la contraseña administrada de la gMSA {target}.',
                      'remediation': ['Quite {source} de msDS-GroupMSAMembership de {target}.',
                                      'Limite las entidades de seguridad que pueden obtener la contraseña de '
                                      'la gMSA a los hosts de servicio que realmente la necesitan.']},
 'readlapspassword': {'_src': {'long': 'a6847dadf7eb',
                               'short': 'e5922cc030ea',
                               'remediation': '469e6a425b0f'},
                      'long': 'La relación ReadLAPSPassword significa que {source} tiene el derecho Control '
                              'Access sobre el atributo ms-Mcs-AdmPwd (o ms-LAPS-Password) de {target}. A '
                              '{source} le basta con consultar el atributo por LDAP para obtener en texto '
                              'claro la contraseña del Administrador local y pivotar a {target}.',
                      'short': '{source} puede leer en AD la contraseña del administrador local de {target}.',
                      'remediation': ['Retire la ACE de Control Access sobre ms-Mcs-AdmPwd / '
                                      'ms-LAPS-Password que tiene {source} en {target}.',
                                      'Audite las lecturas LDAP de ms-LAPS-Password mediante el evento con '
                                      'ID 4662 con el GUID de LAPS.']},
 'scheduledtask': {'_src': {'long': 'e904a4769b89', 'short': '8cc49650c7b9', 'remediation': 'c33dbfe11a94'},
                   'long': 'El Programador de tareas de Windows puede registrar una tarea para que se '
                           'ejecute en el contexto de una sesión interactiva existente. Un atacante con '
                           'derechos de administrador en el host de la sesión lo usa como primitiva de '
                           'suplantación. Crea una tarea vinculada a la sesión de un usuario que tiene la '
                           'sesión iniciada en ese momento (por ejemplo, un operador con privilegios) y, '
                           'cuando la tarea se dispara, se ejecuta con el token y los privilegios de ese '
                           'usuario, sin que el atacante llegue a recuperar ninguna contraseña ni hash. Es '
                           'el abuso concreto detrás de una sesión de alto valor observada en un host. Con '
                           'administración local y la interfaz RPC del Programador de tareas basta para '
                           "convertir 'alguien con privilegios tiene la sesión iniciada aquí' en 'ahora "
                           "actúo como esa persona'. La técnica es un paso estándar de movimiento lateral o "
                           'de herencia de privilegios una vez que se controla un servidor miembro.',
                   'short': 'Con derechos de administrador en el host de la sesión, un atacante registra una '
                            'tarea programada cuya entidad de seguridad es la sesión de un usuario '
                            'conectado, así que la tarea se ejecuta como ese usuario y lo suplanta.',
                   'remediation': ['Limite los derechos de administrador local en el host (el requisito '
                                   'previo). Revíselos con Invoke-Command -ComputerName {target_hostname} '
                                   "-ScriptBlock { Get-LocalGroupMember -Group 'Administrators' } y retire "
                                   'todas las entidades de seguridad que no los necesiten.',
                                   'Aplique la separación por tiers, para que las cuentas con privilegios no '
                                   'mantengan sesiones interactivas en servidores miembro donde el '
                                   'compromiso de un administrador local podría suplantarlas mediante una '
                                   'tarea programada.',
                                   'Active el registro operativo del Programador de tareas y audite la '
                                   'creación de tareas (evento con ID 4698). Genere alertas ante tareas cuya '
                                   'entidad de seguridad sea la sesión de un usuario conectado y que no se '
                                   'hayan creado mediante un proceso de gestión de cambios.',
                                   "Añada las cuentas de alto valor a Protected Users y aplique GPO 'Deny "
                                   "log on locally' para los grupos de Tier 0 en los hosts que no son de "
                                   'Tier 0, para reducir el conjunto de sesiones que merece la pena '
                                   'suplantar.']},
 'spnjack': {'_src': {'long': 'e7e67da6c9ac', 'short': '4f1e934e9826', 'remediation': '480777093b41'},
             'long': 'El SPN-jacking abusa de la delegación restringida con transición de protocolo (el '
                     'indicador T2A4D / TrustedToAuthForDelegation) junto con el acceso de escritura a '
                     'nombres de entidad de seguridad de servicio. {source} ({source_type}) tiene entradas '
                     'en msDS-AllowedToDelegateTo además de TrustedToAuthForDelegation, lo que le permite '
                     'solicitar tickets, mediante S4U2Self y después S4U2Proxy, para los servicios concretos '
                     'de su lista de delegación y, lo más importante, solicitarlos como CUALQUIER usuario '
                     "(transición de protocolo). El 'jack' consiste en que un SPN no está ligado de forma "
                     'permanente a un host. Al mover el SPN que aparece en la lista de delegación desde su '
                     'propietario legítimo a {target}, el atacante hace que su derecho de delegación '
                     'existente se resuelva hacia {target}. Después realiza S4U para obtener un ticket de '
                     'servicio para {target} suplantando a un usuario con privilegios (por ejemplo, un '
                     'administrador del dominio) y consigue acceso con privilegios a ese host. Encadena una '
                     'manipulación de atributos (mover el SPN) con una delegación que la entidad de '
                     'seguridad ya tiene de forma legítima, así que no necesita la contraseña de la víctima '
                     'ni una concesión de delegación nueva.',
             'short': '{source} se apropia de un SPN delegado. Mueve a {target} el SPN hacia el que puede '
                      'delegar y después abusa de la delegación restringida con transición de protocolo '
                      '(S4U) para suplantar a cualquier usuario ante {target}.',
             'remediation': ['Enumere las cuentas configuradas para delegación restringida con transición de '
                             'protocolo y quite el indicador donde no sea necesario. Localícelas con '
                             'Get-ADObject -LDAPFilter '
                             "'(&(msDS-AllowedToDelegateTo=*)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' "
                             'y después ejecute Set-ADAccountControl -Identity <account> '
                             '-TrustedToAuthForDelegation $false.',
                             'Limite quién puede escribir servicePrincipalName, para que un atacante no '
                             'pueda mover un SPN a un destino. Revíselo con (Get-Acl '
                             '"AD:{target_dn}").Access | Where-Object { $_.ObjectType -eq '
                             "'f3a64788-5306-11d1-a9c5-0000f80367c1' } y revoque con dsacls las ACE de "
                             'escritura de quien no sea administrador.',
                             "Añada las cuentas sensibles al grupo Protected Users y active 'Account is "
                             "sensitive and cannot be delegated' (Set-ADAccountControl -AccountNotDelegated "
                             '$true), para que nunca puedan suplantarse mediante delegación.',
                             'Supervise el evento con ID 5136 para los cambios de servicePrincipalName y el '
                             'evento con ID 4769 para las solicitudes de tickets S4U2Proxy. Un usuario con '
                             'privilegios suplantado ante un host por una cuenta de servicio que delega es '
                             'la firma del SPN-jacking.']},
 'sqladmin': {'_src': {'long': '11734a37ba71', 'short': 'a42551e0ada3', 'remediation': '1273bccc2c25'},
              'long': 'El rol sysadmin de SQL Server supone el control total de la instancia de base de '
                      'datos. Permite leer y escribir en todas las bases de datos, reconfigurar el servidor '
                      'y, lo decisivo para comprometer el dominio, habilitar y ejecutar xp_cmdshell, que '
                      'lanza comandos del sistema operativo en {target} en el contexto de la cuenta de '
                      'servicio de SQL Server. Cuando {source} ({source_type}) es sysadmin en la instancia '
                      '(directamente, a través de un grupo de Windows asignado a un inicio de sesión '
                      'sysadmin o mediante una cadena de servidores vinculados), puede convertir el control '
                      'de la base de datos en ejecución de código en el host y, desde ahí, escalar a SYSTEM. '
                      'El rol sysadmin se concede a menudo de forma demasiado amplia (a una cuenta de '
                      'aplicación, a un grupo de Windows o asignando BUILTIN\\Administrators), así que este '
                      'acceso existe con frecuencia sin que nadie pretendiera que un administrador '
                      'alcanzable desde el dominio lo tuviera. Las escaladas posteriores (potato con '
                      'SeImpersonate, robo de tokens, abuso de una base de datos TRUSTWORTHY) parten todas '
                      'de este foothold. El requisito es un inicio de sesión sysadmin en la instancia de SQL '
                      'Server.',
              'short': '{source} tiene sysadmin sobre la instancia MSSQL de {target}, lo que le da el '
                       'control total del servidor de bases de datos y, mediante xp_cmdshell, ejecución de '
                       'comandos del sistema operativo en el host.',
              'remediation': ['Revise el rol de servidor sysadmin de SQL y retire todas las entidades de '
                              'seguridad que no lo necesiten, sobre todo inicios de sesión de aplicación, '
                              'grupos de Windows y cualquier asignación de BUILTIN\\Administrators. '
                              'Consúltelo con SELECT p.name FROM sys.server_role_members r JOIN '
                              'sys.server_principals p ON r.member_principal_id = p.principal_id WHERE '
                              "r.role_principal_id = SUSER_ID('sysadmin');.",
                              "Mantenga deshabilitado xp_cmdshell (EXEC sp_configure 'xp_cmdshell',0; "
                              'RECONFIGURE;) para que un foothold de sysadmin no pueda ejecutar comandos del '
                              'sistema operativo, y conceda a las aplicaciones el rol de base de datos '
                              'mínimo que necesiten en lugar de sysadmin.',
                              'Ejecute el servicio de SQL Server con una gMSA con pocos privilegios y '
                              'aplique la separación por tiers en el host de base de datos, para que ni '
                              'siquiera la ejecución en el sistema operativo como la cuenta de servicio '
                              'llegue a credenciales con privilegios.',
                              'Supervise los inicios de sesión de SQL añadidos al rol sysadmin y el evento '
                              'con ID 4688 en el host en busca de procesos hijo de xp_cmdshell, y genere '
                              'alertas ante llamadas a sp_addsrvrolemember que añadan un inicio de sesión a '
                              'sysadmin.']},
 'synclapspassword': {'_src': {'long': 'd63ef31dcb24',
                               'short': '8cd79dee22ea',
                               'remediation': 'fe548d0127d0'},
                      'long': 'Local Administrator Password Solution (LAPS) guarda la contraseña aleatoria '
                              'del administrador local de cada equipo unido al dominio en un atributo del '
                              'directorio del objeto de equipo, ms-Mcs-AdmPwd en el LAPS heredado o los '
                              'atributos msLAPS-Password / msLAPS-EncryptedPassword en Windows LAPS. El '
                              'acceso de lectura a ese atributo confidencial debería estar limitado a un '
                              'pequeño grupo de administradores, pero una ACL mal configurada puede '
                              'concedérselo a una entidad de seguridad más amplia. Cuando {source} '
                              '({source_type}) puede leer (o replicar) el atributo de LAPS de {target}, '
                              'recupera en texto claro la contraseña actual del administrador local de ese '
                              'host y puede iniciar sesión con todos los derechos de administración local, '
                              'para después volcar las credenciales en caché y seguir pivotando. Como la '
                              'contraseña está en el directorio, no hace falta ejecutar código en el '
                              'destino. Una sola ACE de lectura demasiado permisiva convierte el acceso al '
                              'directorio en el compromiso del host.',
                      'short': '{source} puede leer o replicar la contraseña del administrador local de '
                               '{target} gestionada por LAPS, y recuperar del directorio en texto claro la '
                               'credencial de administración local.',
                      'remediation': ['Revise la ACL de lectura del atributo de contraseña de LAPS en el '
                                      'objeto de equipo y retire todas las entidades de seguridad que no '
                                      'sean administradores autorizados, con Find-AdmPwdExtendedRights '
                                      '-Identity <OU> (LAPS heredado) o Find-LapsADExtendedRights -Identity '
                                      '<OU> (Windows LAPS).',
                                      'Migre el Microsoft LAPS heredado (ms-Mcs-AdmPwd, guardado en texto '
                                      'claro en el directorio) a Windows LAPS con almacenamiento cifrado de '
                                      'la contraseña (msLAPS-EncryptedPassword), para que el atributo no '
                                      'pueda leerse en texto claro ni siquiera mediante una ACE demasiado '
                                      'permisiva.',
                                      'Limite la delegación de lectura de LAPS por unidad organizativa al '
                                      'grupo de administración concreto responsable de esos hosts, nunca a '
                                      'grupos amplios como Authenticated Users, y vuelva a aplicar la '
                                      'delegación con Set-AdmPwdReadPasswordPermission / '
                                      'Set-LapsADReadPasswordPermission.',
                                      'Cambie de inmediato las contraseñas locales expuestas '
                                      '(Reset-AdmPwdPassword / Reset-LapsPassword) y revise el evento con ID '
                                      '4662 en busca de lecturas del atributo de LAPS por entidades de '
                                      'seguridad inesperadas.']},
 'unconstraineddelegation': {'_src': {'long': '664494e74442',
                                      'short': '82ef4ffb85a2',
                                      'remediation': '527699998925'},
                             'long': '{source} está marcado como TRUSTED_FOR_DELEGATION (delegación sin '
                                     'restricciones). Cualquier usuario que se autentique en {source}, '
                                     'incluidos los Domain Admins forzados mediante Printer Bug / '
                                     'PetitPotam, deja un TGT reenviable en el LSASS de {source}. El '
                                     'atacante vuelca ese TGT y pivota como ese usuario hacia {target}.',
                             'short': '{source} puede capturar el TGT de cualquier usuario que se autentique '
                                      'en él.',
                             'remediation': ['Quite TRUSTED_FOR_DELEGATION de {source} salvo que sea '
                                             'estrictamente necesario, y prefiera la delegación restringida '
                                             'o la basada en recursos.',
                                             'Añada las cuentas de Tier 0 a Protected Users o márquelas con '
                                             "'Account is sensitive and cannot be delegated'."]},
 'useraspass': {'_src': {'long': 'edb285255a70', 'short': '6fd0cd51cf97', 'remediation': '6b12d03506bf'},
                'long': 'Una clase habitual de credencial débil es la cuenta cuya contraseña es igual a su '
                        'nombre de usuario, o una variante cercana. El nombre de usuario es público, porque '
                        'una enumeración LDAP anónima o autenticada del directorio devuelve todos los '
                        'sAMAccountName, así que la contraseña ya se conoce en la práctica y no hace falta '
                        'descifrar nada. Probar el nombre de cada cuenta como su propia contraseña en toda '
                        'la lista de cuentas del dominio da un foothold, y si los intentos se espacian por '
                        'debajo de la ventana de observación de bloqueo, no se bloquea ni una sola cuenta. '
                        'Este patrón suele sobrevivir en cuentas de servicio, de prueba y predeterminadas '
                        'que se crearon deprisa y nunca se volvieron a revisar, por lo que sigue siendo un '
                        'vector de entrada fiable en directorios grandes o poco mantenidos. En esta ruta, '
                        '{actor} usa ese foothold contra {target}.',
                'short': 'La cuenta {target} usa su propio nombre de usuario como contraseña, así que basta '
                         'un único intento (el propio sAMAccountName) para autenticarse como la cuenta.',
                'remediation': ['Imponga una directiva de contraseñas que rechace el nombre de usuario o el '
                                'nombre de la cuenta como contraseña. Donde esté disponible Azure AD '
                                'Password Protection (o una lista local de contraseñas prohibidas), añada el '
                                'nombre de la cuenta y sus variantes habituales a la lista de prohibidas, y '
                                'revise la configuración actual con Get-ADDefaultDomainPasswordPolicy.',
                                'Realice una auditoría de credenciales para encontrar las cuentas cuya '
                                'contraseña coincide con su nombre de usuario y fuerce un restablecimiento '
                                'con Set-ADAccountPassword seguido de Set-ADUser -ChangePasswordAtLogon '
                                '$true, empezando por las cuentas de servicio, de prueba y predeterminadas, '
                                'que son las que más presentan este patrón.',
                                'Configure mediante GPO una directiva de bloqueo de cuentas (Computer '
                                'Configuration > Policies > Windows Settings > Security Settings > Account '
                                'Policies > Account Lockout Policy), con un umbral de bloqueo y una ventana '
                                'de observación lo bastante larga para frenar un password spraying '
                                'espaciado, ajustada para que un ataque no pueda bloquear sin esfuerzo todo '
                                'el directorio.',
                                'Exija autenticación multifactor en todos los servicios accesibles desde el '
                                'exterior (VPN, correo web, acceso remoto, puntos de federación), para que '
                                'adivinar el nombre como contraseña no baste por sí solo para acceder.',
                                'Supervise los eventos de seguridad 4625 (inicio de sesión fallido) y 4771 '
                                '(fallo de preautenticación de Kerberos) en busca de la firma del password '
                                'spraying (muchas cuentas de destino distintas desde un solo origen dentro '
                                'de una ventana de observación) y genere alertas sobre ese patrón en lugar '
                                'de sobre el recuento de fallos por cuenta.']},
 'userdescription': {'_src': {'long': 'babeb87bfb94', 'short': 'c81d11bdfcc4', 'remediation': '539fc0a46509'},
                     'long': 'Los administradores a veces anotan por comodidad una contraseña, una '
                             'contraseña temporal o una credencial de servicio en el atributo description o '
                             'info de una cuenta. Esos atributos los puede leer por defecto cualquier '
                             'usuario autenticado del dominio, y en algunos dominios también los enlaces '
                             'anónimos, así que el secreto queda expuesto en texto claro a cualquiera que '
                             'enumere el directorio. ADscan lee estos atributos por LDAP y verifica '
                             'cualquier valor recuperado contra el dominio para confirmar que el inicio de '
                             'sesión funciona. No hace falta escalar privilegios ni descifrar nada, porque '
                             'la credencial está en un campo que cualquiera puede leer. Sigue siendo un '
                             'vector de entrada de poco esfuerzo en dominios con poca higiene, y en esta '
                             'ruta {actor} usa un valor recuperado así contra {target}.',
                     'short': 'Hay una credencial en texto claro en el atributo LDAP description o info de '
                              '{target}, que devuelve cualquier lectura autenticada del directorio (y a '
                              'menudo también una anónima), así que la contraseña queda expuesta '
                              'directamente sin necesidad de descifrarla.',
                     'remediation': ['Revise el atributo description e info de todas las cuentas en busca de '
                                     'secretos guardados con Get-ADUser -Filter {Description -like "*"} '
                                     '-Properties Description, info | Select-Object SamAccountName, '
                                     'Description, info, y revise a mano cada resultado en busca de '
                                     'cualquier cosa que parezca una contraseña.',
                                     'Para cada credencial encontrada, vacíe el atributo (Set-ADUser '
                                     '-Identity <account> -Clear Description, info) y cambie de inmediato la '
                                     'contraseña expuesta con Set-ADAccountPassword. El valor debe '
                                     'considerarse comprometido, no solo ocultarse.',
                                     'Forme a los administradores para que nunca guarden contraseñas en '
                                     'atributos del directorio, y documente un almacén de secretos aprobado '
                                     '(un sistema de acceso con privilegios o de gestión de secretos) como '
                                     'el único lugar donde deben estar las credenciales de servicio.',
                                     'Donde sea viable, restrinja el acceso de lectura a los atributos '
                                     'sensibles. Retire la lectura LDAP anónima (dsHeuristics) y revise la '
                                     'ACL de lectura predeterminada para usuarios autenticados en las '
                                     'cuentas que contengan datos descriptivos sensibles.',
                                     'Programe la revisión de description e info para que se ejecute de '
                                     'forma periódica y detecte pronto un secreto recién añadido, y genere '
                                     'alertas ante lecturas del directorio de estos atributos mediante el '
                                     'evento con ID 4662 donde la auditoría de objetos esté habilitada.']},
 'writeaccountrestrictions': {'_src': {'long': 'b058b3c7ced7',
                                       'short': '2d26e8c24547',
                                       'remediation': '241dcb102f6b'},
                              'long': 'El conjunto de propiedades Account Restrictions agrupa varios '
                                      'atributos de control de la cuenta, y el acceso de escritura a él '
                                      'sobre un objeto de EQUIPO incluye la escritura de '
                                      'msDS-AllowedToActOnBehalfOfOtherIdentity, el atributo que configura '
                                      'la delegación restringida basada en recursos (RBCD). Cuando {source} '
                                      '({source_type}) puede escribir las restricciones de cuenta de '
                                      '{target}, puede hacer que ese atributo apunte a una cuenta de equipo '
                                      'que ya controla, lo que autoriza a esa cuenta controlada a suplantar '
                                      'a CUALQUIER usuario ante los servicios de {target} mediante S4U2Self '
                                      '+ S4U2Proxy. Después, el atacante solicita un ticket de servicio '
                                      'como, por ejemplo, un administrador del dominio para un servicio de '
                                      '{target} y obtiene acceso con privilegios al host. Si el atacante aún '
                                      'no tiene una cuenta de equipo, crea una (según lo que permita '
                                      'ms-DS-MachineAccountQuota) para usarla como delegada. Así, una ACE de '
                                      'escritura de atributos sobre un equipo se convierte en el compromiso '
                                      'total de ese equipo. El abuso necesita como delegada una cuenta '
                                      'controlada con un SPN, y la RBCD a través de un equipo que ya se '
                                      'controla funciona aunque MachineAccountQuota esté agotado.',
                              'short': '{source} puede escribir el conjunto de propiedades de restricciones '
                                       'de cuenta de {target}. En un objeto de equipo esto incluye '
                                       'msDS-AllowedToActOnBehalfOfOtherIdentity, lo que habilita la '
                                       'delegación restringida basada en recursos.',
                              'remediation': ['Enumere quién puede escribir el conjunto de propiedades de '
                                              'restricciones de cuenta en el equipo y retire las entidades '
                                              'de seguridad que no sean administrativas. Consúltelo con '
                                              '(Get-Acl "AD:{target_dn}").Access | Where-Object { '
                                              "$_.ObjectType -eq '4c164200-20c0-11d0-a768-00aa006e0529' }.",
                                              'Lea el atributo de RBCD y, si su valor es inesperado, '
                                              'vacíelo. Use Get-ADComputer {target_hostname} -Properties '
                                              'msDS-AllowedToActOnBehalfOfOtherIdentity y después '
                                              'Set-ADComputer {target_hostname} -Clear '
                                              'msDS-AllowedToActOnBehalfOfOtherIdentity.',
                                              'Establezca ms-DS-MachineAccountQuota en 0 (Set-ADDomain '
                                              "-Identity <domain> -Replace @{'ms-DS-MachineAccountQuota'=0}) "
                                              'para que un atacante no pueda crear una cuenta de equipo '
                                              'nueva que usar como delegada. Tenga en cuenta que esto no '
                                              'impide la RBCD a través de un equipo que ya se controla, así '
                                              'que la corrección de la ACE anterior es el control principal.',
                                              'Revise el evento con ID 5136 en busca de cambios en '
                                              'msDS-AllowedToActOnBehalfOfOtherIdentity y el evento con ID '
                                              '4769 en busca de solicitudes de tickets S4U2Proxy, y genere '
                                              'alertas ante delegaciones configuradas hacia una cuenta de '
                                              'equipo que no presta servicios.']},
 'writedacl': {'_src': {'long': '895f448362e7', 'short': '6d327a7b7823', 'remediation': 'd2efdf3fad57'},
               'long': 'WriteDACL permite que {source} modifique la lista de control de acceso discrecional '
                       '(DACL) de {target} ({target_type}). Un atacante añade una ACE que le concede control '
                       'total y después escala como si el objeto fuera suyo. {acl_abuse_clause}',
               'short': '{source} puede reescribir la ACL de {target} ({target_type}) y concederse el '
                        'control total.',
               'remediation': ['Retire la ACE WriteDACL que tiene {source} sobre {target} (nombre distintivo '
                               '`{target_dn}`). Consulte lo que {source} tiene ahora sobre el objeto con '
                               '`(Get-Acl "AD:\\{target_dn}").Access | Where-Object IdentityReference -like '
                               "'*{source_identity}*'` y después elimine esas entradas con `dsacls "
                               '"{target_dn}" /R "{netbios_domain}\\{source_identity}"`. Antes del cambio, '
                               'la entrada muestra ActiveDirectoryRights=WriteDacl, AccessControlType=Allow. '
                               'Después, la misma consulta no devuelve nada para esa entidad de seguridad.',
                               'Vuelva a conceder solo la delegación que la entidad de seguridad necesita de '
                               'verdad, nunca acceso de escritura al descriptor de seguridad del objeto. '
                               'WriteDACL permite apoderarse del objeto porque quien lo tiene puede '
                               'reescribir la DACL para añadir cualquier derecho que quiera, ya sea una ACE '
                               'GenericAll que le conceda el control total o, cuando {target} es el objeto '
                               'de dominio (o el de un controlador de dominio), los dos derechos de '
                               'replicación (DS-Replication-Get-Changes y DS-Replication-Get-Changes-All) '
                               'que autorizan un DCSync de todos los secretos del directorio, incluido '
                               'krbtgt. Use el asistente para delegación de control para una concesión '
                               'acotada en lugar de un WriteDacl amplio.',
                               'Elimine todo lo que la entidad de seguridad ya haya escrito a través de la '
                               'ACE antes de retirarla, o la toma de control sobrevivirá a la corrección. '
                               'Lea la ACL del objeto y busque las ACE que haya añadido con `(Get-Acl '
                               '"AD:\\{target_dn}").Access | Where-Object { $_.ActiveDirectoryRights -match '
                               "'GenericAll|WriteDacl|WriteOwner' -or $_.ObjectType -in "
                               "'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2','1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' "
                               '}`. Los dos GUID corresponden a los derechos de replicación Get-Changes y '
                               'Get-Changes-All, y cualquier resultado para una entidad de seguridad '
                               'distinta de Domain Admins, Enterprise Admins, Domain Controllers o SYSTEM '
                               'debe eliminarse con `dsacls "{target_dn}" /R '
                               '"{netbios_domain}\\<principal>"`.',
                               'Compruebe que ninguna otra entidad de seguridad tiene un control equivalente '
                               'sobre el mismo objeto con `(Get-Acl "AD:\\{target_dn}").Access | '
                               'Where-Object { $_.ActiveDirectoryRights -match '
                               "'GenericAll|WriteDacl|WriteOwner' -and $_.AccessControlType -eq 'Allow' }`. "
                               'Cualquier resultado distinto de Domain Admins, Enterprise Admins o SYSTEM es '
                               'el mismo hallazgo con otra entidad de seguridad.',
                               'Audite el cambio. El evento con ID 5136 registra la modificación de la lista '
                               'de control de acceso del objeto, y el evento con ID 4662 registra el propio '
                               'acceso de replicación del directorio. Ambos requieren que la auditoría de '
                               'acceso a DS esté habilitada en el contenedor.']},
 'writelogonscript': {'_src': {'long': 'd9d6e83e1562',
                               'short': '5db14ef1b075',
                               'remediation': 'f8ec760f9099'},
                      'long': 'El atributo scriptPath de un objeto de usuario indica un script de inicio de '
                              'sesión que la estación de trabajo ejecuta, en el contexto del usuario, en '
                              'cada inicio de sesión interactivo. Cuando {source} ({source_type}) puede '
                              'escribir scriptPath en {target}, hace que el atributo apunte a un script que '
                              'controla (colocado en el recurso compartido NETLOGON, que pueden leer los '
                              'usuarios autenticados, o en una ruta UNC accesible). La siguiente vez que '
                              '{target} inicia sesión, ese script se ejecuta con los privilegios de '
                              '{target}, lo que da al atacante ejecución de código como la víctima sin '
                              'conocer su contraseña. Es una primitiva que espera al inicio de sesión. El '
                              'payload se dispara cuando el usuario inicia sesión y no cuando el atacante '
                              'quiere, así que es paciente y no inmediata, y depende de que el destino '
                              'llegue a iniciar sesión y de que el atacante pueda escribir el contenido del '
                              'script en una ruta que la estación de trabajo vaya a leer. La exposición '
                              'procede de una ACE de escritura sobre el objeto de usuario combinada con '
                              'acceso de escritura a una ubicación de scripts de inicio de sesión.',
                      'short': '{source} puede establecer el scriptPath (script de inicio de sesión) de '
                               '{target} con contenido controlado por el atacante, así que la próxima vez '
                               'que {target} inicie sesión se ejecutará el código del atacante como ese '
                               'usuario.',
                      'remediation': ['Enumere quién puede escribir el atributo scriptPath del objeto de '
                                      'usuario y retire las entidades de seguridad que no sean '
                                      'administrativas. Consúltelo con (Get-Acl "AD:{target_dn}").Access | '
                                      "Where-Object { $_.ActiveDirectoryRights -match 'WriteProperty' }.",
                                      'Revoque la ACE de escritura problemática con dsacls (dsacls '
                                      '"{target_dn}" /R "{source_identity}") para que solo los '
                                      'administradores puedan definir scripts de inicio de sesión, y '
                                      'prefiera los scripts de inicio de sesión por directiva de grupo '
                                      'frente al scriptPath por usuario, para que el atributo no sea un '
                                      'objetivo de escritura en cada objeto.',
                                      'Proteja las ubicaciones de los scripts de inicio de sesión. Limite el '
                                      'acceso de escritura al recurso compartido NETLOGON (y a cualquier '
                                      'ruta UNC a la que haga referencia scriptPath) a los administradores, '
                                      'y revise su contenido en busca de ficheros inesperados.',
                                      'Revise el evento con ID 5136 en busca de cambios en el atributo '
                                      'scriptPath y supervise NETLOGON en busca de ficheros de script nuevos '
                                      'o modificados. Genere alertas cuando una entidad de seguridad no '
                                      'administrativa defina un scriptPath.']},
 'writeowner': {'_src': {'long': 'e7c239d1963b', 'short': '73373e26a258', 'remediation': '3bc00fdd2458'},
                'long': 'WriteOwner permite que {source} tome la propiedad de {target} ({target_type}). Una '
                        'vez que se ha hecho con la propiedad, el atacante reescribe la DACL a su antojo '
                        'para concederse el control total sobre el objeto. {acl_abuse_clause}',
                'short': '{source} puede tomar la propiedad de {target} ({target_type}) y concederse el '
                         'control total.',
                'remediation': ['Devuelva la propiedad de {target} a un grupo administrativo y después '
                                'retire la ACE WriteOwner que tiene {source}. El abuso es la propiedad, '
                                'porque el propietario puede reescribir la DACL a su antojo, así que primero '
                                'hay que recuperarla con `$acl = Get-Acl "AD:\\{target_dn}"; '
                                "$acl.SetOwner([System.Security.Principal.NTAccount]'{netbios_domain}\\Domain "
                                'Admins\'); Set-Acl "AD:\\{target_dn}" $acl`. Después elimine la ACE de la '
                                'entidad de seguridad con `dsacls "{target_dn}" /R '
                                '"{netbios_domain}\\{source_identity}"`. Antes del cambio, `(Get-Acl '
                                '"AD:\\{target_dn}").Owner` devuelve {source} (o un grupo que controla) y su '
                                'ACE muestra ActiveDirectoryRights=WriteOwner. Después, el propietario es '
                                'Domain Admins y la consulta no devuelve nada para esa entidad de seguridad.',
                                'Elimine todo lo que la entidad de seguridad ya haya hecho a través de la '
                                'propiedad antes de retirar el derecho, o la toma de control sobrevivirá a '
                                'la corrección. Mientras era propietaria de {target} pudo reescribir la '
                                'DACL, así que lea la ACL y elimine cualquier ACE que haya añadido. '
                                'Consúltelo con `(Get-Acl "AD:\\{target_dn}").Access | Where-Object { '
                                "$_.ActiveDirectoryRights -match 'GenericAll|WriteDacl|WriteOwner' -and "
                                "$_.AccessControlType -eq 'Allow' }`. Cualquier resultado para una entidad "
                                'de seguridad distinta de Domain Admins, Enterprise Admins, Domain '
                                'Controllers o SYSTEM debe eliminarse con `dsacls "{target_dn}" /R '
                                '"{netbios_domain}\\<principal>"`.',
                                'Vuelva a conceder solo la delegación que la entidad de seguridad necesita '
                                'de verdad, nunca WriteOwner (ni el control total). Use el asistente para '
                                'delegación de control, o una ACE acotada a nivel de atributo como `dsacls '
                                '"{target_dn}" /G "{netbios_domain}\\<group>:WP;description"`, para que la '
                                'delegación no pueda alcanzar la propiedad del objeto ni toda su DACL.',
                                'Añada {target} a Protected Users si es una cuenta, y mantenga los objetos '
                                'de Tier 0 fuera de las unidades organizativas a las que se aplica la '
                                'delegación ordinaria, para que una futura concesión amplia no pueda '
                                'alcanzarlos por herencia.',
                                'Audite el cambio. El evento con ID 5136 registra la modificación de la '
                                'lista de control de acceso y el cambio de propietario del objeto. Requiere '
                                'que la auditoría de acceso a DS esté habilitada en el contenedor.']},
 'writespn': {'_src': {'long': 'af16ddc9d206', 'short': 'b5b4ae8c5d9a', 'remediation': '366251f498fc'},
              'long': 'El acceso de escritura al atributo servicePrincipalName de una cuenta de destino es '
                      'una primitiva de Kerberoasting dirigido. El Kerberoasting normalmente solo funciona '
                      'contra cuentas que ya tienen un SPN, pero si {source} ({source_type}) puede ESCRIBIR '
                      'el atributo SPN de {target}, puede AÑADIR un SPN arbitrario a esa cuenta y después '
                      'solicitar un ticket de servicio (TGS-REP) para él. Como el ticket está cifrado con la '
                      'clave derivada de la contraseña de la cuenta de destino, el atacante lo crackea offline '
                      'para recuperar la contraseña y después puede eliminar el SPN que añadió para '
                      'borrar su rastro. Así, una ACE de escritura de atributos de apariencia inofensiva se '
                      'convierte en robo de credenciales contra cualquier cuenta cuya contraseña pueda '
                      'crackearse, incluidas cuentas de servicio e incluso cuentas con privilegios. '
                      'Normalmente la escritura queda expuesta por una ACE WriteProperty demasiado amplia '
                      "sobre el objeto de la cuenta. A veces se denomina 'Kerberoasting dirigido' porque el "
                      'atacante elige a la víctima en lugar de depender de quien ya tenga un SPN.',
              'short': '{source} puede escribir un servicePrincipalName en {target}, lo que hace que la '
                       'cuenta sea vulnerable a Kerberoasting a voluntad, de modo que se puede solicitar el '
                       'hash de su contraseña y crackearlo offline.',
              'remediation': ['Enumere quién puede escribir el atributo servicePrincipalName de la cuenta y '
                              'retire las entidades de seguridad que no sean administrativas. Consúltelo con '
                              '(Get-Acl "AD:{target_dn}").Access | Where-Object { $_.ActiveDirectoryRights '
                              "-match 'WriteProperty' -and $_.ObjectType -eq "
                              "'f3a64788-5306-11d1-a9c5-0000f80367c1' }.",
                              'Revoque la ACE problemática con dsacls (dsacls "{target_dn}" /R '
                              '"{source_identity}") para que solo los administradores previstos puedan '
                              'modificar los SPN, y así se cierra la vía del Kerberoasting dirigido.',
                              'Imponga contraseñas seguras (25 caracteres o más) en cualquier cuenta a la '
                              'que se pueda dar un SPN, o migre las identidades de servicio a gMSA, para que '
                              'un SPN añadido produzca un ticket imposible de crackear.',
                              'Revise el evento con ID 5136 en busca de cambios en el atributo '
                              'servicePrincipalName y el evento con ID 4769 con cifrado RC4 para el propio '
                              'roasting, y genere alertas cuando se añada un SPN y se elimine poco '
                              'después.']},
 'xp_cmdshell': {'_src': {'long': 'fbc821efd9d3', 'short': 'fffd7a56910e', 'remediation': '14ad8bcfc9b7'},
                 'long': 'La instancia de SQL Server de {target} puede ejecutar comandos del sistema '
                         'operativo cuando una sesión tiene sysadmin. Tras llegar a sysadmin en esa '
                         'instancia, un atacante ejecuta comandos en {target} como {execution_identity}, lo '
                         'que supone una capacidad completa de ejecución de código en el host. En esta ruta, '
                         '{xp_cmdshell_plan}. Cuando la sesión sysadmin se obtuvo a través de una asignación '
                         'de inicios de sesión de un servidor vinculado, quien opera de forma efectiva en '
                         '{target} es esa cuenta y no el usuario de origen.',
                 'short': 'Tener sysadmin en el SQL Server alojado en {target} permite ejecutar comandos del '
                          'sistema operativo en {target} como la cuenta de servicio de SQL Server. En esta '
                          'ruta, {xp_cmdshell_plan}.',
                 'remediation': ['Cierre la entrada. Retire sysadmin de todo inicio de sesión que no '
                                 'administre el servidor (revise sys.server_role_members) y, en un '
                                 'servidor vinculado, asigne el inicio de sesión remoto a una cuenta que '
                                 'no sea sysadmin.',
                                 'Revoque EXECUTE sobre xp_cmdshell en la base de datos master a todo '
                                 'inicio de sesión que no administre el servidor y retire la credencial '
                                 'proxy de xp_cmdshell donde exista (EXEC '
                                 'sp_xp_cmdshell_proxy_account NULL;).',
                                 "Deshabilitar xp_cmdshell (EXEC sp_configure 'xp_cmdshell', 0; "
                                 'RECONFIGURE;) no detiene a un sysadmin, que puede volver a habilitarlo '
                                 'cuando quiera y al que no se le puede denegar ese ajuste. Manténgalo '
                                 'deshabilitado como defensa en profundidad y genere una alerta ante su '
                                 'cambio de configuración (mensaje 15457 del log de errores de SQL '
                                 'Server) como señal de detección.',
                                 'Ejecute el servicio de SQL Server con una cuenta con pocos privilegios '
                                 'para que un comando que llegue a ejecutarse alcance lo menos posible.']},
 'zerologon': {'_src': {'long': '779c2d43ec7e', 'short': '394133251ba6', 'remediation': 'ae872ddcec50'},
               'long': 'Zerologon (CVE-2020-1472) es un fallo criptográfico del protocolo remoto Netlogon '
                       '(MS-NRPC). La autenticación AES-CFB8 del protocolo usa un vector de inicialización '
                       'formado solo por ceros, así que aproximadamente uno de cada 256 intentos con un '
                       'desafío y una credencial de cliente también a cero se autentica correctamente sin '
                       'conocer la contraseña del equipo. Un atacante sin autenticar con acceso de red a un '
                       'controlador de dominio puede, por tanto, tras unos cientos de intentos, autenticarse '
                       'como el controlador de dominio y usar después Netlogon para restablecer a un valor '
                       'vacío en Active Directory la contraseña de la propia cuenta de equipo del '
                       'controlador. Con la cuenta del controlador de dominio tomada en la práctica, el '
                       'atacante replica los secretos del directorio (incluido el hash de krbtgt) y '
                       'compromete todo el dominio de {target}. Restablecer la contraseña de equipo de un '
                       'controlador de dominio es destructivo, porque lo desincroniza de AD y puede romper '
                       'la autenticación en todo el dominio si no se restaura con cuidado, así que ADscan '
                       'informa de la exposición pero no ejecuta el restablecimiento.',
               'short': '{source} puede explotar un fallo criptográfico de Netlogon para dejar vacía la '
                        'contraseña de la cuenta de equipo del controlador de dominio {target} y hacerse con '
                        'el dominio.',
               'remediation': ['Aplique en todos los controladores de dominio las actualizaciones '
                               'acumulativas de agosto de 2020 (y posteriores), que corrigen CVE-2020-1472, '
                               'y compruebe después que están en ejecución.',
                               'Habilite el modo de aplicación del canal seguro de Netlogon '
                               '(FullSecureChannelProtection = 1) para que las conexiones Netlogon '
                               'vulnerables se rechacen directamente.',
                               'Revise la antigüedad de la contraseña de la cuenta de equipo del controlador '
                               'de dominio (Get-ADComputer -Identity <dc> -Properties PwdLastSet) y '
                               'restablézcala de forma controlada si se sospecha un intento de Zerologon, '
                               'siguiendo la guía de Microsoft para mantener sincronizados AD y el secreto '
                               'local.',
                               'Supervise en los controladores de dominio las anomalías de autenticación de '
                               'Netlogon y los eventos de cambio de la cuenta de equipo asociados (evento '
                               'con ID 4742).']}}

VERIFICATIONS: dict[str, dict[str, Any]] = {
 'poisoncapturentlmv2crack': {'_src': {'verify': 'a24d8d8ed782',
                                       'exploit': '6b852f497c06',
                                       'references': '4765bd718770'},
                              'verify': [{'intro': 'Compruebe si LLMNR está desactivado en el equipo desde '
                                                   'el que inicia sesión {target}. Si no hay valor, o vale '
                                                   '1, el equipo sigue preguntando a la red local por los '
                                                   'nombres que DNS no resuelve.'},
                                         {'intro': 'Lea la configuración de NetBIOS sobre TCP/IP de cada '
                                                   'adaptador. 0 o 1 significa que las consultas de nombres '
                                                   'NetBIOS se siguen difundiendo; 2 significa que están '
                                                   'desactivadas.'},
                                         {'intro': 'Desde un equipo del mismo segmento, escuche sin '
                                                   'responder. Cada petición LLMNR o NBT-NS que muestre es '
                                                   'una que un atacante podría responder.'}],
                              'exploit': [{'intro': 'Responda a las peticiones de resolución de nombres del '
                                                    'segmento y capture las respuestas NetNTLMv2 de los '
                                                    'equipos que se autentiquen.'},
                                          {'intro': 'Crackee offline las respuestas NetNTLMv2 capturadas con '
                                                    'el modo 5600 de hashcat.'}],
                              'references': [{'title': 'The Hacker Recipes: Suplantación de LLMNR, NBT-NS y '
                                                       'mDNS'}]},
 'gpppassword': {'_src': {'verify': 'f959aa19b38c', 'exploit': '00a51c6751af', 'references': '8291f5ea32cc'},
                 'verify': [{'intro': 'Busque en SYSVOL ficheros GPP residuales con un atributo cpassword. '
                                      'Cualquier coincidencia significa que una credencial sigue expuesta.'},
                            {'intro': 'Compruebe que MS14-025 está aplicada, para que no se pueda crear '
                                      'ninguna contraseña GPP NUEVA.'},
                            {'intro': 'Análisis de solo lectura de SYSVOL en busca de ficheros GPP con un '
                                      'atributo cpassword, sin descifrar nada.'}],
                 'exploit': [{'intro': 'Localice y descargue de SYSVOL los ficheros XML de GPP (normalmente '
                                       'requiere un usuario autenticado del dominio, aunque una sesión SMB '
                                       'nula o de invitado sin autenticar también puede exponerlos)'},
                             {'intro': 'Para hacerlo a mano, recorra las carpetas de directivas en '
                                       '\\\\{domain}\\SYSVOL\\{domain}\\Policies en busca de Groups.xml, '
                                       'Services.xml, ScheduledTasks.xml, DataSources.xml, Printers.xml y '
                                       'Drives.xml, lea el atributo cpassword y descífrelo con la clave '
                                       'AES de GPP publicada.'}],
                 'references': [{'title': 'The Hacker Recipes: Group Policy Preferences'}]},
 'hassession': {
     "_src": {
         "verify": "9368612dd02a",
         "exploit": "6752e5ed421e",
         "references": "2dedc003c7df",
         "gaps": "5b2790c7d0a4",
     },
     "verify": [
         {
             "intro": "Liste las sesiones interactivas del host para confirmar que una cuenta de"
             " un tier superior tiene la sesión iniciada.",
             "fixed_when": "Ninguna cuenta de un tier superior tiene una sesión interactiva en el equipo.",
         },
         {
             "intro": "Como alternativa, enumere las sesiones de inicio y sus entidades de seguridad.",
         },
         {
             "intro": "Enumeración de solo lectura de quién tiene la sesión iniciada en el host en"
             " este momento.",
             "fixed_when": "Ninguna cuenta de un tier superior tiene sesión iniciada en el equipo.",
         },
     ],
     "exploit": [
         {
             "intro": "Enumere las sesiones activas para averiguar qué usuario con privilegios"
             " tiene la sesión iniciada.",
         },
         {
             "intro": "Con administración en el host, registre una tarea en la sesión de ese"
             " usuario para suplantarlo (RPC del Programador de tareas sobre SMB)",
             "fixed_when": "No hay ninguna sesión de un tier superior en el equipo para robar o suplantar.",
         },
         {
             "intro": "Sin restricción de logon aplicada, una cuenta de tier superior aún entra"
             " aquí pese a cuentas dedicadas y jump hosts. Confirme si hay sesión"
             " robable.",
         },
     ],
     "gaps": [
         {"reason": "Una lectura de sesiones no basta. Revise el modelo de tiers y la política"
             " de restricción de logon para confirmar que no entran cuentas superiores."},
     ],
     "references": [{"title": "The Hacker Recipes: Impersonation"}],
 },
 'hasshadowcredentials': {'_src': {'verify': 'cab1d6a41208',
                                   'exploit': '32212a8db584',
                                   'references': '523c2fbbe9b9'},
                          'verify': [{'intro': 'Lea las credenciales de clave almacenadas en {target}. Una '
                                               'entrada que no corresponda a ningún registro de Windows '
                                               'Hello ni de dispositivo es una clave con la que otra persona '
                                               'puede iniciar sesión.'},
                                     {'intro': 'Liste todos los objetos del dominio que tienen una '
                                               'credencial de clave.'},
                                     {'intro': 'Liste las credenciales de clave de {target} con la cuenta '
                                               'del análisis. Es una operación de solo lectura.'}],
                          'exploit': [{'intro': 'Quien tenga la clave privada de una credencial almacenada '
                                                'inicia sesión como {target} con PKINIT y recupera su hash '
                                                'NT.'}],
                          'references': [{'title': 'The Hacker Recipes: Shadow Credentials'}]},
 'kerberoasting': {
     "_src": {
         "verify": "8f90eeeb72ff",
         "exploit": "cf3897079e5a",
         "references": "30d62760e6b3",
     },
     "verify": [
         {
             "intro": "Liste los nombres de entidad de seguridad de servicio registrados en"
             " {target} y los tipos de cifrado que acepta. Cualquier valor en"
             " servicePrincipalName significa que todos los usuarios del dominio pueden"
             " solicitar un ticket cifrado con la clave de esta cuenta.",
             "fixed_when": "La cuenta no expone ningún ticket de servicio susceptible de Kerberoasting"
             " porque no tiene SPN o solo acepta AES con una clave fuerte.",
         },
         {
             "intro": "Desde cualquier equipo unido al dominio, solicite un ticket para ese"
             " servicio y lea el tipo de cifrado que eligió el controlador de dominio."
             " RC4-HMAC es el más débil y el más rápido de atacar sin conexión.",
             "fixed_when": "El controlador de dominio emite el ticket de servicio cifrado con AES en"
             " lugar de RC4.",
         },
         {
             "intro": "Solicite el ticket de servicio de {target} con la cuenta del análisis. La"
             " salida es el hash que un atacante se llevaría para atacarlo sin conexión,"
             " y solicitarlo no cambia nada en el directorio.",
             "fixed_when": "La solicitud del ticket de servicio no devuelve ningún hash RC4 crackeable.",
         },
     ],
     "exploit": [
         {
             "intro": "Guarde en un fichero el ticket de servicio de {target}.",
             "fixed_when": "No hay ningún ticket de servicio susceptible de Kerberoasting que guardar.",
         },
         {
             "intro": "Crackéelo offline. El modo 13100 corresponde a un ticket RC4"
             " ($krb5tgs$23$), el 19600 a un ticket AES128 ($krb5tgs$17$) y el 19700 a un"
             " ticket AES256 ($krb5tgs$18$).",
             "fixed_when": "El ticket obtenido ya no se puede crackear porque la clave es fuerte o solo"
             " usa AES.",
         },
         {
             "intro": "Desde un host Windows unido al dominio, solicite el ticket de servicio de"
             " {target} y muéstrelo como un hash que se puede crackear.",
             "fixed_when": "La solicitud del ticket de servicio no devuelve ningún hash crackeable.",
         },
     ],
     "references": [{"title": "The Hacker Recipes: Kerberoast"}],
 },
 'kerberoskeylist': {'_src': {'verify': '18b1e18fee96',
                              'exploit': '41a0299326eb',
                              'references': 'b392c57ed2bf'},
                     'verify': [{'intro': 'Revise la directiva de replicación de contraseñas del RODC. Lo '
                                          'que acota este ataque es de qué cuentas puede el RODC almacenar '
                                          'en caché los secretos.'},
                                {'intro': 'Confirme la cuenta krbtgt propia del RODC y su material de '
                                          'clave.'},
                                {'intro': 'Enumeración de solo lectura de las cuentas krbtgt de los RODC '
                                          '(sin forjar ningún ticket)'}],
                     'exploit': [{'intro': 'Con un golden ticket de RODC forjado en la ccache, solicite a un '
                                           'controlador de dominio con escritura los datos de Key List (hash '
                                           'NT) de una cuenta de destino (el ticket limitado al RODC ya debe '
                                           'estar presente, por ejemplo con KRB5CCNAME definido)'}],
                     'references': [{'title': 'The Hacker Recipes: Kerberos Key List Attack'}]},
 'ms17-010': {'_src': {'verify': '237750afd216', 'exploit': 'b9e4ba57a442', 'references': '52d9f43b2103'},
              'verify': [{'intro': 'Compruebe que el parche de MS17-010 está instalado y, lo que es más '
                                   'determinante, que SMBv1 está deshabilitado (con lo que se retira por '
                                   'completo el protocolo vulnerable)'},
                         {'intro': 'Ejecute la comprobación no destructiva de EternalBlue (sin '
                                   'explotación)'}],
              'exploit': [{'intro': 'Detección no destructiva de la vulnerabilidad de SMBv1.'},
                          {'intro': (
                              "La misma detección con el script de nmap, que no llega a explotar la "
                              "vulnerabilidad. Una explotación real puede bloquear el destino "
                              "(corrupción de memoria del kernel), así que acuérdela con el cliente "
                              "antes de ejecutar cualquier exploit."
                          )}],
              'references': [{'title': 'The Hacker Recipes: SMB'}]},
 'mssql_seimpersonate_escalation': {'_src': {'verify': '2086ba60173c',
                                             'exploit': '9c55f52f3971',
                                             'references': 'ff0bfc1160c5'},
                                    'verify': [{'intro': (
                                        "Identifique la cuenta con la que se ejecuta el servicio de "
                                        "SQL Server. Windows concede SeImpersonatePrivilege a las "
                                        "cuentas de servicio (el requisito de la escalada), y whoami "
                                        "/priv ejecutado como esa cuenta en el host lo confirma."
                                    )},
                                               {'intro': 'Comprobación de solo lectura de la pertenencia de '
                                                         'la cuenta a sysadmin de MSSQL (sin ejecutar la '
                                                         'escalada)'}],
                                    'exploit': [{'intro': (
                                        "Con sysadmin de MSSQL, confirme la ejecución de comandos "
                                        "como la cuenta de servicio de SQL (que tiene "
                                        "SeImpersonatePrivilege) y después ejecute la cadena potato. "
                                        "La salida de whoami muestra SeImpersonatePrivilege como "
                                        "Enabled."
                                    )}],
                                    'references': [{'title': 'The Hacker Recipes: Mssql'}]},
 'mssql_token_theft_escalation': {'_src': {'verify': '70a5045cf32c',
                                           'exploit': '0d866ce29dac',
                                           'references': 'ff0bfc1160c5'},
                                  'verify': [{'intro': (
                                      "Identifique la cuenta de servicio de SQL Server y enumere los "
                                      "miembros del rol sysadmin de la instancia (el requisito de la "
                                      "escalada)."
                                  )},
                                             {'intro': 'Comprobación de solo lectura del acceso y los '
                                                       'privilegios de la cuenta en MSSQL (sin ejecutar la '
                                                       'escalada)'}],
                                  'exploit': [{'intro': (
                                      "Con sysadmin de MSSQL, habilite xp_cmdshell, confirme la "
                                      "ejecución de comandos como la cuenta de servicio y después "
                                      "ejecute la escalada por robo de tokens hasta SYSTEM. La "
                                      "salida de whoami indica la cuenta de servicio de SQL."
                                  )}],
                                  'references': [{'title': 'The Hacker Recipes: Mssql'}]},
 'mssql_trustworthy_db_escalation': {'_src': {'verify': 'd5afc47692da',
                                              'exploit': '3d9b0883dc44',
                                              'references': 'ff0bfc1160c5'},
                                     'verify': [{'intro': 'Localice las bases de datos que son TRUSTWORTHY y '
                                                          'además pertenecen a un inicio de sesión sysadmin, '
                                                          'las dos condiciones que crean la escalada.'},
                                                {'intro': 'Consulta de solo lectura de las bases de datos '
                                                          'TRUSTWORTHY propiedad de un sysadmin (sin '
                                                          'realizar la escalada)'}],
                                     'exploit': [{'intro': (
                                         "En una base de datos TRUSTWORTHY propiedad de un sysadmin, "
                                         "suplante a dbo para obtener sysadmin efectivo en el "
                                         "servidor y después añada su propio inicio de sesión al rol "
                                         "sysadmin. IS_SRVROLEMEMBER devuelve 1 cuando la "
                                         "suplantación está activa."
                                     )}],
                                     'references': [{'title': 'The Hacker Recipes: Mssql'}]},
 'nopac': {'_src': {'verify': '85377bf48e37', 'exploit': '148c69ec1547', 'references': 'e9554adff702'},
           'verify': [{'intro': 'Compruebe que el parche está presente y que la cuota de cuentas de equipo '
                                'no está abierta a todos. Revise los parches de las dos CVE y la cuota. Una '
                                'cuota de 0 elimina el requisito de crear una cuenta.'},
                      {'intro': 'Lea la cuota de cuentas de equipo (el requisito de noPac) sin explotar '
                                'nada.'}],
           'exploit': [{'intro': 'Detecte los requisitos de MachineAccountQuota y del parche (no '
                                 'destructivo)'},
                       {'intro': 'Explotación real (crea, renombra y elimina una cuenta de equipo, acuérdela '
                                 'antes con el cliente)'}],
           'references': [{'title': 'The Hacker Recipes: Samaccountname Spoofing'}]},
 'owns': {'_src': {'verify': '06661ad4a6cf', 'exploit': '79c4b59c2e57', 'references': '969cb82d3fd6'},
          'verify': [{'intro': 'Lea el propietario del descriptor de seguridad del objeto. Un propietario '
                               'inesperado es el hallazgo.'},
                     {'intro': "Lea el mismo propietario en el atributo nTSecurityDescriptor del objeto."},
                     {'intro': 'Consulta de solo lectura del propietario del objeto a través de su '
                               'descriptor de seguridad.'}],
          'exploit': [{'intro': 'Concédase el control total sobre el objeto del que es propietario y después '
                                'abuse de él.'},
                      {'intro': "La misma concesión con el editor de ACE."}],
          'references': [{'title': 'The Hacker Recipes: Dacl'}]},
 'passwordinshare': {'_src': {'verify': '42abb7f2e16b',
                              'exploit': '168bd6cc154d',
                              'references': 'f68cebca9d30'},
                     'verify': [{'intro': 'Liste quién tiene ahora permiso de lectura en el recurso '
                                          'compartido y en la carpeta subyacente, y confirme que han '
                                          'desaparecido los concesionarios sin credencial que indicó '
                                          'ADscan.'},
                                {'intro': 'Confirme que la directiva de sesiones nulas está reforzada.'},
                                {'intro': 'Confirmación de solo lectura de que el fichero ya no es accesible '
                                          'sin credencial.'}],
                     'exploit': [{'intro': 'Busque en los recursos compartidos ficheros que parezcan '
                                           'contener credenciales.'},
                                 {'intro': (
                                     "Donde se permita una sesión nula o de invitado sin autenticar, "
                                     "enumere el recurso compartido sin credenciales."
                                 )},
                                 {'intro': "Lea directamente un fichero coincidente una vez localizado."}],
                     'references': [{'title': 'The Hacker Recipes: Dumping'}]},
 'passwordspray': {'_src': {'verify': 'e1ad9383a8ad',
                            'exploit': '9e0211c47767',
                            'references': '8ba2d1ad9972'},
                   'verify': [{'intro': 'Lea la directiva de bloqueo para conocer la ventana de password '
                                        'spraying por debajo de la cual debe mantenerse el atacante.'},
                              {'intro': 'Compruebe si hay directivas de contraseñas específicas que '
                                        'sustituyan a la predeterminada.'},
                              {'intro': 'Revise los eventos de inicio de sesión fallido en busca de la firma '
                                        'del password spraying (muchas cuentas distintas, un origen, una '
                                        'contraseña, una ventana corta)'},
                              {'intro': 'Solo lectura. Obtenga la directiva de contraseñas y de bloqueo del '
                                        'dominio para conocer la ventana segura de password spraying antes '
                                        'de probar nada.'}],
                   'exploit': [{'intro': 'Pruebe UNA contraseña contra una lista de nombres de usuario. '
                                         'Espacie las rondas por debajo del umbral de bloqueo y de la '
                                         'ventana de observación del dominio para que no se bloquee ninguna '
                                         'cuenta. Password spraying por preautenticación de Kerberos (más '
                                         'discreto, compatible con AES, solo un AS-REQ por usuario)'},
                               {'intro': '(o bien por SMB, sin detenerse en la primera coincidencia)'}],
                   'references': [{'title': 'The Hacker Recipes: Spraying'}]},
 'petitpotam': {'_src': {'verify': '32f308722ed1', 'exploit': '7670c7c0b4af', 'references': 'e97955aef456'},
                'verify': [{'intro': 'Compruebe si el servicio RPC de EFS es accesible y si están aplicados '
                                     'el parche frente a la coerción (guía de KB5005413) y las mitigaciones '
                                     'contra relay NTLM. Revise el estado del servicio EFS y que el filtro '
                                     'RPC está desplegado.'},
                           {'intro': 'Compruebe la firma SMB y el channel binding LDAP, para que se rechace '
                                     'una autenticación sobre la que se haga relay.'},
                           {'intro': 'Enumere los métodos de coerción que el destino sigue exponiendo (una '
                                     'prueba en seco que no completa ningún relay)'}],
                'exploit': [{'intro': 'Fuerce al destino a autenticarse en su listener a través de '
                                      'MS-EFSRPC.'},
                            {'intro': "La misma coerción con la prueba de concepto independiente."},
                            {'intro': 'Combínelo con un relay hacia la inscripción web de AD CS (ESC8) para '
                                      'obtener un certificado como el equipo víctima.'}],
                'references': [{'title': 'The Hacker Recipes: Ms Efsr'}]},
 'printerbug': {'_src': {'verify': 'f5be7057f5cb', 'exploit': '45d753a46682', 'references': '081a62cff240'},
                'verify': [{'intro': (
                    "Compruebe si el servicio Cola de impresión está en ejecución en el destino (el "
                    "requisito de la coerción). En los controladores de dominio y en los servidores "
                    "que no imprimen, el servicio debería estar deshabilitado."
                )},
                           {'intro': 'Enumere si el destino sigue exponiendo el método de coerción del '
                                     'servicio de cola de impresión (prueba en seco, sin relay)'}],
                'exploit': [{'intro': 'Fuerce a la Cola de impresión del destino a autenticarse en su '
                                      'listener.'},
                            {'intro': "La misma coerción con la prueba de concepto independiente."},
                            {'intro': 'Combínelo con un relay (por ejemplo hacia la inscripción web de AD '
                                      'CS, ESC8)'}],
                'references': [{'title': 'The Hacker Recipes: Ms Rprn'}]},
 'printnightmare': {'_src': {'verify': '4bafc51dbd60',
                             'exploit': 'cdd8d61aed9f',
                             'references': '899c4f997c0c'},
                    'verify': [{'intro': 'Compruebe que el servicio de cola de impresión está deshabilitado '
                                         'donde es posible, que el parche de CVE-2021-34527 está aplicado y '
                                         'que el bastionado de Point and Print está configurado.'},
                               {'intro': 'Comprobación no destructiva de que el destino sigue exponiendo la '
                                         'interfaz del servicio de cola de impresión (sin explotación)'}],
                    'exploit': [{'intro': 'Comprobación no destructiva de que el servicio de cola de '
                                          'impresión está en ejecución y es accesible en remoto.'},
                                {'intro': (
                                    "Confirme que la interfaz RPC del sistema de impresión (MS-RPRN) "
                                    "está expuesta en el destino. Una explotación real carga un "
                                    "controlador en un servicio SYSTEM y es disruptiva, así que "
                                    "acuérdela con el cliente antes de ejecutar cualquier exploit."
                                )}],
                    'references': [{'title': 'The Hacker Recipes: Print Spooler Service'}]},
 'privilegedgroupcontrol': {'_src': {'verify': 'bc20f8319349',
                                     'exploit': '6d84b866bd3f',
                                     'references': 'e07271d6111a'},
                            'verify': [{'intro': 'Liste la pertenencia efectiva (recursiva) del grupo con '
                                                 'privilegios terminal y confirme que cada miembro debe '
                                                 'estar ahí. Repítalo para Enterprise Admins y '
                                                 'BUILTIN\\Administrators.'},
                                       {'intro': 'Enumeración de solo lectura por LDAP de la pertenencia al '
                                                 'grupo con privilegios.'}],
                            'exploit': [{'intro': 'La pertenencia ES el control. Confírmelo y, si procede, '
                                                  'ejérzalo. Liste los miembros del grupo con privilegios '
                                                  '(incluidos los anidados)'},
                                        {'intro': 'Como miembro, el control del destino es directo (por '
                                                  'ejemplo, restablecer una contraseña o hacer un DCSync del '
                                                  'dominio)'}],
                            'references': [{'title': 'The Hacker Recipes: Bloodhound'}]},
 'raisechild': {'_src': {'verify': '888a526a7ecd', 'exploit': '854e6fddcab0', 'references': 'de1320a8bba9'},
                'verify': [{'intro': 'Confirme la topología del bosque y que las relaciones de confianza '
                                     'dentro del bosque no aplican (ni pueden aplicar, por su estructura) '
                                     'filtrado de SID. Todos los dominios secundarios están dentro de la '
                                     'frontera.'},
                           {'intro': 'Enumeración de solo lectura de los dominios y las relaciones de '
                                     'confianza del bosque.'}],
                'exploit': [{'intro': 'Desde un dominio secundario comprometido (con la clave krbtgt en su '
                                      'poder), forje un ticket entre territorios que lleve el historial de '
                                      'SID de Enterprise Admins de la raíz del bosque y después replique la '
                                      'raíz del bosque.'}],
                'references': [{'title': 'The Hacker Recipes: Trusts'}]},
 'readgmsapassword': {
     "_src": {
         "verify": "a68626c0e5da",
         "exploit": "f523a3b831e3",
         "references": "c96b22cd1283",
     },
     "verify": [
         {
             "intro": "Liste las entidades de seguridad autorizadas a obtener la contraseña"
             " administrada de {target}. Que {source} aparezca aquí, directamente o a"
             " través de un grupo, es el hallazgo.",
             "fixed_when": "PrincipalsAllowedToRetrieveManagedPassword en la gMSA solo incluye los"
             " equipos que ejecutan el servicio.",
         },
         {
             "intro": "Lea la misma lista con la cuenta del análisis. Es una operación de solo"
             " lectura y no devuelve ninguna contraseña.",
             "fixed_when": "msDS-GroupMSAMembership ya no resuelve a la entidad del hallazgo.",
         },
     ],
     "exploit": [
         {
             "intro": "Obtenga la contraseña administrada de {target} como {source}. La"
             " herramienta deriva su hash NT.",
         },
         {
             "intro": "La misma obtención para todas las cuentas administradas que la entidad de"
             " seguridad puede leer.",
             "fixed_when": "La entidad ya no puede recuperar la contraseña gestionada de la gMSA.",
         },
     ],
     "references": [{"title": "The Hacker Recipes: ReadGMSAPassword"}],
 },
 'readlapspassword': {'_src': {'verify': '19a92dc0850d',
                               'exploit': '2c894bbfe571',
                               'references': 'b365a6f05e8b'},
                      'verify': [{'intro': 'Compruebe que {target} tiene una contraseña gestionada por LAPS '
                                           'y liste las entradas que tiene {source} sobre el objeto de '
                                           'equipo. El acceso de lectura al atributo de la contraseña, o un '
                                           'derecho extendido que lo cubra, es el hallazgo.'},
                                 {'intro': 'Lea las mismas entradas con la cuenta del análisis. Es una '
                                           'operación de solo lectura.'}],
                      'exploit': [{'intro': 'Lea la contraseña del administrador local de {target} como '
                                            '{source}.'},
                                  {'intro': 'La misma lectura para todos los equipos que la entidad de '
                                            'seguridad puede ver.'}],
                      'references': [{'title': 'The Hacker Recipes: ReadLAPSPassword'}]},
 'scheduledtask': {'_src': {'verify': '515f9f6de8e0',
                            'exploit': '3d1fad36a1f7',
                            'references': '2dedc003c7df'},
                   'verify': [{'intro': 'Revise las tareas programadas del host y la entidad de seguridad '
                                        'con la que se ejecuta cada una. Una tarea vinculada a la sesión de '
                                        'un usuario que ningún administrador creó es sospechosa.'},
                              {'intro': 'Confirme quién tiene la sesión iniciada (el objetivo de la '
                                        'suplantación)'},
                              {'intro': 'Enumeración de solo lectura de los usuarios con sesión iniciada '
                                        '(los objetivos de la suplantación) en el host.'}],
                   'exploit': [{'intro': 'Registre y ejecute una tarea en el host de destino (RPC del '
                                         'Programador de tareas sobre SMB) (o bien, para suplantar la sesión '
                                         'de un usuario concreto con sesión iniciada, cree la tarea con '
                                         'schtasks usando la entidad de seguridad de esa sesión una vez '
                                         'obtenida la administración)'}],
                   'references': [{'title': 'The Hacker Recipes: Impersonation'}]},
 'spnjack': {'_src': {'verify': 'a5798a3936be', 'exploit': 'afc6b030a8fd', 'references': 'bfb30499b6aa'},
             'verify': [{'intro': 'Identifique las cuentas configuradas para delegación restringida con '
                                  'transición de protocolo (el requisito del SPN-jacking)'},
                        {'intro': 'Compruebe que los SPN son únicos. Un SPN duplicado es el secuestro.'},
                        {'intro': 'Enumeración de solo lectura de las cuentas con delegación restringida y '
                                  'transición de protocolo.'}],
             'exploit': [{'intro': 'Mueva el SPN delegado al destino y después haga S4U hacia él como un '
                                   'usuario con privilegios.'}],
             'references': [{'title': 'The Hacker Recipes: Delegations'}]},
 'sqladmin': {
     "_src": {
         "verify": "2378a2ec1451",
         "exploit": "287267235f70",
         "references": "ff0bfc1160c5",
     },
     "verify": [
         {
             "intro": "Liste los miembros del rol de servidor sysadmin de SQL y las entidades de"
             " seguridad de Windows asignadas a inicios de sesión sysadmin.",
             "fixed_when": "El principal entre tiers ya no está en el rol sysadmin de SQL ni tiene"
             " login sysadmin.",
         },
         {
             "intro": "Compruebe el estado de xp_cmdshell.",
         },
         {
             "intro": "Comprobación de solo lectura de si la cuenta es sysadmin de SQL (sin"
             " ejecutar ningún comando)",
             "fixed_when": "El principal ya no es sysadmin en SQL Server.",
         },
     ],
     "exploit": [
         {
             "intro": "Confirme sysadmin y después habilite y use xp_cmdshell para ejecutar"
             " comandos del sistema operativo. IS_SRVROLEMEMBER devuelve 1 para un"
             " sysadmin.",
         },
     ],
     "references": [{"title": "The Hacker Recipes: Mssql"}],
 },
 'synclapspassword': {'_src': {'verify': '7327da5be43b',
                               'exploit': 'abcb35629aff',
                               'references': '478ee54cf936'},
                      'verify': [{'intro': 'Liste qué entidades de seguridad pueden LEER el atributo de '
                                           'contraseña de LAPS en el objeto de equipo. Solo deberían poder '
                                           'hacerlo los administradores autorizados.'},
                                 {'intro': "Compruebe que el atributo tiene valor en el objeto de equipo."},
                                 {'intro': 'Enumeración de solo lectura de quién puede leer el atributo de '
                                           'LAPS (sin obtener ninguna contraseña)'}],
                      'exploit': [{'intro': 'Lea del objeto de equipo la contraseña de administrador local '
                                            'de LAPS (LAPS heredado)'},
                                  {'intro': "La misma lectura como consulta directa del atributo ms-Mcs-AdmPwd."}],
                      'references': [{'title': 'The Hacker Recipes: Read LAPS Password'}]},
 'unconstraineddelegation': {
     "_src": {
         "verify": "1c41398a4408",
         "exploit": "57770af5b9f7",
         "references": "7e3deaf15d37",
     },
     "verify": [
         {
             "intro": "Liste los equipos de confianza para delegación sin restricciones, aparte de"
             " los controladores de dominio. Cada cuenta que se autentica en uno de ellos"
             " deja en su memoria un ticket reutilizable.",
             "fixed_when": "Ninguna cuenta salvo los controladores de dominio es de confianza para"
             " delegación sin restricciones.",
         },
         {
             "intro": "Liste las cuentas con privilegios que no están protegidas frente a la"
             " delegación. Los miembros de Protected Users, o las cuentas marcadas como"
             " confidenciales, nunca dejan un ticket así.",
         },
         {
             "intro": "Liste los mismos equipos con la cuenta del análisis. Es una operación de"
             " solo lectura.",
             "fixed_when": "La enumeración ya no lista la cuenta como de confianza para delegación sin"
             " restricciones.",
         },
     ],
     "exploit": [
         {
             "intro": "En {source}, con derechos de administrador local, vigile los tickets que"
             " llegan a la memoria.",
         },
         {
             "intro": "Haga que el controlador de dominio se autentique en {source}, con lo que"
             " deja allí su ticket para que el monitor lo capture.",
             "fixed_when": "Un controlador de dominio coaccionado ya no deja un ticket reutilizable en"
             " el host.",
         },
         {
             "intro": "Contener el impacto durante la migración mantiene el flag de delegación sin"
             " restricciones y permite capturar tickets de cuentas no protegidas, así que"
             " compruebe si aún llega uno coaccionado.",
         },
     ],
     "references": [{"title": "The Hacker Recipes: Unconstrained delegation"}],
 },
 'useraspass': {'_src': {'verify': 'e1358b32a774', 'exploit': '49e08d092024', 'references': '8ba2d1ad9972'},
                'verify': [{'intro': 'Lea la directiva de bloqueo para conocer la ventana por debajo de la '
                                     'cual debe mantenerse un password spraying.'},
                           {'intro': 'Saque a la luz las cuentas obsoletas o de servicio en las que suele '
                                     'esconderse este patrón, para una auditoría de credenciales dirigida.'},
                           {'intro': 'Revise los eventos de inicio de sesión fallido en busca de la firma '
                                     'del password spraying (muchas cuentas distintas, un origen, una '
                                     'ventana de observación)'},
                           {'intro': 'Confirmación de solo lectura de que el nombre de cada cuenta NO se '
                                     'acepta como su contraseña (--no-bruteforce solo prueba user == pass)'}],
                'exploit': [{'intro': 'Pruebe el nombre de cada cuenta como su contraseña (user == pass) en '
                                      'toda la lista de usuarios. --no-bruteforce empareja la línea N de -u '
                                      'con la línea N de -p, así que cada cuenta se prueba solo con su '
                                      'propio nombre (un intento por cuenta). Espacie las rondas por debajo '
                                      'del umbral de bloqueo y de la ventana de observación del dominio para '
                                      'que no se bloquee ninguna cuenta.'},
                            {'intro': '(variante más discreta por preautenticación de Kerberos, solo un '
                                      'AS-REQ por usuario)'}],
                'references': [{'title': 'The Hacker Recipes: Spraying'}]},
 'userdescription': {'_src': {'verify': 'f6300b34f7f8',
                              'exploit': 'b23ff6bf4464',
                              'references': 'b3b714532489'},
                     'verify': [{'intro': 'Enumere las cuentas con un valor en description o info y revise '
                                          'cada una en busca de cualquier cosa que parezca una contraseña.'},
                                {'intro': 'Lectura de solo lectura de los atributos description/info, sin '
                                          'intentar autenticarse con los valores recuperados.'}],
                     'exploit': [{'intro': 'Lea por LDAP el atributo description/info de todas las cuentas y '
                                           'busque cualquier cosa que parezca una contraseña.'},
                                 {'intro': '(o bien una lectura LDAP directa de los mismos atributos)'},
                                 {'intro': 'Después autentíquese con cualquier valor recuperado para '
                                           'confirmar que funciona.'}],
                     'references': [{'title': 'The Hacker Recipes: LDAP'}]},
 'writeaccountrestrictions': {'_src': {'verify': '10cafa71f5aa',
                                       'exploit': '89b120bdd942',
                                       'references': 'c18152c085ef'},
                              'verify': [{'intro': 'Liste quién puede escribir el conjunto de propiedades de '
                                                   'restricciones de cuenta en el objeto de equipo y lea el '
                                                   'valor actual del atributo de RBCD.'},
                                         {'intro': 'Análisis de solo lectura de la ACL para ver quién puede '
                                                   'escribir las restricciones de cuenta en el equipo.'}],
                              'exploit': [{'intro': 'Haga que el atributo de RBCD del equipo de destino '
                                                    'apunte a una cuenta controlada y después suplante a un '
                                                    'usuario con privilegios ante un servicio del destino.'}],
                              'references': [{'title': 'The Hacker Recipes: RBCD'}]},
 'writedacl': {'_src': {'verify': '53281020e825', 'exploit': '144cff02c288', 'references': '8f7a3a9193ad'},
               'verify': [{'intro': 'Lea la ACL de {target} y quédese con las entradas que tiene {source}. '
                                    'Una entrada Allow con WriteDacl le permite concederse cualquier '
                                    'derecho.'},
                          {'intro': 'Lea las mismas entradas con la cuenta del análisis. Es una operación de '
                                    'solo lectura.'}],
               'exploit': [{'intro': 'Conceda a la entidad de seguridad que controla el control total sobre '
                                     '{target} reescribiendo su ACL.'}],
               'references': [{'title': 'The Hacker Recipes: Grant rights'}]},
 'writelogonscript': {'_src': {'verify': '4f662127b927',
                               'exploit': '2c284a21e8cc',
                               'references': '969cb82d3fd6'},
                      'verify': [{'intro': 'Lea el script de inicio de sesión actual del destino y liste '
                                           'quién puede ESCRIBIR el atributo scriptPath.'},
                                 {'intro': 'Consulta de solo lectura del script de inicio de sesión del '
                                           'destino y de la ACL del objeto.'}],
                      'exploit': [{'intro': 'Establezca como script de inicio de sesión del destino un '
                                            'payload que ejecutará la estación de trabajo (coloque evil.bat '
                                            'en \\\\{domain}\\NETLOGON y espere a que {target} inicie '
                                            'sesión)'}],
                      'references': [{'title': 'The Hacker Recipes: Dacl'}]},
 'writeowner': {'_src': {'verify': '20675a4b9aec', 'exploit': 'ff0d8d512dfb', 'references': '2e82c4bbd9d3'},
                'verify': [{'intro': 'Lea el propietario de {target} y las entradas que tiene {source} sobre '
                                     'él. Una entrada Allow con WriteOwner le permite tomar la propiedad, y '
                                     'un propietario puede reescribir la ACL.'},
                           {'intro': 'Lea las mismas entradas con la cuenta del análisis. Es una operación '
                                     'de solo lectura.'}],
                'exploit': [{'intro': 'Haga que la entidad de seguridad que controla sea la propietaria de '
                                      '{target}.'},
                            {'intro': 'Como propietaria, concédale el control total sobre {target}.'}],
                'references': [{'title': 'The Hacker Recipes: Grant ownership'}]},
 'writespn': {'_src': {'verify': '31f12d8f03c3', 'exploit': '68e2617a0014', 'references': '8060884dd5c7'},
              'verify': [{'intro': 'Liste qué entidades de seguridad pueden ESCRIBIR la propiedad '
                                   'servicePrincipalName de la cuenta de destino.'},
                         {'intro': 'Análisis de solo lectura de la ACL para ver quién puede escribir el SPN '
                                   'de la cuenta de destino.'}],
              'exploit': [{'intro': 'Añada un SPN al destino, haga roasting sobre él y después limpie el '
                                    'cambio.'}],
              'references': [{'title': 'The Hacker Recipes: Targeted Kerberoasting'}]},
 'zerologon': {'_src': {'verify': '4a16118ee40f', 'exploit': '2d849ccceca5', 'references': '9d5964024767'},
               'verify': [{'intro': 'Compruebe que los controladores de dominio tienen el parche de '
                                    'CVE-2020-1472 y están en modo de aplicación. Revise el nivel de parches '
                                    'y que la aplicación del canal seguro de Netlogon está activada.'},
                          {'intro': 'Ejecute la comprobación no destructiva de Zerologon (NO cambia la '
                                    'contraseña del equipo)'}],
               'exploit': [{'intro': 'Solo detección no destructiva (NO restablece la contraseña)'},
                           {'intro': (
                               "La misma comprobación con el comprobador independiente. Una "
                               "explotación real restablece la contraseña de equipo del controlador "
                               "de dominio y es destructiva, así que acuérdela con el cliente antes "
                               "de ejecutar cualquier herramienta de ese tipo."
                           )}],
               'references': [{'title': 'The Hacker Recipes: Zerologon'}]}}

ENTRY_FIELDS: dict[str, dict[str, Any]] = {'gplink': {'_src': {'description': '3100a00c588b', 'remediation_effort': 'c25ed37368b8'},
            'description': 'Vínculo de directiva de grupo que aplica la GPO a los objetos del contenedor vinculado',
            'remediation_effort': 'Desenlace la GPO del contenedor, o quite los derechos de escritura sobre la GPO '
                                  'a los principales ajenos a los administradores de directivas.'},
 'gpoimmediatetask': {'_src': {'description': '115c263cbf0d', 'remediation_effort': '06ffed4bfdd9'},
                 'description': 'Acceso de administrador local en un equipo al que aplica una directiva '
                                'de grupo modificable',
                 'remediation_effort': 'Quite los derechos de escritura sobre la GPO a los principales '
                                       'ajenos a los administradores de directivas, o desenlácela del '
                                       'contenedor para que deje de aplicarse al equipo.'},
 'gpppassword': {'_src': {'description': '075679dddbb9', 'remediation_effort': '47430248477c'},
                 'description': 'Credenciales recuperadas de artefactos de preferencias de directiva de '
                                'grupo',
                 'remediation_effort': 'Elimine de SYSVOL los ficheros XML de GPP que contengan campos '
                                       'cpassword. Aplique MS14-025 (KB2962486) para impedir que se creen '
                                       'nuevas contraseñas GPP.'},
 'guestsession': {'_src': {'description': 'c83b2b7ea6c5', 'remediation_effort': '66f5a8ed1cde'},
                  'description': 'Se acepta una sesión SMB de invitado, lo que permite acceder a recursos '
                                 'compartidos sin autenticarse',
                  'remediation_effort': 'Deshabilite mediante GPO el acceso SMB de invitado y las sesiones '
                                        'nulas. Exija acceso SMB autenticado y retire los permisos anónimos '
                                        'de los recursos compartidos.'},
 'hassession': {'_src': {'description': 'f309088ca0a2', 'remediation_effort': 'f755444bd35f'},
                'description': 'Una cuenta de un tier superior tiene una sesión de inicio en un host de un '
                               'tier inferior (una vulneración del modelo de administración por tiers), lo '
                               'que expone su credencial a la suplantación mediante tareas programadas o al '
                               'robo de credenciales en cuanto se compromete el host en local',
                'remediation_effort': 'Aplique el modelo de administración por tiers de ESAE. Deniegue a las '
                                      'cuentas de tier superior los derechos de inicio de sesión en hosts de '
                                      'tier inferior, exija estaciones de trabajo con acceso con privilegios '
                                      'para Tier 0, incluya las cuentas de Tier 0 en Protected Users y '
                                      'vincule el inicio de sesión con privilegios a silos de directivas de '
                                      'autenticación. Supervise cualquier sesión de tier superior en un host '
                                      'de tier inferior.'},
 'hasshadowcredentials': {'_src': {'description': 'a5b90b0e632a', 'remediation_effort': '039d4b8b6799'},
                          'description': 'Las shadow credentials existentes permiten la autenticación por '
                                         'PKINIT y la obtención del hash NT',
                          'remediation_effort': 'Revise por LDAP todos los valores de '
                                                'msDS-KeyCredentialLink. Elimine las entradas inesperadas. '
                                                'Active la auditoría del evento con ID 5136 sobre el '
                                                'atributo msDS-KeyCredentialLink. Despliegue Windows Hello '
                                                'para empresas solo mediante una directiva de grupo '
                                                'autorizada.'},
 'kerberoasting': {'_src': {'description': '157fc4aaacb6', 'remediation_effort': 'b91060e6d956'},
                   'description': 'Cracking offline del material de tickets de servicio para '
                                  'recuperar credenciales',
                   'remediation_effort': 'Migre las cuentas de servicio con SPN a cuentas de servicio '
                                         'administradas de grupo (gMSA). Donde no sea posible, use '
                                         'contraseñas aleatorias de 25 caracteres o más, imponga el cifrado '
                                         'AES y limite las cuentas con SPN a los mínimos privilegios.'},
 'kerberoskeylist': {'_src': {'description': '6214489ada1d', 'remediation_effort': '6d68958ab134'},
                     'description': 'Uso del golden ticket de RODC forjado para solicitar datos de Key List '
                                    'a un controlador de dominio con escritura',
                     'remediation_effort': 'Revise y restablezca las credenciales de destino replicadas, '
                                           'cambie el material krbtgt propio de cada RODC e investigue la '
                                           'actividad de abuso de Key List.'},
 'ldapanonymousbind': {'_src': {'description': 'c314fa71de99', 'remediation_effort': '326d4d3c4d26'},
                       'description': 'Vector de entrada por enlace LDAP anónimo',
                       'remediation_effort': 'Deshabilite los enlaces LDAP anónimos y restrinja el acceso de '
                                             'lectura de Anonymous Logon a los objetos y atributos del '
                                             'directorio.'},
 'localadminpassreuse': {'_src': {'description': '8c3cca369e3d', 'remediation_effort': 'd31dda4f6a43'},
                         'description': 'Pivote por reutilización de credenciales entre hosts que comparten '
                                        'credenciales de administrador local',
                         'remediation_effort': 'Despliegue LAPS para garantizar una contraseña de '
                                               'administrador local única en cada equipo. Cambie de '
                                               'inmediato las credenciales de administrador local en todos '
                                               'los hosts afectados.'},
 'localcredreusesource': {'_src': {'description': '774c2c44a234', 'remediation_effort': '54849521d2c6'},
                          'description': 'Relación de contexto entre un host y un grupo de credenciales, '
                                         'usada para correlacionar la reutilización de SAM',
                          'remediation_effort': 'Impida la extracción de credenciales de los equipos '
                                                'reforzando el uso de la administración local, desplegando '
                                                'protecciones EDR y reduciendo los privilegios de '
                                                'administración local.'},
 'localcredtodomainreuse': {'_src': {'description': 'e0bcfbd2b7f3', 'remediation_effort': 'b922291a12bd'},
                            'description': 'Pivote por reutilización de credenciales desde material de '
                                           'credenciales local hacia una identidad del dominio',
                            'remediation_effort': 'Elimine los patrones de credenciales compartidas entre '
                                                  'cuentas locales y de dominio. Imponga contraseñas seguras '
                                                  'y únicas, y cambie las credenciales expuestas.'},
 'managerodcprp': {'_src': {'description': 'ea0d3540b7bf', 'remediation_effort': 'da71773a45b9'},
                   'description': 'Modificación de la directiva de replicación de contraseñas del RODC en el '
                                  'objeto de equipo del RODC',
                   'remediation_effort': 'Retire a las entidades de seguridad sin privilegios el acceso de '
                                         'escritura delegado a msDS-RevealOnDemandGroup y '
                                         'msDS-NeverRevealGroup. Revise los grupos de delegación del RODC en '
                                         'busca de pertenencias innecesarias.'},
 'memberof': {'_src': {'description': '68804c8daa68', 'remediation_effort': '7a4c3d6f7242'},
              'description': 'Pivote por pertenencia a grupos usado para ampliar la ruta',
              'remediation_effort': 'Quite el usuario o grupo del grupo con privilegios excesivos.'},
 'ms17-010': {'_src': {'description': 'ef2597f73a73', 'remediation_effort': '6d147f60b65a'},
              'description': 'Ruta de ejecución remota de código por SMBv1 (EternalBlue)',
              'remediation_effort': 'Aplique el parche MS17-010 (KB4012212 o posterior). Deshabilite SMBv1 '
                                    'en todos los sistemas mediante GPO (Set-SmbServerConfiguration '
                                    '-EnableSMB1Protocol $false).'},
 'mseven': {'_src': {'description': '2147577ffc72', 'remediation_effort': '1fb5c7ec5f9b'},
            'description': 'Ruta de coerción por MS-EVEN (acceso remoto al registro de eventos), en la que '
                           'un usuario autenticado hace que un host se autentique en un servidor elegido por '
                           'él',
            'remediation_effort': 'Refuerce los destinos de relay con Protección extendida para la '
                                  'autenticación en la inscripción web de AD CS, firma LDAP y channel binding'
                                  ' en los controladores de dominio, y firma SMB en los servidores. '
                                  'Donde nada lea los registros de eventos en remoto a través de la interfaz '
                                  'heredada MS-EVEN, bloquéela con un filtro RPC.'},
 'mssql_impersonate_login': {'_src': {'description': 'b2b8796d2992', 'remediation_effort': '874abedb1894'},
                             'description': 'Un inicio de sesión de SQL con pocos privilegios al que se ha '
                                            'concedido el permiso IMPERSONATE sobre un inicio de sesión con '
                                            "más privilegios (por ejemplo 'sa') puede asumir esa identidad "
                                            'dentro de la sesión de SQL Server con EXECUTE AS LOGIN. En la '
                                            'práctica esto otorga acceso sysadmin, con ejecución de '
                                            'xp_cmdshell, carga de ensamblados CLR y todas las demás '
                                            'capacidades de sysadmin, sin conocer la contraseña del inicio '
                                            'de sesión de destino.',
                             'remediation_effort': 'Revoque la concesión de IMPERSONATE con REVOKE '
                                                   'IMPERSONATE ON LOGIN::[target] FROM [grantee]. Revise '
                                                   'todas las concesiones de IMPERSONATE con SELECT '
                                                   'grantee_principal_name, entity_name FROM '
                                                   'sys.server_permissions WHERE permission_name = '
                                                   "'IMPERSONATE'."},
 'mssql_linked_server_lateral': {'_src': {'description': 'd50e82644c70',
                                          'remediation_effort': '5f7b89716d91'},
                                 'description': 'Una relación de servidor vinculado de SQL Server permite a '
                                                'un atacante con acceso sysadmin en la instancia de origen '
                                                'ejecutar SQL arbitrario en una segunda instancia de SQL '
                                                'Server (el destino vinculado). En la práctica amplía la '
                                                'superficie de ataque, porque cada salto entre servidores '
                                                'vinculados puede encadenarse con una escalada de '
                                                'privilegios local (SeImpersonate o robo de tokens) para '
                                                'obtener SYSTEM en más hosts.',
                                 'remediation_effort': 'Revise y elimine las relaciones de servidor '
                                                       'vinculado innecesarias (sp_droplinkedsrvlogin / '
                                                       'sp_dropserver). Si los servidores vinculados son '
                                                       'necesarios, limite el inicio de sesión del servidor '
                                                       'vinculado a los permisos mínimos necesarios (evite '
                                                       'asignarlo a sysadmin). Use la autenticación de '
                                                       'Windows con una cuenta de servicio dedicada con '
                                                       "pocos privilegios en lugar de 'Be Made Using the "
                                                       "Login's Current Security Context'."},
 'mssql_ntlmv2_theft': {'_src': {'description': 'a118d878480c', 'remediation_effort': 'ace5791564b0'},
                        'description': 'Un sysadmin de SQL (o cualquier usuario con derechos EXECUTE sobre '
                                       'xp_dirtree / xp_fileexist) puede forzar a la cuenta de servicio de '
                                       'SQL Server a autenticarse en un recurso compartido SMB controlado '
                                       'por el atacante y capturar el hash de su respuesta NTLMv2. Si la '
                                       'cuenta de servicio es un usuario del dominio, el hash puede '
                                       'crackearse offline o usarse en un relay para autenticarse como '
                                       'esa cuenta en otros recursos de la red.',
                        'remediation_effort': 'Restrinja con reglas de firewall el SMB saliente desde los '
                                              'hosts de SQL Server (bloquee el TCP 445 saliente). Revoque '
                                              'EXECUTE sobre xp_dirtree, xp_fileexist y xp_subdirs a los '
                                              'roles que no sean sysadmin. Ejecute SQL Server con una cuenta '
                                              'de servicio administrada (MSA) o una gMSA cuya contraseña no '
                                              'pueda crackearse. Active la Protección extendida para la '
                                              'autenticación en IIS/SMB para bloquear el relay.'},
 'mssql_openrowset_bulk_read': {'_src': {'description': 'cd3a8c17dfb0', 'remediation_effort': '044dbee9ce6c'},
                                'description': 'SQL Server puede leer el contenido sin procesar de cualquier '
                                               'fichero de su host al que tenga acceso la cuenta de servicio '
                                               'de SQL Server, sin ejecutar un solo comando del sistema '
                                               'operativo. Cualquier entidad de seguridad con ADMINISTER '
                                               'BULK OPERATIONS (sysadmin, el rol fijo de servidor '
                                               'bulkadmin, una concesión explícita o una asignación de '
                                               'inicios de sesión de un servidor vinculado que llegue al '
                                               'mismo permiso en remoto) puede sacar del host ficheros de '
                                               'configuración, copias de seguridad y scripts, y recuperar '
                                               'las credenciales o cadenas de conexión que contengan.',
                                'remediation_effort': 'Revoque el permiso a los inicios de sesión que no lo '
                                                      'necesiten con REVOKE ADMINISTER BULK OPERATIONS FROM '
                                                      '[login]; y retire las pertenencias innecesarias al '
                                                      'rol fijo de servidor bulkadmin con ALTER SERVER ROLE '
                                                      'bulkadmin DROP MEMBER [login]. Limite la pertenencia '
                                                      'a sysadmin al conjunto mínimo de cuentas y ejecute el '
                                                      'servicio de SQL Server con una cuenta con pocos '
                                                      'privilegios, para que una lectura de ficheros por '
                                                      'esta vía exponga lo menos posible. En los servidores '
                                                      'vinculados, asigne el inicio de sesión remoto a una '
                                                      'cuenta con los mínimos privilegios en lugar de a una '
                                                      'con ADMINISTER BULK OPERATIONS o sysadmin.'},
 'mssql_seimpersonate_escalation': {'_src': {'description': 'af9cda672c61',
                                             'remediation_effort': '1f7d5e84acc5'},
                                    'description': 'El SeImpersonatePrivilege de la cuenta de servicio de '
                                                   'SQL Server permite escalar a NT AUTHORITY\\SYSTEM en el '
                                                   'servidor de bases de datos mediante un procedimiento '
                                                   'almacenado CLR. No se escribe ningún fichero en disco. '
                                                   'El ensamblado del exploit se carga directamente en la '
                                                   'memoria de SQL Server como un literal hexadecimal, lo '
                                                   'que esquiva el análisis del antivirus en la escritura.',
                                    'remediation_effort': 'Retire la posibilidad de ejecutar comandos del '
                                                          'sistema operativo a través de SQL Server. Reduzca '
                                                          'al mínimo la pertenencia a sysadmin, revoque '
                                                          'EXECUTE sobre xp_cmdshell y su cuenta proxy, y '
                                                          'mantenga deshabilitados xp_cmdshell y la '
                                                          'integración CLR. Retirar SeImpersonatePrivilege de '
                                                          'la cuenta de servicio no basta por sí solo, porque la '
                                                          'técnica de robo de tokens sigue llegando a '
                                                          'SYSTEM.'},
 'mssql_token_theft_escalation': {'_src': {'description': '8fa6142ffca3',
                                           'remediation_effort': '11d1d52bb95c'},
                                  'description': 'Aunque se haya retirado SeImpersonatePrivilege del token '
                                                 'del proceso de SQL Server (una medida de bastionado '
                                                 'habitual), el token original de inicio del servicio que se '
                                                 'guarda en LSASS conserva el privilegio. Un procedimiento '
                                                 'almacenado CLR recupera ese token mediante la '
                                                 'autenticación por canalización con nombre de bucle '
                                                 'invertido SMB (técnica de Forshaw de sesión de inicio '
                                                 'compartida) y escala a NT AUTHORITY\\SYSTEM. Esta forma de '
                                                 'eludirlo es arquitectónica. Retirar el privilegio del '
                                                 'token del proceso no basta.',
                                  'remediation_effort': 'Ejecute el servicio de SQL Server con una cuenta de '
                                                        'servicio dedicada con nombre (no NETWORK SERVICE ni '
                                                        'LocalSystem) con una sesión de inicio nueva y '
                                                        'aislada. Asegúrese de que la cuenta tenga los '
                                                        'privilegios mínimos necesarios y no se comparta con '
                                                        'otros servicios. Además, valore Windows Defender '
                                                        'Credential Guard para proteger los tokens '
                                                        'almacenados y audite las conexiones SMB de bucle '
                                                        'invertido (\\\\localhost\\pipe\\*) en busca de '
                                                        'autenticaciones inusuales.'},
 'mssql_trustworthy_db_escalation': {'_src': {'description': '4153a2eef85f',
                                              'remediation_effort': '3f6d32036665'},
                                     'description': 'Una base de datos TRUSTWORTHY propiedad de una cuenta '
                                                    'sysadmin permite que cualquier usuario con derechos '
                                                    "db_owner (o EXECUTE AS USER='dbo') escale a sysadmin "
                                                    'efectivo en todo el servidor. Cuando EXECUTE AS USER '
                                                    'suplanta el contexto del propietario de la base de '
                                                    'datos dentro de una base de datos TRUSTWORTHY, SQL '
                                                    'Server concede permisos a nivel de servidor '
                                                    'equivalentes al rol de servidor del propietario de la '
                                                    'base de datos, lo que da acceso sysadmin a cualquier '
                                                    'db_owner de esa base de datos.',
                                     'remediation_effort': 'Desactive TRUSTWORTHY en todas las bases de '
                                                           'datos que no sean del sistema con ALTER DATABASE '
                                                           '[dbname] SET TRUSTWORTHY OFF. En msdb, asegúrese '
                                                           'de que ningún usuario no confiable tenga '
                                                           'derechos db_owner. Revíselo con SELECT name, '
                                                           'is_trustworthy_on FROM sys.databases WHERE '
                                                           'is_trustworthy_on = 1 AND name NOT IN '
                                                           "('msdb','model','tempdb','master')."},
 'nopac': {'_src': {'description': '5b60d9a03ca6', 'remediation_effort': '1262b34935b9'},
           'description': 'Ruta de toma del dominio por NoPac',
           'remediation_effort': 'Aplique las actualizaciones del Patch Tuesday de noviembre de 2021 '
                                 '(KB5008380 / KB5008602). Establezca ms-DS-MachineAccountQuota=0 para '
                                 'impedir que los usuarios del dominio creen cuentas de equipo.'},
 'ntlmv1enabled': {'_src': {'description': '25c1ad755ff9', 'remediation_effort': '4a547ec237cb'},
                   'description': 'Autenticación NTLMv1 habilitada en el host (LmCompatibilityLevel < 3). Se '
                                  'puede forzar la respuesta NTLMv1 del host y hacer relay de ella, o '
                                  'crackearla hasta obtener el hash NT del equipo.',
                   'remediation_effort': 'Deshabilite NTLMv1 estableciendo LmCompatibilityLevel en 3 o '
                                         'superior mediante GPO (Network security: LAN Manager '
                                         "authentication level → 'Send NTLMv2 response only. Refuse LM & "
                                         "NTLM')."},
 'ntlmv1relayrbcd': {'_src': {'description': 'e3779318b3b1', 'remediation_effort': '7a1b25fa94d9'},
                     'description': 'Coerción y relay de NTLMv1 hacia RBCD. Un usuario del dominio fuerza la '
                                    'autenticación del equipo víctima, hace relay de su autenticación NTLMv1 '
                                    'hacia el controlador de dominio, configura la delegación restringida '
                                    'basada en recursos y obtiene acceso de administrador local en la '
                                    'víctima mediante S4U.',
                     'remediation_effort': 'Deshabilite NTLMv1 (LmCompatibilityLevel ≥ 3) mediante GPO, '
                                           'exija la firma LDAP y el channel binding (drop-the-MIC queda '
                                           'bloqueado cuando se exige la firma) y elimine los vectores de '
                                           'coerción de autenticación (deshabilite los servicios RPC '
                                           'vulnerables). Cualquiera de estas medidas cierra esta vía.'},
 'ntlmv1relayshadowcreds': {'_src': {'description': 'b11565252507', 'remediation_effort': '5947b224ceec'},
                            'description': 'Coerción y relay de NTLMv1 hacia Shadow Credentials. Un usuario '
                                           'del dominio fuerza la autenticación del equipo víctima, hace '
                                           'relay de su autenticación NTLMv1 hacia el controlador de '
                                           'dominio, escribe una credencial de clave y recupera el hash NT '
                                           'del equipo víctima mediante PKINIT.',
                            'remediation_effort': 'Deshabilite NTLMv1 (LmCompatibilityLevel ≥ 3), exija la '
                                                  'firma LDAP y el channel binding, y refuerce AD CS/PKINIT '
                                                  '(esta vía escribe una credencial de clave y necesita la '
                                                  'PKI). Cualquiera de estas medidas cierra esta vía.'},
 'owns': {'_src': {'description': '319f54fac584', 'remediation_effort': '278dd90769a5'},
          'description': 'La propiedad de un objeto otorga de forma implícita derechos equivalentes a '
                         'GenericAll',
          'remediation_effort': 'Transfiera la propiedad del objeto a Domain Admins o a SYSTEM. Revise la '
                                'propiedad de los objetos de alto valor (GPO, unidades organizativas, '
                                'cuentas de usuario y de equipo).'},
 'passwordinfile': {'_src': {'description': '9557a73111cf', 'remediation_effort': 'e3cd24a0196f'},
                    'description': 'Credenciales descubiertas en artefactos del sistema de ficheros del host '
                                   'tras acceder al servicio',
                    'remediation_effort': 'Analice los artefactos del sistema de ficheros del host y las '
                                          'copias de seguridad en busca de credenciales, elimine los '
                                          'secretos incrustados y cambie de inmediato las cuentas '
                                          'expuestas.'},
 'passwordinshare': {'_src': {'description': 'ae4d3cd90695', 'remediation_effort': '89ad3238678d'},
                     'description': 'Credenciales descubiertas en el contenido de recursos compartidos SMB',
                     'remediation_effort': 'Analice los recursos compartidos SMB en busca de credenciales y '
                                           'elimínelas. Cambie de inmediato las credenciales descubiertas.'},
 'passwordspray': {'_src': {'description': 'b090789d77c1', 'remediation_effort': '8bf3db9bcb43'},
                   'description': 'Vector de entrada por password spraying',
                   'remediation_effort': 'Imponga directivas de contraseñas estrictas y umbrales de bloqueo de '
                                         'cuentas. Active la autenticación multifactor en todos los '
                                         'servicios accesibles desde el exterior. Supervise los patrones de '
                                         'password spraying.'},
 'petitpotam': {'_src': {'description': '73b77dfcf784', 'remediation_effort': 'cdcb902caffd'},
                'description': 'Ruta de coerción por MS-EFSRPC (PetitPotam)',
                'remediation_effort': 'Aplique el parche de CVE-2021-36942. Active EPA en los puntos HTTP de '
                                      'AD CS. Deshabilite EFS RPC en los controladores de dominio donde no '
                                      'sea necesario. Habilite la firma LDAP y el channel binding.'},
 'poisoncapturentlmv2crack': {'_src': {'description': '0f1e6266a535', 'remediation_effort': 'a3a935ab303d'},
                              'description': 'Envenenamiento de la resolución de nombres por difusión para '
                                             'capturar NetNTLMv2 y crackearlo offline. Un atacante sin '
                                             'autenticar, en el mismo segmento de red local que la víctima, '
                                             'responde a las solicitudes de resolución de nombres LLMNR, '
                                             'NBT-NS y mDNS con una dirección falsa, lo que hace que la '
                                             'víctima se autentique ante el atacante. Después, el '
                                             'desafío/respuesta NetNTLMv2 capturado se crackea offline '
                                             'para recuperar la contraseña en texto claro del usuario, con '
                                             'lo que una captura de red se convierte en una credencial del '
                                             'dominio utilizable sin ningún acceso previo.',
                              'remediation_effort': 'Deshabilite la resolución de nombres por multidifusión '
                                                    'y por difusión para que no haya nada que envenenar. '
                                                    'Desactive LLMNR (GPO Computer Configuration → '
                                                    "Administrative Templates → Network → DNS Client → 'Turn "
                                                    "off multicast name resolution' = Enabled) y deshabilite "
                                                    'NetBIOS sobre TCP/IP (NBT-NS) en todas las interfaces '
                                                    'mediante la opción 001 de DHCP o la configuración de '
                                                    'cada adaptador. Imponga una directiva de contraseñas '
                                                    'fuerte para que ninguna respuesta capturada pueda '
                                                    'crackearse offline.'},
 'preparerodccredentialcaching': {'_src': {'description': '7b57dbb347e6',
                                           'remediation_effort': '8725ba2caf5e'},
                                  'description': 'Preparación del almacenamiento en caché de credenciales '
                                                 'del RODC modificando su directiva de replicación de '
                                                 'contraseñas',
                                  'remediation_effort': 'Retire las delegaciones innecesarias sobre la '
                                                        'directiva de replicación de contraseñas (PRP) del '
                                                        'RODC y revise todas las entidades de seguridad '
                                                        'autorizadas a modificar la directiva de replicación '
                                                        'de contraseñas del RODC.'},
 'printerbug': {'_src': {'description': 'e5e38317f084', 'remediation_effort': '7d7bdc42d431'},
                'description': 'Ruta de coerción por el servicio de cola de impresión (PrinterBug)',
                'remediation_effort': 'Deshabilite el servicio Cola de impresión en todos los controladores '
                                      'de dominio y servidores que no lo necesiten. Puede interrumpir la '
                                      'impresión en red desde los controladores de dominio. Evalúe el '
                                      'impacto antes de aplicarlo.'},
 'printnightmare': {'_src': {'description': '0a86698a9c03', 'remediation_effort': '27a62889178f'},
                    'description': 'Ruta de ejecución de código con privilegios por PrintNightmare',
                    'remediation_effort': 'Aplique el parche de CVE-2021-34527. Deshabilite el servicio Cola '
                                          'de impresión en todos los controladores de dominio. Si se '
                                          'necesita imprimir desde los controladores de dominio, imponga '
                                          'mediante GPO las restricciones de Point and Print.'},
 'printoperatorabuse': {'_src': {'description': '32b7ad989390', 'remediation_effort': '1106e21ea638'},
                        'description': 'Posible ruta de escalada que habilita la pertenencia a Print '
                                       'Operators',
                        'remediation_effort': 'Retire las pertenencias innecesarias a Print Operators y '
                                              'restrinja las vías de ejecución local en los controladores de '
                                              'dominio.'},
 'privilegedgroupcontrol': {'_src': {'description': '5e0d8bc325be', 'remediation_effort': '82953ca44ef9'},
                            'description': 'Control directo obtenido por la pertenencia a un grupo con '
                                           'privilegios terminal',
                            'remediation_effort': 'Quite la entidad de seguridad del grupo de control con '
                                                  'privilegios.'},
 'raisechild': {'_src': {'description': 'bba471f897d0', 'remediation_effort': '20faeb6ba721'},
                'description': 'Escalada desde un dominio secundario comprometido a la raíz del bosque '
                               'forjando un ticket entre territorios que lleva el historial de SID con '
                               'privilegios de la raíz del bosque, usando la clave de confianza compartida '
                               'del bosque',
                'remediation_effort': 'Trate todos los dominios del bosque como una única frontera de '
                                      'seguridad de Tier 0. El compromiso de un dominio secundario es el '
                                      'compromiso del bosque, así que no puede corregirse con un control por '
                                      'dominio. Active el filtrado de SID o la cuarentena solo en las '
                                      'relaciones de confianza EXTERNAS (no puede aplicarse a las relaciones '
                                      'de confianza dentro del bosque), confirme el estado de las relaciones '
                                      'de confianza con el módulo ActiveDirectory de RSAT (Get-ADTrust) y '
                                      'limite quién puede administrar cada dominio secundario con el mismo '
                                      'nivel de exigencia que la raíz del bosque. Donde los dominios tengan '
                                      'requisitos de seguridad realmente distintos, colóquelos en bosques '
                                      'SEPARADOS en lugar de como dominios secundarios.'},
 'readgmsapassword': {'_src': {'description': '55a37d5fc19b', 'remediation_effort': 'b123414a08f2'},
                      'description': 'Lectura del material de contraseña administrada de una gMSA',
                      'remediation_effort': 'Limite PrincipalsAllowedToRetrieveManagedPassword solo a los '
                                            'hosts de servicio concretos que necesitan la contraseña de la '
                                            'gMSA.'},
 'readlapspassword': {'_src': {'description': 'eb9db337edbb', 'remediation_effort': '70964fb9cc1d'},
                      'description': 'Lectura de la contraseña del administrador local gestionada por LAPS',
                      'remediation_effort': 'Limite mediante la ACL de AD el acceso de lectura a '
                                            'ms-Mcs-AdmPwd (LAPS heredado) o msLAPS-Password (Windows LAPS) '
                                            'solo a los grupos de administración de TI autorizados.'},
 'readshare': {'_src': {'description': '0389b5113307', 'remediation_effort': 'd3fea28e06c6'},
               'description': 'La entidad de seguridad tiene acceso de lectura a un recurso compartido SMB '
                              'de la red',
               'remediation_effort': 'Revise los permisos del recurso compartido y limite el acceso de '
                                     'lectura a las cuentas que lo necesiten. Retire de las ACL de los '
                                     'recursos compartidos los grupos amplios como Everyone o Authenticated '
                                     'Users.'},
 'scheduledtask': {'_src': {'description': 'd1f2f044a2be', 'remediation_effort': 'd8dca3b0986d'},
                   'description': 'Suplantación de un usuario con sesión iniciada registrando una tarea '
                                  'programada cuya entidad de seguridad es la sesión interactiva de ese '
                                  'usuario',
                   'remediation_effort': 'Limite los inicios de sesión de Domain Admins exclusivamente a los '
                                         'activos de Tier 0 (PAW/ESAE). Prohíba los inicios de sesión con '
                                         'privilegios en servidores miembro y estaciones de trabajo, y '
                                         'supervise el registro de tareas en el Programador de tareas '
                                         '(evento con ID 4698) en los hosts próximos a Tier 0.'},
 'spnjack': {'_src': {'description': '9e2c65467587', 'remediation_effort': '11e2bfdf5a70'},
             'description': 'Compromiso de un equipo mediante el secuestro de un SPN delegado. Se mueve al '
                            'equipo de destino el SPN hacia el que la entidad de seguridad puede delegar y '
                            'después se abusa de la delegación restringida (S4U) con transición de protocolo '
                            'para generar un ticket de servicio contra el destino como un usuario con '
                            'privilegios',
             'remediation_effort': 'Retire a las entidades de seguridad sin privilegios la escritura de '
                                   'servicePrincipalName (WriteSPN / GenericWrite / GenericAll / WriteDacl / '
                                   'Owns) sobre objetos de equipo. Retire de la entidad de seguridad de '
                                   'origen la delegación restringida innecesaria (msDS-AllowedToDelegateTo) '
                                   'y TrustedToAuthForDelegation, o añádala a Protected Users. Cualquiera de '
                                   'estas medidas cierra esta vía.'},
 'sqlaccess': {'_src': {'description': 'ea855e835042', 'remediation_effort': 'c499d57dd939'},
               'description': 'Acceso autenticado por MSSQL sin control confirmado de nivel sysadmin',
               'remediation_effort': 'Retire el acceso innecesario mediante inicio de sesión de SQL a la '
                                     'entidad de seguridad identificada. Revise los inicios de sesión de SQL '
                                     'integrados con Windows y limite quién puede conectarse a las '
                                     'instancias de SQL Server.'},
 'sqladmin': {'_src': {'description': '902e377711fd', 'remediation_effort': '868f33515348'},
              'description': 'Acceso administrativo sobre la superficie de control de MSSQL',
              'remediation_effort': 'Retire los derechos sysadmin o db_owner del inicio de sesión de SQL '
                                    'identificado. Revise los inicios de sesión de SQL Server y las '
                                    'entidades de seguridad con autenticación integrada de Windows.'},
 'synclapspassword': {'_src': {'description': 'dcd0cf595bfd', 'remediation_effort': '44fcabeebae2'},
                      'description': 'Lectura o replicación del material de contraseña de LAPS',
                      'remediation_effort': 'Limite el derecho SyncLAPSPassword (DS-Sync-LAPS-Password) solo '
                                            'a los grupos de administración de LAPS.'},
 'timeroasting': {'_src': {'description': 'c2f957f32669', 'remediation_effort': '93fbe3ba7322'},
                  'description': 'Cracking offline del material de desafío MS-SNTP de cuentas de '
                                 'equipo',
                  'remediation_effort': 'Mantenga activado el cambio automático de contraseña de las cuentas '
                                        'de equipo. Restablezca o vuelva a unir al dominio las cuentas de '
                                        'equipo a las que se asignó a mano una contraseña débil, e '
                                        'investigue las contraseñas de equipo obsoletas que no hayan '
                                        'cambiado en 30 días.'},
 'unconstraineddelegation': {'_src': {'description': '4b112bad1c23', 'remediation_effort': '53ed98eb11f4'},
                             'description': 'Una cuenta distinta de los controladores de dominio está '
                                            'marcada como de confianza para la delegación de Kerberos sin '
                                            'restricciones, así que almacena en caché el ticket reenviable '
                                            'de cada usuario que se autentica en ella',
                             'remediation_effort': 'Quite el indicador TRUSTED_FOR_DELEGATION del host salvo '
                                                   'que sea necesario para la operación, y migre el servicio '
                                                   'a una delegación restringida o a una delegación '
                                                   'restringida basada en recursos limitada a los servicios '
                                                   'de back-end concretos que necesita.'},
 'useraspass': {'_src': {'description': '2856f53193ac', 'remediation_effort': '90022678f13d'},
                'description': 'Vector de entrada por nombre de usuario usado como contraseña',
                'remediation_effort': 'Impida elecciones de contraseña predecibles que reflejen nombres de '
                                      'usuario o de cuenta. Imponga directivas de contraseñas estrictas y '
                                      'autenticación multifactor, y supervise los patrones de password '
                                      'spraying.'},
 'userdescription': {'_src': {'description': '108a211fc08c', 'remediation_effort': 'b39137da508c'},
                     'description': 'Credenciales recuperadas de los campos de descripción de usuarios en '
                                    'LDAP',
                     'remediation_effort': 'Revise y elimine las credenciales guardadas en los atributos '
                                           'Description o info de los usuarios en AD. Cambie de inmediato '
                                           'las credenciales descubiertas.'},
 'writeaccountrestrictions': {'_src': {'description': '37f5b9df18d5', 'remediation_effort': 'dc0cba2e5496'},
                              'description': 'Modificación de los conjuntos de propiedades de restricciones '
                                             'de cuenta en el objeto de usuario o de equipo de destino',
                              'remediation_effort': 'Retire WriteAccountRestrictions a las entidades de '
                                                    'seguridad sin privilegios sobre el objeto de destino. '
                                                    'Restrinja las escrituras delegadas de conjuntos de '
                                                    'propiedades en los objetos de usuario y de equipo con '
                                                    'privilegios.'},
 'writedacl': {'_src': {'description': '5c0b199452ca', 'remediation_effort': '24e92792a3c8'},
               'description': 'Reescritura de ACL para conceder más privilegios',
               'remediation_effort': 'Para cada objeto afectado que figura en los pasos de remediación de '
                                     'cada ruta y en el apéndice de activos afectados, retire el derecho '
                                     'WriteDACL excesivo. Lea la ACL del objeto con `Get-Acl` o `dsacls`, '
                                     'identifique la entidad de seguridad problemática y elimine su entrada '
                                     'de escritura de DACL. WriteDACL sobre el objeto de dominio es '
                                     'especialmente peligroso, porque la entidad de seguridad puede '
                                     'reescribir la ACL del dominio para concederse los derechos de '
                                     'replicación del directorio (DS-Replication-Get-Changes y '
                                     'DS-Replication-Get-Changes-All) que permiten replicar todas las '
                                     'credenciales del dominio, así que cualquier entidad de seguridad que '
                                     'no sea de Tier 0 y lo tenga debe tratarse como una ruta al compromiso '
                                     'del dominio. Active la protección de AdminSDHolder (SDProp) en las '
                                     'cuentas con privilegios para que sus ACL se restauren automáticamente. '
                                     'El nombre distintivo exacto del objeto y la entidad de seguridad que '
                                     'hay que retirar en cada hallazgo figuran en los pasos de remediación '
                                     'de cada ruta.'},
 'writelogonscript': {'_src': {'description': '06157130715c', 'remediation_effort': '8cab5c94816e'},
                      'description': 'Escritura de la ruta del script de inicio de sesión del usuario para '
                                     'que apunte a contenido controlado por el atacante',
                      'remediation_effort': 'Retire a las entidades de seguridad sin privilegios el acceso '
                                            'de escritura al atributo scriptPath. Revise los objetos de '
                                            'usuario en busca de scripts de inicio de sesión inesperados y '
                                            'restrinja los recursos compartidos SMB con escritura que '
                                            'podrían alojar scripts maliciosos.'},
 'writeowner': {'_src': {'description': 'c36b06c98e5f', 'remediation_effort': 'fcdf17c08b56'},
                'description': 'Toma de la propiedad para habilitar una escalada de privilegios',
                'remediation_effort': 'Para cada objeto afectado que figura en los pasos de remediación de '
                                      'cada ruta y en el apéndice de activos afectados, retire el derecho '
                                      'WriteOwner excesivo. Lea la ACL del objeto con `Get-Acl` o `dsacls` y '
                                      'elimine la entrada de escritura de propietario de la entidad de '
                                      'seguridad problemática. WriteOwner permite que la entidad de '
                                      'seguridad se convierta en propietaria del objeto, y un propietario '
                                      'puede reescribir la DACL del objeto para concederse el control total, '
                                      'así que el derecho es una ruta en dos pasos hacia la toma completa '
                                      'del objeto. Compruebe que el propietario de cada objeto afectado es '
                                      'Domain Admins o SYSTEM y restablézcalo con `Set-Acl` donde no lo sea. '
                                      'El nombre distintivo exacto del objeto y la entidad de seguridad que '
                                      'hay que retirar en cada hallazgo figuran en los pasos de remediación '
                                      'de cada ruta.'},
 'writeshare': {'_src': {'description': '9da818d06ea3', 'remediation_effort': 'fa6f8466b02c'},
                'description': 'La entidad de seguridad tiene acceso de escritura a un recurso compartido '
                               'SMB de la red',
                'remediation_effort': 'Limite los permisos de escritura en los recursos compartidos a las '
                                      'cuentas que realmente los necesiten. Active la auditoría de recursos '
                                      'compartidos (evento con ID 5145) para supervisar las escrituras.'},
 'writesmbpath': {'_src': {'description': 'f1ba29667f28', 'remediation_effort': '174ca514e163'},
                  'description': 'Acceso de escritura teórico a un recurso compartido o ruta SMB que puede '
                                 'alojar payloads de ataque',
                  'remediation_effort': 'Retire a las entidades de seguridad sin privilegios los permisos de '
                                        'escritura en rutas SMB sensibles como NETLOGON y SYSVOL. Limite las '
                                        'ubicaciones donde se podría preparar un payload a administradores '
                                        'estrictamente controlados.'},
 'writespn': {'_src': {'description': '92c6db742f65', 'remediation_effort': 'c1419ffbd094'},
              'description': 'Definición de un SPN para forzar la generación de un ticket vulnerable a '
                             'Kerberoasting',
              'remediation_effort': 'Retire a las entidades de seguridad sin privilegios el acceso de '
                                    'escritura al atributo servicePrincipalName. Impide el Kerberoasting '
                                    'dirigido mediante la inyección de SPN.'},
 'xp_cmdshell': {'_src': {'description': '16e06a3fbdab', 'remediation_effort': 'e824be1e2f77'},
                 'description': 'El servicio de SQL Server puede ejecutar comandos del sistema operativo en '
                                'su host cuando una sesión tiene sysadmin. Por tanto, cualquier entidad de '
                                'seguridad que llegue a sysadmin en la instancia (un inicio de sesión '
                                'sysadmin directo, o una asignación de inicios de sesión de un servidor '
                                'vinculado que llegue como inicio de sesión sysadmin a la instancia remota) '
                                'puede ejecutar comandos en el host como la cuenta de servicio de SQL '
                                'Server, lo que supone una capacidad completa de ejecución de código en el '
                                'host.',
                 'remediation_effort': 'Cierre primero la entrada. Retire sysadmin de todo inicio de '
                                       'sesión que no administre el servidor, asigne el inicio de sesión '
                                       'remoto de un servidor vinculado a una cuenta que no sea sysadmin, '
                                       'revoque EXECUTE sobre xp_cmdshell en la base de datos master y '
                                       'retire la credencial proxy de xp_cmdshell donde exista. '
                                       "Deshabilitar xp_cmdshell (EXEC sp_configure 'xp_cmdshell', 0; "
                                       'RECONFIGURE) no detiene a un sysadmin, que puede volver a '
                                       'habilitarlo cuando quiera, así que manténgalo deshabilitado como '
                                       'defensa en profundidad y genere una alerta ante el cambio. Ejecute '
                                       'el servicio de SQL Server con una cuenta con pocos privilegios para '
                                       'limitar lo que puede alcanzar un comando.'},
 'zerologon': {'_src': {'description': '6bca7cb70d7c', 'remediation_effort': '3823aed2a198'},
               'description': 'Ruta de explotación del fallo criptográfico de Netlogon',
               'remediation_effort': 'Aplique el parche de CVE-2020-1472 e imponga la aplicación completa '
                                     'del canal seguro (clave del registro FullSecureChannelProtection=1 en '
                                     'todos los controladores de dominio).'}}
