"""Spanish messages: the LITE exposure report.

Owned by Task 14 of the report-language plan
(``docs/superpowers/plans/2026-11-17-report-language-es.md``). Keys are the
English source text; see ``adscan_core.reporting.i18n.runtime`` for the table
format. Every string passes the ``adscan-writing`` gate and the guards under
``tests/unit/i18n/``.

Register: es-ES kept neutral for Latin America, formal and impersonal, the
imperative of "usted" for an instruction. Active Directory object names,
commands, attribute names, file names, framework names and ADscan's own product
names stay as they are (``adscan_core.reporting.i18n.glossary_es``).

A message this document shares with another one is worded HERE exactly as the
table that already carries it words it (each one marked below): the runtime
refuses one message translated two ways, and the free report must not be the
surface that says a shared sentence differently from the paid kit.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    # ── Masthead and cover meta ─────────────────────────────────────────────
    "ADscan Exposure Report - %(domain)s - %(generated)s": (
        "Informe de exposición de ADscan - %(domain)s - %(generated)s"
    ),
    "Active Directory exposure report for %(domain)s, generated %(generated)s with ADscan.": (
        "Informe de exposición de Active Directory de %(domain)s, generado el"
        " %(generated)s con ADscan."
    ),
    "Client logo": "Logotipo del cliente",
    "Confidential": "Confidencial",
    "Active Directory Exposure Report": "Informe de exposición de Active Directory",
    (
        "Where an attacker can get to from inside this environment, and how far. Every path"
        " below was mapped from the directory's own configuration; each step is labelled with"
        " what was proven and what was not."
    ): (
        "Hasta dónde puede llegar un atacante desde dentro de este entorno. Cada ruta de"
        " abajo se ha trazado a partir de la propia configuración del directorio; cada paso"
        " indica qué se ha demostrado y qué no."
    ),
    "Report date": "Fecha del informe",
    "Scope": "Alcance",
    "%(n)s domain assessed": {
        "one": "%(n)s dominio evaluado",
        "other": "%(n)s dominios evaluados",
    },
    "Findings": "Hallazgos",
    "Produced with": "Generado con",
    "About this environment": "Sobre este entorno",
    "Everything below is that scan's real output, including the account the assessment itself ran as.": (
        "Todo lo que aparece debajo es la salida real de ese análisis, incluida la cuenta con"
        " la que se ejecutó la propia evaluación."
    ),
    # ── Headline figures ───────────────────────────────────────────────────
    "High-priority findings": "Hallazgos de prioridad alta",
    "%(critical)s critical &middot; %(high)s high": (
        "%(critical)s críticos &middot; %(high)s altos"
    ),
    "Paths to full domain compromise": "Rutas al compromiso total del dominio",
    "of %(n)s identified attack path": {
        "one": "de %(n)s ruta de ataque identificada",
        "other": "de %(n)s rutas de ataque identificadas",
    },
    "Posture score": "Puntuación de postura",
    "%(band)s &middot; higher is safer": "%(band)s &middot; más alto es más seguro",
    "Bottom line": "Conclusión",
    "Ordinary accounts exposed": "Cuentas ordinarias expuestas",
    "Domain accounts exposed": "Cuentas del dominio expuestas",
    "{phrase} · higher is worse": "{phrase} · más alto es peor",
    "hold a path to full domain compromise · higher is worse": (
        "tienen una ruta al compromiso total del dominio · más alto es peor"
    ),
    "sampled coverage: every reachable Tier-0 target represented": (
        "cobertura muestreada, con todos los objetivos de Tier 0 alcanzables representados"
    ),
    # ── Bottom line and verdict (Python) ───────────────────────────────────
    "The posture score is {score} of 100, in the {band} band.": (
        "La puntuación de postura es {score} de 100, en la banda {band}."
    ),
    "posture band\x04Healthy": "Saludable",
    "posture band\x04Acceptable": "Aceptable",
    "posture band\x04Elevated": "Elevada",
    "posture band\x04Critical": "Crítica",
    (
        "{n} attack path reaches full domain compromise, which is the finding that matters"
        " most here regardless of how the severity counts read."
    ): {
        "one": (
            "{n} ruta de ataque llega al compromiso total del dominio, y es el hallazgo que"
            " más importa aquí al margen de lo que digan los recuentos de severidad."
        ),
        "other": (
            "{n} rutas de ataque llegan al compromiso total del dominio, y es el hallazgo que"
            " más importa aquí al margen de lo que digan los recuentos de severidad."
        ),
    },
    "{n} Tier 0 asset is reachable, which drives the score more than the severity counts do.": {
        "one": (
            "{n} activo de Tier 0 es alcanzable, y eso pesa en la puntuación más que los"
            " recuentos de severidad."
        ),
        "other": (
            "{n} activos de Tier 0 son alcanzables, y eso pesa en la puntuación más que los"
            " recuentos de severidad."
        ),
    },
    "{n} high-priority finding ({critical} critical, {high} high) drive the score.": {
        "one": (
            "{n} hallazgo de prioridad alta ({critical} críticos, {high} altos) determina la"
            " puntuación."
        ),
        "other": (
            "{n} hallazgos de prioridad alta ({critical} críticos, {high} altos) determinan la"
            " puntuación."
        ),
    },
    "No paths to domain compromise and no high-priority findings were identified.": (
        "No se han identificado rutas al compromiso del dominio ni hallazgos de prioridad alta."
    ),
    (
        "While any of those remain, the score is capped at {cap} no matter how many findings"
        " are closed, so closing them is what lets the number move at all."
    ): (
        "Mientras quede alguna, la puntuación tiene un techo de {cap} por muchos hallazgos que"
        " se cierren, así que cerrarlas es lo que permite que la cifra se mueva."
    ),
    "Cut the paths first by closing the {n} high-priority finding ({critical} critical, {high} high), listed below in order of severity.": {
        "one": (
            "Corte primero las rutas cerrando el {n} hallazgo de prioridad alta ({critical}"
            " críticos, {high} altos), que figura debajo ordenado por severidad."
        ),
        "other": (
            "Corte primero las rutas cerrando los {n} hallazgos de prioridad alta ({critical}"
            " críticos, {high} altos), que figuran debajo ordenados por severidad."
        ),
    },
    "Work through the findings listed below, most severe first.": (
        "Aborde los hallazgos que figuran debajo, empezando por los más graves."
    ),
    "Closing the critical and high findings below is what moves the score.": (
        "Cerrar los hallazgos críticos y altos de abajo es lo que mueve la puntuación."
    ),
    "reachable route to full domain compromise{suffix}.": {
        "one": "ruta alcanzable al compromiso total del dominio{suffix}.",
        "other": "rutas alcanzables al compromiso total del dominio{suffix}.",
    },
    " (sampled coverage)": " (cobertura muestreada)",
    "full domain compromise was achieved in this environment.": (
        "se ha alcanzado el compromiso total del dominio en este entorno."
    ),
    "attack paths were identified in this environment.": (
        "rutas de ataque identificadas en este entorno."
    ),
    "of the {n} identified attack path reaches full domain compromise.": {
        "one": "de la {n} ruta de ataque identificada llega al compromiso total del dominio.",
        "other": "de las {n} rutas de ataque identificadas llega al compromiso total del dominio.",
    },
    "of {n} identified attack path {clause}.": {
        "one": "de {n} ruta de ataque identificada {clause}.",
        "other": "de {n} rutas de ataque identificadas {clause}.",
    },
    # ── Account population (Python) ────────────────────────────────────────
    (
        "{holders} of {n} domain user account ({pct}) already holds Tier 0 privilege by group"
        " membership: none of them needs an attack path; each one is the destination."
    ): {
        "one": (
            "{holders} de {n} cuenta de usuario del dominio ({pct}) ya tiene privilegios de"
            " Tier 0 por pertenencia a grupos, así que no necesita ninguna ruta de ataque."
            " Esa cuenta es el destino."
        ),
        "other": (
            "{holders} de {n} cuentas de usuario del dominio ({pct}) ya tiene privilegios de"
            " Tier 0 por pertenencia a grupos, así que no necesita ninguna ruta de ataque."
            " Esa cuenta es el destino."
        ),
    },
    (
        "{holders} of {n} domain user account ({pct}) already hold Tier 0 privilege by group"
        " membership: none of them needs an attack path; each one is the destination."
    ): {
        "one": (
            "{holders} de {n} cuenta de usuario del dominio ({pct}) ya tienen privilegios de"
            " Tier 0 por pertenencia a grupos, así que ninguna necesita una ruta de ataque."
            " Cada una es el destino."
        ),
        "other": (
            "{holders} de {n} cuentas de usuario del dominio ({pct}) ya tienen privilegios de"
            " Tier 0 por pertenencia a grupos, así que ninguna necesita una ruta de ataque."
            " Cada una es el destino."
        ),
    },
    # Shared with the SAR context table: worded as that one words it.
    (
        "No account sits outside the administrative tier, so there is no ordinary population"
        " left for path exposure to be measured against."
    ): (
        "Ninguna cuenta queda fuera del tier de administración, así que no queda población"
        " ordinaria contra la que medir la exposición de rutas."
    ),
    "The 1 remaining ordinary (non-administrative) account also has {phrase}.": {
        "one": "La 1 cuenta ordinaria (no administrativa) restante también tiene {phrase}.",
        "other": (
            "Las {n} cuentas ordinarias (no administrativas) restantes también tienen {phrase}."
        ),
    },
    "{affected} of the remaining {n} ordinary (non-administrative) accounts also has {phrase}.": (
        "{affected} de las {n} cuentas ordinarias (no administrativas) restantes también tiene"
        " {phrase}."
    ),
    "{affected} of the remaining {n} ordinary (non-administrative) accounts also have {phrase}.": (
        "{affected} de las {n} cuentas ordinarias (no administrativas) restantes también tienen"
        " {phrase}."
    ),
    # Shared with the SAR context table.
    "Tier separation is the finding here; path exposure is measured against what remains of it.": (
        "Aquí el hallazgo es la separación entre tiers; la exposición de rutas se mide contra"
        " lo que queda de ella."
    ),
    (
        "A further {holders} of the {n} account assessed ({pct}) already holds Tier 0 privilege"
        " by group membership and is excluded from the figure above."
    ): {
        "one": (
            "Otra {holders} de la {n} cuenta evaluada ({pct}) ya tiene privilegios de Tier 0"
            " por pertenencia a grupos y queda excluida de la cifra anterior."
        ),
        "other": (
            "Otra {holders} de las {n} cuentas evaluadas ({pct}) ya tiene privilegios de Tier 0"
            " por pertenencia a grupos y queda excluida de la cifra anterior."
        ),
    },
    (
        "A further {holders} of the {n} account assessed ({pct}) already hold Tier 0 privilege"
        " by group membership and are excluded from the figure above."
    ): {
        "one": (
            "Otras {holders} de la {n} cuenta evaluada ({pct}) ya tienen privilegios de Tier 0"
            " por pertenencia a grupos y quedan excluidas de la cifra anterior."
        ),
        "other": (
            "Otras {holders} de las {n} cuentas evaluadas ({pct}) ya tienen privilegios de"
            " Tier 0 por pertenencia a grupos y quedan excluidas de la cifra anterior."
        ),
    },
    "{affected} of {n} ordinary (non-administrative) domain user account has {phrase}.": {
        "one": (
            "{affected} de {n} cuenta ordinaria (no administrativa) de usuario del dominio"
            " tiene {phrase}."
        ),
        "other": (
            "{affected} de {n} cuentas ordinarias (no administrativas) de usuario del dominio"
            " tiene {phrase}."
        ),
    },
    "{affected} of {n} ordinary (non-administrative) domain user account have {phrase}.": {
        "one": (
            "{affected} de {n} cuenta ordinaria (no administrativa) de usuario del dominio"
            " tienen {phrase}."
        ),
        "other": (
            "{affected} de {n} cuentas ordinarias (no administrativas) de usuario del dominio"
            " tienen {phrase}."
        ),
    },
    (
        "{affected} of {n} ordinary (non-administrative) domain user account has {phrase}"
        " ({pct} of them)."
    ): {
        "one": (
            "{affected} de {n} cuenta ordinaria (no administrativa) de usuario del dominio"
            " tiene {phrase} ({pct} de ellas)."
        ),
        "other": (
            "{affected} de {n} cuentas ordinarias (no administrativas) de usuario del dominio"
            " tiene {phrase} ({pct} de ellas)."
        ),
    },
    (
        "{affected} of {n} ordinary (non-administrative) domain user account have {phrase}"
        " ({pct} of them)."
    ): {
        "one": (
            "{affected} de {n} cuenta ordinaria (no administrativa) de usuario del dominio"
            " tienen {phrase} ({pct} de ellas)."
        ),
        "other": (
            "{affected} de {n} cuentas ordinarias (no administrativas) de usuario del dominio"
            " tienen {phrase} ({pct} de ellas)."
        ),
    },
    "{affected} of {n} domain user account hold a path to full domain compromise: every account in the domain.": {
        "one": (
            "{affected} de {n} cuenta de usuario del dominio tienen una ruta al compromiso"
            " total del dominio, es decir, todas las cuentas del dominio."
        ),
        "other": (
            "{affected} de {n} cuentas de usuario del dominio tienen una ruta al compromiso"
            " total del dominio, es decir, todas las cuentas del dominio."
        ),
    },
    "{affected} of {n} domain user account hold a path to full domain compromise ({pct} of the directory).": {
        "one": (
            "{affected} de {n} cuenta de usuario del dominio tienen una ruta al compromiso"
            " total del dominio ({pct} del directorio)."
        ),
        "other": (
            "{affected} de {n} cuentas de usuario del dominio tienen una ruta al compromiso"
            " total del dominio ({pct} del directorio)."
        ),
    },
    # ── Most exposed accounts ──────────────────────────────────────────────
    "Exposure": "Exposición",
    "Most exposed accounts": "Cuentas más expuestas",
    (
        "Of %(n)s account a compromise path can reach, these are the most exposed. Make them a"
        " monitoring and hardening priority: add them to Protected Users, enforce"
        " administrative tiering, and deploy LAPS on the hosts they can reach."
    ): {
        "one": (
            "De %(n)s cuenta a la que puede llegar una ruta de compromiso, estas son las más"
            " expuestas. Conviértalas en una prioridad de supervisión y de bastionado,"
            " añádalas a Protected Users, aplique la separación administrativa por tiers"
            " y despliegue LAPS en los hosts a los que llegan."
        ),
        "other": (
            "De %(n)s cuentas a las que puede llegar una ruta de compromiso, estas son las más"
            " expuestas. Conviértalas en una prioridad de supervisión y de bastionado,"
            " añádalas a Protected Users, aplique la separación administrativa por tiers"
            " y despliegue LAPS en los hosts a los que llegan."
        ),
    },
    # Shared with the SAR context table.
    'Because every ordinary account is equally exposed, the fix is not a per-account control list: break the shared chain the whole population funnels through (see the attack paths in this report), enforce administrative tiering, and deploy LAPS on the hosts these accounts can reach.': 'Como todas las cuentas ordinarias están igual de expuestas, la corrección no es una lista de controles por cuenta. Rompa la cadena compartida por la que pasa toda la población (consulte las rutas de ataque de este informe), aplique la separación administrativa por tiers y despliegue LAPS en los hosts a los que llegan estas cuentas.',
    "Account": "Cuenta",
    "Compromise paths that reach it": "Rutas de compromiso que llegan a ella",
    "Can reach %(n)s compromise path": {
        "one": "Llega a %(n)s ruta de compromiso",
        "other": "Llega a %(n)s rutas de compromiso",
    },
    ", %(proven)s validated end to end": ", %(proven)s validadas de principio a fin",
    "%(n)s further account": {
        "one": "%(n)s cuenta más",
        "other": "%(n)s cuentas más",
    },
    "each reach %(n)s compromise route": {
        "one": " llegan a %(n)s ruta de compromiso",
        "other": " llegan a %(n)s rutas de compromiso",
    },
    ", some validated": ", algunas validadas",
    (
        "&ldquo;Accounts a compromise path can reach&rdquo; counts the ordinary"
        " (non-administrative) accounts on at least one compromise route of any kind. The"
        " exposure figure at the top of this report counts the same accounts, but only those"
        " whose route reaches full domain compromise."
    ): (
        "&ldquo;Cuentas a las que llega una ruta de compromiso&rdquo; cuenta las cuentas"
        " ordinarias (no administrativas) que están en al menos una ruta de compromiso de"
        " cualquier tipo. La cifra de exposición del principio de este informe cuenta esas"
        " mismas cuentas, pero solo aquellas cuya ruta llega al compromiso total del dominio."
    ),
    # ── Scope and method ──────────────────────────────────────────────────
    "Scan policy": "Política de análisis",
    "The families it narrowed are": "Las familias que ha restringido son",
    "%(excluded)s of %(total)s": "%(excluded)s de %(total)s",
    "Excluded check": "Comprobación excluida",
    "Family": "Familia",
    "Group": "Grupo",
    "What it means": "Qué significa",
    # Shared with the SAR context table.
    "%(n)s further excluded check is counted in the family table and not listed one by one.": {
        "one": (
            "%(n)s comprobación excluida más se incluye en la tabla de familias y no se enumera"
            " una por una."
        ),
        "other": (
            "%(n)s comprobaciones excluidas más se incluyen en la tabla de familias y no se"
            " enumeran una por una."
        ),
    },
    "Assessment pace": "Ritmo de la evaluación",
    "Network reach": "Alcance de red",
    "Engagement scope": "Alcance de la evaluación",
    "Excluded object": "Objeto excluido",
    "Type": "Tipo",
    "Status": "Estado",
    "%(n)s further excluded object is counted in the figures above and not listed here.": {
        "one": (
            "%(n)s objeto excluido más está contado en las cifras anteriores y no se enumera"
            " aquí."
        ),
        "other": (
            "%(n)s objetos excluidos más están contados en las cifras anteriores y no se"
            " enumeran aquí."
        ),
    },
    "Not confirmed as within the scope": "Sin confirmar dentro del alcance de la evaluación",
    "Object left alone": "Objeto no tocado",
    "What was missing": "Qué faltaba",
    "What would settle it": "Qué lo resolvería",
    "Scope entry, as written": "Entrada del alcance, tal como se escribió",
    "List": "Lista",
    # Shared with the SAR context table.
    "What it matched": "Con qué coincidió",
    "Outcome": "Resultado",
    "Check this entry:": "Revise esta entrada:",
    "%(n)s further scope entry is not listed here.": {
        "one": "%(n)s entrada del alcance más no se enumera aquí.",
        "other": "%(n)s entradas del alcance más no se enumeran aquí.",
    },
    # Worded as the shared copy words it (``core_copy_a``).
    "Reach beyond your scope": "Rutas fuera del alcance acordado",
    "Not assessed": "No evaluado",
    "Severity distribution &middot; %(n)s finding": {
        "one": "Distribución de severidad &middot; %(n)s hallazgo",
        "other": "Distribución de severidad &middot; %(n)s hallazgos",
    },
    # ── Tier legend ───────────────────────────────────────────────────────
    "Reference": "Referencia",
    "How assets are tiered": "Cómo se clasifican los activos por tier",
    (
        "The Microsoft tiered administration model. A tier is a containment boundary:"
        " compromise of any Tier&nbsp;0 asset can lead to control of the whole domain, whether"
        " directly or through one known escalation. This is how every object and path in this"
        " report is classified."
    ): (
        "El modelo de administración por tiers de Microsoft. Un tier es un límite de"
        " contención, de modo que comprometer cualquier activo de Tier&nbsp;0 puede dar el"
        " control de todo el dominio, ya sea de forma directa o a través de una escalada"
        " conocida. Así se clasifican todos los objetos y rutas de este informe."
    ),
    "Tier": "Tier",
    "Who is in it": "Quién está en él",
    "What that means": "Qué significa",
    (
        "<b>Why this matters to your audit.</b> An assessor's first question is how each object"
        " was classified. Two splits above answer it in advance: an escalation-capable"
        " Tier&nbsp;0 group (for example Backup or Account Operators) sits inside the same"
        " containment boundary as Domain Admins, because one known technique carries it to the"
        " domain; and a standard account with a validated path to Tier&nbsp;0 is the finding"
        " that matters, since that is your tiering being crossed rather than the directory's"
        " own hierarchy restated."
    ): (
        "<b>Por qué esto importa en su auditoría.</b> La primera pregunta de un auditor es cómo"
        " se ha clasificado cada objeto. Dos distinciones de la tabla anterior la responden por"
        " adelantado. Un grupo de Tier&nbsp;0 con capacidad de escalada (por ejemplo Backup"
        " Operators o Account Operators) está dentro del mismo límite de contención que Domain"
        " Admins, porque una técnica conocida lo lleva hasta el dominio; y una cuenta estándar"
        " con una ruta validada a Tier&nbsp;0 es el hallazgo que importa, porque ahí se está"
        " cruzando su separación entre tiers y no repitiendo la jerarquía propia del directorio."
    ),
    "Input": "Entrada",
    "What it reads": "Qué lee",
    "Band": "Banda",
    "Score": "Puntuación",
    "What follows from it.": "Qué se deriva de ello.",
    # ── Hardening observed ────────────────────────────────────────────────
    "Attack surface already reduced": "Superficie de ataque ya reducida",
    (
        "%(n)s attacker avenue that would otherwise appear below is already closed by this"
        " environment's own configuration. ADscan observed the closure directly at the protocol"
        " level, so the avenue is not presently exploitable. This is hardening you already have."
    ): {
        "one": (
            "%(n)s vía de ataque que de otro modo aparecería debajo ya está cerrada por la"
            " propia configuración de este entorno. ADscan ha observado el cierre directamente"
            " a nivel de protocolo, así que la vía no es explotable ahora mismo. Esto es"
            " bastionado que ya tiene."
        ),
        "other": (
            "%(n)s vías de ataque que de otro modo aparecerían debajo ya están cerradas por la"
            " propia configuración de este entorno. ADscan ha observado el cierre directamente"
            " a nivel de protocolo, así que las vías no son explotables ahora mismo. Esto es"
            " bastionado que ya tiene."
        ),
    },
    "LDAP signing and channel binding are enforced, defeating an NTLM relay to LDAP": (
        "La firma LDAP y el channel binding están aplicados, lo que frustra un relay NTLM"
        " hacia LDAP"
    ),
    "LDAP signing is enforced, defeating an NTLM relay to LDAP": (
        "La firma LDAP está aplicada, lo que frustra un relay NTLM hacia LDAP"
    ),
    "the single-domain-controller topology mitigates NTLM self-relay": (
        "la topología de un solo controlador de dominio mitiga el relay NTLM sobre sí mismo"
    ),
    "Closed by configuration": "Cerrado por la configuración",
    "Relaying the captured authentication would have written shadow credentials to seize the target account": (
        "Haciendo relay de la autenticación capturada se habrían escrito shadow credentials"
        " para apoderarse de la cuenta objetivo"
    ),
    "Relaying the captured authentication would have granted resource-based delegation over the target host": (
        "Haciendo relay de la autenticación capturada se habría concedido delegación restringida"
        " basada en recursos sobre el host objetivo"
    ),
    "Relaying the captured authentication would have added a constrained-delegation path onto the target host": (
        "Haciendo relay de la autenticación capturada se habría añadido una ruta de delegación"
        " restringida hacia el host objetivo"
    ),
    "{outcome}, but {cause}": "{outcome}, pero {cause}",
    # ── Endpoint defence ──────────────────────────────────────────────────
    "Your own defences": "Sus propias defensas",
    "Endpoint defence, as observed": "Defensa del endpoint, según lo observado",
    "Observed state": "Estado observado",
    "Hosts": "Hosts",
    "Observed active": "Observado activo",
    "A product was running with real-time protection on when it was examined.": (
        "Había un producto en ejecución con la protección en tiempo real activada cuando se"
        " examinó el host."
    ),
    "Installed, not active": "Instalado, no activo",
    (
        "Present but not protecting the host: the service is disabled, or real-time protection"
        " is off. This is protection the host appears to have and does not."
    ): (
        "Está presente pero no protege el host, porque el servicio está deshabilitado o la"
        " protección en tiempo real está desactivada. Es protección que el host aparenta tener"
        " y no tiene."
    ),
    "None detected": "Ninguno detectado",
    (
        "Examined, and no product was found. Not a statement that the host has none: a product"
        " ADscan does not recognise reads the same way."
    ): (
        "Se ha examinado y no se ha encontrado ningún producto. Esto no afirma que el host no"
        " tenga ninguno, porque un producto que ADscan no reconoce se lee igual."
    ),
    "Undetermined": "Indeterminado",
    "The check did not complete, so protection here is unknown. Deliberately not counted as unprotected.": (
        "La comprobación no se completó, así que aquí la protección es desconocida. A propósito"
        " no se cuenta como host sin protección."
    ),
    "Not examined": "No examinado",
    "ADscan did not examine endpoint protection on these hosts in this assessment, so nothing here says anything about them.": (
        "ADscan no examinó la protección de endpoint de estos hosts en esta evaluación, así que"
        " nada de lo anterior dice nada sobre ellos."
    ),
    "Active on the host": "Activo en el host",
    "Recommendation.": "Recomendación.",
    "What the active products did.": "Qué hicieron los productos activos.",
    (
        "A technique that completed recovered credential material from a host whose product was"
        " active at the time, so the product did not stop it. A technique recorded as"
        " interrupted was cut off on every attempt, at the point where it read credential"
        " material; that is assessed with high confidence as the product interrupting it, which"
        " is neither a claim that the attack was blocked nor a detection. These figures count"
        " what happened; they do not say which host was which, nor whether either of them"
        " controls your domain, and confirming any of it in your own console needs the host and"
        " the time. The paid Client Deliverable Kit carries the %(hosts)s host row behind these"
        " figures, each with that host's privilege tier and the UTC window to search."
    ): {
        "one": (
            "Una técnica que se completó recuperó material de credenciales de un host cuyo"
            " producto estaba activo en ese momento, así que el producto no la detuvo. Una"
            " técnica registrada como interrumpida se cortó en todos los intentos, en el punto"
            " en el que leía material de credenciales; eso se valora con confianza alta como"
            " una interrupción del producto, lo que no afirma que el ataque se bloqueara ni"
            " equivale a una detección. Estas cifras cuentan lo que ocurrió; no dicen qué host"
            " fue cuál, ni si alguno de ellos controla su dominio, y confirmarlo en su propia"
            " consola requiere el host y la hora. El Client Deliverable Kit de pago incluye la"
            " %(hosts)s fila de host que hay detrás de estas cifras, cada una con el tier de"
            " privilegio de ese host y la ventana UTC en la que buscar."
        ),
        "other": (
            "Una técnica que se completó recuperó material de credenciales de un host cuyo"
            " producto estaba activo en ese momento, así que el producto no la detuvo. Una"
            " técnica registrada como interrumpida se cortó en todos los intentos, en el punto"
            " en el que leía material de credenciales; eso se valora con confianza alta como"
            " una interrupción del producto, lo que no afirma que el ataque se bloqueara ni"
            " equivale a una detección. Estas cifras cuentan lo que ocurrió; no dicen qué host"
            " fue cuál, ni si alguno de ellos controla su dominio, y confirmarlo en su propia"
            " consola requiere el host y la hora. El Client Deliverable Kit de pago incluye las"
            " %(hosts)s filas de host que hay detrás de estas cifras, cada una con el tier de"
            " privilegio de ese host y la ventana UTC en la que buscar."
        ),
    },
    # ── Custody actions ───────────────────────────────────────────────────
    "The procedure, with this engagement's values": (
        "El procedimiento, con los valores de esta evaluación"
    ),
    # Shared with the SAR context table.
    # ── Start here ────────────────────────────────────────────────────────
    "Fix": "Corrección",
    "Impact": "Impacto",
    "How to read this.": "Cómo leer esto.",
    # ── Findings table ────────────────────────────────────────────────────
    "Evidence": "Evidencia",
    (
        "Each finding names the objects it affects and the MITRE ATT&amp;CK techniques it"
        " enables. A finding that names only the domain is one where no single object carries"
        " it."
    ): (
        "Cada hallazgo nombra los objetos a los que afecta y las técnicas de MITRE ATT&amp;CK"
        " que habilita. Un hallazgo que solo nombra el dominio es uno en el que ningún objeto"
        " concreto lo sostiene."
    ),
    "Finding &amp; affected assets": "Hallazgo y activos afectados",
    "Severity": "Severidad",
    "Domain": "Dominio",
    "and %(n)s more": {"one": "y %(n)s más", "other": "y %(n)s más"},
    "baseline %(band)s %(score)s": "línea base %(band)s %(score)s",
    "No findings were recorded for this scan.": (
        "No se ha registrado ningún hallazgo en este análisis."
    ),
    # ── Attack paths ──────────────────────────────────────────────────────
    "Attack paths": "Rutas de ataque",
    "%(n)s path validated end to end.": {
        "one": "%(n)s ruta validada de principio a fin.",
        "other": "%(n)s rutas validadas de principio a fin.",
    },
    "%(n)s path confirmed and deliberately not executed, to avoid disrupting production.": {
        "one": (
            "%(n)s ruta confirmada y no ejecutada a propósito, para no interrumpir la"
            " producción."
        ),
        "other": (
            "%(n)s rutas confirmadas y no ejecutadas a propósito, para no interrumpir la"
            " producción."
        ),
    },
    (
        "Each step carries its honest outcome. A step that did not succeed is never attributed"
        " to a defensive control."
    ): (
        "Cada paso lleva su resultado real. Un paso que no tuvo éxito nunca se atribuye a un"
        " control defensivo."
    ),
    "Coverage limit": "Límite de cobertura",
    "Host enrichment scope": "Alcance del enriquecimiento de hosts",
    "Guest access scope": "Alcance del acceso de invitado",
    "Database server scope": "Alcance en los servidores de bases de datos",
    "Assessment not completed": "Evaluación no completada",
    "Stopped by the operator": "Detenido por el operador",
    "Routes vs findings": "Rutas frente a hallazgos",
    (
        "Some findings below are reachable from several different footholds by the same chain to"
        " the same target. ADscan groups each such fan-out into one finding and names every"
        " foothold it opens from, so a single finding can represent more than one attack route."
    ): (
        "Algunos hallazgos de abajo son alcanzables desde varios footholds distintos por la"
        " misma cadena y hacia el mismo objetivo. ADscan agrupa cada abanico de ese tipo en un"
        " solo hallazgo y nombra todos los footholds desde los que se abre, así que un único"
        " hallazgo puede representar más de una ruta de ataque."
    ),
    "Path %(index)s": "Ruta %(index)s",
    "%(count)s step, via": {
        "one": "%(count)s paso, vía",
        "other": "%(count)s pasos, vía",
    },
    "Via": "Vía",
    "Every route diagram in this report uses these shapes and lines.": (
        "Todos los diagramas de rutas de este informe usan estas formas y líneas."
    ),
    "Shapes and lines are explained under the first route diagram.": (
        "Las formas y las líneas se explican bajo el primer diagrama de ruta."
    ),
    "+ %(n)s further step in this path.": {
        "one": "+ %(n)s paso más en esta ruta.",
        "other": "+ %(n)s pasos más en esta ruta.",
    },
    "%(n)s further path is not printed here.": {
        "one": "%(n)s ruta más no se imprime aquí.",
        "other": "%(n)s rutas más no se imprimen aquí.",
    },
    (
        "This document shows the %(routes)s highest-impact routes of %(total)s, grouped into the"
        " %(grouped)s findings above (routes reaching the same target from different footholds"
        " are shown once);"
    ): (
        "Este documento muestra las %(routes)s rutas de mayor impacto de %(total)s, agrupadas en"
        " los %(grouped)s hallazgos anteriores (las rutas que llegan al mismo objetivo desde"
        " footholds distintos se muestran una sola vez);"
    ),
    "This document shows the %(shown)s highest-impact of %(total)s;": (
        "Este documento muestra las %(shown)s de mayor impacto de %(total)s;"
    ),
    "it also prints %(n)s more path that includes a step your scan policy excluded;": {
        "one": "también imprime %(n)s ruta más que incluye un paso que su política de análisis excluyó;",
        "other": "también imprime %(n)s rutas más que incluyen un paso que su política de análisis excluyó;",
    },
    (
        "the rest reach the same or lower severity. Every one of them is in the scan data on"
        ' disk, and the full set is enumerated path by path in the <a href="%(url)s">ADscan'
        " PRO</a> deliverable."
    ): (
        "el resto alcanzan la misma severidad o menor. Todas ellas están en los datos del"
        " análisis en disco, y el conjunto completo se enumera ruta por ruta en el entregable"
        ' de <a href="%(url)s">ADscan PRO</a>.'
    ),
    "No attack paths were materialised for this scan.": (
        "No se ha materializado ninguna ruta de ataque en este análisis."
    ),
    (
        "<b>Status legend.</b> Validated: proven end to end. Partially Validated: at least one"
        " step proven. Attempted: tried, did not complete. Not Executed for Safety: deliberately"
        " not run to avoid disruption. Attack Surface Reduced: an avenue observed closed by"
        " configuration. Not Assessed: outside this scan's coverage. Theoretical: derived from"
        " configuration, not executed."
    ): (
        "<b>Leyenda de estados.</b> Validado, demostrado de principio a fin. Validado"
        " parcialmente, con al menos un paso demostrado. Intentado, se probó y no se completó."
        " No ejecutado por seguridad, no se ejecutó a propósito para evitar interrupciones."
        " Superficie de ataque reducida, una vía observada como cerrada por la configuración."
        " No evaluado, fuera de la cobertura de este análisis. Teórica, derivada de la"
        " configuración y no ejecutada."
    ),
    "Attack step": "Paso de ataque",
    "certificate template {names}": {
        "one": "la plantilla de certificado {names}",
        "other": "las plantillas de certificado {names}",
    },
    "certificate authority {names}": {
        "one": "la entidad de certificación {names}",
        "other": "las entidades de certificación {names}",
    },
    # ── Change ledger ─────────────────────────────────────────────────────
    "Accountability": "Rendición de cuentas",
    "Changes made to your environment": "Cambios realizados en su entorno",
    (
        "Proving an attack path sometimes requires writing to Active Directory: enrolling a"
        " certificate, creating an account, changing a permission. Reading credentials off a"
        " server also means writing a temporary file on it. Every write is recorded as it"
        " happens and undone at the end, and this is the complete record for this scan."
    ): (
        "Demostrar una ruta de ataque a veces exige escribir en Active Directory, por ejemplo"
        " inscribir un certificado, crear una cuenta o cambiar un permiso. Leer credenciales de"
        " un servidor también implica escribir en él un archivo temporal. Cada escritura se"
        " registra en el momento y se revierte al final, y este es el registro completo de"
        " este análisis."
    ),
    "Record not available": "Registro no disponible",
    (
        "The write record for this scan could not be read, so this report cannot state whether"
        ' anything was changed. Check <code translate="no">environment_changes.json</code> in the'
        " workspace before treating the directory as untouched."
    ): (
        "No se ha podido leer el registro de escrituras de este análisis, así que este informe"
        " no puede afirmar si se cambió algo. Revise"
        ' <code translate="no">environment_changes.json</code> en el workspace antes de dar el'
        " directorio por intacto."
    ),
    "Nothing was changed": "No se cambió nada",
    (
        "This scan made no writes to the directory and left no files on your hosts. Nothing"
        " needs to be undone."
    ): (
        "Este análisis no ha escrito nada en el directorio ni ha dejado archivos en sus hosts."
        " No hay nada que revertir."
    ),
    "Changes made": "Cambios realizados",
    "recorded as they happened": "registrados a medida que ocurrían",
    "Undone and confirmed": "Revertidos y confirmados",
    "re-read afterwards to verify": "releídos después para verificarlo",
    "nothing outstanding": "nada pendiente",
    "The revert did not complete": "La reversión no se completó",
    "Recorded reason.": "Motivo registrado.",
    # Shared with the SAR context table.
    "Accounts ADscan tried": "Cuentas que probó ADscan",
    "Undone": "Revertidos",
    "Change": "Cambio",
    "Object": "Objeto",
    "Undone at": "Revertido el",
    (
        "<b>Nothing is being claimed here.</b> This section reports the write ledger, and the"
        " ledger could not be read for this scan. Absence of a record is not evidence that the"
        " directory was left untouched."
    ): (
        "<b>Aquí no se afirma nada.</b> Esta sección informa del registro de escrituras, y ese"
        " registro no se ha podido leer en este análisis. La ausencia de registro no es prueba"
        " de que el directorio quedara intacto."
    ),
    (
        "<b>Action required.</b> Some changes above could not be undone automatically. Each one"
        " names the exact object and the command that reverses it. Until that is done, the"
        " change is still in place."
    ): (
        "<b>Requiere acción.</b> Algunos cambios anteriores no se han podido revertir de forma"
        " automática. Cada uno nombra el objeto exacto y el comando que lo revierte. Hasta que"
        " se haga, el cambio sigue aplicado."
    ),
    (
        "<b>Action required.</b> Nothing failed to revert, but the changes above were left in"
        " place on purpose and are still in your directory. Remove each one with the command"
        " shown, or record that your team accepts it."
    ): (
        "<b>Requiere acción.</b> Ninguna reversión ha fallado, pero los cambios anteriores se"
        " dejaron aplicados a propósito y siguen en su directorio. Retire cada uno con el"
        " comando indicado o deje constancia de que su equipo lo acepta."
    ),
    (
        "<b>Nothing is outstanding.</b> Every change was reversed and then re-read to confirm"
        " the object was back to its original state."
    ): (
        "<b>No queda nada pendiente.</b> Todos los cambios se han revertido y después se han"
        " releído para confirmar que el objeto volvía a su estado original."
    ),
    (
        "This section is written on every scan, including this one. When a change cannot be"
        " undone automatically it appears here with the exact object, so it is never left to be"
        " discovered later."
    ): (
        "Esta sección se escribe en todos los análisis, incluido este. Cuando un cambio no se"
        " puede revertir de forma automática, aparece aquí con el objeto exacto, para que nunca"
        " quede pendiente de descubrirse más adelante."
    ),
    # ── Colophon ──────────────────────────────────────────────────────────
    "Where to take this": "Qué hacer a continuación",
    "Deliver this from your own service.": "Entregue esto desde su propio servicio.",
    (
        "Platforms and MSSPs run this same engine inside the service they sell: their runner"
        " starts the assessment at the client site, and their dashboard reads the results from"
        " versioned files with a published schema."
    ): (
        "Las plataformas y los MSSP ejecutan este mismo motor dentro del servicio que venden."
        " Su propio ejecutor inicia la evaluación en la sede del cliente y su panel lee los"
        " resultados de archivos versionados con un esquema publicado."
    ),
    "Partner terms and how platforms integrate:": (
        "Condiciones de partner y cómo se integran las plataformas:"
    ),
    "ADscan for partners": "ADscan para partners",
    "See how each step works.": "Vea cómo funciona cada paso.",
    (
        "The lab walkthroughs run ADscan on public practice domains, from a fresh box to Domain"
        " Admin, with the reasoning behind each step."
    ): (
        "Los recorridos de laboratorio ejecutan ADscan sobre dominios públicos de práctica,"
        " desde una máquina recién arrancada hasta Domain Admin, con el razonamiento de cada"
        " paso."
    ),
    'Start with the <a href="%(url)s">lab walkthroughs</a>.': (
        'Empiece por los <a href="%(url)s">recorridos de laboratorio</a>.'
    ),
    "Prove your domain stays closed, every quarter.": (
        "Demuestre cada trimestre que su dominio sigue cerrado."
    ),
    (
        "This report is one snapshot. Your directory changes every week, and the next change can"
        " reopen a path you just closed. ADscan Enterprise re-runs this validation continuously"
        " against your own domain and turns every finding into a board-ready and auditor-ready"
        " report your team keeps current, mapped to DORA, NIS2, ENS, ISO 27001 or PCI DSS."
    ): (
        "Este informe es una instantánea. Su directorio cambia cada semana, y el siguiente"
        " cambio puede reabrir una ruta que acaba de cerrar. ADscan Enterprise repite esta"
        " validación de forma continua contra su propio dominio y convierte cada hallazgo en un"
        " informe listo para el consejo y para un auditor que su equipo mantiene al día, mapeado"
        " a DORA, NIS2, ENS, ISO 27001 o PCI DSS."
    ),
    "See it run on your own domain:": "Véalo funcionar sobre su propio dominio:",
    (
        'Running this for a client instead? <a href="%(pro)s">ADscan PRO</a> packages it as the'
        " deliverable you hand them, with the step-by-step remediation each fix above needs."
    ): (
        '¿Lo está ejecutando para un cliente? <a href="%(pro)s">ADscan PRO</a> lo empaqueta como'
        " el entregable que usted le pasa, con la remediación paso a paso que necesita cada"
        " corrección de arriba."
    ),
    "Turn this into the report your client acts on.": (
        "Convierta esto en el informe sobre el que actúa su cliente."
    ),
    (
        "ADscan PRO packages this assessment as the deliverable you hand over: how to close each"
        " technique above, written for the administrator who applies it, and the same evidence"
        " mapped to the regime the engagement answers to, whether that is DORA, NIS2, ENS, ISO"
        " 27001 or PCI DSS."
    ): (
        "ADscan PRO empaqueta esta evaluación como el entregable que usted pasa al cliente, con"
        " las instrucciones para cerrar cada técnica de arriba, escritas para el administrador"
        " que las aplica, y con la misma evidencia mapeada al régimen al que responde la"
        " evaluación, sea DORA, NIS2, ENS, ISO 27001 o PCI DSS."
    ),
    "Package your next engagement:": "Empaquete su próxima evaluación:",
    (
        'Assessing your own directory? <a href="%(ent)s">ADscan Enterprise</a> runs these checks'
        " continuously and reports the trend over time."
    ): (
        '¿Está evaluando su propio directorio? <a href="%(ent)s">ADscan Enterprise</a> ejecuta'
        " estas comprobaciones de forma continua e informa de la tendencia a lo largo del"
        " tiempo."
    ),
    "Generated with ADscan LITE, the free Active Directory exposure scanner:": (
        "Generado con ADscan LITE, el escáner gratuito de exposición de Active Directory:"
    ),
    # ── Running footer ────────────────────────────────────────────────────
    "ADscan &middot; Active Directory Exposure Report &middot; {domain}": (
        "ADscan &middot; Informe de exposición de Active Directory &middot; {domain}"
    ),
    "the assessed environment": "el entorno evaluado",
    "The PRO report lists each computer the policy applies to, with the commands to fix and verify.": (
        "El informe PRO enumera cada equipo al que se aplica la directiva, con los comandos "
        "para corregirlo y verificarlo."
    ),
    "{n} domain ({names})": {
        "one": "{n} dominio ({names})",
        "other": "{n} dominios ({names})",
    },
}
