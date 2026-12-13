"""Spanish messages: password-hygiene and progress-report copy in adscan_core.

Two owners, two dicts, so the packages never edit the same literal:
``PASSWORD_HYGIENE`` belongs to Task 15 (``password_hygiene*.py``,
``password_policy_display.py``) and ``PROGRESS`` to Task 16
(``progress_report.py``) of the report-language plan. Keys are the English
source text; see ``adscan_core.reporting.i18n.runtime`` for the format.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

PASSWORD_HYGIENE: dict[str, Message] = {
    # ── The population the recovery figures count (password_hygiene.py) ──────
    # A relative clause carried identically by the two sentences below, which is
    # what stops a reader taking two populations for one figure.
    "whose password hashes were extracted and tested": "cuyos hashes de contraseña se extrajeron y se probaron",
    "Password recovery resolved the password of {recovered} of the {extracted} account "
    "{population}, enabled and disabled alike.": {
        "one": (
            "La recuperación de contraseñas resolvió la contraseña de {recovered} de {extracted} "
            "cuenta {population}, habilitadas y deshabilitadas por igual."
        ),
        "other": (
            "La recuperación de contraseñas resolvió la contraseña de {recovered} de las {extracted} "
            "cuentas {population}, habilitadas y deshabilitadas por igual."
        ),
    },
    "Of those, {n} is an administrative account with direct control of the domain{named}, "
    "which is where to act first.": {
        "one": (
            "De esas, {n} es una cuenta administrativa con control directo del dominio{named}, "
            "y ahí es por donde se debe actuar primero."
        ),
        "other": (
            "De esas, {n} son cuentas administrativas con control directo del dominio{named}, "
            "y ahí es por donde se debe actuar primero."
        ),
    },
    "Of those, {accounts} are administrative accounts, and {direct} of them has direct "
    "control of the domain{named}, which is where to act first.": {
        "one": (
            "De esas, {accounts} son cuentas administrativas, y {direct} de ellas tiene control "
            "directo del dominio{named}, y ahí es por donde se debe actuar primero."
        ),
        "other": (
            "De esas, {accounts} son cuentas administrativas, y {direct} de ellas tienen control "
            "directo del dominio{named}, y ahí es por donde se debe actuar primero."
        ),
    },
    "Of those, {n} is an administrative account one step from control of the domain{named}, "
    "which is where to act first.": {
        "one": (
            "De esas, {n} es una cuenta administrativa a un paso del control del dominio{named}, "
            "y ahí es por donde se debe actuar primero."
        ),
        "other": (
            "De esas, {n} son cuentas administrativas a un paso del control del dominio{named}, "
            "y ahí es por donde se debe actuar primero."
        ),
    },
    # ── Reconciling the finding's population with the report's ───────────────
    "This finding counts enabled accounts only: {recovered} of the {total} enabled accounts.": (
        "Este hallazgo solo cuenta cuentas habilitadas, {recovered} de las {total} cuentas habilitadas."
    ),
    "{note} One further recovered password belongs to a disabled account{named}, which "
    "this finding does not count.": {
        "one": (
            "{note} Una contraseña recuperada más pertenece a una cuenta deshabilitada{named}, "
            "que este hallazgo no cuenta."
        ),
        "other": (
            "{note} Otras {n} contraseñas recuperadas pertenecen a cuentas deshabilitadas{named}, "
            "que este hallazgo no cuenta."
        ),
    },
    "{n} password was found stored in the environment (a description, a share, a policy file "
    "or a system secret). That shows it was exposed, not that it was weak, so it is reported "
    "in the finding for where it was stored and not counted here.": {
        "one": (
            "Se encontró {n} contraseña almacenada en el entorno (una descripción, un recurso "
            "compartido, un archivo de directiva o un secreto del sistema). Eso demuestra que estaba "
            "expuesta, no que fuera débil, así que se notifica en el hallazgo del lugar donde estaba "
            "almacenada y no se cuenta aquí."
        ),
        "other": (
            "Se encontraron {n} contraseñas almacenadas en el entorno (una descripción, un recurso "
            "compartido, un archivo de directiva o un secreto del sistema). Eso demuestra que estaban "
            "expuestas, no que fueran débiles, así que se notifican en los hallazgos del lugar donde "
            "estaban almacenadas y no se cuentan aquí."
        ),
    },
    "{n} password was set by the assessment during a step, so it is not counted here.": {
        "one": "La evaluación estableció {n} contraseña durante un paso, así que no se cuenta aquí.",
        "other": "La evaluación estableció {n} contraseñas durante un paso, así que no se cuentan aquí.",
    },
    "{n} further password is held by a route that shows nothing about its strength, so it is "
    "not counted here.": {
        "one": (
            "Se obtuvo {n} contraseña más por una vía que no dice nada de su solidez, así que no se "
            "cuenta aquí."
        ),
        "other": (
            "Se obtuvieron {n} contraseñas más por una vía que no dice nada de su solidez, así que "
            "no se cuentan aquí."
        ),
    },
    "Password recovery resolved the password of {recovered} of the {extracted} enabled "
    "account {population}.": {
        "one": (
            "La recuperación de contraseñas resolvió la contraseña de {recovered} de {extracted} "
            "cuenta habilitada {population}."
        ),
        "other": (
            "La recuperación de contraseñas resolvió la contraseña de {recovered} de las {extracted} "
            "cuentas habilitadas {population}."
        ),
    },
    "{n} further account outside the enabled accounts (krbtgt, disabled or built-in) was "
    "extracted and is not counted in these figures.": {
        "one": (
            "Se extrajo {n} cuenta más fuera de las cuentas habilitadas (krbtgt, deshabilitada o "
            "integrada), que no se cuenta en estas cifras."
        ),
        "other": (
            "Se extrajeron {n} cuentas más fuera de las cuentas habilitadas (krbtgt, deshabilitadas "
            "o integradas), que no se cuentan en estas cifras."
        ),
    },
    "{lead} Recovery resolved its password.": "{lead} La recuperación resolvió su contraseña.",
    "{lead} Recovery resolved the password of {n} of them.": {
        "one": "{lead} La recuperación resolvió la contraseña de {n} de ellas.",
        "other": "{lead} La recuperación resolvió las contraseñas de {n} de ellas.",
    },
    # ── Latent risk in disabled accounts (password_hygiene.py) ───────────────
    "{enabled} with {disabled}": "{enabled} con {disabled}",
    "{n} of them shares its password with a disabled account{named}.": {
        "one": "{n} de ellas comparte su contraseña con una cuenta deshabilitada{named}.",
        "other": "{n} de ellas comparten su contraseña con una cuenta deshabilitada{named}.",
    },
    "{n} disabled account was extracted with the rest, and recovery did not resolve its "
    "password.": {
        "one": (
            "Se extrajo {n} cuenta deshabilitada junto con el resto, y la recuperación no resolvió "
            "su contraseña."
        ),
        "other": (
            "Se extrajeron {n} cuentas deshabilitadas junto con el resto, y la recuperación no "
            "resolvió ninguna de sus contraseñas."
        ),
    },
    "Recovery resolved the password of the one disabled account that was extracted.": (
        "La recuperación resolvió la contraseña de la única cuenta deshabilitada que se extrajo."
    ),
    "Recovery resolved the passwords of all {n} disabled accounts that were extracted.": (
        "La recuperación resolvió las contraseñas de las {n} cuentas deshabilitadas que se "
        "extrajeron."
    ),
    "Recovery resolved the password of {recovered} of the {extracted} disabled accounts "
    "that were extracted.": {
        "one": (
            "La recuperación resolvió la contraseña de {recovered} de las {extracted} cuentas "
            "deshabilitadas que se extrajeron."
        ),
        "other": (
            "La recuperación resolvió las contraseñas de {recovered} de las {extracted} cuentas "
            "deshabilitadas que se extrajeron."
        ),
    },
    "A disabled account cannot sign in, but once enabled again it signs in with the "
    "password recovered here.": (
        "Una cuenta deshabilitada no puede iniciar sesión, pero en cuanto se vuelve a habilitar "
        "inicia sesión con la contraseña recuperada aquí."
    ),
    "It has had no sign-in for more than a year, which makes it a candidate to delete.": {
        "one": "No ha iniciado sesión en más de un año, así que es candidata a eliminarse.",
        "other": (
            "Ninguna de las {n} ha iniciado sesión en más de un año, así que son candidatas a "
            "eliminarse."
        ),
    },
    "{n} of them has had no sign-in for more than a year, which makes it a candidate to delete.": {
        "one": "{n} de ellas no ha iniciado sesión en más de un año, así que es candidata a eliminarse.",
        "other": (
            "{n} de ellas no han iniciado sesión en más de un año, así que son candidatas a "
            "eliminarse."
        ),
    },
    "{names} is a disabled account at Tier 0 or Tier 1 whose password was recovered. "
    "Enabled again, it returns with a password that is already known, so delete it, or "
    "reset its password before enabling it.": {
        "one": (
            "{names} es una cuenta deshabilitada de Tier 0 o Tier 1 cuya contraseña se recuperó. "
            "Si se vuelve a habilitar, vuelve con una contraseña ya conocida, así que elimínela o "
            "restablezca su contraseña antes de habilitarla."
        ),
        "other": (
            "{names} son cuentas deshabilitadas de Tier 0 o Tier 1 cuyas contraseñas se "
            "recuperaron. Si se vuelven a habilitar, vuelven con contraseñas ya conocidas, así que "
            "elimínelas o restablezca sus contraseñas antes de habilitarlas."
        ),
    },
    "the disabled account {names}": {
        "one": "la cuenta deshabilitada {names}",
        "other": "las cuentas deshabilitadas {names}",
    },
    "{enabled} shares its password with {disabled}. That password was recovered, so "
    "it opens this enabled account as well.": {
        "one": (
            "{enabled} comparte su contraseña con {disabled}. Esa contraseña se recuperó, así que "
            "también abre esta cuenta habilitada."
        ),
        "other": (
            "{enabled} comparten su contraseña con {disabled}. Esa contraseña se recuperó, así que "
            "también abre estas cuentas habilitadas."
        ),
    },
    "{n} more password is shared between a disabled account and an enabled one. "
    "Recovery did not resolve it, and the accounts that share it fall together if it "
    "is ever found.": {
        "one": (
            "{n} contraseña más se comparte entre una cuenta deshabilitada y una habilitada. La "
            "recuperación no la resolvió, y las cuentas que la comparten caen juntas si alguna "
            "vez se descubre."
        ),
        "other": (
            "{n} contraseñas más se comparten entre una cuenta deshabilitada y una habilitada. La "
            "recuperación no las resolvió, y las cuentas que comparten cada una caen juntas si "
            "alguna vez se descubre."
        ),
    },
    # ── Maximum password age, as the client reads it ─────────────────────────
    "Never expires (no maximum age set)": "Nunca caduca (sin antigüedad máxima configurada)",
    "Meets the baseline": "Cumple la referencia",
    "Not determined": "Sin determinar",
    "Below the baseline": "No cumple la referencia",
    "Never expires (set to {days} days)": "Nunca caduca (configurada en {days} días)",
    "Not collected": "No recopilado",
    "{n} day": {"one": "{n} día", "other": "{n} días"},
}
PROGRESS: dict[str, Message] = {
    # ``assessment_progress.re_expressed_note``: a finding that continues a
    # retired one is not new, but its Tier 1 places were never reported before.
    "{n} finding re-expressed from a retired finding; its Tier 1 places are newly reported.": {
        "one": (
            "{n} hallazgo reformulado a partir de un hallazgo retirado; sus lugares de "
            "Tier 1 se notifican por primera vez."
        ),
        "other": (
            "{n} hallazgos reformulados a partir de un hallazgo retirado; sus lugares de "
            "Tier 1 se notifican por primera vez."
        ),
    },
    # ── Dates, periods and figures ──────────────────────────────────────────
    # The written-out months come from the language registry; a language
    # abbreviates them its own way, so the abbreviations are messages.
    "month abbreviation\x04Jan": "ene",
    "month abbreviation\x04Feb": "feb",
    "month abbreviation\x04Mar": "mar",
    "month abbreviation\x04Apr": "abr",
    "month abbreviation\x04May": "may",
    "month abbreviation\x04Jun": "jun",
    "month abbreviation\x04Jul": "jul",
    "month abbreviation\x04Aug": "ago",
    "month abbreviation\x04Sep": "sep",
    "month abbreviation\x04Oct": "oct",
    "month abbreviation\x04Nov": "nov",
    "month abbreviation\x04Dec": "dic",
    "{day} {month} {year}": "{day} {month} {year}",
    "{day} {month}": "{day} {month}",
    "{month} {year}": "{month} de {year}",
    "Q{quarter} {year}": "T{quarter} {year}",
    "{start} to {end}": "del {start} al {end}",
    "Since onboarding, {range}": "Desde la incorporación, {range}",
    "since onboarding on {date}": "desde la incorporación el {date}",
    "in {period}": "en {period}",
    "between {start} and {end}": "entre el {start} y el {end}",
    "Not recorded": "Sin registrar",
    "No change": "Sin cambios",
    "Down {amount}": "Baja {amount}",
    "Up {amount}": "Sube {amount}",
    "{n} point": {"one": "{n} punto", "other": "{n} puntos"},
    "{part} of {total}": "{part} de {total}",
    "{n} verified closure": {
        "one": "{n} cierre verificado",
        "other": "{n} cierres verificados",
    },
    # ── Document furniture ──────────────────────────────────────────────────
    "Executive Progress Report": "Informe ejecutivo de progreso",
    "ADscan &middot; Executive Progress Report &middot; {subject} &middot; {period}": (
        "ADscan &middot; Informe ejecutivo de progreso &middot; {subject} &middot; {period}"
    ),
    # ── Figure rows ─────────────────────────────────────────────────────────
    "Routes to full domain compromise": "Rutas al compromiso total del dominio",
    "Of those, executed end to end": "De esas, ejecutadas de principio a fin",
    "Routes onto a Tier 0 asset, control not yet proven": (
        "Rutas hasta un activo de Tier 0, con el control aún sin demostrar"
    ),
    "Ordinary accounts with a path to full domain compromise": (
        "Cuentas ordinarias con una ruta al compromiso total del dominio"
    ),
    "Of those, validated end to end": "De esas, validadas de principio a fin",
    # ── Verdict ─────────────────────────────────────────────────────────────
    "Routes to full domain compromise went from {start} to {end} {period}.": (
        "Las rutas al compromiso total del dominio pasaron de {start} a {end} {period}."
    ),
    "Routes to full domain compromise held at {count} {period}.": (
        "Las rutas al compromiso total del dominio se mantuvieron en {count} {period}."
    ),
    "Progress on Active Directory exposure {period}.": (
        "Progreso de la exposición de Active Directory {period}."
    ),
    "{n} route to Tier 0 closed and verified by an assessment.": {
        "one": "{n} ruta hasta Tier 0 cerrada y verificada por una evaluación.",
        "other": "{n} rutas hasta Tier 0 cerradas y verificadas por una evaluación.",
    },
    "{n} new route to Tier 0 executed end to end, reported as a regression.": {
        "one": "{n} ruta nueva hasta Tier 0 ejecutada de principio a fin, registrada como regresión.",
        "other": (
            "{n} rutas nuevas hasta Tier 0 ejecutadas de principio a fin, registradas como "
            "regresiones."
        ),
    },
    "{n} route not re-checked in the last assessment, kept open.": {
        "one": "{n} ruta sin volver a comprobar en la última evaluación, que sigue abierta.",
        "other": "{n} rutas sin volver a comprobar en la última evaluación, que siguen abiertas.",
    },
    # ── Coverage ────────────────────────────────────────────────────────────
    "{n} assessment completed in this period.": {
        "one": "{n} evaluación completada en este periodo.",
        "other": "{n} evaluaciones completadas en este periodo.",
    },
    "No assessment completed in this period.": "Ninguna evaluación se completó en este periodo.",
    "The most recent verification was on {date}, {days} before the end of the period.": (
        "La verificación más reciente fue el {date}, {days} antes del final del periodo."
    ),
    "This workspace has not been assessed yet.": "Este workspace aún no se ha evaluado.",
    "The next scheduled assessment is on {date}.": (
        "La siguiente evaluación programada es el {date}."
    ),
    "Since onboarding on {date}, {routes} to Tier 0 and {closed_findings} closed and verified "
    "by an assessment.": (
        # Mixed subjects ("1 ruta y 2 hallazgos") take the masculine plural.
        "Desde la incorporación el {date}, {routes} hasta Tier 0 y {closed_findings} cerrados y "
        "verificados por una evaluación."
    ),
    # ── Exposure and compliance trends ──────────────────────────────────────
    "No assessment in this period recorded the ordinary accounts with a path to full domain "
    "compromise.": (
        "Ninguna evaluación de este periodo registró las cuentas ordinarias con una ruta al "
        "compromiso total del dominio."
    ),
    "{share} of ordinary accounts had a path to full domain compromise.": (
        "El {share} de las cuentas ordinarias tenía una ruta al compromiso total del dominio."
    ),
    "The share of ordinary accounts with a path to full domain compromise went from {start} "
    "to {end}. Lower is better.": (
        "La proporción de cuentas ordinarias con una ruta al compromiso total del dominio pasó "
        "del {start} al {end}. Cuanto más baja, mejor."
    ),
    # ── Time to remediate ───────────────────────────────────────────────────
    "Findings {days} ({closures}).": "Hallazgos {days} ({closures}).",
    "Routes to Tier 0 {days} ({closures}).": "Rutas hasta Tier 0 {days} ({closures}).",
    "Mean time to remediate, from detection to the assessment that verified the fix. "
    "{measurements} Accepted and dismissed items are not counted.": (
        "Tiempo medio de remediación, desde la detección hasta la evaluación que verificó la "
        "corrección. {measurements} Los elementos aceptados y descartados no se cuentan."
    ),
    "No fix was verified by an assessment in this period, so there is no remediation time "
    "to report.": (
        "Ninguna evaluación de este periodo verificó una corrección, así que no hay tiempo de "
        "remediación que informar."
    ),
    # ── Notes ───────────────────────────────────────────────────────────────
    "The first assessment in this period is the starting point.": (
        "La primera evaluación de este periodo es el punto de partida."
    ),
    "These routes keep their last known status. The checks that observe them did not run in "
    "the last assessment, so ADscan does not report them as closed.": (
        "Estas rutas conservan su último estado conocido. Las comprobaciones que las observan no "
        "se ejecutaron en la última evaluación, así que ADscan no las da por cerradas."
    ),
    "A regression is a route to Tier 0 executed end to end that the previous assessment did "
    "not have, or tried without getting through. A route that was only mapped never counts "
    "as one.": (
        "Una regresión es una ruta hasta Tier 0 ejecutada de principio a fin que la evaluación "
        "anterior no tenía, o que intentó sin conseguirlo. Una ruta solo identificada nunca "
        "cuenta como tal."
    ),
    "Every figure comes from the assessments ADscan ran in this period. An item counts as "
    "closed only when an assessment observed it closed. Items your team accepted or dismissed "
    "are counted apart, and an item the last assessment could not re-check keeps its last known "
    "status. Severity is ADscan's own rating, derived from what each route reaches in this "
    "directory. The share of ordinary accounts counts the non-administrative (Tier 2) accounts "
    "that hold a route to full domain compromise, so a lower share is better. An account counts "
    "as validated only when ADscan executed its route end to end.": (
        "Todas las cifras proceden de las evaluaciones que ADscan ejecutó en este periodo. Un "
        "elemento cuenta como cerrado solo cuando una evaluación lo observó cerrado. Los "
        "elementos que su equipo aceptó o descartó se cuentan aparte, y un elemento que la última "
        "evaluación no pudo volver a comprobar conserva su último estado conocido. La severidad es "
        "la calificación propia de ADscan, derivada de lo que alcanza cada ruta en este "
        "directorio. La proporción de cuentas ordinarias cuenta las cuentas sin privilegios "
        "administrativos (Tier 2) que tienen una ruta al compromiso total del dominio, así que "
        "cuanto más baja, mejor. Una cuenta se considera validada solo cuando ADscan ejecutó su "
        "ruta de principio a fin."
    ),
    "No assessment completed {period}.": "Ninguna evaluación se completó {period}.",
    "This report states only when the environment was last verified. Figures from an earlier "
    "assessment are not presented as this period's state.": (
        "Este informe solo indica cuándo se verificó por última vez el entorno. Las cifras de una "
        "evaluación anterior no se presentan como el estado de este periodo."
    ),
    "Assessments made before ADscan kept each finding's grade per assessment show their findings at the grade they carry today, which can differ from the grade that assessment reported.": 'Las evaluaciones anteriores a que ADscan guardara la calificación de cada hallazgo por evaluación muestran sus hallazgos con la calificación que tienen hoy, que puede diferir de la que esa evaluación informó.',
    'First assessment graded by the ADscan attack-step model {version}. Grades before it were set by an earlier method, so a band can move here without anything changing in your directory.': 'Primera evaluación calificada con el modelo de pasos de ataque de ADscan {version}. Las calificaciones anteriores se fijaron con un método previo, así que aquí una banda puede cambiar sin que nada haya cambiado en su directorio.',
    '{n} finding shows a different grade from the previous assessment because the grading method changed to the ADscan attack-step model {version}, not because your directory did.': {'one': '{n} hallazgo muestra una calificación distinta de la evaluación anterior porque el método de calificación cambió al modelo de pasos de ataque de ADscan {version}, no porque cambiara su directorio.', 'other': '{n} hallazgos muestran una calificación distinta de la evaluación anterior porque el método de calificación cambió al modelo de pasos de ataque de ADscan {version}, no porque cambiara su directorio.'},
    "Compared with the first assessment of the period, accounts that reach less: {lowered}; that reach more: {raised}; seen for the first time: {entered}.": "Respecto a la primera evaluación del periodo, cuentas que alcanzan menos: {lowered}; que alcanzan más: {raised}; vistas por primera vez: {entered}.",
    "Accounts took {days} on average to stop reaching full domain compromise ({n} account).": {"one": "Las cuentas tardaron de media {days} en dejar de alcanzar el compromiso total del dominio ({n} cuenta).", "other": "Las cuentas tardaron de media {days} en dejar de alcanzar el compromiso total del dominio ({n} cuentas)."},
    "Accounts took {days} on average to stop reaching Tier 0 ({n} account).": {"one": "Las cuentas tardaron de media {days} en dejar de alcanzar Tier 0 ({n} cuenta).", "other": "Las cuentas tardaron de media {days} en dejar de alcanzar Tier 0 ({n} cuentas)."},
    "{n} account the earlier assessment placed on a route was not observed in the last one, so it is not counted as fixed.": {"one": "{n} cuenta que la evaluación anterior situaba en una ruta no se observó en la última, así que no se cuenta como corregida.", "other": "{n} cuentas que la evaluación anterior situaba en una ruta no se observaron en la última, así que no se cuentan como corregidas."},
    # Weak passwords over time (progress report, spec 2026-12-09 section 8.7).
    "{n} weak password was changed during this period.": {"one": "Se cambió {n} contraseña débil en este periodo.", "other": "Se cambiaron {n} contraseñas débiles en este periodo."},
    "{tier}, {n} password with both dates known took {days} from recovery to change.": {"one": "{tier}, {n} contraseña con ambas fechas conocidas tardó {days} desde su recuperación hasta el cambio.", "other": "{tier}, {n} contraseñas con ambas fechas conocidas tardaron {days} de media desde su recuperación hasta el cambio."},
    "{tier}, {n} password changed with no date to measure.": {"one": "{tier}, {n} contraseña cambiada.", "other": "{tier}, {n} contraseñas cambiadas."},
    "{tier}, {n} more password was changed with no date to measure and is excluded from the average.": {"one": "{tier}, se cambió {n} contraseña más sin fecha para medir el plazo y queda fuera de la media.", "other": "{tier}, se cambiaron {n} contraseñas más sin fecha para medir el plazo y quedan fuera de la media."},
    "{n} account changed a recovered password, and its new password is still being tested, so it is not yet counted as changed or weak.": {"one": "{n} cuenta cambió una contraseña recuperada y la nueva sigue en comprobación, por lo que aún no cuenta como cambiada ni débil.", "other": "{n} cuentas cambiaron una contraseña recuperada y las nuevas siguen en comprobación, por lo que aún no cuentan como cambiadas ni débiles."},
    "{n} weak password could not be re-checked in the last assessment, so it is not counted as changed.": {"one": "{n} contraseña débil no pudo comprobarse de nuevo en la última evaluación, por lo que no cuenta como cambiada.", "other": "{n} contraseñas débiles no pudieron comprobarse de nuevo en la última evaluación, por lo que no cuentan como cambiadas."},
    "No weak passwords were changed during this period.": "No se cambió ninguna contraseña débil en este periodo.",
    "Still weak in this assessment": "Siguen siendo débiles en esta evaluación",
    "Recovered in this assessment": "Recuperadas en esta evaluación",
    "Recovered earlier and still unchanged": "Recuperadas antes y sin cambiar",
    "Changed since ADscan recovered them": "Cambiadas desde que ADscan las recuperó",
    "Changed, new password still being tested": "Cambiadas, nueva contraseña aún en comprobación",
    "Not re-checked in this assessment": "No comprobadas de nuevo en esta evaluación",
}
