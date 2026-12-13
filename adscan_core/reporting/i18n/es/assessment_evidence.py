"""Spanish messages: the scope block, the integrity record and the history by measure.

Keys are the English source text (``adscan_core.reporting.assessment_scope_block``,
``kit_integrity``, ``assessment_progress``, ``progress_report``). The prose was
drafted by the external writer (adscan-draft run
``2026-12-01-adscan-private-tool-alcance-cierre-integridad-redactar-textos-fijos-y``, judged PASA); the short labels and fact phrases are interface labels.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.runtime import Message

MESSAGES: dict[str, Message] = {
    "scope block\x04Domains and forests": 'Dominios y bosques',
    "scope block\x04Assessment window": 'Ventana de la evaluación',
    "scope block\x04ADscan version": 'Versión de ADscan',
    "scope block\x04Run by": 'Ejecutada por',
    "scope block\x04Authorization": 'Autorización',
    "scope block\x04Scan policy": 'Política de análisis',
    "scope block\x04Limitations and coverage gaps": 'Limitaciones y huecos de cobertura',
    "scope block\x04Measures not assessed": 'Medidas no evaluadas',
    "scope block\x04Methodology": 'Metodología',
    "scope block\x04Integrity": 'Integridad',
    "scope block\x04Scope of this assessment": 'Alcance de esta evaluación',
    "scope block\x04{domain} (forest {forest})": '{domain} (bosque {forest})',
    "scope block\x04{domain} (forest not recorded)": '{domain} (bosque no registrado)',
    "scope block\x04ADscan {version}": 'ADscan {version}',
    "scope block\x04ADscan {version}; this document was generated with ADscan {rendered}": 'ADscan {version}; este documento se generó con ADscan {rendered}',
    "scope block\x04Licence {licence}": 'Licencia {licence}',
    "scope block\x04Licence {licence} ({edition})": 'Licencia {licence} ({edition})',
    "scope block\x04Scan account {account}": 'Cuenta de escaneo {account}',
    "scope block\x04Policy fingerprint {digest}": 'Huella de la política {digest}',
    "scope block\x04{framework}: {count} of the {related} measures related to the checks": "{framework}: {count} de las {related} medidas relacionadas con las comprobaciones",
    "scope block\x04{framework}: {count} of the {related} measures related to the checks, out of {universe}": "{framework}: {count} de las {related} medidas relacionadas con las comprobaciones, "
                                                                                                              "de un total de {universe}",
    "scope block\x04{framework}: {count} out of {universe}": "{framework}: {count} de un total de {universe}",
    "scope block\x04{n} measures in Anexo II": "{n} medidas del Anexo II",
    "scope block\x04{n} DORA requirements an identity and directory assessment can evidence": "{n} requisitos de DORA sobre los que una evaluación de identidades y directorio "
                                                                                              "puede aportar evidencia",
    "scope block\x04{n} points of Article 21(2)": "{n} letras del art. 21.2",
    "scope block\x04{framework}: {count}": '{framework}: {count}',
    "scope block\x04Not recorded": 'No registrado',
    'This block records what was assessed, when it ran, the ADscan version, and the rules applied. Every document in the kit prints this same block from the scan record. Fields that ADscan cannot know are left for the client to complete.': 'Este bloque registra qué se evaluó, cuándo, con qué versión y con qué reglas. Todos los documentos del kit comparten este mismo bloque según los datos del escaneo. Los campos que el producto no conoce quedan para que los complete el cliente.',
    'To be completed by the client': 'Pendiente de completar por el cliente',
    'ADscan saved the licence and scan account. The client fills in the person or firm who ran the scan. The client also adds the written authorization reference. The policy fingerprint lets the auditor match the scan policy against the written authorization.': 'El producto registró la licencia y la cuenta de escaneo. La persona o firma que ejecutó la evaluación y la referencia de la autorización escrita las completa el cliente. La huella de la política permite al auditor cotejar la política aplicada con esa autorización.',
    'No limitations or coverage gaps were recorded for this assessment.': 'No se registró ninguna limitación ni hueco de cobertura durante el escaneo de esta evaluación.',
    "Each count is taken over the measures of that framework that this scan's checks relate to, so every line uses the same basis. Where the framework's full list is transcribed, its size follows. A measure counts as not assessed when no check in this scan tested it. The counts are never added across frameworks.": 'Cada recuento se toma sobre las medidas de ese marco con las que se relacionan las comprobaciones de este análisis, de modo que todas las líneas usan la misma base. Cuando el listado completo del marco está transcrito, se indica su tamaño a continuación. Una medida cuenta como no evaluada cuando ninguna comprobación de este análisis la probó. Los recuentos nunca se suman entre marcos.',
    'See the methodology section of the Security Assessment Report in this kit. It sets out how each check works. It also shows how each severity is set.': 'El método de cada comprobación y de cada severidad figura en la sección de metodología del Informe de evaluación de seguridad. Ese informe se entrega dentro del mismo kit.',
    'The file kit-integrity.json lists the SHA-256 digest of this document and every other file in the kit. The file SHA256SUMS.txt holds the same digests to check with sha256sum -c. Any change to a file once sent changes its digest.': 'El fichero kit-integrity.json lista el SHA-256 de este documento y de todos los demás ficheros del kit. El fichero SHA256SUMS.txt recoge los mismos resúmenes en el formato que comprueba la orden sha256sum -c. Cualquier cambio en un fichero después de la entrega cambia su resumen.',
    'This report lists the SHA-256 digests of the assessment data files it was built from. Its own SHA-256 digest is logged only when sent in a kit.': 'Aquí se lista el SHA-256 de los datos de la evaluación con los que se generó. El resumen del propio documento solo se registra cuando se entrega dentro de un kit.',
    'This table lists the assessment data files used to build this document and their SHA-256 digests.': 'Ficheros de datos de la evaluación utilizados para generar este documento y sus resúmenes SHA-256.',
    'Each row is a framework measure, and each column an assessment. A drop to zero on a repeat assessment is evidence that findings were closed and verified. Each closure shows the date and method. These figures count open findings. They never show a degree of compliance.': 'Cada fila corresponde a una medida de un marco y cada columna a una evaluación. Cuando una medida baja a cero tras repetir la evaluación, queda evidencia de cierre y verificación. Junto a ella constan la fecha y el método de verificación. Las cifras son recuentos de hallazgos abiertos. No miden un grado de cumplimiento.',
    'Findings closed and verified on {date} by {method}.': 'Hallazgos cerrados y verificados el {date} mediante {method}.',
    'Cells marked as not assessed indicate that the assessment did not evaluate the measure. These cells are not counted as zero.': 'La celda marcada como no evaluada indica que esa evaluación no comprobó la medida. Por eso no se registra como cero.',
    'The counts in this history belong to domain {domain}, the domain the compliance view follows.': 'Los recuentos de este histórico corresponden al dominio {domain}, que es el dominio seguido en la vista de cumplimiento.',
    'verification method\x04full repeat domain assessment': 'evaluación completa del dominio',
    'verification method\x04targeted finding re-check via adscan recheck': 'recomprobación dirigida con adscan recheck',
}
