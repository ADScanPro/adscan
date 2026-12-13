"""Spanish requirement texts: the official Spanish wording, and where it was read.

Data for :mod:`adscan_core.reporting.i18n.official_texts`. Nothing here is a
translation by ADscan except where an edition says so in its ``titles`` field
and its ``language_note``.

Sources, read on 2026-11-17
---------------------------
* **DORA**, Reglamento (UE) 2022/2554, and **NIS2**, Directiva (UE) 2022/2555:
  the Spanish version of the Official Journal (DO L 333 de 27.12.2022), read
  from Cellar, the repository of the Publications Office
  (``http://publications.europa.eu/resource/celex/<CELEX>`` with
  ``Accept-Language: spa``), which serves the same text EUR-Lex publishes at
  the ``source_url`` recorded on every entry. A SPARQL query on the same
  repository listed nine corrigenda of each act (``R(01)`` to ``R(09)``) and
  none of them has a Spanish version; the only consolidated version of each is
  dated to the original publication, so the Spanish text quoted here is the
  original one.
* **ENS**, Real Decreto 311/2022: Spanish is its own language, and its measure
  names already travel in the engine's catalog as the text of Anexo II.
* **ISO/IEC 27001:2022, PCI DSS v4.0.1 and the CIS benchmark**: no official
  Spanish text is held. A Spanish edition of ISO/IEC 27001 exists
  (UNE-EN ISO/IEC 27001), but its control titles could not be read from UNE for
  this build, so they are not quoted; the PCI Security Standards Council and
  CIS publish in English. Their titles are ADscan's faithful translation, the
  identifiers never change, and the report says so in the annex.

How a title is built for a unit the act does not title
------------------------------------------------------
Every DORA article and the Article 21 heading of NIS2 carry an official title,
quoted as it stands. A paragraph of Article 9 of DORA, a point of Article
9(4), and a point of Article 21(2) of NIS2 have no title of their own. For
those, the title is built from the official wording of that paragraph or point
(its own noun phrase, with the leading article dropped and the first letter
capitalised), and for Article 9(1) to 9(3) the article title comes first with
the paragraph's subject in brackets. The ``citation`` is always verbatim.

Citation style is the compact form Spanish practice writes for an EU act:
``Art. 9.4.d)`` for article 9, paragraph 4, point (d).
"""

from __future__ import annotations

from adscan_core.reporting.i18n.official_texts import (
    TITLES_OFFICIAL,
    TITLES_ORIGINAL,
    TITLES_UNOFFICIAL_TRANSLATION,
    OfficialRequirementText,
    RequirementTextEdition,
)

_DORA_URL = "https://eur-lex.europa.eu/legal-content/ES/TXT/?uri=CELEX:32022R2554"
_NIS2_URL = "https://eur-lex.europa.eu/legal-content/ES/TXT/?uri=CELEX:32022L2555"
_CELLAR_LABEL = "Cellar, el repositorio de la Oficina de Publicaciones de la Unión Europea"


EDITIONS: dict[str, RequirementTextEdition] = {
    "ens": RequirementTextEdition(
        framework="ens",
        titles=TITLES_ORIGINAL,
        authority="el Boletín Oficial del Estado",
        instrument_scheme="identificador del BOE",
        instrument_id="BOE-A-2022-7191",
        instrument_title=(
            "Real Decreto 311/2022, de 3 de mayo, por el que se regula el "
            "Esquema Nacional de Seguridad"
        ),
        edition="el texto original, BOE núm. 106, de 4 de mayo de 2022",
        verified_on="2026-10-09",
        text_state=(
            "Los anexos I, II y III mantienen su redacción original. La única "
            "modificación posterior que consta, el Real Decreto 1125/2024 "
            "(BOE-A-2024-22935), afecta solo a la disposición adicional segunda "
            "y no altera el conjunto de medidas ni su tabla de aplicabilidad."
        ),
        source_url="https://www.boe.es/buscar/act.php?id=BOE-A-2022-7191",
        change_channel_url=(
            "https://www.boe.es/datosabiertos/api/legislacion-consolidada/"
            "id/BOE-A-2022-7191/analisis"
        ),
        change_channel_label=(
            "Boletín Oficial del Estado, análisis de las modificaciones de la "
            "legislación consolidada de este Real Decreto"
        ),
    ),
    "nis2": RequirementTextEdition(
        framework="nis2",
        titles=TITLES_OFFICIAL,
        authority="la Oficina de Publicaciones de la Unión Europea",
        instrument_scheme="CELEX",
        instrument_id="32022L2555",
        instrument_title=(
            "la Directiva (UE) 2022/2555 del Parlamento Europeo y del Consejo de "
            "14 de diciembre de 2022 relativa a las medidas destinadas a "
            "garantizar un elevado nivel común de ciberseguridad en toda la Unión"
        ),
        edition=(
            "el texto original del Diario Oficial en su versión española, DO L 333 "
            "de 27 de diciembre de 2022"
        ),
        verified_on="2026-11-17",
        text_state=(
            "Sin modificaciones ni versión consolidada posterior. Ninguna de sus "
            "nueve correcciones de errores tiene versión española, así que el "
            "texto español que se cita es el original."
        ),
        source_url=_NIS2_URL,
        change_channel_url="http://publications.europa.eu/resource/celex/32022L2555",
        change_channel_label=_CELLAR_LABEL,
    ),
    "dora": RequirementTextEdition(
        framework="dora",
        titles=TITLES_OFFICIAL,
        authority="la Oficina de Publicaciones de la Unión Europea",
        instrument_scheme="CELEX",
        instrument_id="32022R2554",
        instrument_title=(
            "el Reglamento (UE) 2022/2554 del Parlamento Europeo y del Consejo de "
            "14 de diciembre de 2022 sobre la resiliencia operativa digital del "
            "sector financiero"
        ),
        edition=(
            "el texto original del Diario Oficial en su versión española, DO L 333 "
            "de 27 de diciembre de 2022"
        ),
        verified_on="2026-11-17",
        text_state=(
            "Sin modificaciones ni versión consolidada posterior. Ninguna de sus "
            "nueve correcciones de errores tiene versión española, así que el "
            "texto español que se cita es el original."
        ),
        source_url=_DORA_URL,
        change_channel_url="http://publications.europa.eu/resource/celex/32022R2554",
        change_channel_label=_CELLAR_LABEL,
        display_name="DORA (UE 2022/2554)",
    ),
    "iso27001": RequirementTextEdition(
        framework="iso27001",
        titles=TITLES_UNOFFICIAL_TRANSLATION,
        authority="ISO/IEC",
        instrument_scheme="norma ISO/IEC",
        instrument_id="27001:2022",
        instrument_title=(
            "«Information security, cybersecurity and privacy protection. "
            "Information security management systems. Requirements»"
        ),
        edition="su tercera edición, de octubre de 2022",
        verified_on="2026-10-13",
        text_state=(
            "Los identificadores y títulos de los controles del anexo A se "
            "leyeron en la vista previa gratuita oficial de ISO/IEC 27002:2022 "
            "(tercera edición de 2022-02, versión corregida de 2022-03), cuyas "
            "cláusulas 5 a 8 llevan los mismos números y títulos. El texto de la "
            "norma está protegido por derechos de autor y no se reproduce."
        ),
        source_url="",
        requirement_text_note=(
            "Por eso este informe cita cada control por su identificador y su "
            "título, como lo cita un auditor de certificación, y describe con "
            "palabras propias el asunto del control. La redacción de referencia "
            "está en el ejemplar de la norma de la organización, y la guía para "
            "implantarlo, en ISO/IEC 27002:2022."
        ),
        language_note=(
            "Los títulos de los controles se dan en una traducción de ADscan, no "
            "oficial, junto a su identificador, que no cambia. Si hay diferencias, "
            "prevalece el texto de la norma."
        ),
    ),
    "pci_dss": RequirementTextEdition(
        framework="pci_dss",
        titles=TITLES_UNOFFICIAL_TRANSLATION,
        authority="el PCI Security Standards Council",
        instrument_scheme="PCI DSS versión",
        instrument_id="4.0.1",
        instrument_title=(
            "el Payment Card Industry Data Security Standard, «Requirements and "
            "Testing Procedures»"
        ),
        edition="la versión 4.0.1, publicada el 11 de junio de 2024",
        verified_on="2026-04-21",
        text_state=(
            "Es una revisión limitada de la v4.0, sin requisitos nuevos ni "
            "eliminados. Los requisitos de la v4.x con fecha futura entraron en "
            "vigor el 31 de marzo de 2025."
        ),
        source_url="https://www.pcisecuritystandards.org/document_library/",
        change_channel_url="https://www.pcisecuritystandards.org/document_library/",
        change_channel_label="la biblioteca de documentos del PCI Security Standards Council",
        language_note=(
            "Los títulos de los requisitos se dan en una traducción de ADscan, no "
            "oficial. El texto de referencia es la versión en inglés que publica "
            "el PCI Security Standards Council."
        ),
    ),
    "cis": RequirementTextEdition(
        framework="cis",
        titles=TITLES_UNOFFICIAL_TRANSLATION,
        authority="el Center for Internet Security",
        instrument_scheme="CIS Benchmark versión",
        instrument_id="4.0.0",
        instrument_title="el CIS Microsoft Windows Server 2022 Benchmark",
        edition="la versión 4.0.0, de 23 de mayo de 2025",
        verified_on="2026-09-10",
        text_state=(
            "Es una línea base de bastionado consensuada, no una norma. ADscan "
            "informa de las recomendaciones que puede observar, y CIS renumera "
            "las recomendaciones entre versiones del benchmark, así que el "
            "identificador de un control se cita contra el benchmark del host en "
            "el que se observó."
        ),
        source_url="https://www.cisecurity.org/cis-benchmarks",
        change_channel_url="https://www.cisecurity.org/cis-benchmarks",
        change_channel_label="la biblioteca de benchmarks del Center for Internet Security",
        language_note=(
            "Las recomendaciones se dan en una traducción de ADscan, no oficial. "
            "Los nombres de las directivas y sus valores se dejan en inglés, como "
            "aparecen en la consola, y el texto de referencia es el benchmark "
            "publicado por CIS en inglés."
        ),
    ),
}


def _dora(reference: str, title: str, citation: str, grouping: str) -> OfficialRequirementText:
    return OfficialRequirementText(reference, title, citation, grouping, _DORA_URL)


def _nis2(reference: str, title: str, citation: str) -> OfficialRequirementText:
    return OfficialRequirementText(reference, title, citation, "Artículo 21, apartado 2", _NIS2_URL)


_CAP_II = "Capítulo II"
_CAP_III = "Capítulo III"
_CAP_IV = "Capítulo IV"
_CAP_V = "Capítulo V"
_CAP_VI = "Capítulo VI"

REQUIREMENTS: dict[str, dict[str, OfficialRequirementText]] = {
    "dora": {
        "art_5": _dora(
            "Art. 5",
            "Gobernanza y organización",
            "El órgano de dirección de la entidad financiera definirá, aprobará y "
            "supervisará todas las disposiciones relacionadas con el marco de "
            "gestión del riesgo relacionado con las TIC a que se refiere el "
            "artículo 6, apartado 1, y será responsable de su aplicación.",
            _CAP_II,
        ),
        "art_6": _dora(
            "Art. 6",
            "Marco de gestión del riesgo relacionado con las TIC",
            "a fin de garantizar que todos los activos de información y activos de "
            "TIC estén adecuadamente protegidos de los riesgos, incluidos los daños "
            "y el acceso o uso no autorizados",
            _CAP_II,
        ),
        "art_7": _dora(
            "Art. 7",
            "Sistemas, protocolos y herramientas de TIC",
            "dispongan de capacidad suficiente para tratar con exactitud los datos "
            "necesarios para llevar a cabo las actividades",
            _CAP_II,
        ),
        "art_8": _dora(
            "Art. 8",
            "Identificación",
            "Cartografiarán la configuración de los activos de información y "
            "activos de TIC y los vínculos e interdependencias entre los distintos "
            "activos de información y activos de TIC.",
            _CAP_II,
        ),
        # Article 9 is titled; its paragraphs and points are not.
        "art_9_1": _dora(
            "Art. 9.1",
            "Protección y prevención (seguimiento y control permanentes)",
            "las entidades financieras realizarán un seguimiento y un control "
            "permanentes de la seguridad y el funcionamiento de los sistemas y "
            "herramientas de TIC",
            _CAP_II,
        ),
        "art_9_2": _dora(
            "Art. 9.2",
            "Protección y prevención (políticas, procedimientos, protocolos y "
            "herramientas en materia de seguridad de las TIC)",
            "diseñarán, adquirirán y aplicarán políticas, procedimientos, "
            "protocolos y herramientas en materia de seguridad de las TIC que "
            "tengan por objeto asegurar la resiliencia, la continuidad y la "
            "disponibilidad de los sistemas de TIC",
            _CAP_II,
        ),
        "art_9_3": _dora(
            "Art. 9.3",
            "Protección y prevención (soluciones y procesos de TIC)",
            "minimizar el riesgo de corrupción o pérdida de datos, acceso no "
            "autorizado y defectos técnicos que puedan obstaculizar la actividad "
            "empresarial",
            _CAP_II,
        ),
        "art_9_4_a": _dora(
            "Art. 9.4.a)",
            "Política de seguridad de la información",
            "elaborar y documentar una política de seguridad de la información que "
            "defina normas para proteger la confidencialidad, disponibilidad, "
            "integridad o autenticidad de los datos, activos de información y "
            "activos de TIC",
            _CAP_II,
        ),
        "art_9_4_b": _dora(
            "Art. 9.4.b)",
            "Estructura de gestión de redes e infraestructuras",
            "establecer una estructura de gestión sólida de redes e "
            "infraestructuras utilizando técnicas, métodos y protocolos adecuados",
            _CAP_II,
        ),
        "art_9_4_c": _dora(
            "Art. 9.4.c)",
            "Limitación del acceso lógico y administración de los derechos de acceso",
            "aplicar políticas que limiten el acceso físico o lógico a los activos "
            "de información y activos de TIC a lo que sea necesario únicamente para "
            "funciones y actividades legítimas y aprobadas, y establecer a tal fin "
            "un conjunto de políticas, procedimientos y controles que se centren en "
            "los derechos de acceso y garanticen una buena administración de estos",
            _CAP_II,
        ),
        "art_9_4_d": _dora(
            "Art. 9.4.d)",
            "Mecanismos de autenticación fuerte y protección de las claves criptográficas",
            "aplicar políticas y protocolos para mecanismos de autenticación "
            "fuerte, basados en estándares pertinentes y sistemas de control "
            "específicos, y medidas de protección de las claves criptográficas",
            _CAP_II,
        ),
        "art_9_4_e": _dora(
            "Art. 9.4.e)",
            "Gestión de los cambios en las TIC",
            "aplicar políticas, procedimientos y controles documentados para la "
            "gestión de los cambios en las TIC, incluidos los cambios en el "
            "software, el hardware, los componentes de firmware, los sistemas o los "
            "parámetros de seguridad",
            _CAP_II,
        ),
        "art_9_4_f": _dora(
            "Art. 9.4.f)",
            "Políticas para los parches y actualizaciones",
            "contar con políticas documentadas adecuadas y globales para los "
            "parches y actualizaciones",
            _CAP_II,
        ),
        "art_10": _dora(
            "Art. 10",
            "Detección",
            "dispondrán de mecanismos para detectar rápidamente las actividades "
            "anómalas, de conformidad con el artículo 17, incluidos los problemas "
            "de rendimiento de las redes de TIC y los incidentes relacionados con "
            "las TIC, y para identificar los posibles puntos únicos de fallo "
            "significativos",
            _CAP_II,
        ),
        "art_11": _dora(
            "Art. 11",
            "Respuesta y recuperación",
            "pondrán en práctica una política global de continuidad de la actividad "
            "en materia de TIC",
            _CAP_II,
        ),
        "art_12": _dora(
            "Art. 12",
            "Políticas y procedimientos de respaldo y procedimientos y métodos de "
            "restablecimiento y recuperación",
            "políticas y procedimientos de respaldo que especifiquen el alcance de "
            "los datos objeto de respaldo y la frecuencia mínima de este",
            _CAP_II,
        ),
        "art_13": _dora(
            "Art. 13",
            "Aprendizaje y evolución",
            "desarrollarán programas de sensibilización en materia de seguridad de "
            "las TIC y formación sobre resiliencia operativa digital",
            _CAP_II,
        ),
        "art_14": _dora(
            "Art. 14",
            "Comunicación",
            "dispondrán de planes de comunicación de crisis que permitan la "
            "divulgación responsable de, al menos, los incidentes graves "
            "relacionados con las TIC o las vulnerabilidades importantes a clientes "
            "y contrapartes, así como al público",
            _CAP_II,
        ),
        "art_16": _dora(
            "Art. 16",
            "Marco simplificado de gestión del riesgo relacionado con las TIC",
            "Los artículos 5 a 15 del presente Reglamento no se aplicarán a las "
            "empresas de servicios de inversión pequeñas y no interconectadas",
            _CAP_II,
        ),
        "art_17": _dora(
            "Art. 17",
            "Proceso de gestión de incidentes relacionados con las TIC",
            "definirán, establecerán y aplicarán un proceso de gestión de "
            "incidentes relacionados con las TIC para detectar, gestionar y "
            "notificar dichos incidentes",
            _CAP_III,
        ),
        "art_18": _dora(
            "Art. 18",
            "Clasificación de los incidentes relacionados con las TIC y las ciberamenazas",
            "número y/o pertinencia de los clientes o las contrapartes financieras "
            "afectados y, cuando proceda, la cantidad o el número de transacciones "
            "afectadas por el incidente relacionado con las TIC",
            _CAP_III,
        ),
        "art_19": _dora(
            "Art. 19",
            "Notificación de los incidentes graves relacionados con las TIC y "
            "notificación voluntaria de las ciberamenazas importantes",
            "Las entidades financieras notificarán los incidentes graves "
            "relacionados con las TIC a la autoridad competente pertinente a que se "
            "refiere el artículo 46 [...] mediante la plantilla a que se refiere el "
            "artículo 20 [...] dentro de los plazos que se establezcan de "
            "conformidad con el artículo 20",
            _CAP_III,
        ),
        "art_24": _dora(
            "Art. 24",
            "Requisitos generales para la realización de pruebas de resiliencia "
            "operativa digital",
            "establecerán, mantendrán y revisarán [...] un programa de pruebas de "
            "resiliencia operativa digital sólido y completo",
            _CAP_IV,
        ),
        "art_25": _dora(
            "Art. 25",
            "Pruebas de las herramientas y los sistemas de TIC",
            "evaluaciones y exploraciones de vulnerabilidad, análisis del software "
            "de código abierto, evaluaciones de seguridad de la red, análisis de "
            "carencias, exámenes de la seguridad física, cuestionarios y soluciones "
            "de software de detección, revisiones del código fuente cuando sea "
            "posible, pruebas basadas en escenarios, pruebas de compatibilidad, "
            "pruebas de rendimiento, pruebas de extremo a extremo y pruebas de "
            "penetración",
            _CAP_IV,
        ),
        "art_26": _dora(
            "Art. 26",
            "Pruebas avanzadas de las herramientas, los sistemas y los procesos de "
            "TIC basadas en pruebas de penetración basadas en amenazas",
            "llevarán a cabo al menos cada tres años pruebas avanzadas consistentes "
            "en pruebas de penetración basadas en amenazas",
            _CAP_IV,
        ),
        "art_27": _dora(
            "Art. 27",
            "Requisitos aplicables a los probadores para la realización de pruebas "
            "de penetración basadas en amenazas",
            "las entidades financieras solo recurrirán a probadores que: [...] "
            "tengan el más alto grado de idoneidad y prestigio",
            _CAP_IV,
        ),
        # The official title of Article 28 is "Principios generales"; the
        # section it opens names the subject, so the subject comes first.
        "art_28": _dora(
            "Art. 28",
            "Riesgo relacionado con las TIC derivado de terceros (principios generales)",
            "Las entidades financieras gestionarán el riesgo relacionado con las TIC "
            "derivado de terceros como un elemento integrante del riesgo "
            "relacionado con las TIC",
            _CAP_V,
        ),
        "art_29": _dora(
            "Art. 29",
            "Evaluación preliminar del riesgo de concentración de TIC a nivel de la entidad",
            "tendrán en cuenta si la celebración prevista de un acuerdo contractual "
            "en relación con los servicios de TIC que sustenten funciones esenciales "
            "o importantes podría dar lugar a alguna de las siguientes "
            "circunstancias",
            _CAP_V,
        ),
        "art_30": _dora(
            "Art. 30",
            "Cláusulas contractuales fundamentales",
            "Los derechos y obligaciones de la entidad financiera y del proveedor "
            "tercero de servicios de TIC estarán claramente asignados y establecidos "
            "por escrito.",
            _CAP_V,
        ),
        "art_45": _dora(
            "Art. 45",
            "Acuerdos de intercambio de información en relación con información e "
            "inteligencia sobre ciberamenazas",
            "Las entidades financieras podrán intercambiar entre sí información e "
            "inteligencia sobre ciberamenazas",
            _CAP_VI,
        ),
    },
    "nis2": {
        "21.2.a": _nis2(
            "Art. 21.2.a)",
            "Políticas de seguridad de los sistemas de información y análisis de riesgos",
            "las políticas de seguridad de los sistemas de información y análisis de riesgos",
        ),
        "21.2.b": _nis2("Art. 21.2.b)", "Gestión de incidentes", "la gestión de incidentes"),
        "21.2.c": _nis2(
            "Art. 21.2.c)",
            "Continuidad de las actividades y gestión de crisis",
            "la continuidad de las actividades, como la gestión de copias de "
            "seguridad y la recuperación en caso de catástrofe, y la gestión de "
            "crisis",
        ),
        "21.2.d": _nis2(
            "Art. 21.2.d)",
            "Seguridad de la cadena de suministro",
            "la seguridad de la cadena de suministro, incluidos los aspectos de "
            "seguridad relativos a las relaciones entre cada entidad y sus "
            "proveedores o prestadores de servicios directos",
        ),
        "21.2.e": _nis2(
            "Art. 21.2.e)",
            "Seguridad en la adquisición, el desarrollo y el mantenimiento de "
            "sistemas de redes y de información",
            "la seguridad en la adquisición, el desarrollo y el mantenimiento de "
            "sistemas de redes y de información, incluida la gestión y divulgación "
            "de las vulnerabilidades",
        ),
        "21.2.f": _nis2(
            "Art. 21.2.f)",
            "Políticas y procedimientos para evaluar la eficacia de las medidas para "
            "la gestión de riesgos de ciberseguridad",
            "las políticas y los procedimientos para evaluar la eficacia de las "
            "medidas para la gestión de riesgos de ciberseguridad",
        ),
        "21.2.g": _nis2(
            "Art. 21.2.g)",
            "Prácticas básicas de ciberhigiene y formación en ciberseguridad",
            "las prácticas básicas de ciberhigiene y formación en ciberseguridad",
        ),
        "21.2.h": _nis2(
            "Art. 21.2.h)",
            "Criptografía y cifrado",
            "las políticas y procedimientos relativos a la utilización de "
            "criptografía y, en su caso, de cifrado",
        ),
        "21.2.i": _nis2(
            "Art. 21.2.i)",
            "Seguridad de los recursos humanos, políticas de control de acceso y "
            "gestión de activos",
            "la seguridad de los recursos humanos, las políticas de control de "
            "acceso y la gestión de activos",
        ),
        "21.2.j": _nis2(
            "Art. 21.2.j)",
            "Autenticación multifactorial y comunicaciones seguras",
            "el uso de soluciones de autenticación multifactorial o de autenticación "
            "continua, comunicaciones de voz, vídeo y texto seguras y sistemas "
            "seguros de comunicaciones de emergencia en la entidad, cuando proceda",
        ),
    },
}
