"""Spanish glossary: one product, one vocabulary.

Maps an English product term to the Spanish every translation uses and the
variants it must not use. Guard 7 (``tests/unit/i18n/test_glossary.py``) fails
on a rejected variant anywhere in a shipped Spanish message, matched as a
whole word, case-insensitively. Later packages add terms; none redefines one.

How the Spanish was chosen
--------------------------
* **Variant and register.** es-ES as the reference, kept neutral enough for
  Latin America (no ``vosotros``, no Spain-only coinages where a shared term
  exists). Formal and impersonal; an instruction uses the imperative of
  "usted" ("Revise", "Quite", "Ejecute").
* **Windows and Active Directory concepts use Microsoft's own Spanish**, the
  wording the client's administrator reads in Microsoft Learn (es-es) and in a
  Spanish console. The entries marked "Microsoft" below were checked against
  Microsoft Learn in Spanish (Kerberos, constrained delegation, AD CS
  templates, group managed service accounts, access control, the Recycle Bin,
  read-only domain controllers, the Enterprise Access Model).
* **What stays in English, and why.** Nothing in this table translates any of
  these, and the guards enforce the first four (spec § 6):

  - Active Directory object names, exactly as the client's directory returns
    them (``Domain Admins``, ``Backup Operators``, ``krbtgt``): a remediation
    command references the real CN, so a translated name would not run.
  - Commands, cmdlets, attribute names (``msDS-KeyCredentialLink``,
    ``scriptPath``), LDAP filters, registry paths, event IDs and file paths.
  - Console click-paths (``Default Domain Policy > Computer Configuration >
    ...``): their labels depend on the language of the administrator's
    console, which ADscan cannot see, and the English path is the one
    Microsoft Learn documents.
  - Placeholder tokens (``<ACCOUNT>``, ``{target}``, ``TARGET``).
  - Proper names: product names (Active Directory, Windows Hello para empresas
    keeps "Windows Hello"), MITRE ATT&CK technique names and ids (MITRE
    publishes English only), CVE ids, and the names of attack techniques the
    field uses untranslated (Kerberoasting, AS-REP roasting, DCSync, Shadow
    Credentials, Golden Ticket, ESC1 to ESC16).
  - **Field vocabulary the Spanish security community uses in English**
    (founder decision, 17/11/2026): ticket (TGT, TGS), relay,
    foothold, choke point, pentest, red team, exploit, payload, hash, password
    spraying, script, log, backdoor, framework. Write these in English, never a
    literal Spanish coinage that a practitioner would find odd ("vale de
    Kerberos", "retransmisión"). **Hardening is the exception, reversed by the
    founder on 18/11/2026**: it is "bastionado" ("bastionar", "bastionado/a"),
    the CCN-STIC and ENS term Spanish public-sector and ENS-driven buyers use
    (the CIS tagline already says "guía de bastionado"). Never "endurecimiento"
    and never "hardening" as a common noun. Where Spanish practice has an
    established Spanish term, use it (movimiento lateral, escalada de
    privilegios, volcado de credenciales, and Microsoft's Spanish for AD
    concepts). When unsure, choose what a senior Spanish pentester writes in a
    client report.
  - ``Tier 0``, ``Tier 1``, ``Tier 2``: Microsoft's model name as Spanish
    practitioners use it; the common noun is "tier" too ("el modelo de tiers"),
    so one report never says "Tier 0" in one place and "nivel 0" in another.
* **ADscan's own vocabulary** follows the Nomenclature Standard: the two axes
  (privilege tier, compromise reach), the status words (a step is "ejecutado",
  "validado parcialmente", "intentado", "no ejecutado por seguridad",
  "cerrado por la configuración", never a claim that a control blocked it),
  "telemetría" and never a recording.

Rules a mechanical check cannot see, which a translator applies by hand:
"vulnerabilidad" only for an actual vulnerability (a finding is a "hallazgo");
"mitigación" only for a measure that reduces risk without removing it (a fix is
a "remediación"); "alcance" is both the engagement scope ("el alcance de la
evaluación") and the compromise reach ("alcance de compromiso"), so it always
carries its complement where the two could be confused.
"""

from __future__ import annotations

from adscan_core.reporting.i18n.glossary import GlossaryTerm

TERMS: dict[str, GlossaryTerm] = {
    # ── ADscan vocabulary ────────────────────────────────────────────────────
    "attack path": GlossaryTerm(
        "ruta de ataque", ("camino de ataque", "path de ataque", "attack path")
    ),
    "route": GlossaryTerm("ruta", ("camino de compromiso",)),
    "step (of a route)": GlossaryTerm("paso", ()),
    "finding": GlossaryTerm("hallazgo", ("finding", "findings")),
    "validated / proven": GlossaryTerm(
        "validado, validada / demostrado, demostrada",
        ("probado", "probada", "probados", "probadas"),
    ),
    "domain compromise": GlossaryTerm(
        "compromiso del dominio", ("compromiso de dominio",)
    ),
    "full domain compromise": GlossaryTerm(
        "compromiso total del dominio",
        ("compromiso completo del dominio", "compromiso completo de dominio"),
    ),
    "Domain Compromised (route terminus)": GlossaryTerm("Dominio comprometido", ()),
    "foothold": GlossaryTerm("foothold", ("punto de apoyo", "cabeza de playa")),
    "stepping stone": GlossaryTerm("paso intermedio", ("trampolín",)),
    "choke point": GlossaryTerm(
        "choke point", ("punto de paso obligado", "cuello de botella", "chokepoint")
    ),
    "remediation": GlossaryTerm(
        "remediación", ("remediation",), allowed_in=("adscan remediation",)
    ),
    "hardening": GlossaryTerm("bastionado", ("endurecimiento", "hardening")),
    "engagement / assessment": GlossaryTerm("evaluación", ("engagement",)),
    "scope (of the engagement)": GlossaryTerm("alcance de la evaluación", ("scope",)),
    "compromise reach": GlossaryTerm("alcance de compromiso", ("reach",)),
    "exposure": GlossaryTerm("exposición", ()),
    "rollback / revert": GlossaryTerm(
        "reversión / revertir", ("rollback", "rollbacks")
    ),
    "cleanup": GlossaryTerm("limpieza", ("cleanup",)),
    "telemetry": GlossaryTerm(
        "telemetría",
        (
            "grabación de la sesión",
            "grabación de sesión",
            "grabación de la terminal",
            "session recording",
        ),
    ),
    "Tier 0": GlossaryTerm("Tier 0", ("nivel 0", "nivel cero")),
    "Tier 1": GlossaryTerm("Tier 1", ("nivel 1", "nivel uno")),
    "Tier 2": GlossaryTerm("Tier 2", ("nivel 2", "nivel dos")),
    "tier (of the tier model)": GlossaryTerm("tier, tiers (el modelo de tiers)", ()),
    "Tier 0 escalation group": GlossaryTerm("grupo de escalada de Tier 0", ()),
    "escalation-capable": GlossaryTerm("con capacidad de escalada", ()),
    "identity control plane": GlossaryTerm("plano de control de identidades", ()),
    # Severity bands (feminine: they agree with "severidad").
    "severity: Critical": GlossaryTerm("Crítica", ()),
    "severity: High": GlossaryTerm("Alta", ()),
    "severity: Medium": GlossaryTerm("Media", ()),
    "severity: Low": GlossaryTerm("Baja", ()),
    "severity: Informational": GlossaryTerm("Informativa", ("informacional",)),
    # Route and step status (Exposure-Validation vocabulary).
    "executed (step)": GlossaryTerm("ejecutado", ()),
    "partially validated": GlossaryTerm(
        "validado parcialmente", ("parcialmente explotado",)
    ),
    "attempted": GlossaryTerm("intentado", ()),
    "mapped, not executed / theoretical": GlossaryTerm(
        "identificado, no ejecutado / teórica", ()
    ),
    "Not Executed for Safety / withheld for safety": GlossaryTerm(
        "no ejecutado por seguridad", ()
    ),
    "closed by configuration": GlossaryTerm("cerrado por la configuración", ()),
    "attack surface reduced": GlossaryTerm("superficie de ataque reducida", ()),
    "not assessed": GlossaryTerm("no evaluado", ()),
    # Compliance status.
    "conformant": GlossaryTerm("conforme", ("conformante",)),
    "non-conformant": GlossaryTerm("no conforme", ("no conformante",)),
    "pending client evidence": GlossaryTerm("pendiente de evidencia del cliente", ()),
    # Document titles.
    "Security Assessment Report": GlossaryTerm(
        "Informe de evaluación de seguridad", ()
    ),
    "AD Hardening Playbook": GlossaryTerm(
        "Playbook de bastionado de AD", ("Plan de endurecimiento de AD", "Playbook de hardening de AD")
    ),
    "AD Control Coverage Report": GlossaryTerm(
        "Informe de cobertura de controles de AD", ()
    ),
    "AD Password Hygiene Report": GlossaryTerm(
        "Informe de higiene de contraseñas de AD", ()
    ),
    # ── Microsoft terminology (Microsoft Learn, es-es) ──────────────────────
    "Active Directory Domain Services (AD DS)": GlossaryTerm(
        "Servicios de dominio de Active Directory (AD DS)", ()
    ),
    "Active Directory Certificate Services (AD CS)": GlossaryTerm(
        "Servicios de certificados de Active Directory (AD CS)", ()
    ),
    "domain controller": GlossaryTerm(
        "controlador de dominio", ("controladora de dominio",)
    ),
    "read-only domain controller (RODC)": GlossaryTerm(
        "controlador de dominio de solo lectura (RODC)", ()
    ),
    "forest": GlossaryTerm("bosque", ()),
    "trust": GlossaryTerm("relación de confianza", ()),
    "organizational unit": GlossaryTerm(
        "unidad organizativa", ("unidad organizacional",)
    ),
    "Group Policy": GlossaryTerm(
        "directiva de grupo", ("política de grupo", "políticas de grupo")
    ),
    "Group Policy Object (GPO)": GlossaryTerm("objeto de directiva de grupo (GPO)", ()),
    "Certification Authority (CA)": GlossaryTerm(
        "entidad de certificación (CA)",
        ("autoridad certificadora", "autoridad de certificación"),
    ),
    "certificate template": GlossaryTerm("plantilla de certificado", ()),
    "enrollment": GlossaryTerm("inscripción", ("enrolamiento",)),
    "certificate revocation list (CRL)": GlossaryTerm(
        "lista de revocación de certificados (CRL)", ()
    ),
    "(group) Managed Service Account": GlossaryTerm(
        "cuenta de servicio administrada (de grupo)", ("cuenta de servicio gestionada",)
    ),
    "security principal": GlossaryTerm(
        "entidad de seguridad", ("principal de seguridad",)
    ),
    "service principal name (SPN)": GlossaryTerm(
        "nombre de entidad de seguridad de servicio (SPN)", ()
    ),
    "user principal name (UPN)": GlossaryTerm("nombre principal de usuario (UPN)", ()),
    "access control entry (ACE)": GlossaryTerm(
        "entrada de control de acceso (ACE)", ()
    ),
    "access control list (ACL / DACL)": GlossaryTerm(
        "lista de control de acceso (ACL, DACL)", ()
    ),
    "security descriptor": GlossaryTerm("descriptor de seguridad", ()),
    "owner (of an object)": GlossaryTerm("propietario", ("dueño",)),
    "permission / right": GlossaryTerm("permiso / derecho", ()),
    "computer account / machine account": GlossaryTerm(
        "cuenta de equipo",
        ("cuenta de máquina", "cuenta de ordenador", "cuenta de computadora"),
    ),
    "member server": GlossaryTerm("servidor miembro", ()),
    "workstation": GlossaryTerm("estación de trabajo", ()),
    "privileged account": GlossaryTerm("cuenta con privilegios", ()),
    "local administrator": GlossaryTerm("administrador local", ()),
    "Kerberos ticket": GlossaryTerm("ticket de Kerberos", ("vale de Kerberos", "tique")),
    "ticket-granting ticket (TGT)": GlossaryTerm(
        "TGT (ticket-granting ticket)", ("vale de concesión de vales",)
    ),
    "service ticket": GlossaryTerm("ticket de servicio (TGS)", ("vale de servicio",)),
    "constrained delegation": GlossaryTerm("delegación restringida", ()),
    "resource-based constrained delegation (RBCD)": GlossaryTerm(
        "delegación restringida basada en recursos (RBCD)", ()
    ),
    "unconstrained delegation": GlossaryTerm(
        "delegación sin restricciones", ("delegación no restringida",)
    ),
    "sign in / logon": GlossaryTerm(
        "iniciar sesión / inicio de sesión", ("loguearse", "logueo", "logarse")
    ),
    "logon script": GlossaryTerm("script de inicio de sesión", ()),
    "scheduled task": GlossaryTerm("tarea programada", ()),
    "replication": GlossaryTerm("replicación", ()),
    "AD Recycle Bin": GlossaryTerm("Papelera de reciclaje de Active Directory", ()),
    "Windows Hello for Business": GlossaryTerm("Windows Hello para empresas", ()),
    "registry hive": GlossaryTerm("subárbol del registro", ()),
    "Enterprise Access Model": GlossaryTerm("modelo de acceso empresarial", ()),
    "control plane / management plane / data and workload plane": GlossaryTerm(
        "plano de control / plano de administración / plano de datos y cargas de trabajo",
        (),
    ),
    "privilege escalation": GlossaryTerm(
        "escalada de privilegios", ("escalación de privilegios",)
    ),
    "escalation": GlossaryTerm("escalada", ("escalación",)),
    "lateral movement": GlossaryTerm("movimiento lateral", ()),
    "NTLM relay": GlossaryTerm("relay NTLM", ("retransmisión NTLM", "relé NTLM")),
    "authentication coercion": GlossaryTerm("coerción de autenticación", ()),
    "credential dump": GlossaryTerm("volcado de credenciales", ()),
    # Field usage (translator review, 17/11/2026): a Spanish pentester cracks a
    # hash offline; "descifrar sin conexión" reads as decrypting a message.
    # "Descifrar" stays right for real decryption (the GPP cpassword AES key).
    "offline cracking / to crack": GlossaryTerm(
        "cracking offline / crackear",
        (
            "descifrado sin conexión",
            "descifrarlo sin conexión",
            "descifra sin conexión",
            "descifrarse sin conexión",
            "descífrelo sin conexión",
            "craqueo",
            "craquear",
        ),
    ),
    "channel binding (LDAP, EPA)": GlossaryTerm(
        "channel binding", ("enlace de canal", "vinculación de canal", "vinculación de canales")
    ),
    # Microsoft Learn es-es: an LDAP bind is an "enlace" ("enlace LDAP", "enlace simple").
    "LDAP bind": GlossaryTerm("enlace", ("vinculación LDAP",)),
    # Microsoft Learn es-es: "contraseña segura" for a strong password.
    "strong password": GlossaryTerm(
        "contraseña segura",
        ("contraseña robusta", "contraseñas robustas", "contraseña fuerte", "contraseñas fuertes"),
    ),
}
