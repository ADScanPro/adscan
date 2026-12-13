"""Spanish overlays of the attack-step catalog, one module per chunk.

Public like the English catalog (``attack_step_catalog.py``, LITE-safe). The
relations are split into two chunks balanced by word count (Tasks 8a and 8b of
``docs/superpowers/plans/2026-11-17-report-language-es.md``), so two
translators never share a file. Each chunk module exports three dicts keyed by
relation, mirroring where the English lives:

* ``NARRATIVES``: ``long``, ``short`` and ``remediation`` (``_NARRATIVE_OVERLAYS``);
* ``VERIFICATIONS``: ``verify`` and ``exploit`` intros and ``references`` titles
  (``_VERIFICATION_OVERLAYS``);
* ``ENTRY_FIELDS``: ``description`` and ``remediation_effort`` (``_CATALOG_ENTRIES``).

Each carries its own ``_src`` digests. This package flattens them per relation
into the view ``attack_step_catalog.step_translatable_source`` builds, which is
what ``adscan_core.reporting.i18n.catalog_overlay`` merges. A field placed in
the wrong dict is listed in ``LAYOUT_ERRORS`` and fails guard 4.
"""

from __future__ import annotations

from typing import Any, Mapping

from adscan_internal.services.attack_step_catalog_es import narratives_a, narratives_b

#: Which dict of a chunk module each translatable field belongs in.
FIELDS_BY_DICT: dict[str, frozenset[str]] = {
    "NARRATIVES": frozenset({"long", "short", "remediation"}),
    "VERIFICATIONS": frozenset({"verify", "exploit", "references", "gaps"}),
    "ENTRY_FIELDS": frozenset({"description", "remediation_effort"}),
}

#: Fields found in a dict they do not belong in, as ``"<chunk>.<dict>.<relation>.<field>"``.
LAYOUT_ERRORS: list[str] = []


def _flatten(chunk: str, module: Any) -> dict[str, dict[str, Any]]:
    flat: dict[str, dict[str, Any]] = {}
    for dict_name, allowed in FIELDS_BY_DICT.items():
        for relation, part in getattr(module, dict_name).items():
            entry = flat.setdefault(relation, {})
            for field, value in part.items():
                if field == "_src":
                    entry.setdefault("_src", {}).update(value)
                    continue
                if field not in allowed or field in entry:
                    LAYOUT_ERRORS.append(f"{chunk}.{dict_name}.{relation}.{field}")
                    continue
                entry[field] = value
    return flat


#: Chunk name to its flattened entries, by relation.
CHUNKS: dict[str, Mapping[str, dict[str, Any]]] = {
    "narratives_a": _flatten("narratives_a", narratives_a),
    "narratives_b": _flatten("narratives_b", narratives_b),
}

#: Relation to the chunk that owns its translation. A new relation gets one line.
CHUNK_OF: dict[str, str] = {
    # narratives_a (Task 8a)
    "adcsesc1": "narratives_a",
    "adcsesc10": "narratives_a",
    "adcsesc11": "narratives_a",
    "adcsesc12": "narratives_a",
    "adcsesc13": "narratives_a",
    "adcsesc14": "narratives_a",
    "adcsesc15": "narratives_a",
    "adcsesc16": "narratives_a",
    "adcsesc17": "narratives_a",
    "adcsesc2": "narratives_a",
    "adcsesc3": "narratives_a",
    "adcsesc4": "narratives_a",
    "adcsesc5": "narratives_a",
    "adcsesc6": "narratives_a",
    "adcsesc7": "narratives_a",
    "adcsesc8": "narratives_a",
    "adcsesc9": "narratives_a",
    "addkeycredentiallink": "narratives_a",
    "addmember": "narratives_a",
    "addself": "narratives_a",
    "adminto": "narratives_a",
    "allextendedrights": "narratives_a",
    "allowedtoact": "narratives_a",
    "allowedtodelegate": "narratives_a",
    "asreproasting": "narratives_a",
    "backupoperatorescalation": "narratives_a",
    "blankpassword": "narratives_a",
    "canpsremote": "narratives_a",
    "canrdp": "narratives_a",
    "certighost": "narratives_a",
    "coerceandrelayntlmtoadcs": "narratives_a",
    "computerpre2k": "narratives_a",
    "crackntlmv1": "narratives_a",
    "crossorgtgtdelegation": "narratives_a",
    "dcsync": "narratives_a",
    "dfscoerce": "narratives_a",
    "dnsadminabuse": "narratives_a",
    "domainpassreuse": "narratives_a",
    "domainpassreusesource": "narratives_a",
    "dumpdpapi": "narratives_a",
    "dumplsa": "narratives_a",
    "dumplsass": "narratives_a",
    "dumpsam": "narratives_a",
    "executedcom": "narratives_a",
    "extractrodckrbtgtsecret": "narratives_a",
    "forcechangepassword": "narratives_a",
    "forgerodcgoldenticket": "narratives_a",
    "fullcontrolshare": "narratives_a",
    "genericall": "narratives_a",
    "genericwrite": "narratives_a",
    "getchanges": "narratives_a",
    "getchangesall": "narratives_a",
    "getchangesinfilteredset": "narratives_a",
    # narratives_b (Task 8b)
    "gpppassword": "narratives_b",
    "guestsession": "narratives_b",
    "hassession": "narratives_b",
    "hasshadowcredentials": "narratives_b",
    "kerberoasting": "narratives_b",
    "kerberoskeylist": "narratives_b",
    "ldapanonymousbind": "narratives_b",
    "localadminpassreuse": "narratives_b",
    "localcredreusesource": "narratives_b",
    "localcredtodomainreuse": "narratives_b",
    "managerodcprp": "narratives_b",
    "gplink": "narratives_b",
    "gpoimmediatetask": "narratives_b",
    "memberof": "narratives_b",
    "ms17-010": "narratives_b",
    "mseven": "narratives_b",
    "mssql_impersonate_login": "narratives_b",
    "mssql_linked_server_lateral": "narratives_b",
    "mssql_ntlmv2_theft": "narratives_b",
    "mssql_openrowset_bulk_read": "narratives_b",
    "mssql_seimpersonate_escalation": "narratives_b",
    "mssql_token_theft_escalation": "narratives_b",
    "mssql_trustworthy_db_escalation": "narratives_b",
    "nopac": "narratives_b",
    "ntlmv1enabled": "narratives_b",
    "ntlmv1relayrbcd": "narratives_b",
    "ntlmv1relayshadowcreds": "narratives_b",
    "owns": "narratives_b",
    "passwordinfile": "narratives_b",
    "passwordinshare": "narratives_b",
    "passwordspray": "narratives_b",
    "petitpotam": "narratives_b",
    "poisoncapturentlmv2crack": "narratives_b",
    "preparerodccredentialcaching": "narratives_b",
    "printerbug": "narratives_b",
    "printnightmare": "narratives_b",
    "printoperatorabuse": "narratives_b",
    "privilegedgroupcontrol": "narratives_b",
    "raisechild": "narratives_b",
    "readgmsapassword": "narratives_b",
    "readlapspassword": "narratives_b",
    "readshare": "narratives_b",
    "scheduledtask": "narratives_b",
    "spnjack": "narratives_b",
    "sqlaccess": "narratives_b",
    "sqladmin": "narratives_b",
    "synclapspassword": "narratives_b",
    "timeroasting": "narratives_b",
    "unconstraineddelegation": "narratives_b",
    "useraspass": "narratives_b",
    "userdescription": "narratives_b",
    "writeaccountrestrictions": "narratives_b",
    "writedacl": "narratives_b",
    "writelogonscript": "narratives_b",
    "writeowner": "narratives_b",
    "writeshare": "narratives_b",
    "writesmbpath": "narratives_b",
    "writespn": "narratives_b",
    "xp_cmdshell": "narratives_b",
    "zerologon": "narratives_b",
}
