"""What kind of secret a file held, whether it was proven, and how sure ADscan is.

Every secret the share and host reviews keep is reported to the client, confirmed
or not (spec ``2026-12-09-share-secret-engine-design.md`` section 4.2c): an
expired password still belongs in a vault, an FTP or backup password never
proves anything against the directory, and an API key or private key is a
credential for another system. Each one carries:

* a **type** (a directory account password, a SQL or local login, a service
  password, a key or token, a private key, a connection string, a hash, a file
  that stores credentials), decided from the rule that matched and the context
  the review recorded, never from the value;
* a **status**: confirmed (a sign-in with the value worked and the account is
  named), owner suggested (by which hint), or unconfirmed. Never "not a
  password": an unproven value is still listed;
* a **confidence band** (high, medium, low) from the share secret engine's
  calibrated judge, never a raw percentage, with the method published beside it;
* a **grade** that decides the finding's band: a confirmed DIRECTORY credential
  keeps ``smb_share_secrets`` at its catalog band (high, and its attack-graph
  edge), while a finding holding only unconfirmed or non-directory secrets is a
  hygiene finding (medium) whose action is to remove, rotate and vault.

This module is the ONE derivation of those four answers. The engine stamps the
type on each record and records the finding at :func:`share_secret_finding_band`;
:mod:`adscan_core.reporting.file_evidence` words them for the PDF, the LITE report
and the web, which imports it rather than mirroring it. Stdlib plus the report
i18n runtime: the web backend imports it.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from adscan_core.reporting.i18n.runtime import gettext as _

# ── Types ────────────────────────────────────────────────────────────────────

TYPE_DIRECTORY_PASSWORD = "directory_account_password"
TYPE_PASSWORD = "password"
TYPE_SQL_OR_LOCAL_LOGIN = "sql_or_local_login"
TYPE_SERVICE_PASSWORD = "service_password"
TYPE_KEY_OR_TOKEN = "api_key_or_token"
TYPE_PRIVATE_KEY = "private_key_or_certificate"
TYPE_CONNECTION_STRING = "connection_string"
TYPE_HASH = "password_hash"
TYPE_CREDENTIAL_STORE = "credential_store"
TYPE_CREDENTIAL = "credential"

SECRET_TYPES: tuple[str, ...] = (
    TYPE_DIRECTORY_PASSWORD,
    TYPE_PASSWORD,
    TYPE_SQL_OR_LOCAL_LOGIN,
    TYPE_SERVICE_PASSWORD,
    TYPE_KEY_OR_TOKEN,
    TYPE_PRIVATE_KEY,
    TYPE_CONNECTION_STRING,
    TYPE_HASH,
    TYPE_CREDENTIAL_STORE,
    TYPE_CREDENTIAL,
)

#: Types a password someone types belongs to: the ones a record's context can
#: still sharpen (a directory owner, a SQL instance, an FTP URL).
_PASSWORD_LIKE = frozenset({TYPE_PASSWORD, TYPE_CREDENTIAL})

#: Rules ADscan wrote, by exact name. Every other rule is typed by the shape of
#: its name, so a rule added upstream still gets a type.
_TYPE_BY_RULE: dict[str, str] = {
    "adscan_connection_string_password": TYPE_CONNECTION_STRING,
    "adscan_connection_string_password_first": TYPE_CONNECTION_STRING,
    "adscan_jdbc_get_connection_password": TYPE_CONNECTION_STRING,
    "adscan_jdbc_url_password": TYPE_CONNECTION_STRING,
    "adscan_script_db_connect_call": TYPE_CONNECTION_STRING,
    "adscan_sql_login_with_password": TYPE_SQL_OR_LOCAL_LOGIN,
    "adscan_net_user_sets_password": TYPE_SQL_OR_LOCAL_LOGIN,
    "adscan_netdev_aaa_shared_key": TYPE_SERVICE_PASSWORD,
    "adscan_netdev_enable_secret": TYPE_SERVICE_PASSWORD,
    "adscan_netdev_snmp_write_community": TYPE_SERVICE_PASSWORD,
    "adscan_netdev_user_password": TYPE_SERVICE_PASSWORD,
    "adscan_browser_encrypted_login": TYPE_SERVICE_PASSWORD,
    "adscan_aspnet_machine_key": TYPE_KEY_OR_TOKEN,
    "adscan_oauth_client_secret": TYPE_KEY_OR_TOKEN,
    "adscan_quoted_api_key_assignment": TYPE_KEY_OR_TOKEN,
    "adscan_xml_api_key_element": TYPE_KEY_OR_TOKEN,
    "adscan_path_certificate_or_key_file": TYPE_PRIVATE_KEY,
    "adscan_path_putty_private_key": TYPE_PRIVATE_KEY,
    "adscan_path_ssh_private_key_name": TYPE_PRIVATE_KEY,
    "adscan_path_ssh_directory": TYPE_PRIVATE_KEY,
    "adscan_path_kerberos_ticket_or_keytab": TYPE_PRIVATE_KEY,
    "adscan_path_password_manager_database": TYPE_CREDENTIAL_STORE,
    "adscan_path_windows_credential_hive": TYPE_CREDENTIAL_STORE,
    "adscan_path_browser_saved_logins": TYPE_CREDENTIAL_STORE,
    "adscan_path_cloud_cli_credentials": TYPE_CREDENTIAL_STORE,
    "adscan_path_ci_credential_store": TYPE_CREDENTIAL_STORE,
    "adscan_path_pam_vault_config": TYPE_CREDENTIAL_STORE,
    "adscan_path_pam_vault_secret_file": TYPE_CREDENTIAL_STORE,
    "adscan_path_unix_account_database": TYPE_CREDENTIAL_STORE,
    "adscan_path_htpasswd": TYPE_CREDENTIAL_STORE,
    "adscan_path_ftp_config": TYPE_SERVICE_PASSWORD,
    "adscan_path_database_client_config": TYPE_CONNECTION_STRING,
    "ntlm_token": TYPE_HASH,
}

#: Name fragments, checked in order (the first that matches decides).
_TYPE_BY_FRAGMENT: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        ("private_key", "pem_", "json_web_key", "jwk", "age_secret", "nkey", "paserk"),
        TYPE_PRIVATE_KEY,
    ),
    (("password_hash", "_hash", "hash_"), TYPE_HASH),
    (("connection", "jdbc", "connect_call"), TYPE_CONNECTION_STRING),
    (("sql",), TYPE_SQL_OR_LOCAL_LOGIN),
    (("ftp", "netdev", "snmp"), TYPE_SERVICE_PASSWORD),
    (
        (
            "password", "passwd", "contrase", "kennwort", "clave", "mot_de_passe", "senha",
            "parola", "pasahitza", "contrasenya", "credential", "doc_", "net_use", "securestring",
            "_pair", "_triple", "cmdkey", "unattend", "schtasks", "psexec", "cli_password",
            "rdp_file",
        ),
        TYPE_PASSWORD,
    ),
    (
        ("token", "api", "key", "secret", "bearer", "basic_authorization", "auth", "nonce"),
        TYPE_KEY_OR_TOKEN,
    ),
)

#: The service a non-directory context names (``secret_target_kind``) → type.
_TYPE_BY_TARGET_KIND: dict[str, str] = {
    "mssql": TYPE_SQL_OR_LOCAL_LOGIN,
    "ftp": TYPE_SERVICE_PASSWORD,
    "web": TYPE_SERVICE_PASSWORD,
    "backup": TYPE_SERVICE_PASSWORD,
    "api": TYPE_KEY_OR_TOKEN,
}


def rule_secret_type(detector: Any) -> str:
    """The type a rule name alone gives (no record context)."""
    name = str(detector or "").strip().lower()
    if not name:
        return TYPE_CREDENTIAL
    exact = _TYPE_BY_RULE.get("_".join(name.split()))
    # Fragments are matched on the name with spaces as underscores, so one
    # fragment covers ``PEM Private Key`` and ``PEM_PRIVATE_KEY`` alike.
    name = "_".join(name.split())
    if exact:
        return exact
    if name.startswith("adscan_path_"):
        return TYPE_CREDENTIAL_STORE if "vault" in name or "credential" in name else TYPE_CREDENTIAL
    for fragments, secret_type in _TYPE_BY_FRAGMENT:
        if any(fragment in name for fragment in fragments):
            return secret_type
    return TYPE_CREDENTIAL


def classify_secret_type(record: Mapping[str, Any]) -> str:
    """The type of one kept secret, from its rule and the context recorded with it.

    A rule that names a structured secret (a key block, a provider token, a
    connection string) decides alone. A password-like value is sharpened by what
    the review learned about it: the service a non-directory context names (a SQL
    connection string, an FTP URL), else a directory account it was proven or
    suggested for, else it stays a password whose account is not identified.
    """
    stamped = str(record.get("secret_type") or "").strip()
    if stamped in SECRET_TYPES:
        return stamped
    base = rule_secret_type(record.get("detector"))
    if base not in _PASSWORD_LIKE:
        return base
    target_kind = str(record.get("secret_target_kind") or "").strip().lower()
    if target_kind:
        return _TYPE_BY_TARGET_KIND.get(target_kind, TYPE_SERVICE_PASSWORD)
    if is_directory_sign_in_confirmed(record) or record.get("owner_hint_source"):
        return TYPE_DIRECTORY_PASSWORD
    return TYPE_PASSWORD


def secret_type_label(secret_type: str) -> str:
    """Plain words for a type (never the token)."""
    labels = {
        TYPE_DIRECTORY_PASSWORD: _("Domain account password"),
        TYPE_PASSWORD: _("Password, account not identified"),
        TYPE_SQL_OR_LOCAL_LOGIN: _("SQL or local login"),
        TYPE_SERVICE_PASSWORD: _("Service or application password"),
        TYPE_KEY_OR_TOKEN: _("API key or token"),
        TYPE_PRIVATE_KEY: _("Private key or certificate"),
        TYPE_CONNECTION_STRING: _("Connection string"),
        TYPE_HASH: _("Password hash"),
        TYPE_CREDENTIAL_STORE: _("File that stores credentials"),
    }
    return labels.get(secret_type, _("Credential"))


# ── Status ───────────────────────────────────────────────────────────────────

STATUS_CONFIRMED = "confirmed"
STATUS_OWNER_SUGGESTED = "owner_suggested"
STATUS_UNCONFIRMED = "unconfirmed"
SECRET_STATUSES: tuple[str, ...] = (STATUS_CONFIRMED, STATUS_OWNER_SUGGESTED, STATUS_UNCONFIRMED)


def is_directory_sign_in_confirmed(record: Mapping[str, Any]) -> bool:
    """True when a sign-in to the DIRECTORY with this value worked.

    Either the targeted owner sign-in proved the suggested account
    (``owner_hint_confirmed``) or a later sign-in with the same value did
    (``sign_in_confirmed``, stamped by the spray seam). A SQL login proven against
    its instance is confirmed too, but it is not a directory credential.
    """
    return bool(record.get("owner_hint_confirmed") or record.get("sign_in_confirmed"))


def secret_status(record: Mapping[str, Any]) -> str:
    """Confirmed, owner suggested or unconfirmed (never "not a password")."""
    if is_directory_sign_in_confirmed(record) or record.get("non_domain_confirmed"):
        return STATUS_CONFIRMED
    if record.get("owner_hint_source") or record.get("principal"):
        return STATUS_OWNER_SUGGESTED
    return STATUS_UNCONFIRMED


def secret_status_label(status: str) -> str:
    labels = {
        STATUS_CONFIRMED: _("Confirmed"),
        STATUS_OWNER_SUGGESTED: _("Owner suggested"),
        STATUS_UNCONFIRMED: _("Unconfirmed"),
    }
    return labels.get(status, _("Unconfirmed"))


# ── Confidence ───────────────────────────────────────────────────────────────

CONFIDENCE_BANDS: tuple[str, ...] = ("high", "medium", "low")


def confidence_band(record: Mapping[str, Any]) -> str:
    """The judge band the record carries (``""`` when the value was not graded)."""
    band = str(record.get("likelihood") or "").strip().lower()
    return band if band in CONFIDENCE_BANDS else ""


def confidence_label(band: str) -> str:
    labels = {
        "high": _("High confidence"),
        "medium": _("Medium confidence"),
        "low": _("Low confidence"),
    }
    return labels.get(band, "")


def confidence_method_sentence() -> str:
    """How the confidence band is graded, published wherever a band appears."""
    return _(
        "How confidence is graded: ADscan rates each value with a model calibrated on public "
        "and fabricated data and reports the rating as high, medium or low, never as a "
        "percentage, because a decimal would read as more precise than the rating is. A low "
        "rating does not clear a value, so every value found is listed."
    )


# ── Grade, action and the finding's band ─────────────────────────────────────

GRADE_DIRECTORY_CREDENTIAL = "directory_credential"
GRADE_HYGIENE = "hygiene"

#: The finding's band when it holds a confirmed directory credential (its catalog
#: band) and when it holds only hygiene secrets.
CONFIRMED_DIRECTORY_BAND = "high"
HYGIENE_BAND = "medium"


def secret_grade(record: Mapping[str, Any]) -> str:
    """Directory credential (a sign-in proved it) or hygiene (everything else)."""
    return GRADE_DIRECTORY_CREDENTIAL if is_directory_sign_in_confirmed(record) else GRADE_HYGIENE


def secret_grade_label(grade: str) -> str:
    if grade == GRADE_DIRECTORY_CREDENTIAL:
        return _("Proven domain credential")
    return _("Hygiene")


def secret_action(record: Mapping[str, Any]) -> str:
    """What the client does about this one secret, by its grade and type."""
    if secret_grade(record) == GRADE_DIRECTORY_CREDENTIAL:
        return _(
            "Change this account's password, then delete the value from the file. The "
            "assessment signed in with it."
        )
    secret_type = classify_secret_type(record)
    if secret_type == TYPE_KEY_OR_TOKEN:
        return _(
            "Delete the value from the file, revoke the key or token where it was issued, "
            "and keep its replacement in a secrets vault."
        )
    if secret_type == TYPE_PRIVATE_KEY:
        return _(
            "Remove the key from the share, replace the key or certificate, and revoke the "
            "old one."
        )
    if secret_type == TYPE_HASH:
        return _(
            "Delete the value from the file and change the password the hash was made from."
        )
    if secret_type == TYPE_CREDENTIAL_STORE:
        return _("Move the file out of the share and change the passwords it stores.")
    return _(
        "Delete the value from the file, change the password on the system it opens, and "
        "keep it in a password vault."
    )


def share_secret_finding_band(records: Iterable[Mapping[str, Any]]) -> str:
    """The band ``smb_share_secrets`` is recorded at for these records.

    The catalog band (high) when at least one secret is a proven directory
    credential, the hygiene band (medium) otherwise. The contextual overlay still
    raises it from there (a Tier 0 owner, a domain controller share).
    """
    for record in records or ():
        if isinstance(record, Mapping) and secret_grade(record) == GRADE_DIRECTORY_CREDENTIAL:
            return CONFIRMED_DIRECTORY_BAND
    return HYGIENE_BAND


__all__ = (
    "CONFIDENCE_BANDS",
    "CONFIRMED_DIRECTORY_BAND",
    "GRADE_DIRECTORY_CREDENTIAL",
    "GRADE_HYGIENE",
    "HYGIENE_BAND",
    "SECRET_STATUSES",
    "SECRET_TYPES",
    "STATUS_CONFIRMED",
    "STATUS_OWNER_SUGGESTED",
    "STATUS_UNCONFIRMED",
    "classify_secret_type",
    "confidence_band",
    "confidence_label",
    "confidence_method_sentence",
    "is_directory_sign_in_confirmed",
    "rule_secret_type",
    "secret_action",
    "secret_grade",
    "secret_grade_label",
    "secret_status",
    "secret_status_label",
    "secret_type_label",
    "share_secret_finding_band",
)
