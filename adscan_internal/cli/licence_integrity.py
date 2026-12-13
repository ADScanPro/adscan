"""Refuse to trust licence code that is not the code that shipped.

In the PRO binary every module of the licence closure (trust anchors, document
verification, evaluation, tier and edition, the environment ledger and the two
licence gates; the list is ``LICENCE_INTEGRITY_PATHS`` in
``scripts/private_obfuscation_targets.py``) is built with strong PyArmor
obfuscation, and so is this module. PyArmor turns each ``# pyarmor:`` line of
:func:`assert_licence_closure_armored` into a live statement:
``__assert_armored__(fn)`` raises unless ``fn`` is the obfuscated original. A
licence module replaced after the build, for example a plain copy with an edited
decision, therefore stops the caller instead of deciding for it.

Callers treat the failure exactly like a verifier crash: the launch gates refuse
the assessment, the paid renderers refuse the document
(:mod:`adscan_internal.pro.licence_integrity`).

In source, LITE and the unit tests the ``# pyarmor:`` lines are comments and the
function does nothing. The targets are still checked there:
``tests/unit/build_scripts/test_licence_integrity_markers.py`` resolves every
marker against this module's namespace and fails when one names something that
is not a plain function of the closure, because in the binary a stale name would
raise for every user instead of only for a tampered copy.

Why per-function assertions rather than PyArmor's ``--assert-import`` /
``--assert-call`` or ``--private`` / ``--restrict`` modes: measured with
PyArmor 9.1.7 in the builder image on 2026-11-20, private mode refuses calls from
the public (``obf_code=0``) modules that call the licence gates, and the global
assertion flags raised a protection error on genuine obfuscated modules for
``from package import name`` imports, the form this code base uses everywhere.
The function-level assertion is the same runtime check, scoped to the functions
the licence decision relies on.
"""

from __future__ import annotations

from adscan_core import enterprise_license, environment_ledger, tier
from adscan_core.pro_license import _io as pro_io
from adscan_core.pro_license import (
    billable_engagements,
    channel,
    client,
    connection,
    documents,
    domain_code,
    evaluation,
    identity,
    image_export,
    installation,
    launch_messages,
    model,
    refusal_presentation,
    registry_assertion,
    route_check,
    run_size,
    state,
    status_view,
    traceability,
    trust_report,
)
from adscan_internal.cli import enterprise_license_gate, pro_license_gate
from adscan_internal.services import forest_identity, licence_billing_count, licence_run_size

#: The modules the ``# pyarmor:`` lines below name. A comment is not a use, so
#: without this tuple a linter's autofix would delete the imports and every
#: marker would raise ``NameError`` inside the binary. The marker test also
#: requires every closure module to be listed here.
CLOSURE_MODULES = (
    tier,
    enterprise_license,
    environment_ledger,
    pro_io,
    billable_engagements,
    channel,
    client,
    connection,
    documents,
    domain_code,
    evaluation,
    identity,
    image_export,
    installation,
    launch_messages,
    model,
    refusal_presentation,
    registry_assertion,
    route_check,
    run_size,
    state,
    status_view,
    traceability,
    trust_report,
    enterprise_license_gate,
    pro_license_gate,
    licence_billing_count,
    licence_run_size,
    forest_identity,
)


def assert_licence_closure_armored() -> None:
    """Raise in the PRO binary when a function the licence decision relies on was replaced.

    A no-op outside the obfuscated binary. Every module of the closure contributes
    at least one function here (locked by the marker test).
    """
    # pyarmor: __assert_armored__(tier.is_pro.__wrapped__)
    # pyarmor: __assert_armored__(tier.is_enterprise_edition)
    # pyarmor: __assert_armored__(model.parse_pro_license)
    # pyarmor: __assert_armored__(model.validate_pro_license_payload)
    # pyarmor: __assert_armored__(model.verify_pro_envelope)
    # pyarmor: __assert_armored__(model.ProLicense.bound_to)
    # pyarmor: __assert_armored__(evaluation.enforcement_required)
    # pyarmor: __assert_armored__(evaluation.evaluate_pro_license)
    # pyarmor: __assert_armored__(evaluation.check_pro_license)
    # pyarmor: __assert_armored__(evaluation.admit_domain)
    # pyarmor: __assert_armored__(evaluation.record_assessment)
    # pyarmor: __assert_armored__(evaluation.session_now)
    # pyarmor: __assert_armored__(evaluation.record_collection)
    # pyarmor: __assert_armored__(evaluation.registered_code_for_trust_names)
    # pyarmor: __assert_armored__(evaluation.remember_trust_tags)
    # pyarmor: __assert_armored__(evaluation.remember_confirmed_identity)
    # pyarmor: __assert_armored__(evaluation.confirmed_identity_vouched)
    # pyarmor: __assert_armored__(state.ProLicenseStore.load_licence)
    # pyarmor: __assert_armored__(state.ProLicenseStore.has_licence_file)
    # pyarmor: __assert_armored__(state.ProLicenseStore.terminal_notice)
    # pyarmor: __assert_armored__(state.ProLicenseStore.dc_time_witness)
    # pyarmor: __assert_armored__(state.ProLicenseStore.verified_receipt)
    # pyarmor: __assert_armored__(state.ProLicenseStore.set_assessment_collected)
    # pyarmor: __assert_armored__(installation.installation_id_for)
    # pyarmor: __assert_armored__(installation.Installation.sign)
    # pyarmor: __assert_armored__(documents.verify_server_document)
    # pyarmor: __assert_armored__(documents.utc_now)
    # pyarmor: __assert_armored__(domain_code.compute_domain_code)
    # pyarmor: __assert_armored__(domain_code.code_for_identity)
    # pyarmor: __assert_armored__(domain_code.trust_name_tag)
    # pyarmor: __assert_armored__(billable_engagements.opens_new_engagement)
    # pyarmor: __assert_armored__(billable_engagements.count_engagements)
    # pyarmor: __assert_armored__(model.edition_counts_at_collection)
    # pyarmor: __assert_armored__(channel.licence_channel_allowed)
    # pyarmor: __assert_armored__(channel.licence_channel_offline)
    # pyarmor: __assert_armored__(client.launch_check_in)
    # pyarmor: __assert_armored__(client.check_in)
    # pyarmor: __assert_armored__(client.flush_pending)
    # pyarmor: __assert_armored__(connection.licence_notice)
    # pyarmor: __assert_armored__(identity.installed_licence_identity)
    # pyarmor: __assert_armored__(image_export.verify_export_sidecar)
    # pyarmor: __assert_armored__(pro_io.atomic_write)
    # pyarmor: __assert_armored__(refusal_presentation.refusal_presentation)
    # pyarmor: __assert_armored__(registry_assertion.build_registry_credentials)
    # pyarmor: __assert_armored__(route_check.server_corrected_now)
    # pyarmor: __assert_armored__(run_size.normalize_domain_sizes)
    # pyarmor: __assert_armored__(status_view.status_document)
    # pyarmor: __assert_armored__(launch_messages.launch_messages)
    # pyarmor: __assert_armored__(traceability.licence_trace)
    # pyarmor: __assert_armored__(trust_report.trust_anchor_report)
    # pyarmor: __assert_armored__(enterprise_license.verify_signed_envelope)
    # pyarmor: __assert_armored__(enterprise_license.parse_license_document)
    # pyarmor: __assert_armored__(enterprise_license.evaluate_license)
    # pyarmor: __assert_armored__(enterprise_license.check_license)
    # pyarmor: __assert_armored__(enterprise_license.scan_launch_status)
    # pyarmor: __assert_armored__(environment_ledger.admit_environment)
    # pyarmor: __assert_armored__(environment_ledger.environment_quota)
    # pyarmor: __assert_armored__(environment_ledger.entitlement_policy)
    # pyarmor: __assert_armored__(environment_ledger.trust_path_between)
    # pyarmor: __assert_armored__(environment_ledger.trust_reachable_names)
    # pyarmor: __assert_armored__(pro_license_gate.ensure_pro_license_allows_new_scan)
    # pyarmor: __assert_armored__(pro_license_gate.ensure_pro_domain_admitted)
    # pyarmor: __assert_armored__(pro_license_gate.record_pro_domain_collected)
    # pyarmor: __assert_armored__(pro_license_gate.record_pro_stored_directory)
    # pyarmor: __assert_armored__(pro_license_gate.record_pro_scan_bands)
    # pyarmor: __assert_armored__(licence_billing_count.count_population)
    # pyarmor: __assert_armored__(licence_billing_count.count_from_collection)
    # pyarmor: __assert_armored__(licence_billing_count.count_from_graph)
    # pyarmor: __assert_armored__(licence_run_size.domain_size_counts)
    # pyarmor: __assert_armored__(licence_run_size.run_completion_status)
    # pyarmor: __assert_armored__(enterprise_license_gate.ensure_license_allows_new_scan)
    # pyarmor: __assert_armored__(enterprise_license_gate.ensure_environment_admitted)
    # Everything else the gates and the callers outside the closure can reach
    # (derived and enforced by tests/unit/build_scripts/test_licence_closure_is_complete.py).
    # pyarmor: __assert_armored__(enterprise_license.LicenseStatus.to_dict)
    # pyarmor: __assert_armored__(enterprise_license.assessment_launched_in_process)
    # pyarmor: __assert_armored__(enterprise_license.canonical_payload_bytes)
    # pyarmor: __assert_armored__(enterprise_license.clear_clock_stepped)
    # pyarmor: __assert_armored__(enterprise_license.clock_currently_stepped)
    # pyarmor: __assert_armored__(enterprise_license.license_dir)
    # pyarmor: __assert_armored__(enterprise_license.license_path)
    # pyarmor: __assert_armored__(enterprise_license.mark_clock_stepped)
    # pyarmor: __assert_armored__(enterprise_license.not_required_status)
    # pyarmor: __assert_armored__(enterprise_license.read_binary_expires)
    # pyarmor: __assert_armored__(enterprise_license.read_last_seen)
    # pyarmor: __assert_armored__(enterprise_license.record_engine_info)
    # pyarmor: __assert_armored__(enterprise_license.record_last_seen)
    # pyarmor: __assert_armored__(enterprise_license.sign_payload)
    # pyarmor: __assert_armored__(environment_ledger.EnvironmentUsage.to_dict)
    # pyarmor: __assert_armored__(environment_ledger.cap_label)
    # pyarmor: __assert_armored__(environment_ledger.confirmed_trust_edges)
    # pyarmor: __assert_armored__(environment_ledger.declaration_question)
    # pyarmor: __assert_armored__(environment_ledger.declare_same_organization)
    # pyarmor: __assert_armored__(environment_ledger.environment_usage)
    # pyarmor: __assert_armored__(environment_ledger.normalize_guid)
    # pyarmor: __assert_armored__(environment_ledger.parse_entitlement_policy)
    # pyarmor: __assert_armored__(environment_ledger.record_identity_count)
    # pyarmor: __assert_armored__(environment_ledger.state_file_lock.__wrapped__)
    # pyarmor: __assert_armored__(pro_io.read_json)
    # pyarmor: __assert_armored__(pro_io.write_json)
    # pyarmor: __assert_armored__(billable_engagements.AssessmentRecord.from_dict.__func__)
    # pyarmor: __assert_armored__(billable_engagements.AssessmentRecord.to_dict)
    # pyarmor: __assert_armored__(billable_engagements.BillableEngagement.covers)
    # pyarmor: __assert_armored__(billable_engagements.BillableEngagement.to_dict)
    # pyarmor: __assert_armored__(billable_engagements.default_retest_window_days)
    # pyarmor: __assert_armored__(billable_engagements.format_instant)
    # pyarmor: __assert_armored__(billable_engagements.resolve_retest_window_days)
    # pyarmor: __assert_armored__(billable_engagements.validate_retest_window_days)
    # pyarmor: __assert_armored__(channel.bypasses_offline_mode)
    # pyarmor: __assert_armored__(channel.note_offline_contact)
    # pyarmor: __assert_armored__(client.HttpTransport.send)
    # pyarmor: __assert_armored__(client.channel_transport)
    # pyarmor: __assert_armored__(client.engine_version)
    # pyarmor: __assert_armored__(client.queue_band_report)
    # pyarmor: __assert_armored__(client.queue_run_size_report)
    # pyarmor: __assert_armored__(connection.LicenceNotice.to_dict)
    # pyarmor: __assert_armored__(connection.WaitingDomain.to_dict)
    # pyarmor: __assert_armored__(connection.notice_block)
    # pyarmor: __assert_armored__(connection.print_notice)
    # pyarmor: __assert_armored__(connection.render_panel)
    # pyarmor: __assert_armored__(connection.shows_at_launch)
    # pyarmor: __assert_armored__(connection.terminal_lines)
    # pyarmor: __assert_armored__(connection.terminal_title)
    # pyarmor: __assert_armored__(documents.build_request)
    # pyarmor: __assert_armored__(documents.format_instant)
    # pyarmor: __assert_armored__(documents.parse_instant)
    # pyarmor: __assert_armored__(documents.pending_usage)
    # pyarmor: __assert_armored__(documents.request_digest)
    # pyarmor: __assert_armored__(documents.sequence_ranges)
    # pyarmor: __assert_armored__(evaluation.ProLicenseStatus.to_dict)
    # pyarmor: __assert_armored__(evaluation.anchor_session_clock)
    # pyarmor: __assert_armored__(evaluation.licence_contact_email)
    # pyarmor: __assert_armored__(evaluation.offline_until)
    # pyarmor: __assert_armored__(evaluation.registration_grace_until)
    # pyarmor: __assert_armored__(installation.Installation.load.__func__)
    # pyarmor: __assert_armored__(installation.Installation.load_or_create.__func__)
    # pyarmor: __assert_armored__(installation.Installation.next_sequence)
    # pyarmor: __assert_armored__(model.ProLicense.as_ledger_payload)
    # pyarmor: __assert_armored__(model.ProLicense.band_for)
    # pyarmor: __assert_armored__(route_check.RouteReport.to_dict)
    # pyarmor: __assert_armored__(route_check.Step.to_dict)
    # pyarmor: __assert_armored__(run_size.normalize_domain_size)
    # pyarmor: __assert_armored__(run_size.normalize_run_status)
    # pyarmor: __assert_armored__(state.ProLicenseStore.add_pending)
    # pyarmor: __assert_armored__(state.ProLicenseStore.apply_answer)
    # pyarmor: __assert_armored__(state.ProLicenseStore.assessment_lines)
    # pyarmor: __assert_armored__(state.ProLicenseStore.assessment_records)
    # pyarmor: __assert_armored__(state.ProLicenseStore.build_request)
    # pyarmor: __assert_armored__(state.ProLicenseStore.existing_installation)
    # pyarmor: __assert_armored__(state.ProLicenseStore.find_pending)
    # pyarmor: __assert_armored__(state.ProLicenseStore.first_seen)
    # pyarmor: __assert_armored__(state.ProLicenseStore.installation)
    # pyarmor: __assert_armored__(state.ProLicenseStore.is_registered)
    # pyarmor: __assert_armored__(state.ProLicenseStore.last_check_in)
    # pyarmor: __assert_armored__(state.ProLicenseStore.last_contact)
    # pyarmor: __assert_armored__(state.ProLicenseStore.pending)
    # pyarmor: __assert_armored__(state.ProLicenseStore.pending_of_kind)
    # pyarmor: __assert_armored__(state.ProLicenseStore.record_assessment_line)
    # pyarmor: __assert_armored__(state.ProLicenseStore.record_check_in)
    # pyarmor: __assert_armored__(state.ProLicenseStore.record_dc_time_witness)
    # pyarmor: __assert_armored__(state.ProLicenseStore.record_server_time)
    # pyarmor: __assert_armored__(state.ProLicenseStore.register_entries)
    # pyarmor: __assert_armored__(state.ProLicenseStore.save_registry_credential)
    # pyarmor: __assert_armored__(state.ProLicenseStore.seal_first_seen)
    # pyarmor: __assert_armored__(state.ProLicenseStore.set_assessment_band)
    # pyarmor: __assert_armored__(state.ProLicenseStore.set_assessment_size)
    # pyarmor: __assert_armored__(state.ProLicenseStore.upsert_entry)
    # pyarmor: __assert_armored__(state.ProLicenseStore.withdraw_pending)
    # pyarmor: __assert_armored__(state.ProLicenseStore.withdrawn_sequences)
    # pyarmor: __assert_armored__(status_view.banner_line)
    # pyarmor: __assert_armored__(status_view.banner_style)
    # pyarmor: __assert_armored__(status_view.banner_text)
    # pyarmor: __assert_armored__(status_view.launch_notice)
    # pyarmor: __assert_armored__(status_view.print_launch_notice)
    # pyarmor: __assert_armored__(status_view.print_status_notice)
    # pyarmor: __assert_armored__(launch_messages.LaunchMessage.to_dict)
    # pyarmor: __assert_armored__(launch_messages.LaunchMessages.message)
    # pyarmor: __assert_armored__(launch_messages.LaunchMessages.to_dict)
    # pyarmor: __assert_armored__(traceability.stamp_pdf)
    # pyarmor: __assert_armored__(traceability.trace_string)
    # pyarmor: __assert_armored__(tier.tier_name.__wrapped__)
    # pyarmor: __assert_armored__(enterprise_license_gate.ensure_lab_policy_allowed)
    # pyarmor: __assert_armored__(enterprise_license_gate.environment_refused_for_run)
    # pyarmor: __assert_armored__(enterprise_license_gate.operator_can_declare)
    # pyarmor: __assert_armored__(enterprise_license_gate.record_scan_identity_usage)
    # pyarmor: __assert_armored__(enterprise_license_gate.resolve_identity_for_admission)
    # pyarmor: __assert_armored__(pro_license_gate.assessment_run_kind)
    # pyarmor: __assert_armored__(pro_license_gate.pro_admission_memo)
    # pyarmor: __assert_armored__(pro_license_gate.record_pro_recheck_usage)
    # pyarmor: __assert_armored__(forest_identity.resolve_forest_identity)
    # pyarmor: __assert_armored__(licence_run_size.asset_scope_partition_counts)
    # pyarmor: __assert_armored__(licence_run_size.capture_size_baseline)
    return None


__all__ = ["CLOSURE_MODULES", "assert_licence_closure_armored"]
