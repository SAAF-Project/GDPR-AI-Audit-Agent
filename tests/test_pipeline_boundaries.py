"""Synthetic regressions for existing masking rules and local audit evidence."""
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from gdpr_agent.audit_logger import AuditLogger
from gdpr_agent.models import AuditContext, Role
from gdpr_agent.pipeline import AuditPipeline


def add_entry(logger):
    return logger.log(action="synthetic", role=Role.AUDITOR, purpose="test",
                      fields_detected=1, fields_masked=1, reasoning="Synthetic control test")


def test_same_second_sessions_never_share_an_audit_file(tmp_path):
    with patch("gdpr_agent.audit_logger.datetime") as clock:
        clock.now.return_value = datetime(2026, 11, 23, tzinfo=timezone.utc)
        first, second = AuditLogger(tmp_path), AuditLogger(tmp_path)
    assert first.log_file != second.log_file
    add_entry(first)
    add_entry(second)
    assert AuditLogger.verify_file(first.log_file)
    assert AuditLogger.verify_file(second.log_file)
    assert len(AuditLogger.read_file(first.log_file)) == 1


def test_empty_missing_or_malformed_trail_is_not_verified(tmp_path):
    path = tmp_path / "empty.jsonl"
    assert not AuditLogger.verify_chain([])
    assert not AuditLogger.verify_file(path)
    for content in ("", " \n", "{not json", '{"action":"incomplete"}'):
        path.write_text(content, encoding="utf-8")
        assert not AuditLogger.verify_file(path)


def test_new_log_is_owner_only_on_posix(tmp_path):
    import os
    if os.name != "posix":
        pytest.skip("POSIX permissions; Windows ACLs require separate verification")
    logger = AuditLogger(tmp_path / "private")
    assert logger.log_file.stat().st_mode & 0o777 == 0o600
    assert logger.log_file.parent.stat().st_mode & 0o777 == 0o700


def test_checkpoint_detects_removal_of_final_entry(tmp_path):
    logger = AuditLogger(tmp_path)
    add_entry(logger)
    last = add_entry(logger)
    lines = logger.log_file.read_text().splitlines()
    logger.log_file.write_text(lines[0] + "\n")
    assert AuditLogger.verify_file(logger.log_file)  # Consistency alone cannot prove completeness.
    assert not AuditLogger.verify_file(logger.log_file, expected_count=2)
    assert not AuditLogger.verify_file(logger.log_file, expected_head=last.entry_hash)


def test_pipeline_checks_disk_against_retained_session_checkpoint(tmp_path, auditor_context):
    pipeline = AuditPipeline(auditor_context, tmp_path)
    pipeline.process_records([{"id": "synthetic-1"}, {"id": "synthetic-2"}])
    assert pipeline.verify_audit_log()
    lines = pipeline.audit_log_file.read_text().splitlines()
    pipeline.audit_log_file.write_text(lines[0] + "\n")
    assert not pipeline.verify_audit_log()


def test_failed_audit_write_does_not_advance_entries_or_summary(tmp_path, auditor_context):
    pipeline = AuditPipeline(auditor_context, tmp_path)
    with patch("gdpr_agent.audit_logger.os.open", side_effect=OSError("synthetic disk failure")):
        # Use no detected fields so the failure occurs at persistence, not the mapping-file read.
        with pytest.raises(OSError):
            pipeline.process_record({"id": "synthetic-1"})
    assert pipeline.get_audit_log() == []
    assert pipeline.get_summary()["records_processed"] == 0
    assert not pipeline.verify_audit_log()


def test_nested_excessive_field_stays_masked_for_admin(tmp_path):
    context = AuditContext(role=Role.ADMIN, purpose="reimbursement_review", legal_basis="synthetic",
                           justification="Synthetic regression test only")
    pipeline = AuditPipeline(context, tmp_path)
    source = {"person": {"ssn": "12 345678 A 123"}}
    output = pipeline.process_record(source)
    assert output["person"]["ssn"] != source["person"]["ssn"]
    assert source["person"]["ssn"] == "12 345678 A 123"


def test_nested_required_field_keeps_existing_pseudonym_policy(tmp_path, auditor_context):
    pipeline = AuditPipeline(auditor_context, tmp_path)
    output = pipeline.process_record({"bank": {"iban": "DE89370400440532013000"}})
    assert output["bank"]["iban"].startswith("PSE-")


def test_invalid_key_creates_no_audit_artifact(tmp_path, auditor_context):
    with pytest.raises(ValueError):
        AuditPipeline(auditor_context, tmp_path / "unused", pseudonym_key="short")
    assert not (tmp_path / "unused").exists()


def test_removed_log_is_not_recreated_or_counted_as_success(tmp_path, auditor_context):
    pipeline = AuditPipeline(auditor_context, tmp_path)
    pipeline.audit_log_file.unlink()
    with pytest.raises(OSError):
        pipeline.process_record({"id": "synthetic-1"})
    assert not pipeline.audit_log_file.exists()
    assert pipeline.get_audit_log() == []
    assert pipeline.get_summary()["records_processed"] == 0


def test_replaced_log_symlink_does_not_modify_target(tmp_path):
    logger = AuditLogger(tmp_path)
    target = tmp_path / "untouched.txt"
    target.write_text("synthetic protected value")
    logger.log_file.unlink()
    logger.log_file.symlink_to(target)
    with pytest.raises((OSError, ValueError)):
        add_entry(logger)
    assert target.read_text() == "synthetic protected value"
    assert logger.get_entries() == []


def test_unreadable_log_is_not_verified(tmp_path):
    with patch.object(AuditLogger, "read_file", side_effect=PermissionError("synthetic permission failure")):
        assert not AuditLogger.verify_file(tmp_path / "unreadable.jsonl")


@pytest.mark.parametrize("field,value,role,expected_prefix", [
    ("ssn", "12 345678 A 123", Role.ADMIN, "[REDACTED]"),
    ("iban", "DE89370400440532013000", Role.AUDITOR, "PSE-"),
    ("employee_name", "Synthetic Person", Role.AUDITOR, "[REDACTED]"),
])
def test_scalar_lists_keep_the_owning_field_detection_and_policy(
    tmp_path, field, value, role, expected_prefix,
):
    context = AuditContext(role=role, purpose="reimbursement_review", legal_basis="synthetic",
                           justification="Synthetic list regression test")
    pipeline = AuditPipeline(context, tmp_path)
    source = {"person": {field: [[value]]}}
    output = pipeline.process_record(source)
    assert output["person"][field][0][0].startswith(expected_prefix)
    assert source["person"][field][0][0] == value
