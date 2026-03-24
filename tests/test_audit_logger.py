import json

from gdpr_agent.audit_logger import AuditLogger
from gdpr_agent.models import Role


def test_log_creates_entry(tmp_path):
    logger = AuditLogger(log_dir=tmp_path)
    logger.log(
        action="pii_detection",
        role=Role.AUDITOR,
        purpose="reimbursement_review",
        fields_detected=5,
        fields_masked=4,
        reasoning="Detected 5 PII fields, masked 4 per auditor role policy.",
    )
    logs = logger.get_entries()
    assert len(logs) == 1
    assert logs[0].action == "pii_detection"
    assert logs[0].fields_detected == 5


def test_log_persists_to_file(tmp_path):
    logger = AuditLogger(log_dir=tmp_path)
    logger.log(
        action="masking",
        role=Role.DPO,
        purpose="compliance_check",
        fields_detected=3,
        fields_masked=2,
        reasoning="DPO role: partial masking applied.",
    )
    log_files = list(tmp_path.glob("audit_*.jsonl"))
    assert len(log_files) == 1
    with open(log_files[0]) as f:
        line = f.readline()
        entry = json.loads(line)
        assert entry["action"] == "masking"
        assert entry["role"] == "dpo"


def test_multiple_entries(tmp_path):
    logger = AuditLogger(log_dir=tmp_path)
    for i in range(3):
        logger.log(
            action=f"step_{i}",
            role=Role.AUDITOR,
            purpose="review",
            fields_detected=i,
            fields_masked=i,
            reasoning=f"Step {i}",
        )
    assert len(logger.get_entries()) == 3


def test_log_contains_no_pii(tmp_path):
    logger = AuditLogger(log_dir=tmp_path)
    logger.log(
        action="detection",
        role=Role.AUDITOR,
        purpose="review",
        fields_detected=1,
        fields_masked=1,
        reasoning="Masked email field.",
    )
    log_files = list(tmp_path.glob("audit_*.jsonl"))
    content = log_files[0].read_text()
    assert "hans" not in content.lower()
    assert "@" not in content
