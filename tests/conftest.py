import json
from pathlib import Path

import pytest

from gdpr_agent.models import AuditContext, Role


@pytest.fixture
def sample_records():
    data_path = Path(__file__).parent.parent / "data" / "sample_reimbursement.json"
    with open(data_path) as f:
        return json.load(f)


@pytest.fixture
def auditor_context():
    return AuditContext(
        role=Role.AUDITOR,
        purpose="reimbursement_review",
        legal_basis="legitimate_interest",
    )


@pytest.fixture
def dpo_context():
    return AuditContext(
        role=Role.DPO,
        purpose="compliance_check",
        legal_basis="legal_obligation",
    )
