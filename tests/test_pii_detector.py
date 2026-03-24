import pytest

from gdpr_agent.models import PIICategory
from gdpr_agent.pii_detector import detect_pii_in_record


def test_detects_email():
    record = {"email": "hans@example.com", "id": "RMB-001"}
    fields = detect_pii_in_record(record)
    emails = [f for f in fields if f.field_name == "email"]
    assert len(emails) == 1
    assert emails[0].category == PIICategory.CONTACT
    assert emails[0].confidence >= 0.9


def test_detects_iban():
    record = {"iban": "DE89370400440532013000"}
    fields = detect_pii_in_record(record)
    ibans = [f for f in fields if f.field_name == "iban"]
    assert len(ibans) == 1
    assert ibans[0].category == PIICategory.FINANCIAL


def test_detects_name():
    record = {"employee_name": "Hans Mueller"}
    fields = detect_pii_in_record(record)
    names = [f for f in fields if f.field_name == "employee_name"]
    assert len(names) == 1
    assert names[0].category == PIICategory.IDENTIFIER


def test_ignores_safe_fields():
    record = {"id": "RMB-001", "amount": 245.50, "category": "Travel"}
    fields = detect_pii_in_record(record)
    assert len(fields) == 0


def test_detects_phone():
    record = {"phone": "+49 170 1234567"}
    fields = detect_pii_in_record(record)
    phones = [f for f in fields if f.field_name == "phone"]
    assert len(phones) == 1
    assert phones[0].category == PIICategory.CONTACT


def test_detects_multiple_pii_fields(sample_records):
    fields = detect_pii_in_record(sample_records[0])
    field_names = {f.field_name for f in fields}
    assert "employee_name" in field_names
    assert "email" in field_names
    assert "iban" in field_names
    assert "id" not in field_names
    assert "amount" not in field_names
