"""PII detection using regex pattern matching and heuristics."""

import re
from typing import Any

from gdpr_agent.config import PII_PATTERNS, SAFE_FIELDS
from gdpr_agent.models import PIICategory, PIIField

# Map pattern names to PII categories
PATTERN_CATEGORY_MAP: dict[str, PIICategory] = {
    "email": PIICategory.CONTACT,
    "iban": PIICategory.FINANCIAL,
    "phone": PIICategory.CONTACT,
    "ssn": PIICategory.IDENTIFIER,
    "ip_address": PIICategory.IDENTIFIER,
}

# Keywords in field names that suggest PII
NAME_KEYWORDS: set[str] = {"name", "first_name", "last_name", "employee_name", "full_name"}
ADDRESS_KEYWORDS: set[str] = {"address", "street", "city", "zip", "postal"}


def _classify_by_pattern(value: str) -> tuple[PIICategory, str, float] | None:
    """Try to match a value against known PII patterns."""
    str_value = str(value)
    for pattern_name, pattern in PII_PATTERNS.items():
        if re.search(pattern, str_value):
            category = PATTERN_CATEGORY_MAP[pattern_name]
            return category, pattern_name, 0.95
    return None


def _classify_by_field_name(field_name: str) -> tuple[PIICategory, float] | None:
    """Classify PII based on the field name itself."""
    lower = field_name.lower()
    if any(kw in lower for kw in NAME_KEYWORDS):
        return PIICategory.IDENTIFIER, 0.9
    if any(kw in lower for kw in ADDRESS_KEYWORDS):
        return PIICategory.CONTACT, 0.85
    return None


def detect_pii_in_record(record: dict[str, Any]) -> list[PIIField]:
    """Detect PII fields in a single data record.

    Uses a two-pass approach:
    1. Regex pattern matching on values (high confidence)
    2. Field name heuristics (medium confidence)
    """
    detected: list[PIIField] = []

    for field_name, value in record.items():
        if field_name.lower() in SAFE_FIELDS:
            continue

        str_value = str(value)

        # Pass 1: Pattern matching
        pattern_match = _classify_by_pattern(str_value)
        if pattern_match:
            category, _, confidence = pattern_match
            detected.append(PIIField(
                field_name=field_name,
                value=str_value,
                category=category,
                confidence=confidence,
            ))
            continue

        # Pass 2: Field name heuristics
        name_match = _classify_by_field_name(field_name)
        if name_match:
            category, confidence = name_match
            detected.append(PIIField(
                field_name=field_name,
                value=str_value,
                category=category,
                confidence=confidence,
            ))

    return detected
