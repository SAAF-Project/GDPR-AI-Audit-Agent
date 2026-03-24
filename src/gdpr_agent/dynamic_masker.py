"""Context-aware, role-based dynamic masking engine."""

import re

from gdpr_agent.models import MaskingLevel, MaskingResult, PIICategory


def _mask_email_full(value: str) -> str:
    """hans.mueller@example.com -> h***@***.com"""
    match = re.match(r"(.)[^@]*@[^.]*\.(.*)", value)
    if match:
        return f"{match.group(1)}***@***.{match.group(2)}"
    return "[REDACTED]"


def _mask_email_partial(value: str) -> str:
    """hans.mueller@example.com -> h***.m***@example.com"""
    parts = value.split("@")
    if len(parts) == 2:
        local = parts[0]
        return f"{local[0]}***@{parts[1]}"
    return value


def _mask_iban_full(value: str) -> str:
    """DE89370400440532013000 -> DE**************3000"""
    if len(value) >= 6:
        return value[:2] + "****" + "****" + "****" + value[-4:]
    return "[REDACTED]"


def _mask_iban_partial(value: str) -> str:
    """DE89370400440532013000 -> DE89**********3000"""
    if len(value) >= 8:
        return value[:4] + "****" + "****" + value[-4:]
    return value


def _mask_name_full(value: str) -> str:
    return "[REDACTED]"


def _mask_name_partial(value: str) -> str:
    """Hans Mueller -> H*** M***"""
    words = value.split()
    return " ".join(f"{w[0]}***" if len(w) > 1 else w for w in words)


def _mask_generic_full(value: str) -> str:
    return "[REDACTED]"


def _mask_generic_partial(value: str) -> str:
    if len(value) > 4:
        return value[:2] + "***" + value[-1:]
    return "***"


def mask_value(
    value: str,
    field_name: str,
    category: PIICategory,
    masking_level: MaskingLevel,
) -> MaskingResult:
    """Mask a single PII value based on its category and the required masking level."""
    if masking_level == MaskingLevel.NONE:
        return MaskingResult(
            field_name=field_name,
            original_category=category,
            masked_value=value,
            masking_method="none",
        )

    is_full = masking_level == MaskingLevel.FULL
    method = "redacted" if is_full else "partial"

    # Category-specific masking
    if category == PIICategory.CONTACT:
        if "@" in value:
            masked = _mask_email_full(value) if is_full else _mask_email_partial(value)
        else:
            masked = _mask_generic_full(value) if is_full else _mask_generic_partial(value)
    elif category == PIICategory.FINANCIAL:
        masked = _mask_iban_full(value) if is_full else _mask_iban_partial(value)
    elif category == PIICategory.IDENTIFIER:
        masked = _mask_name_full(value) if is_full else _mask_name_partial(value)
    elif category == PIICategory.SPECIAL:
        # Special category always fully redacted
        masked = "[REDACTED]"
        method = "redacted"
    else:
        masked = _mask_generic_full(value) if is_full else _mask_generic_partial(value)

    return MaskingResult(
        field_name=field_name,
        original_category=category,
        masked_value=masked,
        masking_method=method,
    )
