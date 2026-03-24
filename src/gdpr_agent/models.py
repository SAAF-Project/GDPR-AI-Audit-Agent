"""Core data models for the GDPR Audit Agent."""

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class PIICategory(str, Enum):
    IDENTIFIER = "identifier"       # name, SSN, ID number
    FINANCIAL = "financial"         # IBAN, credit card
    CONTACT = "contact"             # email, phone, address
    SPECIAL = "special_category"    # health, religion, ethnicity


class Role(str, Enum):
    AUDITOR = "auditor"
    DPO = "dpo"
    ADMIN = "admin"


class MaskingLevel(str, Enum):
    FULL = "full"           # All PII masked
    PARTIAL = "partial"     # Some PII visible (e.g., last 4 digits)
    NONE = "none"           # No masking (admin with justification)


class FieldClassification(str, Enum):
    REQUIRED = "required"
    OPTIONAL = "optional"
    EXCESSIVE = "excessive"


class PIIField(BaseModel):
    """A detected PII field with classification metadata."""
    field_name: str
    value: str
    category: PIICategory
    confidence: float = Field(ge=0.0, le=1.0)
    classification: Optional[FieldClassification] = None
    legal_basis: Optional[str] = None


ROLE_MASKING_MAP: dict[Role, MaskingLevel] = {
    Role.AUDITOR: MaskingLevel.FULL,
    Role.DPO: MaskingLevel.PARTIAL,
    Role.ADMIN: MaskingLevel.NONE,
}


class AuditContext(BaseModel):
    """Context for an audit request, determining masking behavior."""
    role: Role
    purpose: str
    legal_basis: str

    @property
    def masking_level(self) -> MaskingLevel:
        return ROLE_MASKING_MAP[self.role]


class MaskingResult(BaseModel):
    """Result of masking a single field."""
    field_name: str
    original_category: PIICategory
    masked_value: str
    masking_method: str  # "redacted", "pseudonymized", "partial", "none"
    reversible: bool = False


class AuditRecord(BaseModel):
    """A single audit log entry."""
    timestamp: str
    action: str
    role: Role
    purpose: str
    fields_detected: int
    fields_masked: int
    reasoning: str
