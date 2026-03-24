"""Orchestrates the 4-step GDPR audit pipeline."""

from pathlib import Path
from typing import Any

from gdpr_agent.audit_logger import AuditLogger
from gdpr_agent.dynamic_masker import mask_value
from gdpr_agent.field_classifier import classify_fields
from gdpr_agent.legal_basis_mapper import map_legal_basis
from gdpr_agent.models import (
    AuditContext, AuditRecord, FieldClassification, MaskingLevel,
)
from gdpr_agent.pii_detector import detect_pii_in_record
from gdpr_agent.pseudonymizer import Pseudonymizer


class AuditPipeline:
    """4-step pipeline: Detect -> Classify -> Map Legal Basis -> Mask."""

    def __init__(self, audit_context: AuditContext, log_dir: Path, pseudonym_key: str = "default-key"):
        self._ctx = audit_context
        self._logger = AuditLogger(log_dir=log_dir)
        self._pseudonymizer = Pseudonymizer(secret_key=pseudonym_key)
        self._total_detected = 0
        self._total_masked = 0
        self._records_processed = 0

    def process_record(self, record: dict[str, Any]) -> dict[str, Any]:
        """Process a single record through the full pipeline."""
        # Step 1: Detect PII
        pii_fields = detect_pii_in_record(record)

        # Step 2: Classify fields
        classified = classify_fields(pii_fields, purpose=self._ctx.purpose)

        # Step 3: Map legal basis
        with_basis = [map_legal_basis(f, purpose=self._ctx.purpose) for f in classified]

        # Step 4: Apply masking (or pseudonymization for Required fields)
        masked_record = dict(record)  # Copy original
        fields_masked = 0

        for field in with_basis:
            # Excessive fields always fully masked regardless of role
            if field.classification == FieldClassification.EXCESSIVE:
                result = mask_value(
                    field.value, field.field_name, field.category, MaskingLevel.FULL
                )
            elif field.classification == FieldClassification.REQUIRED and self._ctx.masking_level == MaskingLevel.FULL:
                # Auditor: Required fields get pseudonymized (reversible) instead of masked
                masked_record[field.field_name] = self._pseudonymizer.pseudonymize(field.value)
                fields_masked += 1
                continue
            else:
                result = mask_value(
                    field.value, field.field_name, field.category, self._ctx.masking_level
                )

            masked_record[field.field_name] = result.masked_value
            if result.masking_method != "none":
                fields_masked += 1

        # Log the action
        self._total_detected += len(pii_fields)
        self._total_masked += fields_masked
        self._records_processed += 1

        self._logger.log(
            action="process_record",
            role=self._ctx.role,
            purpose=self._ctx.purpose,
            fields_detected=len(pii_fields),
            fields_masked=fields_masked,
            reasoning=f"Detected {len(pii_fields)} PII fields, masked {fields_masked} "
                      f"per {self._ctx.role.value} role policy.",
        )

        return masked_record

    def process_records(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Process multiple records through the pipeline."""
        return [self.process_record(r) for r in records]

    def get_audit_log(self) -> list[AuditRecord]:
        """Return all audit log entries."""
        return self._logger.get_entries()

    def get_summary(self) -> dict[str, Any]:
        """Return a summary of the pipeline run."""
        return {
            "records_processed": self._records_processed,
            "total_pii_fields": self._total_detected,
            "total_masked": self._total_masked,
            "role": self._ctx.role.value,
            "purpose": self._ctx.purpose,
            "masking_level": self._ctx.masking_level.value,
        }
