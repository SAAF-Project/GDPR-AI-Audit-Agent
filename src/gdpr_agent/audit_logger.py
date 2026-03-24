"""Immutable audit trail with chain-of-thought logging."""

import json
from datetime import datetime, timezone
from pathlib import Path

from gdpr_agent.models import AuditRecord, Role


class AuditLogger:
    """Append-only audit logger that persists to JSONL files."""

    def __init__(self, log_dir: Path):
        self._log_dir = Path(log_dir)
        self._log_dir.mkdir(parents=True, exist_ok=True)
        self._entries: list[AuditRecord] = []
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        self._log_file = self._log_dir / f"audit_{timestamp}.jsonl"

    def log(
        self,
        action: str,
        role: Role,
        purpose: str,
        fields_detected: int,
        fields_masked: int,
        reasoning: str,
    ) -> AuditRecord:
        """Create and persist an audit log entry."""
        record = AuditRecord(
            timestamp=datetime.now(timezone.utc).isoformat(),
            action=action,
            role=role,
            purpose=purpose,
            fields_detected=fields_detected,
            fields_masked=fields_masked,
            reasoning=reasoning,
        )
        self._entries.append(record)

        with open(self._log_file, "a") as f:
            f.write(record.model_dump_json() + "\n")

        return record

    def get_entries(self) -> list[AuditRecord]:
        """Return all entries from the current session."""
        return list(self._entries)
