"""Local hash-linked audit trail with deterministic processing summaries."""

import hashlib
import json
import os
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path

from gdpr_agent.models import GENESIS_HASH, AuditRecord, Role


def compute_entry_hash(record: AuditRecord) -> str:
    """Hash an entry over every field except the hash itself.

    Canonical JSON (sorted keys, no incidental whitespace) so the digest is
    reproducible by any verifier, not just this process.
    """
    payload = record.model_dump(mode="json", exclude={"entry_hash"})
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


class AuditLogger:
    """Append-only audit logger that persists to JSONL files.

    Each entry stores the hash of its predecessor, so the file is not merely
    written in append mode but verifiably ordered: editing or deleting an entry
    breaks every hash that follows it. `verify_chain` and `verify_file` expose
    that check.
    """

    def __init__(self, log_dir: Path):
        self._log_dir = Path(log_dir)
        self._log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._entries: list[AuditRecord] = []
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        self._log_file = self._log_dir / f"audit_{timestamp}_{uuid.uuid4().hex}.jsonl"
        # Separate runs never share a chain; reserve the new file exclusively.
        descriptor = os.open(self._log_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)

    @property
    def log_file(self) -> Path:
        return self._log_file

    def log(
        self,
        action: str,
        role: Role,
        purpose: str,
        fields_detected: int,
        fields_masked: int,
        reasoning: str,
        record_id: str | None = None,
        field_names: list[str] | None = None,
        justification: str | None = None,
    ) -> AuditRecord:
        """Create and persist an audit log entry, linked to its predecessor."""
        prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH

        record = AuditRecord(
            timestamp=datetime.now(timezone.utc).isoformat(),
            action=action,
            role=role,
            purpose=purpose,
            fields_detected=fields_detected,
            fields_masked=fields_masked,
            reasoning=reasoning,
            sequence=len(self._entries),
            record_id=record_id,
            field_names=list(field_names or []),
            justification=justification,
            prev_hash=prev_hash,
        )
        record.entry_hash = compute_entry_hash(record)
        # Append only to the reserved file: never recreate missing evidence or
        # follow a replacement symlink. NONBLOCK also prevents a FIFO from hanging.
        flags = os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        if self._log_file.is_symlink():
            raise ValueError("audit log must not be a symlink")
        with os.fdopen(os.open(self._log_file, flags), "a", encoding="utf-8") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise ValueError("audit log must be a regular file")
            if os.name == "posix":
                os.fchmod(f.fileno(), 0o600)
            f.write(record.model_dump_json() + "\n")
        # A failed write/close must not become a successful in-memory entry.
        self._entries.append(record)
        return record

    def get_entries(self) -> list[AuditRecord]:
        """Return all entries from the current session."""
        return list(self._entries)

    @staticmethod
    def verify_chain(entries: list[AuditRecord]) -> bool:
        """True if every entry's hash and back-link are intact."""
        if not entries:
            return False
        expected_prev = GENESIS_HASH
        for index, entry in enumerate(entries):
            if entry.sequence != index:
                return False
            if entry.prev_hash != expected_prev:
                return False
            if entry.entry_hash != compute_entry_hash(entry):
                return False
            expected_prev = entry.entry_hash
        return True

    @classmethod
    def read_file(cls, path: Path) -> list[AuditRecord]:
        """Load a persisted JSONL trail back into records."""
        entries: list[AuditRecord] = []
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    entries.append(AuditRecord.model_validate_json(line))
        return entries

    @classmethod
    def verify_file(
        cls, path: Path, *, expected_count: int | None = None,
        expected_head: str | None = None,
    ) -> bool:
        """Check a non-empty chain; optional trusted checkpoints detect truncation.

        Without a separately retained count/head, deleting the final entries or
        replacing the whole chain cannot be detected. This is not a signature.
        """
        try:
            entries = cls.read_file(path)
        except (OSError, UnicodeError, ValueError):
            return False
        if not cls.verify_chain(entries):
            return False
        if expected_count is not None and len(entries) != expected_count:
            return False
        if expected_head is not None and entries[-1].entry_hash != expected_head:
            return False
        return True
