"""Configuration for the GDPR Audit Agent."""

import json
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

PROJECT_ROOT = Path(__file__).parent.parent.parent
REGULATORY_DIR = PROJECT_ROOT / "regulatory"
PROMPTS_DIR = PROJECT_ROOT / "prompts"

ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
MATTERMOST_WEBHOOK_URL = os.getenv("MATTERMOST_WEBHOOK_URL", "")

# PII detection patterns (regex)
PII_PATTERNS: dict[str, str] = {
    "email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "iban": r"[A-Z]{2}\d{2}[A-Z0-9]{4,30}",
    "phone": r"\+?\d[\d\s\-]{7,15}",
    "ssn": r"\d{2}\s?\d{6}\s?[A-Z]\s?\d{3}",
    "ip_address": r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
}

# Fields that are never PII
SAFE_FIELDS: set[str] = {
    "id", "date", "amount", "category", "department", "currency",
}


def load_legal_bases() -> dict:
    path = REGULATORY_DIR / "gdpr_legal_bases.json"
    with open(path) as f:
        return json.load(f)
