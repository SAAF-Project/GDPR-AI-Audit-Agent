# GDPR AI Audit Agent

A Python-based AI agent that **detects, classifies, and masks PII** in audit data while maintaining GDPR compliance and a verifiable audit trail.

Built for the **SAAF Hackathon 2** — pillars: Prompts, Tools, Regulatory, Outputs.

## What It Does

1. **Detects PII** — regex patterns + field-name heuristics find emails, IBANs, names, phones, SSNs
2. **Classifies fields** — marks each as Required, Optional, or Excessive per audit purpose
3. **Maps legal basis** — resolves GDPR articles (Art. 5, 6, 15, 17, 22, 28, 32, 33, Chapter V)
4. **Masks dynamically** — role-based masking (Auditor = full, DPO = partial, Admin = raw access)
5. **Pseudonymizes** — Required fields get reversible HMAC tokens for reproducibility
6. **Logs everything** — immutable JSONL audit trail with chain-of-thought reasoning

## Quick Start

```bash
# Clone and install
cd GDPR
python -m venv .venv
source .venv/Scripts/activate   # Windows (Git Bash)
# source .venv/bin/activate     # macOS/Linux
pip install -e ".[dev]"

# Run tests
pytest tests/ -v

# Launch the web demo
streamlit run app.py
```

## Web Demo (Streamlit)

```bash
streamlit run app.py
```

Opens a browser UI where you can:
- **Pick a role** (Auditor / DPO / Admin) and audit purpose
- **Upload JSON** or use the built-in sample data
- **See side-by-side** original vs masked data
- **Download** masked output and audit logs

## Python API

```python
from pathlib import Path
from gdpr_agent.models import AuditContext, Role
from gdpr_agent.pipeline import AuditPipeline

# Define who is requesting and why
ctx = AuditContext(
    role=Role.AUDITOR,
    purpose="reimbursement_review",
    legal_basis="legitimate_interest",
)

# Process records
pipeline = AuditPipeline(audit_context=ctx, log_dir=Path("./outputs"))
masked = pipeline.process_records([
    {
        "id": "RMB-001",
        "employee_name": "Hans Mueller",
        "email": "hans.mueller@example.com",
        "iban": "DE89370400440532013000",
        "amount": 245.50,
    }
])

print(masked[0])
# {'id': 'RMB-001',
#  'employee_name': '[REDACTED]',
#  'email': 'h***@***.com',
#  'iban': 'PSE-a1b2c3d4e5f6',   <-- pseudonymized (reversible)
#  'amount': 245.50}

# Get summary
print(pipeline.get_summary())
# {'records_processed': 1, 'total_pii_fields': 3, 'total_masked': 3, ...}

# Get audit trail
for entry in pipeline.get_audit_log():
    print(f"{entry.action}: {entry.reasoning}")
```

## Role-Based Masking

| Role | Required Fields | Optional Fields | Excessive Fields |
|------|----------------|-----------------|------------------|
| **Auditor** | Pseudonymized (PSE-xxx) | Fully masked | Fully masked |
| **DPO** | Partially masked | Partially masked | Fully masked |
| **Admin** | Raw (with justification) | Partially masked | Fully masked |

## Supported Audit Purposes

| Purpose | GDPR Article |
|---------|-------------|
| Reimbursement Review | Art. 6(1)(f) — Legitimate Interest |
| Compliance Check | Art. 6(1)(f) — Legitimate Interest |
| Breach Investigation | Art. 33 — Breach Notification |
| Deletion Verification | Art. 17 — Right to Erasure |
| Data Access Request | Art. 15 — Right of Access |
| Third-Party Audit | Art. 28 — Processor Obligations |
| Retention Review | Art. 5(1)(e) — Data Retention |
| Cross-Border Audit | Chapter V — International Transfers |

## Project Structure

```
├── app.py                          # Streamlit web UI
├── src/gdpr_agent/
│   ├── models.py                   # Pydantic data models
│   ├── config.py                   # PII patterns, config
│   ├── pii_detector.py             # PII detection engine
│   ├── field_classifier.py         # Required/Optional/Excessive
│   ├── legal_basis_mapper.py       # GDPR article resolution
│   ├── dynamic_masker.py           # Role-based masking
│   ├── pseudonymizer.py            # Reversible HMAC tokenization
│   ├── audit_logger.py             # Immutable JSONL logging
│   └── pipeline.py                 # 4-step orchestrator
├── prompts/                        # AI system prompts
├── regulatory/                     # GDPR legal basis mappings
├── tests/                          # 43 tests, 96% coverage
└── data/                           # Synthetic sample data
```

## Security

- Never commit real audit data, PII, or credentials
- Use `.env` for API keys (see `.env.example`)
- All test data is synthetic
- Audit logs contain no raw PII
