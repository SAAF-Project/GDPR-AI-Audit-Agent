# GDPR Audit Agent — local prototype

## What it does

Deterministic Python tooling for detecting selected personal-data patterns, classifying fields under a configured purpose policy, masking records, and writing a local hash-linked audit trail. Built for SAAF Hackathon 2. The historical name includes “AI”, but the current pipeline makes **no model or notification call**. It does not establish GDPR compliance or generate a DPIA.

## Input, output and limits

Input is a JSON record/list of records and an `AuditContext` containing role, purpose and a caller-supplied legal-basis label. Detection uses regex patterns and field-name heuristics, including nested objects/lists. Output is a copied record with detected fields masked or pseudonymised, a counter summary and local JSONL processing records. The input object is not modified.

The purpose/article map in `regulatory/` is an existing reference table, not a decision on lawful processing. A role value is a configuration setting, not authenticated identity. Unknown or unrecognised personal data can remain unchanged; detection is incomplete and needs human review. The supplied UI displays originals alongside output and must not be exposed as an access-control service.

| Configured role | Detected Required fields | Detected Optional fields | Detected Excessive fields |
|---|---|---|---|
| Auditor | HMAC tokens | Fully masked | Fully masked |
| DPO | Partially masked | Partially masked | Fully masked |
| Admin with justification | Unmasked | Unmasked | Fully masked |

The same existing field policy now applies to nested leaf names and scalar-list values, using their owning object key rather than a list index. This fixes nested `person.ssn` bypassing the Excessive rule and nested `bank.iban` missing the Required rule; it changes no legal applicability rule.

The useful output is role-dependent masking for an explicitly selected,
synthetic purpose. A reviewer can compare the returned copy with the source
and check the local evidence chain. A run with zero detected matches leaves
unknown content for review. The log proves which local actions were recorded
within the supplied checkpoint and cannot establish population completeness.

## Reproducible tests

Python 3.11 or newer; CI exercises 3.11 and 3.12. Work from this repository checkout because the current loader reads its `regulatory/` directory. Wheel deployment with packaged policy data is not established.

```bash
cd GDPR-AI-Audit-Agent
python -m venv .venv
source .venv/bin/activate          # Windows Git Bash: source .venv/Scripts/activate
python -m pip install --require-hashes -r requirements-dev.txt
python -m pip install --no-deps --no-build-isolation -e .
PYTHON_DOTENV_DISABLED=1 python -m pytest tests/ -q
```

Tests supply their own synthetic key and temporary log directories. `PYTHON_DOTENV_DISABLED=1` prevents reading any parent/project `.env`; CI sets it explicitly. No provider credentials or real audit data are needed. The suite covers the original pipeline, key/vault boundaries, nested masking and negative audit-trail checks. Test success is local code evidence, not independent assurance or proof that all PII is detected.

`requirements.in`, `requirements-dev.in`, and `requirements-demo.in` are the direct inputs; the corresponding `.txt` files lock versions and artifact hashes. Runtime core uses Pydantic and python-dotenv. Streamlit is optional; unused `anthropic` and `requests` dependencies were removed. The historical prompt files and unused provider/webhook config names are retained but do not activate calls.

Regenerate each lock with `uv pip compile INPUT.in --python-version 3.11 --universal --generate-hashes --output-file OUTPUT.txt`, review the diff, and repeat the appropriate install/tests. Hashes verify downloads, not dependency safety.

## Optional local demo

Use synthetic records only until processing scope, authentication, storage and rights are agreed. Generate your own key outside Git; never reuse the synthetic fixture key for real data.

```bash
python -m pip install --require-hashes -r requirements-demo.txt
export GDPR_PSEUDONYM_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -m streamlit run app.py --server.address 127.0.0.1
```

The demo lets its operator choose a role/purpose and inspect/download both masked output and audit metadata. That dropdown is not authorization. CI runs `scripts/smoke_ui.py` with the actual Streamlit testing runtime and built-in synthetic records; this is an in-process smoke check, not browser authentication, hosted deployment or customer acceptance.

## Python API

```python
from pathlib import Path
from gdpr_agent.models import AuditContext, Role
from gdpr_agent.pipeline import AuditPipeline

context = AuditContext(role=Role.AUDITOR, purpose="reimbursement_review",
                       legal_basis="synthetic-review-label")
pipeline = AuditPipeline(context, Path("outputs/synthetic"))  # key from environment
masked = pipeline.process_records([
    {"id": "synthetic-1", "employee_name": "Synthetic Person", "email": "example@example.test"}
])
assert masked[0]["email"] != "example@example.test"
assert pipeline.verify_audit_log()
print(pipeline.get_summary())
```

## Keys, vault and evidence

`GDPR_PSEUDONYM_KEY` has no default and must be at least 32 characters. Tokens use HMAC-SHA256 truncated to 128 bits; changing the key changes the tokens. They are not anonymous data. Keep keys separate from records and outputs.

The default pipeline does not retain a reverse map. An explicitly supplied `PseudonymVault` stores original values in memory and permits resolution only for its configured role values with a non-empty justification. This is not verified caller identity, an external key-management system, or a persisted re-identification audit log. Clear the vault when its session ends.

Each logger now reserves a unique file, even for runs started in the same second. New POSIX directories/files use 0700/0600; existing parent permissions and Windows ACLs require separate checking. Metadata includes record IDs, field names, purpose and justification, which may themselves contain personal data. Protect logs as sensitive; no retention/deletion scheduler or encryption is implemented.

`AuditLogger.verify_file(path)` checks a non-empty, readable, structurally valid hash chain. Missing, empty or malformed files return false. It cannot detect removal of final entries or replacement of a whole chain without a separately retained trusted checkpoint. `expected_count` and `expected_head` can check that checkpoint; `pipeline.verify_audit_log()` compares the file against its current session. No signature, immutable store or durable checkpoint service is provided. Use a trusted log path and one writer per logger; a write error aborts processing and does not increment successful-run counters. Missing or symlink-replaced log files are not recreated or written. Reconcile any partial file before restarting; writes are not transactional across a batch, and an explicit vault may already retain values from a record whose log write failed.

## Standards and decisions still open

[AUDIT-CRITERIA.md](AUDIT-CRITERIA.md) extends the existing contribution in PR #3 with concrete tests and explicit limits. [agent.yaml](agent.yaml) describes the current prototype with `confirmed: false` and `maturity: building`; it grants no permissions or maintainer role. CI validates it with the existing Living Map validator, tests with read-only permissions and pinned Actions, and stores JUnit evidence.

SAAF uses the [MIT licence](LICENSE) for its original work. See [coverage and exceptions](NOTICE.md) for the contributions covered here. Other authors retain their rights. Maintenance ownership remains open. Follow the [SAAF organization security policy](https://github.com/SAAF-Project/.github/blob/main/SECURITY.md) for private reporting. The original [related plan](https://github.com/SAAF-Project/SAAF-Project/blob/main/plans/hackathon-2/robeminem94-gdpr-ai-audit-agent.md) and existing author history remain preserved.

## Security notes

This is a local prototype. Roles are caller-provided settings, not authenticated identities; the Streamlit UI exposes the supplied original records to its operator. Use synthetic data until access control, processing scope, rights and retention are agreed. The pipeline does not call a provider.

Treat outputs and logs as potentially identifying. Log metadata includes caller-provided record IDs, field names, purpose and justification; those values can contain personal data. New POSIX log directories/files are created with owner-only access, but this is not encrypted storage or a retention mechanism. Use a trusted directory and one writer per logger; existing parent permissions and Windows ACLs need separate verification.

HMAC tokens do not anonymize records. Keep the key outside Git; the optional in-memory vault also contains originals. Review false negatives, downstream data use and re-identification controls separately. A valid hash chain alone does not prove completeness, authenticity or legal compliance.
