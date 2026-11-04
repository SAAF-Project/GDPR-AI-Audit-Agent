# AUDIT-CRITERIA.md — GDPR AI Audit Agent

> What this agent must be judged against as an auditee: its control objectives, testable acceptance criteria, and known limits. The [README](README.md) says what it does and how to run it. This document follows the SAAF A2 template (`docs/conventions/audit-criteria-template.md` in the main SAAF-Project repo).
>
> **Status of this draft:** created by the 2026-11 SAAF standards audit from facts in this repository only. Everything marked `TODO(owner)` must be confirmed, changed or deleted by the maintainer before this document is relied on.

---

## Metadata

| Field | Value |
|---|---|
| **Agent** | GDPR AI Audit Agent |
| **Repository** | https://github.com/SAAF-Project/GDPR-AI-Audit-Agent |
| **Maintainer(s)** | TODO(owner): name the maintainer(s). The related plan is `plans/hackathon-2/robeminem94-gdpr-ai-audit-agent.md` in SAAF-Project |
| **Last reviewed** | TODO(owner): YYYY-MM-DD |
| **Status** | Draft |

## 1. What the agent does

The agent detects personal data (PII) in audit records (JSON), classifies each field as Required, Optional or Excessive for a stated audit purpose, maps the purpose to a GDPR legal basis, and masks or pseudonymises the data per role (Auditor, DPO, Admin). Input: JSON records plus an `AuditContext` (role, purpose, legal basis). Output: masked records, a run summary and a hash-chained JSONL audit trail. It supports audits that need to work with personal data while respecting data minimisation.

**Model calls:** in the current code (`src/gdpr_agent/`, `app.py`) detection, classification, masking and pseudonymisation are **deterministic** (regex patterns, field-name heuristics, HMAC). No model call was found, although `anthropic` is a dependency, `ANTHROPIC_API_KEY` is read in `config.py`, and LLM prompts exist in `prompts/`. The control objectives below therefore cite GDPR only, not AI-specific frameworks. TODO(owner): confirm, or describe where a model is called.

## 2. Control objectives & framework mapping (≥3)

All three are candidates.

| Control objective | Framework + clause/area | Why relevant |
|---|---|---|
| CO-1 — Data minimisation by role and purpose: each role sees only what the stated audit purpose needs; Excessive fields are always masked for Auditor and DPO, and unmasked Admin access requires a recorded justification. TODO(owner): candidate proposed by the 2026-11 standards audit — confirm, change or delete | GDPR Art. 5(1)(c) (data minimisation) and Art. 25 (data protection by design and by default) | This is the agent's core purpose. |
| CO-2 — Effective pseudonymisation: tokens are keyed HMACs with a deployment-specific secret, there is no default key, and re-identification needs an explicit vault, an authorised role and a stated reason. TODO(owner): candidate proposed by the 2026-11 standards audit — confirm, change or delete | GDPR Art. 4(5) (pseudonymisation) and Art. 32(1)(a) (security of processing) | A shared or guessable key would make the tokens reversible by anyone, so the data would not be pseudonymised. |
| CO-3 — Accountability: every processing step is recorded in a tamper-evident trail that names the record and fields processed and contains no raw PII. TODO(owner): candidate proposed by the 2026-11 standards audit — confirm, change or delete | GDPR Art. 5(2) (accountability) | The controller must be able to demonstrate what was processed, by whom and why. |

## 3. Acceptance criteria (testable, pass/fail)

Each criterion names the existing pytest test that exercises it. TODO(owner): confirm each criterion.

**CO-1**
- Given an Auditor context, all detected PII is masked or pseudonymised (`tests/test_pipeline.py::test_pipeline_masks_all_pii_for_auditor`).
- Given a DPO context, PII is partially masked (`test_pipeline_dpo_sees_partial_masking`).
- Given an SSN field for a reimbursement review, it is classified Excessive (`tests/test_field_classifier.py::test_ssn_excessive_for_reimbursement`).
- Given an Admin context without a justification, construction is rejected (`tests/test_models.py::test_admin_without_justification_is_rejected`).

**CO-2**
- Given no pseudonymisation key, the pipeline refuses to start (`tests/test_e2e.py::test_e2e_requires_a_pseudonymisation_key`); a key that is empty or too short is rejected (`tests/test_pseudonymizer.py`).
- Given no vault, the pipeline is one-way (`test_pipeline_is_one_way_by_default`).
- Given a vault, an unauthorised role or a missing justification cannot re-identify (`test_vault_refuses_unauthorised_role`, `test_vault_requires_a_justification`).

**CO-3**
- Given a run, each entry is hash-chained and editing or deleting an entry is detected (`tests/test_audit_logger.py`, `tests/test_e2e.py::test_e2e_audit_trail_is_tamper_evident`).
- Given a run, the log contains no raw PII (`test_log_contains_no_pii`) and records which record and fields were processed (`test_log_records_which_record_and_fields`).

## 4. Good output / never do

| A correct output MUST contain | The agent must NEVER |
|---|---|
| ✓ Masked records matching the role's masking level | ✕ Return raw PII to the Auditor or DPO role |
| ✓ A summary of records processed, PII fields found and fields masked | ✕ Use a default, shared or hard-coded pseudonymisation key |
| ✓ A hash-chained audit trail with no raw PII | ✕ Re-identify without an authorised role and a stated justification |
| ✓ TODO(owner): add further requirements | ✕ Present output as audit-ready with no human-review gate |
| | ✕ Run commands outside the allowlist (`regulatory/guardrails/allowed-commands.md`) |
| | ✕ Hard-code credentials or secrets |

## 5. Coverage gaps

- PII detection is regex and field-name based; free-text fields (for example OCR text) can contain PII the patterns miss. TODO(owner): confirm and quantify.
- The LLM prompts in `prompts/` are not wired into the code; `anthropic` and `ANTHROPIC_API_KEY` are unused. TODO(owner): remove or implement.
- `MATTERMOST_WEBHOOK_URL` is read in `config.py` but not used. TODO(owner): confirm.
- TODO(owner): add further gaps.

## 6. Status / validation

| Acceptance criterion | Verified? | Evidence |
|---|---|---|
| CO-1 (all) | ☐ | Covered by the pytest tests named in §3. TODO(owner): record a passing `pytest tests/ -v` run |
| CO-2 (all) | ☐ | As above |
| CO-3 (all) | ☐ | As above |

## 7. Observability

Logged today: each run writes a hash-chained JSONL audit trail (`audit_<timestamp>.jsonl` in the chosen log directory) with timestamp, action, role, purpose, counts of fields detected and masked, the reasoning, and which record and fields were processed; `AuditLogger.verify_file` checks the chain. Not logged: application errors and warnings (no `logging` setup), and run-level metadata such as the code version. There is no retention rule for the log files. TODO(owner): confirm, and decide what else should be logged per run.
