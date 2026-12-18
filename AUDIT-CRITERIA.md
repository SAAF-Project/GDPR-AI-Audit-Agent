# AUDIT-CRITERIA.md — GDPR Audit Agent

This extends the draft introduced in PR #3 (commit `52ce4fa694cd788ee62d1b5ddc3f30a8a3604e01`) and preserves its three candidate control objectives. It is technical component evidence, not a new approved SAAF standard or a legal assessment.

| Field | Status |
|---|---|
| Repository | SAAF-Project/GDPR-AI-Audit-Agent |
| Technical review | 2026-11-23; see exact PR head and CI run |
| Maintainer / policy acceptance | Not confirmed |
| Licence / reuse rights | [MIT](LICENSE) for [specified contributions](NOTICE.md). Other rights remain separate. |
| Runtime | Deterministic local Python; no model or notification call |
| Validation scope | Synthetic local tests and in-process Streamlit demo; no real records or provider tests |

## 1. Existing candidate objectives

These reference mappings came from the original PR and remain proposals for maintainer/legal review. No test establishes legal applicability or compliance.

| ID | Candidate objective | Original reference mapping |
|---|---|---|
| CO-1 | Apply the configured purpose/role policy consistently, including nested field names; require justification for the unmasked Admin configuration. | GDPR Art. 5(1)(c), 25 |
| CO-2 | Require a non-default key and keep an optional reverse map separate from the default one-way pipeline. | GDPR Art. 4(5), 32(1)(a) |
| CO-3 | Record processing steps in a verifiable local chain and distinguish chain consistency from completeness/authenticity. | GDPR Art. 5(2) |

The pipeline's purpose/article table and caller-provided `legal_basis` label do not validate a lawful basis. Role enums do not authenticate users. The prototype must not be presented as producing a compliance decision, DPIA or approved anonymisation.

## 2. Testable component criteria

Stable sub-IDs below refine the existing candidate objectives; they do not approve a new organizational standard. Record test result together with code commit, lock hash, interpreter, date and scope. Missing evidence stays **not assessed**.

| ID | Type | Criterion | Evidence |
|---|---|---|---|
| CO-1.1 | [code] | Existing Auditor/DPO policies mask the detected synthetic fields; input records stay unchanged. | `tests/test_pipeline.py`, `tests/test_e2e.py` |
| CO-1.2 | [code] | Existing Excessive/Required policies apply to nested leaf names, including Admin SSN masking and Auditor IBAN tokenisation. | `test_nested_excessive_field_stays_masked_for_admin`, `test_nested_required_field_keeps_existing_pseudonym_policy`, `test_scalar_lists_keep_the_owning_field_detection_and_policy` |
| CO-1.3 | [code] | Admin configuration without the existing required justification is rejected. | `tests/test_models.py::test_admin_without_justification_is_rejected` |
| CO-2.1 | [code] | Missing/short keys are refused, before creating an audit artifact. | `tests/test_pseudonymizer.py`, `test_invalid_key_creates_no_audit_artifact` |
| CO-2.2 | [code] | No reverse map exists by default; explicit vault use enforces its configured role/reason checks. | `tests/test_pseudonymizer.py` |
| CO-3.1 | [code] | Concurrently created logger instances use distinct files; writes in one do not corrupt another chain. | `test_same_second_sessions_never_share_an_audit_file` |
| CO-3.2 | [code] | Missing, empty, unreadable or malformed audit evidence never verifies. | `test_empty_missing_or_malformed_trail_is_not_verified` |
| CO-3.3 | [code] | Changed/internal missing entries break the chain; a separately retained count/head detects tail removal. | `tests/test_audit_logger.py`, `test_checkpoint_detects_removal_of_final_entry` |
| CO-3.4 | [code] | Pipeline verification reads the persisted file and compares its retained session checkpoint. | `test_pipeline_checks_disk_against_retained_session_checkpoint` |
| CO-3.5 | [code] | A failed audit write does not add a successful in-memory entry or processed-record counter. | `test_failed_audit_write_does_not_advance_entries_or_summary`, `test_removed_log_is_not_recreated_or_counted_as_success`, `test_replaced_log_symlink_does_not_modify_target` |
| CO-3.6 | [code] | New POSIX logs and directories start owner-only. | `test_new_log_is_owner_only_on_posix`; Windows ACLs not assessed |
| CI-1 | [code] | Hash-locked core/dev environments install; suite runs on Python 3.11 and 3.12; local manifest passes the existing Living Map validator. | `.github/workflows/ci.yml`, exact CI job results |
| UI-1 | [code] | Actual Streamlit testing runtime processes the supplied synthetic sample without exceptions. | `scripts/smoke_ui.py`; no browser/authentication test |

No [llm] criteria apply to the implemented pipeline: the retained prompt drafts are not executed. Independent testing of detection recall/false positives on a reviewed representative set is **not assessed**, as is operational/customer acceptance.

## 3. Verified execution and limits

Before these repairs, the existing suite ran 73 tests. Targeted probes reproduced same-second logfile collisions, empty-chain success and nested SSN data bypassing the existing Excessive policy. The expanded suite passes 88 tests locally on Python 3.12 with exact dependencies and `.env` loading disabled. CI provides the separate interpreter and UI results; a committed workflow alone is not a passed check.

The original `test_log_contains_no_pii` checks a narrow synthetic message. It does not establish that all logs are PII-free: caller-controlled record IDs, field names, purpose and justification may carry personal data. Raw detected field values are not automatically copied into the processing summary, but outputs/logs still require protection.

Hash chaining detects local inconsistency; it provides no cryptographic signer identity or proof that a complete replacement is authentic. Tail removal needs a separately trusted count/head. The in-memory session checkpoint is not a durable checkpoint service. Keep one writer per logger and a trusted directory; partial-write recovery, hostile filesystem races, encryption, retention and deletion remain open.

Other open boundaries: accepted owner and rights outside the [documented MIT scope](NOTICE.md), real user authentication/authorization, incomplete PII detection (including unrecognised free text), purpose/legal-basis review, re-identification governance and audit logging, input-size/resource limits, data packaged for non-editable deployment, backup/restore and independent review. No output is audit-ready without human review.

## 4. Observability

Successful records produce deterministic summary text, role/purpose, counts, record ID, field names, optional justification, timestamp, sequence and hash links. Files are local and unique per logger instance. Failed processing raises; it does not generate a complete failure dossier or provide cross-batch rollback. Application commit/lock hashes should be retained with external run evidence. This is a prototype boundary, not proof of end-to-end production control.
