# Security

Use the [SAAF organization security policy](https://github.com/SAAF-Project/.github/blob/main/SECURITY.md) to report vulnerabilities privately. Do not attach personal records, pseudonymisation keys or raw audit logs to public issues.

This is a local prototype. Roles are caller-provided settings, not authenticated identities; the Streamlit UI exposes the supplied original records to its operator. Use synthetic data until access control, processing scope, rights and retention are agreed. The pipeline does not call a provider.

Treat outputs and logs as potentially identifying. Log metadata includes caller-provided record IDs, field names, purpose and justification; those values can contain personal data. New POSIX log directories/files are created with owner-only access, but this is not encrypted storage or a retention mechanism. Use a trusted directory and one writer per logger; existing parent permissions and Windows ACLs need separate verification.

HMAC tokens do not anonymize records. Keep the key outside Git; the optional in-memory vault also contains originals. Review false negatives, downstream data use and re-identification controls separately. A valid hash chain alone does not prove completeness, authenticity or legal compliance.
