# Security & Privacy Controls

- **Deterministic Scope Enforcement**: Exclusions always override inclusions (`backend/core/scope/service.py`).
- **Evidence Integrity & Encryption**: Originals are encrypted at rest with AES-256-GCM (`PMV1` format) using an OS-protected key (DPAPI on Windows) and verified via SHA-256. Redacted derivatives are stored separately with policy metadata.
- **Secret Redaction**: Bearer tokens, JWTs, cookies, private keys, AWS/GitHub tokens, URL userinfo passwords, and sensitive CLI flags are masked before indexing or AI prompts.
- **AI Privacy Policy**: Local Ollama (or deterministic extractive fallback) is used by default. Cloud inference requires global enablement + per-engagement opt-in + per-request opt-in, and blocks `highly_sensitive` context.
- **Prompt Injection Defense**: Retrieved records are fenced as untrusted data; AI has zero shell execution or scope modification capabilities; citations are verified against stored records.
