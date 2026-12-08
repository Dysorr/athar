# Athar (أثر) — Threat Model

This document summarizes Athar's security assumptions, trust boundaries, threats, implemented mitigations, and explicit non-goals. Athar is an educational digital evidence integrity and custody laboratory; it is not certified for courtroom admissibility or multi-tenant production forensics.

## 1. Assets Protected

1. **Stored evidence bytes** (`ATHAR_DATA_DIR/evidence/<uuid>.bin`) and their immutable ingestion SHA-256 digests.
2. **Chain-of-custody ledger** (`custody_events`, `custody_transfers`, and per-evidence hash-chain head state).
3. **Case and evidence confidentiality** (case-scoped authorization with `404` non-disclosure).
4. **Local account credentials and sessions** (Argon2id hashes, opaque hashed session tokens, CSRF tokens).
5. **Audit trail** (`audit_events` recording authentication, downloads, verifications, transfers, overrides, amendments, and report exports).

## 2. Trust Boundaries

- **Browser / API client → FastAPI server:** All client input (filenames, MIME types, collection timestamps, query parameters, form fields, cookies) is untrusted.
- **Public static files (`app/static/`) vs. Private data directory (`ATHAR_DATA_DIR`):** Configuration startup validation refuses any `ATHAR_DATA_DIR` or `ATHAR_DATABASE_PATH` located inside `app/static/`.
- **Application process vs. Host administrator / direct database access:** A privileged host user with direct filesystem or SQLite write access can modify both the database and evidence files. External custody checkpoints mitigate silent post-hoc history rewriting when stored outside Athar.

## 3. Threats & Mitigations

| Threat | Mitigation Implemented | Residual Risk / Limitation |
| --- | --- | --- |
| Unauthorized case or evidence access / ID enumeration | Server-side case membership checks on every route; `404` returned for inaccessible or nonexistent IDs (`docs/authorization.md`). | Administrators have access to all cases by design. |
| Credential compromise / brute-force login | Argon2id password hashing (`argon2-cffi`), minimum 12-character password policy, persistent SQLite-backed login throttling (`ATHAR_LOGIN_MAX_ATTEMPTS`, lockout window). | Throttling keys on username and direct client IP; reverse-proxy deployments must be configured carefully. |
| Session hijacking / fixation | Opaque random session tokens stored only as SHA-256 hashes in SQLite; `HttpOnly`, `SameSite=Lax`, and `Secure` enforced in `ATHAR_ENV=production`; explicit expiry and server-side revocation on sign-out or account disablement. | Plain HTTP in local development cannot protect cookies in transit; HTTPS is required outside localhost. |
| Cross-Site Request Forgery (CSRF) | Session-bound HMAC CSRF tokens required on all state-changing browser and API POST requests. | Relies on `ATHAR_SECRET_KEY` secrecy. |
| Mass-assignment / unexpected protected fields | Strict form-field allowlists (`app/schemas.py`) reject unexpected fields with HTTP `422`. | — |
| Stored XSS / HTML injection | Jinja2 autoescaping on all HTML templates; strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`. | — |
| Malicious upload execution / path traversal / symlinks | Streaming upload to UUID filenames inside private `ATHAR_DATA_DIR/evidence`; symlinks and traversal rejected (`app/services/storage.py`); downloads served as `application/octet-stream` with `Content-Disposition: attachment` and `nosniff`. | Athar does not perform antivirus/malware scanning. |
| Disk exhaustion via large uploads | Streaming chunked reads enforce `ATHAR_MAX_UPLOAD_BYTES` and `ATHAR_STORAGE_QUOTA_BYTES`, cleaning up temporary files on failure. | — |
| Spreadsheet formula injection in CSV exports | Leading `=`, `+`, `-`, `@`, `\t`, `\r` (including after leading spaces) are prefixed with `'` (`app/services/reports.py`). | — |
| Concurrent custody race conditions | SQLite partial unique index enforces at most one pending transfer per evidence item; optimistic concurrency (`version` / `custody_version`) prevents stale transitions. | SQLite supports single-instance deployment only. |
| Silent alteration of evidence or custody history | Immutable ingestion SHA-256 comparison (`MATCH`/`MISMATCH`/`MISSING`/`ERROR`), append-only per-evidence SHA-256 custody hash chain, downloadable external checkpoints, and offline CLI verifier (`scripts/verify_custody_chain.py`). | Checkpoints are not cryptographic digital signatures or trusted third-party timestamps. |

## 4. Explicit Non-Goals

- Proving external authenticity, provenance, or accuracy of user-supplied collection timestamps.
- Proving physical possession of evidence outside the lab.
- Legal admissibility, forensic tool certification, or WORM/immutable hardware storage.
- Multi-node horizontal scaling (SQLite single-instance scope).
