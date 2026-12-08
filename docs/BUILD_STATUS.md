# Athar (أثر) — Build Status

This document tracks implemented, pending, and blocked capabilities across build stages.

## Stage 1 — Foundation (Completed)

- Standalone Python 3.12 project structure (`app/`, `alembic/`, `scripts/`, `tests/`, `docs/`).
- Dependency manifest (`pyproject.toml`) and resolved lockfile (`uv.lock`).
- Validated `ATHAR_*` configuration (`app/config.py`) with documented local defaults, `SecretStr` protection, production secret enforcement, `sqlite:///` URL validation, and path-isolation checks preventing private data or database files from living under `app/static`.
- SQLAlchemy SQLite engine/session factory (`app/db.py`) with `PRAGMA foreign_keys=ON` and Alembic migration harness (`alembic.ini`, `alembic/env.py`, `app/models/base.py`).
- Private data-directory policy (`app/services/storage.py`) creating isolated directories without seeding cases, users, or evidence on startup.
- `GET /health` endpoint returning minimal readiness status without secrets or filesystem paths.
- Clean base template and home page using the approved Athar fingerprint logo (`app/static/images/athar-logo-approved.png`), approved palette, local/system fonts with Arabic fallbacks, plain CSS, and minimal JavaScript.

## Stage 2 — Accounts, Authorization & Data Model (Completed)

- Core SQLAlchemy ORM models (`app/models/`) and initial Alembic migration (`alembic/versions/0dc3d24543bf_initial_core_schema.py`) with UUID primary keys, UTC timestamps, SQLite foreign-key enforcement, and validation constraints.
- Local authentication with Argon2id password hashing, hashed opaque HttpOnly sessions, CSRF protection, persistent SQLite-backed login throttling, and account disablement.
- Server-side role and case-assignment authorization with `404` non-disclosure for inaccessible case and evidence identifiers, documented in `docs/authorization.md`.
- Interactive `python -m scripts.create_admin` CLI.

## Stage 3 — Evidence Registration & File-Integrity Verification (Completed)

- Alembic migration (`alembic/versions/4f8b92c1a3d0_evidence_registration_and_verification.py`) separating user-supplied collection facts from server-observed ingestion facts.
- Streaming evidence upload registration with per-file (`ATHAR_MAX_UPLOAD_BYTES`) and total lab quota (`ATHAR_STORAGE_QUOTA_BYTES`) enforcement, incremental SHA-256 hashing, UUID private storage, symlink/traversal rejection, inert downloads (`application/octet-stream`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`), and accessible-only duplicate-hash warnings.
- On-demand SHA-256 verification (`MATCH`, `MISMATCH`, `MISSING`, `ERROR`) preserving original hashes immutably.
- Crash recovery procedures in `docs/storage_recovery.md`.

## Stage 4 — Custody Workflow & Tamper-Evident Custody Records (Completed)

- Alembic migration (`alembic/versions/9c2e41d7b801_custody_workflow_and_hash_chain.py`) adding `custody_transfers` (enforcing at most one pending transfer per evidence item and prohibiting self-transfer), per-evidence chain head/version columns, and canonical hash-chain columns on `custody_events`.
- Explicit two-step custody transfers with optimistic concurrency, administrator overrides with mandatory reason, custodian removal/disablement guards, and append-only amendments.
- Per-evidence deterministic SHA-256 hash chain (`app/services/custody_chain.py`, `docs/custody_chain.md`), checkpoint & events JSON exports, complete audit logging, and standalone offline verification CLI (`python -m scripts.verify_custody_chain`).

## Stage 5 — Complete Interface, Reporting & Usability (Completed)

### Implemented
- All 10 working pages built directly on the existing backend without mock data:
  1. Login (`/login`)
  2. Dashboard (`/dashboard`) — real permission-scoped counts (accessible cases, evidence items, pending transfers, never-verified evidence, latest integrity failures, recent activity) and one accessible inline SVG bar chart + table of exact latest verification state counts (`Never verified`, `MATCH`, `MISMATCH`, `MISSING`, `ERROR`) with zero invented percentages or scores.
  3. Cases list & case creation (`/cases`) with search and pagination.
  4. Case detail & member management (`/cases/{case_id}`) with evidence search and pagination.
  5. Dedicated Evidence registration page (`/cases/{case_id}/evidence/new`).
  6. Evidence detail (`/cases/{case_id}/evidence/{evidence_id}`) with wrapped hashes, functional Copy Hash / Copy Head buttons, non-color status indicators, and full custody timeline.
  7. Custody transfer inbox (`/transfers`) with incoming Accept/Decline, outgoing Cancel, and paginated resolved history.
  8. Verification history (`/verifications`) with search, status filter, and pagination.
  9. Reports & exports page (`/reports`) and audited printable report (`/cases/{case_id}/evidence/{evidence_id}/report`).
  10. User administration (`/admin/accounts`) with search and pagination.
- Accessibility & usability: skip-to-content link, visible `:focus-visible` keyboard focus rings, non-color status prefixes (`[OK]`, `[!]`, `[—]`), subtle product description ("Educational digital evidence integrity and custody lab."), duplicate-submit prevention on POST forms, responsive layout down to 390px, and print styles.
- Behavioral tests in `tests/test_ui_pages.py`.

## Stage 6 — Complete Case Reports & Reproducible Synthetic Demonstration (Current — Completed)

### Implemented
- Authorization-scoped case-level reports (`app/services/reports.py`, `app/routers/workspace.py`, `app/templates/reports/case_report.html`):
  - Printable HTML case report (`GET /cases/{case_id}/report`) suitable for browser Save as PDF.
  - Structured JSON export (`GET /cases/{case_id}/report.json`).
  - Formula-injection-safe CSV evidence inventory (`GET /cases/{case_id}/report.csv`).
  - Custody-event JSON plus external checkpoint bundle (`GET /cases/{case_id}/report/custody.json`).
  - Includes report version, UTC generation timestamp, requesting user, case details, evidence inventory & original SHA-256 digests, separated collection vs. ingestion facts, verification history, custody events, transfer outcomes, chain-verification results, clear scope limitations, and synthetic-data labels. Escapes HTML, neutralizes CSV formula injection, uses safe ASCII attachment filenames, and never embeds raw evidence file bytes, password hashes, or session tokens.
- Reproducible synthetic demonstration CLI (`python -m scripts.seed_demo`):
  - Operates only on an explicitly provided empty disposable demo directory (refuses nonempty directories, `data/`, and `app/static/`).
  - Creates fictional accounts with runtime-generated random passwords printed once locally (zero committed/hardcoded credentials), synthetic case `DEMO-SYNTH-2026-001`, deterministic synthetic fixtures (`tests/fixtures/synthetic_auth_log.txt`, `tests/fixtures/synthetic_network_notes.txt`), and `.athar-demo-marker.json`.
- Local-only synthetic tampering helper (`python -m scripts.demo_tamper`):
  - Requires explicit `--demo-mode` and a valid `.athar-demo-marker.json` demo directory, operates only on designated synthetic fixtures, refuses arbitrary paths/symlinks, and exposes no web endpoint.
- 3-minute presentation walkthrough in `docs/demo-walkthrough.md`.
- Behavioral tests in `tests/test_stage6_reports_and_demo.py` validating report accuracy, authorization, HTML escaping, CSV formula-injection safety, safe filenames, and the complete 7-step custody & tamper-detection workflow.

## Stage 7 — Final Review, Hardening, Portability & Portfolio Documentation (Current — Completed)

### Implemented
- **Security & request hardening:**
  - Added strict form-field allowlists (`app/schemas.py`) rejecting unexpected or protected fields (such as `sha256_hex`, `status`, `role`, `is_admin`) with HTTP `422`.
  - Hardened `ATHAR_ENV=production` validation in `app/config.py` to enforce `ATHAR_COOKIE_SECURE=true` (automatic default in production, error if explicitly disabled) and reject `ATHAR_DEBUG=true`.
  - Added HTTP security headers middleware in `app/main.py` (`X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Permissions-Policy`, local-only `Content-Security-Policy`).
  - Added behavioral hardening and offline verifier CLI tests in `tests/test_stage7_hardening.py`.
- **Dependency vulnerability audit:**
  - Ran `pip-audit` against locked dependencies (`uv.lock`): 0 vulnerabilities in runtime packages; 1 unresolved dev-only advisory on `pytest 8.4.2` (`PYSEC-2026-1845`, fixed in major version `9.0.3`, documented in `SECURITY.md` without an unreviewed breaking upgrade).
- **Portability, Docker, CI & documentation:**
  - Added non-root `Dockerfile` with persistent `/app/data` volume guidance.
  - Added `.github/workflows/ci.yml` running `uv sync --frozen`, `uv run pytest -v`, and an offline custody verifier smoke test on `ubuntu-latest` and `windows-latest`.
  - Updated `README.md` (Linux/macOS + Windows PowerShell commands, screenshot placeholders, architecture, limitations) and `.gitignore`.
  - Created `docs/threat-model.md`, `docs/custody-chain.md`, `docs/backup-restore.md`, and `SECURITY.md`.

### Unresolved / Not Executed in This Sandbox
- `pytest 8.4.2` (`PYSEC-2026-1845`, dev-only): deferred major upgrade to `pytest 9.0.3` for a dedicated maintenance review.
- Windows PowerShell execution, `docker build`/`docker run`, and GitHub Actions CI runs were **not** executed inside this Linux sandbox and must be verified in their respective environments.

### Pending
- Capture live browser screenshots to replace the placeholders in `README.md`.
- Owner choice of software license (intentionally omitted).

### Blocked
- None.


## Local review update (2026-12-08)

This update supersedes the earlier sandbox-only validation and audit findings.
- Added tzdata for Windows named-timezone support.
- Updated pytest to 9.2.0; fresh dependency audit reports no known vulnerabilities.
- Bound initial custodian labels to the submitting account.
- Validated effective database URLs against public static storage.
- Added no-store and anti-framing response headers.
- Hardened malformed offline-verifier inputs.
- Fixed narrow-screen navigation wrapping and duplicate-submit cancellation.
- Added Windows behavioral regressions, real HTTP checks and synthetic screenshots.
- Current local suite: 45 passed, 1 skipped (OS symlink privilege).
- Docker and hosted GitHub Actions remain unexecuted; license remains owner choice.
See docs/local-review.md for details.
