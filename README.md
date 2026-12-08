# Athar (أثر)

**Educational digital evidence integrity and custody lab.**

Athar is a standalone Python 3.12 web application (FastAPI, SQLAlchemy, SQLite, Alembic, Jinja2, plain CSS, minimal JavaScript) built to demonstrate disciplined digital evidence intake, byte-level SHA-256 integrity verification, explicit two-step custody transfers, tamper-evident per-evidence custody hash chains, and offline verification.

## Screenshots

Actual local screenshots using fictional accounts and synthetic evidence.

![Permission-scoped dashboard](docs/images/dashboard.png)

![Evidence integrity and custody history](docs/images/evidence.png)

## Verification

Windows / Python 3.12: **45 passed, 1 skipped**. The skipped test requires OS
permission to create symbolic links. Live HTTP checks verified login, case access,
upload/download, hash verification, transfers, reports, offline chain verification,
tamper detection, logout revocation, and persistence after a server restart.
Browser login and evidence verification were checked, including a 390px layout.
See [review notes](docs/local-review.md). [GitHub Actions](https://github.com/Dysorr/athar/actions) passed on Windows and Ubuntu, including the test suite and offline custody verifier smoke test. Docker has not been verified.

## Implemented Features

- **Local Authentication & Case-Scoped Authorization**
  - Argon2id password hashing (`argon2-cffi`), opaque hashed `HttpOnly` sessions, session-bound CSRF tokens, persistent SQLite-backed login throttling, and account disablement (preserving historical custody identity).
  - Role-based access (`administrator`, `investigator`) and case-assignment enforcement with `404` non-disclosure for inaccessible case and evidence identifiers (`docs/authorization.md`).
- **Evidence Registration & SHA-256 Integrity Verification**
  - Streaming chunked uploads enforcing per-file (`ATHAR_MAX_UPLOAD_BYTES`) and total lab quota (`ATHAR_STORAGE_QUOTA_BYTES`), stored as inert UUID files outside `app/static/` with symlink/traversal rejection.
  - Explicit separation of user-supplied collection metadata (unverified) from server-observed ingestion facts (UTC timestamp, observed byte size, immutable ingestion SHA-256).
  - On-demand SHA-256 verification recording `MATCH`, `MISMATCH`, `MISSING`, or `ERROR` without mutating original hashes, plus accessible-only duplicate-hash warnings.
- **Custody Workflow & Tamper-Evident Hash Chain**
  - Explicit two-step custody transfers (request → recipient accept/decline or requester cancel) with optimistic concurrency and a database constraint permitting at most one pending transfer per evidence item.
  - Administrator custody overrides with mandatory reason, custodian removal/disablement guards, and append-only amendments.
  - Per-evidence deterministic SHA-256 hash chain (`docs/custody-chain.md`), downloadable Checkpoint JSON and Events JSON, and a standalone offline verifier (`python -m scripts.verify_custody_chain`).
- **10-Page Workspace & Case Reports**
  - Login, Dashboard (real permission-scoped counts + accessible SVG bar chart of latest verification states), Cases list/creation (search + pagination), Case detail/members (search + pagination), dedicated Evidence Registration page, Evidence detail (wrapped hashes + Copy buttons), Custody Transfer Inbox, Verification History (search + status filter + pagination), Reports & Exports, and User Administration.
  - Authorization-scoped case reports: Printable HTML (`/cases/{case_id}/report`), Structured JSON (`/cases/{case_id}/report.json`), formula-injection-safe CSV inventory (`/cases/{case_id}/report.csv`), and Custody + Checkpoints JSON (`/cases/{case_id}/report/custody.json`).

## Architecture

```text
app/
  config.py          # Validated ATHAR_* settings (Pydantic Settings)
  db.py              # SQLAlchemy SQLite engine (PRAGMA foreign_keys=ON)
  dependencies.py    # Session auth, RBAC, CSRF enforcement
  schemas.py         # Strict request field validation (rejects unexpected fields)
  main.py            # FastAPI app factory & security headers middleware
  models/            # SQLAlchemy ORM models (users, sessions, cases, evidence, custody, audit)
  services/          # Business logic (auth, authz, storage, evidence, custody, custody_chain, workspace, reports)
  routers/           # HTML page routers + JSON API router
  templates/         # Server-rendered Jinja2 templates (autoescaped)
  static/            # Approved logo, plain CSS, minimal vanilla JS (no external CDN assets)
alembic/             # Versioned SQLite migrations
scripts/
  create_admin.py    # Interactive initial administrator bootstrap CLI
  run_dev.py         # Local Uvicorn launcher
  seed_demo.py       # Disposable synthetic demonstration seeder (runtime passwords)
  demo_tamper.py     # Local-only synthetic fixture tamper helper (--demo-mode required)
  verify_custody_chain.py  # Standalone offline custody hash-chain verifier CLI
docs/                # Architecture, authorization, custody chain, threat model, backup/restore, demo script
tests/               # Pytest suite + deterministic synthetic fixtures
```

No runtime internet access is required once dependencies are installed.

## Fresh Installation & Running Locally

Prerequisites: **Python 3.12** and **[uv](https://docs.astral.sh/uv/)**.

### Linux / macOS

```bash
# 1. Install exact locked dependencies
uv sync --frozen

# 2. Optional: copy configuration template
cp .env.example .env

# 3. Apply database migrations
uv run alembic upgrade head

# 4. Create an initial administrator account (interactive, never hardcoded)
uv run python -m scripts.create_admin

# 5. Start the application (default http://127.0.0.1:8000)
uv run python scripts/run_dev.py
```

### Windows (PowerShell)

```powershell
# 1. Install exact locked dependencies
uv sync --frozen

# 2. Optional: copy configuration template
Copy-Item .env.example .env

# 3. Apply database migrations
uv run alembic upgrade head

# 4. Create an initial administrator account
uv run python -m scripts.create_admin

# 5. Start the application (default http://127.0.0.1:8000)
uv run python scripts/run_dev.py
```

## Docker (Non-Root, Persistent Data Volume)

Athar includes a non-root `Dockerfile` that runs migrations and starts a single-worker Uvicorn process. Mount a persistent volume at `/app/data` so both SQLite and evidence files persist across restarts:

```bash
docker build -t athar:local .
docker run --rm -p 8000:8000 \
  -e ATHAR_ENV=production \
  -e ATHAR_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')" \
  -e ATHAR_COOKIE_SECURE=true \
  -v athar_data:/app/data \
  athar:local
```

> Windows has been tested locally. Docker and hosted GitHub Actions still require execution in their target environments. Production Secure cookies require HTTPS; the HTTP port mapping above alone is not a complete production deployment.

## Reproducible Synthetic Demonstration

Seed an **empty disposable directory** (never `data/`) with fictional accounts, runtime-generated passwords (shown once), and clearly labeled synthetic fixtures:

### Linux / macOS
```bash
uv run python -m scripts.seed_demo --demo-dir /tmp/athar-demo-lab
```

### Windows (PowerShell)
```powershell
uv run python -m scripts.seed_demo --demo-dir "$env:TEMP\athar-demo-lab"
```

Follow the complete 3-minute walkthrough in `docs/demo-walkthrough.md`, including verifying `MATCH`, executing a two-step custody transfer, exporting a report and checkpoint, simulating tampering on the designated synthetic fixture with `uv run python -m scripts.demo_tamper --demo-mode --demo-dir <dir>`, and detecting `MISMATCH`.

## Tests & CI

Run the full test suite locally:

```bash
uv run pytest -v
```

Verify an exported custody chain offline (without running the web server):

```bash
uv run python -m scripts.verify_custody_chain --events events.json --checkpoint checkpoint.json
```

GitHub Actions CI (`.github/workflows/ci.yml`) runs `uv sync --frozen`, `uv run pytest -v`, and an offline custody verifier smoke test on both `ubuntu-latest` and `windows-latest`.

## Security Assumptions & Limitations

- **Byte integrity vs. authenticity:** SHA-256 verification checks whether stored bytes changed after ingestion into Athar; it does not prove authenticity, provenance, or truthfulness prior to ingestion.
- **Unverified collection metadata:** Collection timestamps, timezones, and sources are user-supplied metadata, not independently verified facts.
- **Lab custodianship vs. physical possession:** Custody records track in-lab accountability inside Athar, not independent physical possession.
- **Tamper-evident chain vs. digital signatures:** Per-evidence hash chains and external checkpoints help detect post-hoc history rewriting, but they are not digital signatures, legal certifications, or trusted third-party timestamps.
- **Single-instance SQLite scope:** Deploy as a single process behind an HTTPS reverse proxy. See `docs/threat-model.md`, `docs/backup-restore.md`, and `SECURITY.md` for details.
