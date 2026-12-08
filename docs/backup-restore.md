# Athar (أثر) — Backup, Restore & Deployment Scope

## Single-Instance SQLite Scope & HTTPS Requirements

- **Single-instance deployment:** Athar stores relational metadata in SQLite (`ATHAR_DATABASE_PATH`) and inert evidence files on local disk (`ATHAR_DATA_DIR/evidence`). Run a **single application process (`--workers 1`)** against a single persistent data volume. Do not share one SQLite file across multiple containers or network filesystems (NFS/SMB).
- **HTTPS in production:** Set `ATHAR_ENV=production`, a strong random `ATHAR_SECRET_KEY` (at least 32 characters), `ATHAR_DEBUG=false`, and `ATHAR_COOKIE_SECURE=true`, and terminate TLS at a reverse proxy (such as Caddy or Nginx) in front of Uvicorn.

## Consistent Backup Procedure (Database + Evidence Files)

Because Athar's SQLite database references private evidence files by UUID relative path (`evidence.stored_relpath`), **both the database and the evidence directory must be backed up together consistently**.

### Recommended Quiesced Backup (Linux / macOS)

1. Stop the Athar service briefly (or ensure no uploads/transfers are in flight).
2. Create a consistent SQLite backup using Python's built-in `sqlite3` backup API (safe even if WAL mode is active) and archive the evidence directory:

```bash
BACKUP_DIR="/var/backups/athar-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$BACKUP_DIR"

# 1. Consistent SQLite online backup
uv run python -c "
import sqlite3
src = sqlite3.connect('data/athar.sqlite3')
dst = sqlite3.connect('${BACKUP_DIR}/athar.sqlite3')
with dst:
    src.backup(dst)
dst.close()
src.close()
"

# 2. Copy private evidence files preserving timestamps
cp -a data/evidence "${BACKUP_DIR}/evidence"

# 3. Record backup manifest checksums
(cd "$BACKUP_DIR" && sha256sum athar.sqlite3 evidence/* 2>/dev/null > SHA256SUMS.txt || sha256sum athar.sqlite3 > SHA256SUMS.txt)
```

### Windows PowerShell Backup

```powershell
$Stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$BackupDir = "C:\backups\athar-$Stamp"
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null

# 1. Consistent SQLite backup
uv run python -c "import sqlite3; s=sqlite3.connect('data/athar.sqlite3'); d=sqlite3.connect(r'$BackupDir\athar.sqlite3'); s.backup(d); d.close(); s.close()"

# 2. Copy private evidence directory
Copy-Item -Path "data\evidence" -Destination "$BackupDir\evidence" -Recurse
```

## Restore & Post-Restore Integrity Verification

1. Stop the Athar service.
2. Move any existing `data/` directory aside (do not overwrite without keeping a fallback copy).
3. Restore `athar.sqlite3` and `evidence/` into `ATHAR_DATA_DIR`.
4. Verify filesystem permissions (readable/writable only by the Athar service user, never inside `app/static/`).
5. Start Athar and verify:
   - `GET /health` returns `{"status":"ok",...}`
   - Run **Verify Integrity Now** on restored evidence items to confirm `MATCH` against original SHA-256 digests.
   - Verify exported custody chains offline with `uv run python -m scripts.verify_custody_chain --events events.json --checkpoint checkpoint.json`.
6. If a crash left orphaned temporary files or partial uploads, consult `docs/storage_recovery.md`.
