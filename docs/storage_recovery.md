# Athar (أثر) — Storage & Database Crash Recovery

Athar stores evidence files as inert bytes under `ATHAR_DATA_DIR/evidence/<evidence_uuid>.bin` and metadata in the SQLite database at `ATHAR_DATABASE_PATH`.

During normal registration, uploads stream into `ATHAR_DATA_DIR/tmp/<evidence_uuid>.part`, flush with `fsync`, move atomically into `ATHAR_DATA_DIR/evidence/<evidence_uuid>.bin`, and commit the SQLite row. On any handled error or rollback, temporary and uncommitted files are removed automatically.

If the host loses power or the process is killed abruptly (`SIGKILL`), one of three inconsistencies can occur. Follow these recovery steps while the application is stopped:

## 1. Incomplete Staging Files (`ATHAR_DATA_DIR/tmp/*.part`)

- **Cause**: Process terminated while streaming an upload before moving it to `evidence/`.
- **Detection**: Inspect `ATHAR_DATA_DIR/tmp/` while the server is stopped.
- **Recovery**: Delete leftover `*.part` files. No database row was committed for these uploads.

## 2. Orphaned Evidence Files (`ATHAR_DATA_DIR/evidence/<uuid>.bin` With No Database Row)

- **Cause**: Process crashed after `os.replace()` moved the file into `evidence/` but before SQLite committed the `evidence` row.
- **Detection**: Compare filenames in `ATHAR_DATA_DIR/evidence/` against `SELECT stored_relpath FROM evidence;` in SQLite.
- **Recovery**: Quarantine or remove files that have no matching `evidence.stored_relpath` row so they do not consume `ATHAR_STORAGE_QUOTA_BYTES`. Never modify or delete files that DO have a matching database row.

## 3. Missing or Corrupted Evidence Files (Database Row Exists, File Missing or Altered)

- **Cause**: Accidental external deletion, disk corruption, or storage tampering.
- **Detection**: Run on-demand integrity verification (`POST /cases/{case_id}/evidence/{evidence_id}/verify`). Athar persists a `VerificationResult` with status `MISSING` (file absent) or `MISMATCH` (bytes differ from the immutable `evidence.sha256_hex`).
- **Recovery**:
  - **Never** overwrite `evidence.sha256_hex` or silently replace the stored file.
  - Restore the exact original file from an offline backup into `ATHAR_DATA_DIR/evidence/<evidence_uuid>.bin` and re-run integrity verification to confirm status `MATCH`.
  - If no verified backup exists, preserve the `MISSING` or `MISMATCH` verification record as part of the forensic audit trail.

## 4. SQLite Transaction Recovery

- SQLite automatically recovers uncommitted transactions from its rollback journal or WAL files on the next connection.
- Always run Athar as a single application instance for the local SQLite version and back up both `ATHAR_DATABASE_PATH` and `ATHAR_DATA_DIR/evidence/` together while stopped (or using `sqlite3 ... ".backup ..."`).
