# Athar (أثر) — Custody Workflow & Tamper-Evident Hash-Chain Specification

Each registered evidence item in Athar maintains its own ordered, append-only hash chain of custody events (`custody_events`), with expected chain head metadata (`chain_event_count`, `chain_head_hash`, `custody_version`) stored on the parent `evidence` row.

## 1. Lab-Recorded Custodianship vs. Physical Possession

Athar's custody ledger records **in-lab digital accountability** — who holds recorded responsibility for an evidence item inside the laboratory application. It does **not** independently prove physical possession or handling outside the system.

## 2. Custody Workflow Rules

- **Initial Event**: Registering an evidence item atomically creates sequence `#1` (`action="registered"`) assigning lab custodianship to the submitting account.
- **Explicit Two-Step Transfer**:
  - Only the current lab-recorded custodian may request a transfer, and only to an active investigator assigned to the same case.
  - Self-transfers are prohibited (enforced in both service logic and SQLite `CHECK (from_user_id != to_user_id)`).
  - At most one `pending` transfer may exist per evidence item (enforced in service logic and via SQLite partial unique index `uq_custody_transfers_one_pending_per_evidence`).
  - Until the designated recipient explicitly accepts, the current custodian remains unchanged.
  - The requester may cancel a pending request; the recipient may accept or decline.
  - Acceptance uses an atomic transaction with optimistic version checks (`CustodyTransfer.version` and `Evidence.custody_version`) to prevent stale, simultaneous, or double acceptance.
- **Administrator Override**: Administrators may override custodianship only with an explicit non-empty reason, producing a distinct `admin_override` event (and marking any open pending transfer as `superseded`).
- **Custodian Removal / Disablement Guard**: Removing a case member or disabling an account is blocked while that user holds current lab custody of any evidence item or has a pending transfer. Evidence is never silently reassigned.
- **Append-Only History & Amendments**: No edit or delete endpoints exist for custody events. Corrections append an `amendment` event referencing `amends_event_id` and a required `reason`, preserving original actor identity (`actor_id`, `actor_username`) and timestamps.

## 3. Hash-Chain Design (`schema_version = 1`)

### Genesis Representation
- Sequence number `1` uses `prev_event_hash = "0000000000000000000000000000000000000000000000000000000000000000"` (64 ASCII zero characters).
- Every subsequent event `N > 1` sets `prev_event_hash` equal to event `N - 1`'s `event_hash`.

### Fixed Timestamp Representation
- All hashed timestamps use canonical UTC ISO-8601 format with 6-digit microsecond precision and trailing `Z`:
  `YYYY-MM-DDTHH:MM:SS.ffffffZ` (stored verbatim in `custody_events.occurred_at_iso`).

### Canonical Payload Fields
Each event's `event_hash` is the lowercase 64-character hexadecimal SHA-256 digest of the deterministic UTF-8 JSON serialization (`json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`) of this exact object:

```json
{
  "action": "transfer_accepted",
  "actor_id": "<user-uuid>",
  "actor_username": "inv_b",
  "amends_event_id": null,
  "case_id": "<case-uuid>",
  "evidence_id": "<evidence-uuid>",
  "event_id": "<event-uuid>",
  "from_custodian": "Investigator Alpha",
  "from_custodian_id": "<user-uuid>",
  "location": null,
  "notes": "Received for analysis",
  "occurred_at_utc": "2026-12-08T12:34:56.789012Z",
  "prev_event_hash": "<64-hex-chars>",
  "reason": "",
  "schema_version": 1,
  "sequence_number": 3,
  "to_custodian": "Investigator Beta",
  "to_custodian_id": "<user-uuid>",
  "transfer_id": "<transfer-uuid>"
}
```

### Atomic Insertion & Verification
- Event insertion and `evidence` head/count/version update occur atomically in one SQLite transaction guarded by `WHERE id = :id AND custody_version = :expected_version`.
- Chain verification detects:
  - Altered payloads (recomputed SHA-256 differs from stored `event_hash`)
  - Broken hash links (`prev_event_hash` does not match genesis or prior event)
  - Missing intermediate events or gaps in sequence numbers
  - Unexpected ordering or mismatched `evidence_id`
  - Unsupported `schema_version`
  - Inconsistency with stored or checkpoint `event_count` and `chain_head_hash` (including truncation)

## 4. Security Limit (Tamper-Evident, Not Immutable)

**Explicit Limit:** A privileged attacker who controls the host or SQLite database can rewrite an entire custody chain from genesis and update `evidence.chain_head_hash` and `evidence.chain_event_count` to match. A hash chain provides **tamper-evidence relative to trusted external records**, not immutable storage.

## 5. Checkpoint Export & Offline Verification CLI

Authorized users can download:
- **Checkpoint JSON** (`GET /cases/{case_id}/evidence/{evidence_id}/custody/checkpoint`) containing `evidence_id`, `event_count`, `chain_head_hash`, `schema_version`, and `generated_at_utc`.
- **Events JSON** (`GET /cases/{case_id}/evidence/{evidence_id}/custody/export`) containing the canonical event list.

Retaining a checkpoint outside Athar helps detect later chain rewriting or truncation. A checkpoint is **not** a cryptographic digital signature or a trusted third-party timestamp.

Verify exported events offline without running the web app or opening the database:

```bash
uv run python -m scripts.verify_custody_chain \
  --events custody-events-<evidence_id>.json \
  --checkpoint checkpoint-<evidence_id>.json
```

Exit code `0` confirms internal chain integrity and agreement with the checkpoint; exit code `1` reports every detected tamper, reordering, broken link, or truncation error.
