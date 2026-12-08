# Athar (أثر) — 3-Minute Synthetic Demonstration Walkthrough

This script demonstrates Athar's core educational workflow using a **disposable synthetic demo directory** and runtime-generated passwords. Never run the tampering helper against real or non-demo directories.

---

## Preparation (30 seconds before presenting)

1. Seed a fresh, empty disposable directory (never `data/`):
   ```bash
   uv run python -m scripts.seed_demo --demo-dir /tmp/athar-demo-lab
   ```
   Copy the three one-time runtime-generated passwords printed to the terminal (`demo_admin`, `demo_analyst_a`, `demo_analyst_b`).

2. Start Athar pointing to that disposable directory:
   ```bash
   ATHAR_DATA_DIR=/tmp/athar-demo-lab \
   ATHAR_EVIDENCE_DIR=/tmp/athar-demo-lab/evidence \
   ATHAR_DATABASE_URL=sqlite:////tmp/athar-demo-lab/athar_demo.sqlite3 \
   uv run python scripts/run_dev.py
   ```

---

## Live 3-Minute Presentation Script

### 0:00 – 0:35 | Step 1: Register Synthetic Evidence
- Sign in as `demo_analyst_a` on `/login`.
- Open **Dashboard** (`/dashboard`) to highlight permission-scoped counts and the **Latest Evidence Verification States** chart.
- Open **Case `DEMO-SYNTH-2026-001`** and click **Register Evidence Page** (`/cases/<id>/evidence/new`) to upload a synthetic text fixture (or inspect the seeded `SYNTH-EV-001`).
- Point out the separation between **Server-Observed Ingestion Facts** (UTC timestamp, byte size, original SHA-256) and **User-Supplied Collection Facts** (unverified).

### 0:35 – 1:05 | Step 2: Verify Original Bytes (`MATCH`)
- Open `SYNTH-EV-001` and click **Verify Integrity Now**.
- Observe the `[OK] MATCH` result and note what SHA-256 proves: **post-ingestion byte integrity only**, not authenticity or origin.
- Click **Copy Hash** to demonstrate wrapped SHA-256 handling.

### 1:05 – 1:45 | Steps 3 & 4: Two-Step Custody Transfer
- Under **Request Custody Transfer**, select `demo_analyst_b` and submit.
- Note that the **Lab-Recorded Current Custodian** remains `demo_analyst_a` until the recipient explicitly accepts.
- Sign out and sign in as `demo_analyst_b`.
- Open **Transfers** (`/transfers`) and click **Accept** on the incoming request.
- Open `SYNTH-EV-001` to show the updated custodian and the new hash-chained custody event.

### 1:45 – 2:20 | Step 5: Download Case Report & External Checkpoint
- Open **Reports** (`/reports`) or the Case Detail header:
  - Click **HTML / Save as PDF** (`/cases/<id>/report`) and show the printable report (including limitations and synthetic-data label).
  - Download **Case JSON**, **CSV Inventory**, and **Custody + Checkpoints** (or per-item **Checkpoint JSON** + **Events JSON**).
- Explain that retaining a checkpoint outside Athar lets anyone verify the custody chain offline with:
  ```bash
  uv run python -m scripts.verify_custody_chain --events events.json --checkpoint checkpoint.json
  ```

### 2:20 – 3:00 | Steps 6 & 7: Simulated Tampering & `MISMATCH` Detection
- In the local terminal, run the isolated demo tampering helper (requires explicit `--demo-mode` and verified demo marker; no web endpoint exists):
  ```bash
  uv run python -m scripts.demo_tamper --demo-mode --demo-dir /tmp/athar-demo-lab --evidence-number SYNTH-EV-001
  ```
- Return to `SYNTH-EV-001` in the browser and click **Verify Integrity Now**.
- Observe `[!] MISMATCH` with the original ingestion SHA-256 preserved immutably alongside the newly observed hash.
- Re-open **Dashboard** (`/dashboard`) to show the live **Latest Integrity Failures** count and chart update.

---

## Cleanup
```bash
rm -rf /tmp/athar-demo-lab
```
