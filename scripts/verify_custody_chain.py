"""Offline custody-chain verification CLI for Athar (أثر).

Compares exported custody event records with an optional previously saved checkpoint JSON.
Does not require the running web application or database.

Usage:
    python -m scripts.verify_custody_chain --events events.json [--checkpoint checkpoint.json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from app.services.custody_chain import verify_custody_chain


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Failed to read JSON file '{path}': {exc}") from exc


def _verify_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify exported Athar custody event records offline against an optional checkpoint."
    )
    parser.add_argument(
        "--events",
        required=True,
        type=Path,
        help="Path to the exported custody events JSON file.",
    )
    parser.add_argument(
        "--checkpoint",
        required=False,
        type=Path,
        default=None,
        help="Optional path to a previously saved custody checkpoint JSON file.",
    )
    args = parser.parse_args(argv)

    events_doc = _load_json(args.events)
    if isinstance(events_doc, dict) and "events" in events_doc:
        events = events_doc["events"]
        evidence_id = events_doc.get("evidence_id")
        doc_count = events_doc.get("event_count")
        doc_head = events_doc.get("chain_head_hash")
    elif isinstance(events_doc, list):
        events = events_doc
        evidence_id = None
        doc_count = None
        doc_head = None
    else:
        print("FAIL: Events file must be a JSON object with an 'events' list or a JSON list.")
        return 1

    if not isinstance(events, list):
        print("FAIL: 'events' field must be a list.")
        return 1

    if any(not isinstance(event, dict) for event in events):
        print("FAIL: Every custody event must be a JSON object.")
        return 1

    expected_evidence_id = evidence_id
    expected_count = doc_count
    expected_head = doc_head

    if args.checkpoint is not None:
        cp = _load_json(args.checkpoint)
        if not isinstance(cp, dict):
            print("FAIL: Checkpoint file must be a JSON object.")
            return 1
        cp_evidence_id = cp.get("evidence_id")
        cp_count = cp.get("event_count")
        cp_head = cp.get("chain_head_hash")
        if not isinstance(cp_evidence_id, str) or not isinstance(cp_count, int) or not isinstance(cp_head, str):
            print("FAIL: Checkpoint JSON is missing required fields (evidence_id, event_count, chain_head_hash).")
            return 1

        if (type(cp_count) is not int or cp_count < 1 or len(cp_head) != 64
                or any(c not in "0123456789abcdef" for c in cp_head)
                or cp.get("schema_version") != 1
                or cp.get("checkpoint_type") != "athar_custody_checkpoint"):
            print("FAIL: Invalid checkpoint count, hash, type, or schema version.")
            return 1

        if expected_evidence_id and expected_evidence_id != cp_evidence_id:
            print(
                f"FAIL: Evidence ID mismatch between events ({expected_evidence_id}) "
                f"and checkpoint ({cp_evidence_id})."
            )
            return 1

        # When comparing against a previously saved checkpoint, check:
        # 1) Full exported chain is internally valid
        # 2) If checkpoint has MORE events than the exported chain -> truncation detected!
        # 3) Prefix of exported chain up to checkpoint.event_count must match checkpoint.chain_head_hash!
        full_report = verify_custody_chain(
            events,
            expected_evidence_id=cp_evidence_id,
            expected_count=doc_count,
            expected_head_hash=doc_head,
        )
        errors = list(full_report.errors)

        if len(events) < cp_count:
            errors.append(
                f"Chain truncation detected: exported chain has {len(events)} event(s), "
                f"which is fewer than checkpoint count {cp_count}."
            )
        else:
            prefix_report = verify_custody_chain(
                events[:cp_count],
                expected_evidence_id=cp_evidence_id,
                expected_count=cp_count,
                expected_head_hash=cp_head,
            )
            for err in prefix_report.errors:
                if err not in errors:
                    errors.append(f"Checkpoint mismatch: {err}")

        if errors:
            print("FAIL: Offline custody chain verification failed.")
            for err in errors:
                print(f"  - {err}")
            return 1

        print(
            f"OK: Custody chain verified for evidence {cp_evidence_id} "
            f"({len(events)} events; matches checkpoint at event {cp_count}, head {cp_head[:16]}...)."
        )
        return 0

    report = verify_custody_chain(
        events,
        expected_evidence_id=expected_evidence_id,
        expected_count=expected_count,
        expected_head_hash=expected_head,
    )
    if not report.valid:
        print("FAIL: Offline custody chain verification failed.")
        for err in report.errors:
            print(f"  - {err}")
        return 1

    print(
        f"OK: Custody chain verified for evidence {report.evidence_id} "
        f"({report.event_count} events, head {report.computed_head_hash[:16]}...)."
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return _verify_main(argv)
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError):
        print("FAIL: Malformed custody document; expected valid typed fields and hashes.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
