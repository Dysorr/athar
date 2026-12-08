from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from scripts.seed_demo import DEMO_MARKER_FILENAME

TAMPER_MARKER = b"\n[SYNTHETIC DEMO TAMPER EVENT - FOR INTEGRITY MISMATCH LAB ONLY]\n"


class DemoTamperError(ValueError):
    """Raised when the local synthetic tampering helper refuses to run."""


def tamper_designated_demo_fixture(
    *,
    demo_mode: bool,
    demo_dir_raw: str | None,
    evidence_number: str = "SYNTH-EV-001",
) -> Path:
    """Modify a designated synthetic fixture inside a verified disposable demo directory.

    Refuses to run without --demo-mode, without a valid .athar-demo-marker.json,
    or on any path outside the demo directory's designated synthetic fixtures.
    """
    if not demo_mode:
        raise DemoTamperError(
            "Refusing to run: explicit --demo-mode flag is required for synthetic tamper simulation."
        )
    if not demo_dir_raw or not demo_dir_raw.strip():
        raise DemoTamperError(
            "Refusing to run: explicit --demo-dir (or ATHAR_DEMO_DATA_DIR) is required."
        )

    demo_dir = Path(demo_dir_raw).expanduser().resolve()
    marker_path = demo_dir / DEMO_MARKER_FILENAME
    if not demo_dir.is_dir() or not marker_path.is_file():
        raise DemoTamperError(
            f"Refusing to run: '{demo_dir}' is not a known Athar synthetic demo directory "
            f"(missing {DEMO_MARKER_FILENAME})."
        )

    try:
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DemoTamperError("Refusing to run: unreadable demo marker file.") from exc

    if marker.get("demo_mode") is not True:
        raise DemoTamperError("Refusing to run: demo marker does not enable demo_mode.")

    designated = marker.get("designated_fixtures")
    if not isinstance(designated, list) or not designated:
        raise DemoTamperError("Refusing to run: no designated synthetic fixtures recorded.")

    target_entry = next(
        (
            item
            for item in designated
            if isinstance(item, dict) and item.get("evidence_number") == evidence_number
        ),
        None,
    )
    if target_entry is None:
        raise DemoTamperError(
            f"Refusing to run: '{evidence_number}' is not a designated synthetic fixture."
        )

    relpath_raw = target_entry.get("stored_relpath")
    if not isinstance(relpath_raw, str) or not relpath_raw:
        raise DemoTamperError("Refusing to run: invalid designated fixture path.")

    evidence_root = (demo_dir / "evidence").resolve()
    rel = Path(relpath_raw)
    if rel.is_absolute():
        raise DemoTamperError("Refusing to operate on an absolute path.")
    candidate = demo_dir / rel if rel.parts and rel.parts[0] == "evidence" else evidence_root / rel
    if candidate.is_symlink():
        raise DemoTamperError("Refusing to follow symlink.")
    resolved = candidate.resolve()
    try:
        resolved.relative_to(evidence_root)
    except ValueError as exc:
        raise DemoTamperError("Refusing to modify any path outside the demo evidence directory.") from exc

    if not resolved.is_file():
        raise DemoTamperError(f"Designated synthetic fixture file not found: {resolved.name}")

    with open(resolved, "ab") as handle:
        handle.write(TAMPER_MARKER)
        handle.flush()

    return resolved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Local-only synthetic demo helper to modify a designated disposable fixture "
            "so Athar's SHA-256 verification detects MISMATCH."
        )
    )
    parser.add_argument(
        "--demo-mode",
        action="store_true",
        help="Required explicit confirmation that you are operating on disposable synthetic demo data.",
    )
    parser.add_argument(
        "--demo-dir",
        default=os.environ.get("ATHAR_DEMO_DATA_DIR"),
        help="Path to the disposable demo directory created by scripts.seed_demo.",
    )
    parser.add_argument(
        "--evidence-number",
        default="SYNTH-EV-001",
        help="Designated synthetic fixture evidence number (default: SYNTH-EV-001).",
    )
    args = parser.parse_args(argv)

    try:
        modified = tamper_designated_demo_fixture(
            demo_mode=args.demo_mode,
            demo_dir_raw=args.demo_dir,
            evidence_number=args.evidence_number,
        )
    except DemoTamperError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(
        f"Modified designated synthetic fixture '{args.evidence_number}' "
        f"({modified.name}) inside disposable demo directory."
    )
    print("Return to Athar and click 'Verify Integrity Now' to observe MISMATCH.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
