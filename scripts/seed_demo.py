from __future__ import annotations

import argparse
import asyncio
import io
import json
import os
import secrets
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi import UploadFile
from starlette.datastructures import Headers

from app.config import Settings, get_settings
from app.db import build_engine, build_session_factory
from app.models.base import utc_now
from app.models.user import UserRole
from app.services.accounts import create_user
from app.services.cases import assign_case_member, create_case
from app.services.evidence import register_evidence, verify_evidence_integrity
from app.services.storage import ensure_private_directories

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = PROJECT_ROOT / "tests" / "fixtures"
DEMO_MARKER_FILENAME = ".athar-demo-marker.json"


class DemoSeedError(ValueError):
    """Raised when demo seeding refuses to proceed for safety reasons."""


def _validate_disposable_demo_dir(demo_dir_raw: str | None) -> Path:
    if not demo_dir_raw or not demo_dir_raw.strip():
        raise DemoSeedError(
            "An explicit disposable demo directory is required (--demo-dir or ATHAR_DEMO_DATA_DIR)."
        )
    demo_dir = Path(demo_dir_raw).expanduser().resolve()
    default_data_dir = (PROJECT_ROOT / "data").resolve()
    static_dir = (PROJECT_ROOT / "app" / "static").resolve()

    if demo_dir == default_data_dir or default_data_dir in demo_dir.parents:
        raise DemoSeedError(
            "Refusing to seed inside the default workspace data/ directory. "
            "Provide a separate disposable demo directory."
        )
    if demo_dir == static_dir or static_dir in demo_dir.parents:
        raise DemoSeedError("Refusing to seed inside app/static/.")
    if demo_dir.exists():
        if not demo_dir.is_dir():
            raise DemoSeedError(f"Demo path exists and is not a directory: {demo_dir}")
        if any(demo_dir.iterdir()):
            raise DemoSeedError(
                f"Refusing to operate on nonempty directory: {demo_dir}. "
                "Provide an empty or new disposable directory."
            )
    return demo_dir


def _run_migrations(demo_dir: Path, evidence_dir: Path, database_url: str) -> None:
    keys = ("ATHAR_DATA_DIR", "ATHAR_EVIDENCE_DIR", "ATHAR_DATABASE_URL")
    previous = {k: os.environ.get(k) for k in keys}
    try:
        os.environ["ATHAR_DATA_DIR"] = str(demo_dir)
        os.environ["ATHAR_EVIDENCE_DIR"] = str(evidence_dir)
        os.environ["ATHAR_DATABASE_URL"] = database_url
        get_settings.cache_clear()
        alembic_cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
        alembic_cfg.set_main_option("sqlalchemy.url", database_url)
        command.upgrade(alembic_cfg, "head")
    finally:
        for k, val in previous.items():
            if val is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = val
        get_settings.cache_clear()


def _load_fixture_bytes(filename: str) -> bytes:
    path = FIXTURES_DIR / filename
    if not path.is_file():
        raise DemoSeedError(f"Missing deterministic synthetic fixture: {path}")
    return path.read_bytes()


def seed_demo_environment(demo_dir_raw: str | None) -> dict[str, object]:
    """Create a fresh disposable synthetic demonstration environment.

    Generates strong random account passwords at runtime and never hardcodes defaults.
    """
    demo_dir = _validate_disposable_demo_dir(demo_dir_raw)
    demo_dir.mkdir(parents=True, exist_ok=True)

    db_path = demo_dir / "athar_demo.sqlite3"
    evidence_dir = demo_dir / "evidence"
    database_url = f"sqlite:///{db_path.as_posix()}"

    settings = Settings(
        env="development",
        data_dir=demo_dir,
        evidence_dir=evidence_dir,
        database_url=database_url,
    )
    ensure_private_directories(settings)
    _run_migrations(demo_dir, evidence_dir, database_url)

    engine = build_engine(settings)
    session_factory = build_session_factory(engine)

    # Generate unique runtime passwords (never committed or hardcoded)
    passwords = {
        "demo_admin": f"Adm!{secrets.token_urlsafe(12)}",
        "demo_analyst_a": f"AnaA!{secrets.token_urlsafe(12)}",
        "demo_analyst_b": f"AnaB!{secrets.token_urlsafe(12)}",
    }

    try:
        with session_factory() as db:
            admin = create_user(
                db,
                username="demo_admin",
                full_name="Fictional Lab Supervisor (Synthetic Demo)",
                email="demo_admin@synthetic.local",
                role=UserRole.ADMINISTRATOR.value,
                password=passwords["demo_admin"],
            )
            analyst_a = create_user(
                db,
                username="demo_analyst_a",
                full_name="Fictional Analyst A (Synthetic Demo)",
                email="analyst_a@synthetic.local",
                role=UserRole.INVESTIGATOR.value,
                password=passwords["demo_analyst_a"],
                actor_id=admin.id,
            )
            analyst_b = create_user(
                db,
                username="demo_analyst_b",
                full_name="Fictional Analyst B (Synthetic Demo)",
                email="analyst_b@synthetic.local",
                role=UserRole.INVESTIGATOR.value,
                password=passwords["demo_analyst_b"],
                actor_id=admin.id,
            )

            case = create_case(
                db,
                case_number="DEMO-SYNTH-2026-001",
                title="Synthetic Classroom Custody & Integrity Lab",
                description=(
                    "SYNTHETIC DEMONSTRATION CASE — Contains fictional accounts and disposable "
                    "synthetic files for educational digital evidence integrity exercises."
                ),
                actor=admin,
            )
            assign_case_member(db, case_id=case.id, user_id=analyst_a.id, actor=admin)
            assign_case_member(db, case_id=case.id, user_id=analyst_b.id, actor=admin)

            auth_bytes = _load_fixture_bytes("synthetic_auth_log.txt")
            net_bytes = _load_fixture_bytes("synthetic_network_notes.txt")

            upload_1 = UploadFile(
                filename="synthetic_auth_log.txt",
                file=io.BytesIO(auth_bytes),
                headers=Headers({"content-type": "text/plain"}),
            )
            upload_2 = UploadFile(
                filename="synthetic_network_notes.txt",
                file=io.BytesIO(net_bytes),
                headers=Headers({"content-type": "text/plain"}),
            )

            ev1 = asyncio.run(
                register_evidence(
                    db,
                    settings,
                    case=case,
                    actor=analyst_a,
                    upload=upload_1,
                    evidence_number="SYNTH-EV-001",
                    title="Synthetic Workstation Auth Log",
                    description="Disposable synthetic fixture designated for classroom tamper detection.",
                    collection_time="2026-12-08T08:30:00",
                    collection_timezone="UTC",
                    collection_source="Synthetic educational fixture generator",
                    current_custodian=analyst_a.full_name,
                )
            )
            ev2 = asyncio.run(
                register_evidence(
                    db,
                    settings,
                    case=case,
                    actor=analyst_a,
                    upload=upload_2,
                    evidence_number="SYNTH-EV-002",
                    title="Synthetic Network Notes Fixture",
                    description="Secondary disposable synthetic fixture for custody transfer walkthrough.",
                    collection_time="2026-12-08T08:45:00",
                    collection_timezone="UTC",
                    collection_source="Synthetic educational fixture generator",
                    current_custodian=analyst_a.full_name,
                )
            )

            # Baseline MATCH verification on primary fixture
            verify_evidence_integrity(
                db,
                settings,
                evidence=ev1,
                actor=analyst_a,
                notes="Baseline synthetic demo verification (expected MATCH).",
            )

            marker_payload = {
                "demo_mode": True,
                "created_at_utc": utc_now().strftime("%Y-%m-%dT%H:%M:%SZ"),
                "case_id": case.id,
                "case_number": case.case_number,
                "designated_fixtures": [
                    {
                        "evidence_id": ev1.id,
                        "evidence_number": ev1.evidence_number,
                        "stored_relpath": ev1.stored_relpath,
                    },
                    {
                        "evidence_id": ev2.id,
                        "evidence_number": ev2.evidence_number,
                        "stored_relpath": ev2.stored_relpath,
                    },
                ],
            }
            (demo_dir / DEMO_MARKER_FILENAME).write_text(
                json.dumps(marker_payload, indent=2, sort_keys=True), encoding="utf-8"
            )

            return {
                "demo_dir": str(demo_dir),
                "database_url": database_url,
                "evidence_dir": str(evidence_dir),
                "case_id": case.id,
                "case_number": case.case_number,
                "evidence_ids": [ev1.id, ev2.id],
                "passwords": passwords,
            }
    finally:
        engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Seed a disposable synthetic demonstration directory for Athar. "
            "Refuses nonempty directories and generates runtime-only passwords."
        )
    )
    parser.add_argument(
        "--demo-dir",
        default=os.environ.get("ATHAR_DEMO_DATA_DIR"),
        help="Explicit empty/new disposable directory (or set ATHAR_DEMO_DATA_DIR).",
    )
    args = parser.parse_args(argv)

    try:
        result = seed_demo_environment(args.demo_dir)
    except DemoSeedError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print("=== Athar Synthetic Demonstration Seeded ===")
    print(f"Demo Directory : {result['demo_dir']}")
    print(f"Database URL   : {result['database_url']}")
    print(f"Evidence Dir   : {result['evidence_dir']}")
    print(f"Case Number    : {result['case_number']} (ID: {result['case_id']})")
    print("")
    print("Runtime-generated passwords (shown once locally; not saved in code):")
    for username, pwd in result["passwords"].items():  # type: ignore[union-attr]
        print(f"  {username:16s} : {pwd}")
    print("")
    print("Launch Athar against this disposable demo directory:")
    print(
        f"  ATHAR_DATA_DIR='{result['demo_dir']}' "
        f"ATHAR_EVIDENCE_DIR='{result['evidence_dir']}' "
        f"ATHAR_DATABASE_URL='{result['database_url']}' "
        "uv run python scripts/run_dev.py"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
