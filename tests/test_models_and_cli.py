from __future__ import annotations

import pytest
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError

from app.config import Settings
from app.db import build_engine, build_session_factory
from app.models.case import Case
from app.models.user import User, UserRole
from scripts.create_admin import create_admin_interactive, parse_args
from tests.conftest import run_alembic_upgrade


def test_alembic_migration_creates_all_core_tables_and_enforces_foreign_keys(
    isolated_settings: Settings,
) -> None:
    run_alembic_upgrade(isolated_settings)
    engine = build_engine(isolated_settings)
    try:
        tables = set(inspect(engine).get_table_names())
        expected = {
            "users",
            "sessions",
            "login_throttles",
            "cases",
            "case_memberships",
            "evidence",
            "custody_events",
            "verification_results",
            "audit_events",
            "alembic_version",
        }
        assert expected.issubset(tables)

        # Verify SQLite PRAGMA foreign_keys=ON rejects dangling user foreign key
        session_factory = build_session_factory(engine)
        with session_factory() as db:
            db.add(
                Case(
                    case_number="ATH-FK-FAIL",
                    title="Dangling Creator",
                    created_by_id="00000000-0000-0000-0000-000000000000",
                )
            )
            with pytest.raises(IntegrityError):
                db.commit()
    finally:
        engine.dispose()


def test_create_admin_cli_rejects_password_argument() -> None:
    with pytest.raises(SystemExit) as exc_info:
        parse_args(["--password", "should-never-be-accepted"])
    assert exc_info.value.code != 0


def test_create_admin_interactive_never_prints_password_and_handles_existing_safely(
    isolated_settings: Settings,
) -> None:
    run_alembic_upgrade(isolated_settings)

    secret_pw = "SuperSecretAdminPass!2026"
    inputs = iter(["rootadmin", "Chief Lab Admin", "admin@lab.local"])
    passwords = iter([secret_pw, secret_pw])
    outputs: list[str] = []

    rc = create_admin_interactive(
        settings=isolated_settings,
        input_fn=lambda _prompt: next(inputs),
        getpass_fn=lambda _prompt: next(passwords),
        output_fn=outputs.append,
    )
    assert rc == 0
    combined_output = "\n".join(outputs)
    assert "Created administrator account 'rootadmin'" in combined_output
    assert secret_pw not in combined_output

    # Verify account exists in DB with administrator role and Argon2id hash
    engine = build_engine(isolated_settings)
    try:
        with build_session_factory(engine)() as db:
            user = db.scalar(select(User).where(User.username == "rootadmin"))
            assert user is not None
            assert user.role == UserRole.ADMINISTRATOR.value
            assert user.password_hash.startswith("$argon2id$")
            original_hash = user.password_hash
    finally:
        engine.dispose()

    # Running again for the same username exits safely without overwriting password
    outputs_second: list[str] = []
    rc2 = create_admin_interactive(
        settings=isolated_settings,
        input_fn=lambda _prompt: "rootadmin",
        getpass_fn=lambda _prompt: "ShouldNotBeCalled!123",
        output_fn=outputs_second.append,
    )
    assert rc2 == 0
    assert "already exists" in "\n".join(outputs_second)

    engine = build_engine(isolated_settings)
    try:
        with build_session_factory(engine)() as db:
            user_after = db.scalar(select(User).where(User.username == "rootadmin"))
            assert user_after is not None
            assert user_after.password_hash == original_hash
    finally:
        engine.dispose()
