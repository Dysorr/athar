"""Interactive CLI to create a local Athar administrator account.

Usage:
    python -m scripts.create_admin

Security rules:
- Prompts interactively for credentials.
- Never accepts a password as a command-line argument.
- Never prints or logs the password.
- Handles an existing account safely without overwriting credentials.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from collections.abc import Callable, Sequence

from sqlalchemy import inspect, select

from app.config import Settings, get_settings
from app.db import build_engine, build_session_factory
from app.models.user import User, UserRole
from app.services.accounts import AccountError, create_user
from app.services.security import normalize_username
from app.services.storage import ensure_private_directories


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.create_admin",
        description=(
            "Interactively create a local Athar administrator account. "
            "Passwords are never accepted via command-line arguments."
        ),
    )
    return parser.parse_args(argv)


def create_admin_interactive(
    *,
    settings: Settings | None = None,
    input_fn: Callable[[str], str] = input,
    getpass_fn: Callable[[str], str] = getpass.getpass,
    output_fn: Callable[[str], None] = print,
) -> int:
    """Run the interactive administrator creation workflow."""
    active_settings = settings or get_settings()
    ensure_private_directories(active_settings)
    engine = build_engine(active_settings)
    session_factory = build_session_factory(engine)

    try:
        inspector = inspect(engine)
        if "users" not in inspector.get_table_names():
            output_fn(
                "Database schema is not initialized. Run 'uv run alembic upgrade head' first."
            )
            return 1

        raw_username = input_fn("Administrator username: ")
        try:
            username = normalize_username(raw_username)
        except ValueError as exc:
            output_fn(f"Invalid username: {exc}")
            return 1

        with session_factory() as db:
            existing = db.scalar(select(User).where(User.username == username))
            if existing is not None:
                status_label = "active" if existing.is_active else "disabled"
                output_fn(
                    f"Account '{existing.username}' already exists "
                    f"(role={existing.role}, status={status_label}). No changes were made."
                )
                return 0

            full_name = input_fn("Full name: ").strip()
            email = input_fn("Email (optional, press Enter to skip): ").strip()
            password = getpass_fn("Password (min 12 characters, hidden): ")
            confirm = getpass_fn("Confirm password (hidden): ")

            if password != confirm:
                output_fn("Passwords do not match. No account was created.")
                return 1

            try:
                user = create_user(
                    db,
                    username=username,
                    full_name=full_name,
                    email=email or None,
                    role=UserRole.ADMINISTRATOR.value,
                    password=password,
                )
            except AccountError as exc:
                output_fn(f"Could not create administrator account: {exc}")
                return 1

            output_fn(
                f"Created administrator account '{user.username}' (id={user.id})."
            )
            return 0
    finally:
        engine.dispose()


def main(argv: Sequence[str] | None = None) -> int:
    parse_args(argv)
    return create_admin_interactive()


if __name__ == "__main__":
    sys.exit(main())
