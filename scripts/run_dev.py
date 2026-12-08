"""Standard local development runner for Athar.

Reads ATHAR_HOST, ATHAR_PORT, and ATHAR_LOG_LEVEL from the environment (or .env)
without hardcoding any preview URLs or platform-specific assumptions.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import uvicorn

from app.config import get_settings


def parse_args() -> argparse.Namespace:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Run the Athar local web server.")
    parser.add_argument("--host", default=settings.host, help="Bind host (default: ATHAR_HOST)")
    parser.add_argument(
        "--port", type=int, default=settings.port, help="Bind port (default: ATHAR_PORT)"
    )
    parser.add_argument(
        "--reload",
        action="store_true",
        help="Enable auto-reload for local development",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    settings = get_settings()
    uvicorn.run(
        "app.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
