"""Validate ATHAR_* configuration and print a non-secret summary."""
from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import get_settings


def main() -> None:
    settings = get_settings()
    print(json.dumps(settings.non_secret_summary(), indent=2))


if __name__ == "__main__":
    main()
