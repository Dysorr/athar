"""Initialize Athar private data directories without seeding domain records."""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.config import get_settings
from app.services.storage import ensure_private_directories


def main() -> None:
    settings = get_settings()
    directories = ensure_private_directories(settings)
    print("Initialized private storage directories:")
    for name, path in directories.items():
        print(f"  - {name}: {path}")


if __name__ == "__main__":
    main()
