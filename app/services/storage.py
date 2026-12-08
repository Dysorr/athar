from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

from app.config import Settings

PRIVATE_SUBDIRECTORIES: tuple[str, ...] = (
    "evidence",
    "exports",
    "tmp",
)

_SAFE_DOWNLOAD_CHAR = re.compile(r"[^A-Za-z0-9._-]")


class UnsafeStoragePathError(Exception):
    """Raised when a storage path attempts directory traversal or uses a symlink."""


class InsufficientDiskSpaceError(Exception):
    """Raised when available filesystem free space is insufficient for an upload."""


def get_private_directories(settings: Settings) -> dict[str, Path]:
    """Return configured private storage paths without mutating the filesystem."""
    root = settings.resolved_data_dir
    paths: dict[str, Path] = {"root": root}
    for name in PRIVATE_SUBDIRECTORIES:
        paths[name] = root / name
    return paths


def ensure_private_directories(settings: Settings) -> dict[str, Path]:
    """Ensure the private data directory hierarchy and DB parent directory exist.

    Does not create any cases, users, evidence files, or database rows.
    """
    paths = get_private_directories(settings)
    for directory in paths.values():
        directory.mkdir(parents=True, exist_ok=True)
    settings.resolved_database_path.parent.mkdir(parents=True, exist_ok=True)
    return paths


def _assert_no_symlinks_within_root(root: Path, relative_parts: tuple[str, ...]) -> None:
    if root.is_symlink():
        raise UnsafeStoragePathError("Private storage root must not be a symbolic link.")
    current = root
    for part in relative_parts:
        current = current / part
        if current.is_symlink():
            raise UnsafeStoragePathError("Symbolic links are not permitted in private storage.")


def resolve_private_storage_path(settings: Settings, stored_relpath: str) -> Path:
    """Resolve a stored relative path strictly inside ATHAR_DATA_DIR, rejecting escapes and symlinks."""
    if not stored_relpath or "\x00" in stored_relpath:
        raise UnsafeStoragePathError("Invalid storage path.")
    if "\\" in stored_relpath:
        raise UnsafeStoragePathError("Backslashes are not permitted in storage paths.")

    rel = Path(stored_relpath)
    if rel.is_absolute():
        raise UnsafeStoragePathError("Absolute paths are not permitted in storage paths.")
    if any(part in ("", ".", "..") for part in rel.parts):
        raise UnsafeStoragePathError("Path traversal segments are not permitted.")

    root = settings.resolved_data_dir
    _assert_no_symlinks_within_root(root, rel.parts)

    candidate = (root / rel).resolve(strict=False)
    try:
        candidate.relative_to(root.resolve(strict=False))
    except ValueError as exc:
        raise UnsafeStoragePathError("Resolved path escapes private storage directory.") from exc

    return candidate


def check_available_disk_space(directory: Path, required_bytes: int) -> None:
    """Ensure the target filesystem has enough free space before/during writes."""
    usage = shutil.disk_usage(directory)
    if usage.free < required_bytes:
        raise InsufficientDiskSpaceError(
            "Insufficient filesystem free space to store this evidence file."
        )


def compute_evidence_disk_usage(settings: Settings) -> int:
    """Sum regular file sizes currently stored under the private evidence directory."""
    evidence_dir = settings.resolved_data_dir / "evidence"
    if not evidence_dir.exists() or evidence_dir.is_symlink():
        return 0
    total = 0
    for entry in evidence_dir.iterdir():
        if entry.is_symlink() or not entry.is_file():
            continue
        try:
            total += entry.stat().st_size
        except OSError:
            continue
    return total


def sanitize_display_filename(raw_name: str | None) -> str:
    """Normalize an uploaded filename for untrusted display metadata only (never for disk paths)."""
    if not raw_name:
        return "unnamed-upload"
    cleaned = raw_name.replace("\x00", "").replace("\r", "").replace("\n", "").strip()
    if not cleaned:
        return "unnamed-upload"
    return cleaned[:255]


def safe_attachment_filename(display_filename: str, evidence_id: str) -> str:
    """Produce a safe ASCII basename for Content-Disposition: attachment headers."""
    # Strip both POSIX and Windows directory separators before sanitizing characters.
    leaf = display_filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    leaf = leaf.lstrip(".")
    safe = _SAFE_DOWNLOAD_CHAR.sub("_", leaf).strip("._")
    if not safe:
        return f"evidence-{evidence_id}.bin"
    return safe[:120]


def safe_unlink(path: Path | None) -> None:
    """Best-effort removal of temporary or rolled-back files without raising."""
    if path is None:
        return
    try:
        if path.exists() or path.is_symlink():
            os.unlink(path)
    except OSError:
        pass
