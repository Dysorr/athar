from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_ZIP = PROJECT_ROOT / "generated-artifacts" / "athar-source.zip"

# Explicit, maintained allowlist of standalone root files.
ALLOWLIST_ROOT_FILES: tuple[str, ...] = (
    "pyproject.toml",
    "uv.lock",
    "alembic.ini",
    "Dockerfile",
    "README.md",
    "SECURITY.md",
    "THIRD_PARTY_NOTICES.md",
    ".env.example",
    ".gitignore",
    ".gitattributes",
)

# Explicit, maintained allowlist of management and verification scripts.
ALLOWLIST_SCRIPT_FILES: tuple[str, ...] = (
    "scripts/__init__.py",
    "scripts/check_config.py",
    "scripts/create_admin.py",
    "scripts/demo_tamper.py",
    "scripts/export_project.py",
    "scripts/init_storage.py",
    "scripts/run_dev.py",
    "scripts/seed_demo.py",
    "scripts/verify_custody_chain.py",
)

# Explicit, maintained allowlist of directory trees and permitted file suffixes/names.
ALLOWLIST_DIRECTORIES: dict[str, tuple[str, ...]] = {
    "app": (".py", ".html", ".css", ".js", ".png"),
    "alembic": (".py", ".mako", "README"),
    "tests": (".py", ".txt", ".json", ".csv"),
    "docs": (".md", ".png"),
    ".github/workflows": (".yml", ".yaml"),
}

# Defense-in-depth exclusions (never exported even if placed inside an allowlisted directory).
EXCLUDED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        ".pythonlibs",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "node_modules",
        "data",
        "demo_data",
        "generated-artifacts",
        ".local",
        ".agents",
    }
)

EXCLUDED_FILE_SUFFIXES: frozenset[str] = frozenset(
    {
        ".pyc",
        ".pyo",
        ".sqlite",
        ".sqlite3",
        ".sqlite3-wal",
        ".sqlite3-shm",
        ".sqlite3-journal",
        ".db",
        ".log",
        ".zip",
        ".tsbuildinfo",
    }
)

EXCLUDED_EXACT_NAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".DS_Store",
        "Thumbs.db",
    }
)

# Branding / portability scan patterns checked against exported text files.
PORTABILITY_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("runner_abs_path", re.compile(r"/home/runner\b")),
    ("windows_user_abs_path", re.compile(r"[A-Za-z]:\\Users\\[^\\\s]+")),
)

# Files whose negative test assertions or scanner regexes intentionally mention scan tokens.
PORTABILITY_SCAN_EXEMPT_PATHS: frozenset[str] = frozenset(
    {
        "scripts/export_project.py",
        "tests/test_pages.py",
    }
)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _assert_safe_project_file(root: Path, candidate: Path) -> None:
    if candidate.is_symlink():
        raise ValueError(f"Refusing symlink in export: {candidate}")
    for parent in candidate.relative_to(root).parents:
        if parent != Path(".") and (root / parent).is_symlink():
            raise ValueError(f"Refusing symlinked directory in export: {root / parent}")
    resolved_root = root.resolve()
    resolved_file = candidate.resolve()
    if not resolved_file.is_relative_to(resolved_root):
        raise ValueError(f"Refusing path outside project root: {candidate}")


def _is_excluded_file(path: Path) -> bool:
    name = path.name
    if name in EXCLUDED_EXACT_NAMES:
        return True
    if name.startswith(".env.") and name != ".env.example":
        return True
    lowered = name.lower()
    for suffix in EXCLUDED_FILE_SUFFIXES:
        if lowered.endswith(suffix):
            return True
    return False


def _matches_dir_policy(path: Path, allowed_tokens: tuple[str, ...]) -> bool:
    for token in allowed_tokens:
        if token.startswith("."):
            if path.suffix.lower() == token:
                return True
        elif path.name == token:
            return True
    return False


def collect_export_files(project_root: Path = PROJECT_ROOT) -> list[tuple[str, Path]]:
    """Collect sorted (archive_relpath, absolute_path) entries from the explicit allowlist."""
    collected: dict[str, Path] = {}

    for rel in (*ALLOWLIST_ROOT_FILES, *ALLOWLIST_SCRIPT_FILES):
        candidate = project_root / rel
        if not candidate.exists():
            raise FileNotFoundError(f"Required allowlisted file is missing: {rel}")
        _assert_safe_project_file(project_root, candidate)
        if not candidate.is_file() or _is_excluded_file(candidate):
            raise ValueError(f"Allowlisted entry is invalid or excluded: {rel}")
        collected[rel] = candidate

    for rel_dir, allowed_tokens in ALLOWLIST_DIRECTORIES.items():
        base_dir = project_root / rel_dir
        if not base_dir.exists():
            raise FileNotFoundError(f"Required allowlisted directory is missing: {rel_dir}")
        if base_dir.is_symlink():
            raise ValueError(f"Refusing symlinked allowlisted directory: {rel_dir}")
        for current_root, dir_names, file_names in os.walk(base_dir, followlinks=False):
            current_path = Path(current_root)
            # Prune excluded and symlinked directories in place
            dir_names[:] = sorted(
                d
                for d in dir_names
                if d not in EXCLUDED_DIR_NAMES and not (current_path / d).is_symlink()
            )
            for fname in sorted(file_names):
                fpath = current_path / fname
                if fpath.is_symlink():
                    continue
                if _is_excluded_file(fpath):
                    continue
                if not _matches_dir_policy(fpath, allowed_tokens):
                    continue
                _assert_safe_project_file(project_root, fpath)
                rel_posix = fpath.relative_to(project_root).as_posix()
                # Explicitly allow only the approved logo inside app/static/images/
                if rel_posix.startswith("app/static/images/") and rel_posix != (
                    "app/static/images/athar-logo-approved.png"
                ):
                    continue
                collected[rel_posix] = fpath

    return sorted(collected.items(), key=lambda item: item[0])


def scan_portability(entries: list[tuple[str, Path]]) -> list[str]:
    """Scan exported text files for unintended platform branding or absolute paths."""
    findings: list[str] = []
    text_suffixes = {
        ".py",
        ".html",
        ".css",
        ".js",
        ".md",
        ".txt",
        ".toml",
        ".ini",
        ".yml",
        ".yaml",
        ".mako",
        ".example",
        ".gitignore",
        "",
    }
    for rel_path, abs_path in entries:
        if rel_path in PORTABILITY_SCAN_EXEMPT_PATHS:
            continue
        if abs_path.suffix.lower() not in text_suffixes and abs_path.name not in {
            "Dockerfile",
            "README",
            ".gitignore",
            ".env.example",
        }:
            continue
        if rel_path == "uv.lock":
            continue
        try:
            content = abs_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(content.splitlines(), start=1):
            for label, pattern in PORTABILITY_FORBIDDEN_PATTERNS:
                if pattern.search(line):
                    findings.append(f"{rel_path}:{lineno} [{label}]: {line.strip()[:120]}")
    return findings


def export_project(
    *,
    project_root: Path = PROJECT_ROOT,
    output_zip: Path = DEFAULT_OUTPUT_ZIP,
    skip_scan: bool = False,
) -> dict[str, object]:
    """Build a clean, portable source ZIP with an internal file manifest and external SHA-256."""
    entries = collect_export_files(project_root)

    if not skip_scan:
        findings = scan_portability(entries)
        if findings:
            joined = "\n  - ".join(findings)
            raise RuntimeError(
                f"Portability/branding scan found unintended reference(s):\n  - {joined}"
            )

    manifest_files: list[dict[str, object]] = []
    total_bytes = 0
    for rel_path, abs_path in entries:
        size = abs_path.stat().st_size
        total_bytes += size
        manifest_files.append(
            {
                "path": rel_path,
                "size_bytes": size,
                "sha256": _sha256_file(abs_path),
            }
        )

    manifest = {
        "format_version": 1,
        "project": "athar",
        "note": (
            "Per-file sizes and SHA-256 hashes for exported source files. "
            "The archive's own SHA-256 is published separately alongside the ZIP."
        ),
        "file_count": len(manifest_files),
        "total_bytes": total_bytes,
        "files": manifest_files,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=False) + "\n").encode("utf-8")

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_zip, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_path, abs_path in entries:
            zf.write(abs_path, arcname=rel_path)
        zf.writestr("EXPORT_MANIFEST.json", manifest_bytes)

    archive_sha256 = _sha256_file(output_zip)
    sha256_path = output_zip.with_suffix(output_zip.suffix + ".sha256")
    sha256_path.write_text(f"{archive_sha256}  {output_zip.name}\n", encoding="utf-8")

    return {
        "zip_path": str(output_zip),
        "sha256_path": str(sha256_path),
        "archive_sha256": archive_sha256,
        "archive_size_bytes": output_zip.stat().st_size,
        "file_count": len(manifest_files),
        "total_source_bytes": total_bytes,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export Athar standalone source archive with file manifest and external SHA-256."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_ZIP,
        help="Destination ZIP path (default: generated-artifacts/athar-source.zip)",
    )
    parser.add_argument(
        "--skip-scan",
        action="store_true",
        help="Skip portability/branding scan (not recommended).",
    )
    args = parser.parse_args(argv)

    result = export_project(output_zip=args.output, skip_scan=args.skip_scan)
    print(f"Exported ZIP:        {result['zip_path']}")
    print(f"External SHA-256:    {result['sha256_path']}")
    print(f"Archive SHA-256:     {result['archive_sha256']}")
    print(f"Archive size:        {result['archive_size_bytes']} bytes")
    print(f"Exported files:      {result['file_count']} (+ EXPORT_MANIFEST.json)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
