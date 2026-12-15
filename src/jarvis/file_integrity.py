"""Bounded, read-only workspace file-integrity baseline and verification.

This module never executes files or changes the monitored workspace. Baselines are
plain data and must be stored separately in a trusted location by the caller.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

BASELINE_VERSION = 1
DEFAULT_MAX_FILES = 10_000
MAX_FILES_LIMIT = 100_000


def _validate_limit(max_files: int) -> int:
    if isinstance(max_files, bool) or not isinstance(max_files, int):
        raise ValueError("max_files must be an integer")
    if not 1 <= max_files <= MAX_FILES_LIMIT:
        raise ValueError(f"max_files must be between 1 and {MAX_FILES_LIMIT}")
    return max_files


def _scan(root: Path, max_files: int) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        # Do not traverse directory symlinks.
        dirs[:] = sorted(d for d in dirs if not (current_path / d).is_symlink())
        for name in sorted(files):
            path = current_path / name
            if path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            if relative in hashes:
                raise RuntimeError("Duplicate relative path encountered")
            if len(hashes) >= max_files:
                raise ValueError(f"Workspace exceeds file limit ({max_files})")
            digest = hashlib.sha256()
            try:
                with path.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
            except OSError as exc:
                raise OSError(f"Unable to read workspace file: {relative}") from exc
            hashes[relative] = digest.hexdigest()
    return hashes


def create_baseline(workspace: str | Path, *, max_files: int = DEFAULT_MAX_FILES) -> dict[str, Any]:
    """Hash regular files under workspace; symlinks are skipped, never followed."""
    limit = _validate_limit(max_files)
    root = Path(workspace).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(str(root))
    return {
        "version": BASELINE_VERSION,
        "files": _scan(root, limit),
    }


def verify_baseline(
    workspace: str | Path,
    baseline: dict[str, Any],
    *,
    max_files: int = DEFAULT_MAX_FILES,
) -> dict[str, list[str]]:
    """Compare current workspace hashes to a validated baseline."""
    limit = _validate_limit(max_files)
    if not isinstance(baseline, dict) or baseline.get("version") != BASELINE_VERSION:
        raise ValueError("Unsupported or malformed baseline")
    expected = baseline.get("files")
    if not isinstance(expected, dict) or len(expected) > limit:
        raise ValueError("Malformed baseline file map")
    for name, digest in expected.items():
        if (not isinstance(name, str) or not name or name.startswith("/")
                or "\\\\" in name or any(part in {"", ".", ".."} for part in name.split("/"))):
            raise ValueError("Baseline contains an unsafe relative path")
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("Baseline contains an invalid SHA-256 digest")

    root = Path(workspace).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(str(root))
    current = _scan(root, limit)
    expected_names, current_names = set(expected), set(current)
    changed = sorted(name for name in expected_names & current_names if expected[name] != current[name])
    return {
        "added": sorted(current_names - expected_names),
        "modified": changed,
        "deleted": sorted(expected_names - current_names),
    }
