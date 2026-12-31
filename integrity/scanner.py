"""Recursive directory scanning and ignore-pattern filtering."""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Iterable

DEFAULT_IGNORE_PATTERNS: Final[tuple[str, ...]] = (
    ".git",
    ".git/*",
    "__pycache__",
    "__pycache__/*",
    "*.pyc",
    ".DS_Store",
    "Thumbs.db",
    ".integrity.json",
    "*.manifest.json",
)


@dataclass(frozen=True)
class ScannedFile:
    """Metadata for a single file discovered during a directory scan."""

    relative_path: str
    absolute_path: Path
    size: int
    mtime_ns: int


def is_ignored(relative_posix_path: str, patterns: Iterable[str]) -> bool:
    """Return True if a relative POSIX path matches any glob ignore pattern."""
    parts = relative_posix_path.split("/")
    filename = parts[-1]

    for pattern in patterns:
        pat = pattern.strip()
        if not pat:
            continue
        if fnmatch.fnmatch(relative_posix_path, pat):
            return True
        if fnmatch.fnmatch(filename, pat):
            return True
        if any(fnmatch.fnmatch(part, pat) for part in parts[:-1]):
            return True
    return False


DEFAULT_IGNORE_FILE: Final[str] = ".fivignore"


def load_ignore_file(root: str | Path, filename: str = DEFAULT_IGNORE_FILE) -> tuple[str, ...]:
    """Load glob ignore patterns from ``<root>/<filename>`` if it exists.

    Blank lines and lines starting with ``#`` are ignored.
    """
    ignore_path = Path(root) / filename
    if not ignore_path.is_file():
        return ()

    patterns: list[str] = []
    for raw_line in ignore_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return tuple(patterns)


def scan_directory(
    root: str | Path,
    ignore_patterns: Iterable[str] | None = None,
    follow_symlinks: bool = False,
    use_ignore_file: bool = True,
) -> list[ScannedFile]:
    """Walk ``root`` recursively and return sorted metadata entries for all files.

    Raises:
        FileNotFoundError: If ``root`` does not exist.
        NotADirectoryError: If ``root`` is not a directory.
    """
    root_path = Path(root).resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"Directory not found: {root_path}")
    if not root_path.is_dir():
        raise NotADirectoryError(f"Expected a directory: {root_path}")

    patterns = tuple(DEFAULT_IGNORE_PATTERNS)
    if use_ignore_file:
        patterns = patterns + load_ignore_file(root_path)
    if ignore_patterns is not None:
        patterns = patterns + tuple(ignore_patterns)

    discovered: list[ScannedFile] = []

    for current_dir, dirnames, filenames in os.walk(root_path, followlinks=follow_symlinks):
        current_path = Path(current_dir)
        rel_dir = current_path.relative_to(root_path)

        # Prune ignored directories early to avoid unnecessary traversal.
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            rel_subdir = (rel_dir / dirname).as_posix() if rel_dir != Path(".") else dirname
            if not is_ignored(rel_subdir + "/", patterns) and not is_ignored(rel_subdir, patterns):
                kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            full_path = current_path / filename
            if full_path.is_symlink() and not follow_symlinks:
                continue

            rel_file = (rel_dir / filename).as_posix() if rel_dir != Path(".") else filename
            if is_ignored(rel_file, patterns):
                continue

            stat = full_path.stat()
            discovered.append(
                ScannedFile(
                    relative_path=rel_file,
                    absolute_path=full_path,
                    size=stat.st_size,
                    mtime_ns=stat.st_mtime_ns,
                )
            )

    discovered.sort(key=lambda item: item.relative_path)
    return discovered
