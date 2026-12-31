"""Duplicate file detection using file digests."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from integrity.hasher import DEFAULT_ALGORITHM, compute_file_hash
from integrity.manifest import Manifest
from integrity.scanner import scan_directory


@dataclass(frozen=True)
class DuplicateGroup:
    """Set of two or more files sharing identical size and digest."""

    digest: str
    size: int
    paths: tuple[str, ...]

    @property
    def wasted_bytes(self) -> int:
        """Bytes recoverable by keeping only one copy."""
        return self.size * max(0, len(self.paths) - 1)


def find_duplicates_in_manifest(manifest: Manifest) -> list[DuplicateGroup]:
    """Identify duplicate files recorded inside an existing ``Manifest``."""
    grouped: dict[tuple[int, str], list[str]] = defaultdict(list)
    for rel_path, entry in sorted(manifest.entries.items()):
        grouped[(entry.size, entry.digest)].append(rel_path)

    duplicates = [
        DuplicateGroup(digest=digest, size=size, paths=tuple(sorted(paths)))
        for (size, digest), paths in grouped.items()
        if len(paths) > 1
    ]
    duplicates.sort(key=lambda g: (-g.wasted_bytes, g.paths[0]))
    return duplicates


def find_duplicates_in_directory(
    root: str | Path,
    algorithm: str = DEFAULT_ALGORITHM,
    ignore_patterns: Iterable[str] | None = None,
) -> list[DuplicateGroup]:
    """Scan ``root`` and find duplicate files by size pre-filter then hashing."""
    scanned = scan_directory(root, ignore_patterns=ignore_patterns)
    by_size: dict[int, list] = defaultdict(list)
    for item in scanned:
        by_size[item.size].append(item)

    grouped: dict[tuple[int, str], list[str]] = defaultdict(list)
    for size, candidates in by_size.items():
        if len(candidates) < 2:
            continue
        for item in candidates:
            digest = compute_file_hash(item.absolute_path, algorithm=algorithm)
            grouped[(size, digest)].append(item.relative_path)

    duplicates = [
        DuplicateGroup(digest=digest, size=size, paths=tuple(sorted(paths)))
        for (size, digest), paths in grouped.items()
        if len(paths) > 1
    ]
    duplicates.sort(key=lambda g: (-g.wasted_bytes, g.paths[0]))
    return duplicates
