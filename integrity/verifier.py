"""Baseline comparison and file integrity verification engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from integrity.hasher import compute_file_hash, constant_time_compare
from integrity.manifest import Manifest
from integrity.scanner import scan_directory


@dataclass(frozen=True)
class FileDiff:
    """Detailed change record for a single file."""

    path: str
    status: str  # "modified", "missing", or "added"
    expected_digest: str | None = None
    actual_digest: str | None = None
    expected_size: int | None = None
    actual_size: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "status": self.status,
            "expected_digest": self.expected_digest,
            "actual_digest": self.actual_digest,
            "expected_size": self.expected_size,
            "actual_size": self.actual_size,
        }


@dataclass
class VerificationReport:
    """Aggregated outcome of comparing a directory against a baseline manifest."""

    root: str
    algorithm: str
    total_baseline: int
    ok_files: list[str] = field(default_factory=list)
    modified: list[FileDiff] = field(default_factory=list)
    missing: list[FileDiff] = field(default_factory=list)
    added: list[FileDiff] = field(default_factory=list)

    @property
    def is_clean(self) -> bool:
        """Return True if no files were modified, deleted, or added."""
        return not (self.modified or self.missing or self.added)

    def has_integrity_failure(self, strict: bool = True) -> bool:
        """Determine whether verification should be treated as a failure.

        When ``strict`` is False, newly added files are reported as warnings
        rather than integrity failures.
        """
        if self.modified or self.missing:
            return True
        return strict and bool(self.added)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "algorithm": self.algorithm,
            "is_clean": self.is_clean,
            "summary": {
                "baseline_files": self.total_baseline,
                "ok": len(self.ok_files),
                "modified": len(self.modified),
                "missing": len(self.missing),
                "added": len(self.added),
            },
            "modified": [item.to_dict() for item in self.modified],
            "missing": [item.to_dict() for item in self.missing],
            "added": [item.to_dict() for item in self.added],
        }


def verify_directory(
    manifest: Manifest,
    root: str | Path | None = None,
    ignore_patterns: Iterable[str] | None = None,
    follow_symlinks: bool = False,
    quick: bool = False,
) -> VerificationReport:
    """Compare current files under ``root`` against a saved ``Manifest``.

    When ``quick`` is True, files whose byte size and nanosecond modification
    time match the manifest are assumed unchanged without re-hashing.
    """
    target_root = Path(root).resolve() if root is not None else Path(manifest.root).resolve()

    combined_ignores = list(manifest.ignore_patterns)
    if ignore_patterns is not None:
        combined_ignores.extend(ignore_patterns)

    current_files = scan_directory(
        target_root,
        ignore_patterns=combined_ignores,
        follow_symlinks=follow_symlinks,
    )
    current_map = {item.relative_path: item for item in current_files}

    report = VerificationReport(
        root=str(target_root),
        algorithm=manifest.algorithm,
        total_baseline=len(manifest.entries),
    )

    for rel_path, expected in sorted(manifest.entries.items()):
        current = current_map.get(rel_path)
        if current is None:
            report.missing.append(
                FileDiff(
                    path=rel_path,
                    status="missing",
                    expected_digest=expected.digest,
                    expected_size=expected.size,
                )
            )
            continue

        if quick and current.size == expected.size and current.mtime_ns == expected.mtime_ns:
            report.ok_files.append(rel_path)
            continue

        actual_digest = compute_file_hash(current.absolute_path, algorithm=manifest.algorithm)
        if constant_time_compare(expected.digest, actual_digest):
            report.ok_files.append(rel_path)
        else:
            report.modified.append(
                FileDiff(
                    path=rel_path,
                    status="modified",
                    expected_digest=expected.digest,
                    actual_digest=actual_digest,
                    expected_size=expected.size,
                    actual_size=current.size,
                )
            )

    for rel_path in sorted(current_map.keys() - manifest.entries.keys()):
        current = current_map[rel_path]
        actual_digest = compute_file_hash(current.absolute_path, algorithm=manifest.algorithm)
        report.added.append(
            FileDiff(
                path=rel_path,
                status="added",
                actual_digest=actual_digest,
                actual_size=current.size,
            )
        )

    return report
