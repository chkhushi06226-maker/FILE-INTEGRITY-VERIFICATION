"""JSON manifest creation, serialization, and schema validation."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final, Iterable

from integrity.hasher import DEFAULT_ALGORITHM, compute_file_hash, normalize_algorithm
from integrity.scanner import scan_directory

MANIFEST_VERSION: Final[int] = 1


class ManifestError(ValueError):
    """Raised when a manifest file is malformed or fails validation."""


@dataclass(frozen=True)
class ManifestEntry:
    """Baseline hash and metadata record for one file."""

    path: str
    digest: str
    size: int
    mtime_ns: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "digest": self.digest,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "ManifestEntry":
        required_keys = ("path", "digest", "size", "mtime_ns")
        missing = [k for k in required_keys if k not in raw]
        if missing:
            raise ManifestError(f"Manifest entry missing required fields: {', '.join(missing)}")

        if not isinstance(raw["path"], str) or not raw["path"]:
            raise ManifestError("Manifest entry 'path' must be a non-empty string.")
        if not isinstance(raw["digest"], str) or not raw["digest"]:
            raise ManifestError("Manifest entry 'digest' must be a non-empty string.")
        if not isinstance(raw["size"], int) or raw["size"] < 0:
            raise ManifestError("Manifest entry 'size' must be a non-negative integer.")
        if not isinstance(raw["mtime_ns"], int) or raw["mtime_ns"] < 0:
            raise ManifestError("Manifest entry 'mtime_ns' must be a non-negative integer.")

        return cls(
            path=raw["path"],
            digest=raw["digest"].lower(),
            size=raw["size"],
            mtime_ns=raw["mtime_ns"],
        )


@dataclass(frozen=True)
class Manifest:
    """Complete integrity baseline snapshot for a directory."""

    version: int
    algorithm: str
    created_at: str
    root: str
    ignore_patterns: tuple[str, ...]
    entries: dict[str, ManifestEntry]

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "algorithm": self.algorithm,
            "created_at": self.created_at,
            "root": self.root,
            "ignore_patterns": list(self.ignore_patterns),
            "files": {
                rel_path: entry.to_dict()
                for rel_path, entry in sorted(self.entries.items())
            },
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Manifest":
        if not isinstance(raw, dict):
            raise ManifestError("Manifest root must be a JSON object.")

        version = raw.get("version")
        if version != MANIFEST_VERSION:
            raise ManifestError(f"Unsupported manifest version: {version!r} (expected {MANIFEST_VERSION}).")

        algorithm = raw.get("algorithm")
        if not isinstance(algorithm, str):
            raise ManifestError("Manifest 'algorithm' must be a string.")
        algorithm = normalize_algorithm(algorithm)

        created_at = raw.get("created_at")
        if not isinstance(created_at, str) or not created_at:
            raise ManifestError("Manifest 'created_at' must be a non-empty string.")

        root = raw.get("root")
        if not isinstance(root, str) or not root:
            raise ManifestError("Manifest 'root' must be a non-empty string.")

        ignore_raw = raw.get("ignore_patterns", [])
        if not isinstance(ignore_raw, list) or not all(isinstance(x, str) for x in ignore_raw):
            raise ManifestError("Manifest 'ignore_patterns' must be a list of strings.")

        files_raw = raw.get("files")
        if not isinstance(files_raw, dict):
            raise ManifestError("Manifest 'files' must be a JSON object mapping paths to entries.")

        entries: dict[str, ManifestEntry] = {}
        for key, item in files_raw.items():
            if not isinstance(item, dict):
                raise ManifestError(f"Manifest entry for '{key}' must be an object.")
            entry = ManifestEntry.from_dict(item)
            if entry.path != key:
                raise ManifestError(f"Manifest key '{key}' does not match entry path '{entry.path}'.")
            entries[key] = entry

        return cls(
            version=version,
            algorithm=algorithm,
            created_at=created_at,
            root=root,
            ignore_patterns=tuple(ignore_raw),
            entries=entries,
        )


def build_manifest(
    root: str | Path,
    algorithm: str = DEFAULT_ALGORITHM,
    ignore_patterns: Iterable[str] | None = None,
    follow_symlinks: bool = False,
) -> Manifest:
    """Scan ``root`` and compute a baseline ``Manifest`` for every discovered file."""
    root_path = Path(root).resolve()
    algo = normalize_algorithm(algorithm)
    extra_ignores = tuple(ignore_patterns) if ignore_patterns is not None else ()

    scanned_files = scan_directory(
        root_path,
        ignore_patterns=extra_ignores,
        follow_symlinks=follow_symlinks,
    )

    entries: dict[str, ManifestEntry] = {}
    for item in scanned_files:
        digest = compute_file_hash(item.absolute_path, algorithm=algo)
        entries[item.relative_path] = ManifestEntry(
            path=item.relative_path,
            digest=digest,
            size=item.size,
            mtime_ns=item.mtime_ns,
        )

    return Manifest(
        version=MANIFEST_VERSION,
        algorithm=algo,
        created_at=datetime.now(timezone.utc).isoformat(),
        root=str(root_path),
        ignore_patterns=extra_ignores,
        entries=entries,
    )


def save_manifest(manifest: Manifest, output_path: str | Path) -> Path:
    """Write ``manifest`` as formatted UTF-8 JSON to ``output_path``."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(manifest.to_dict(), indent=2) + "\n", encoding="utf-8")
    return target


def load_manifest(manifest_path: str | Path) -> Manifest:
    """Read, parse, and validate a JSON manifest file."""
    path = Path(manifest_path)
    if not path.exists():
        raise FileNotFoundError(f"Manifest file not found: {path}")

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"Invalid JSON in manifest '{path}': {exc}") from exc

    return Manifest.from_dict(raw)
