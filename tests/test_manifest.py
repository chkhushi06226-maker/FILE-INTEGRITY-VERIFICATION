"""Unit tests for integrity.manifest."""

import json
import tempfile
import unittest
from pathlib import Path

from integrity.manifest import (
    MANIFEST_VERSION,
    ManifestError,
    build_manifest,
    load_manifest,
    save_manifest,
)


class TestManifest(unittest.TestCase):
    def test_build_save_and_load_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "data"
            root.mkdir()
            (root / "doc.txt").write_text("integrity test", encoding="utf-8")
            manifest_path = Path(tmp) / "out" / "baseline.json"

            manifest = build_manifest(root, algorithm="sha256", ignore_patterns=["*.tmp"])
            self.assertEqual(manifest.version, MANIFEST_VERSION)
            self.assertEqual(manifest.algorithm, "sha256")
            self.assertEqual(list(manifest.entries.keys()), ["doc.txt"])

            save_manifest(manifest, manifest_path)
            loaded = load_manifest(manifest_path)

            self.assertEqual(loaded.version, manifest.version)
            self.assertEqual(loaded.algorithm, manifest.algorithm)
            self.assertEqual(loaded.ignore_patterns, ("*.tmp",))
            self.assertEqual(loaded.entries, manifest.entries)

    def test_load_manifest_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ManifestError):
                load_manifest(bad)

    def test_load_manifest_rejects_bad_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "schema.json"
            bad.write_text(
                json.dumps({"version": 99, "algorithm": "sha256", "files": {}}),
                encoding="utf-8",
            )
            with self.assertRaises(ManifestError):
                load_manifest(bad)

    def test_load_manifest_rejects_key_path_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "mismatch.json"
            bad.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "algorithm": "sha256",
                        "created_at": "2026-01-01T00:00:00+00:00",
                        "root": "/tmp",
                        "files": {
                            "a.txt": {
                                "path": "b.txt",
                                "digest": "abc",
                                "size": 1,
                                "mtime_ns": 1,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ManifestError):
                load_manifest(bad)


if __name__ == "__main__":
    unittest.main()
