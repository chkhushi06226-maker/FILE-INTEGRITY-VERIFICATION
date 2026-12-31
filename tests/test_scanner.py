"""Unit tests for integrity.scanner."""

import tempfile
import unittest
from pathlib import Path

from integrity.scanner import is_ignored, scan_directory


class TestScanner(unittest.TestCase):
    def test_is_ignored_patterns(self) -> None:
        patterns = ["*.log", "build", "secrets/*.key"]
        self.assertTrue(is_ignored("app.log", patterns))
        self.assertTrue(is_ignored("logs/error.log", patterns))
        self.assertTrue(is_ignored("build/output.bin", patterns))
        self.assertTrue(is_ignored("secrets/prod.key", patterns))
        self.assertFalse(is_ignored("src/main.py", patterns))

    def test_scan_directory_sorted_and_filtered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "b.txt").write_text("beta", encoding="utf-8")
            (root / "a.txt").write_text("alpha", encoding="utf-8")
            (root / "debug.log").write_text("skip", encoding="utf-8")
            sub = root / "nested"
            sub.mkdir()
            (sub / "c.txt").write_text("gamma", encoding="utf-8")
            ignored_dir = root / "__pycache__"
            ignored_dir.mkdir()
            (ignored_dir / "mod.pyc").write_bytes(b"bytecode")

            results = scan_directory(root, ignore_patterns=["*.log"])
            paths = [entry.relative_path for entry in results]
            self.assertEqual(paths, ["a.txt", "b.txt", "nested/c.txt"])

    def test_scan_directory_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                scan_directory(root / "missing")
            f = root / "file.txt"
            f.write_text("hi", encoding="utf-8")
            with self.assertRaises(NotADirectoryError):
                scan_directory(f)


if __name__ == "__main__":
    unittest.main()
