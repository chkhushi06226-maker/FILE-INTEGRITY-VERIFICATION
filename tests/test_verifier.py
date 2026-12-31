"""Unit tests for integrity.verifier and integrity.watcher."""

import tempfile
import unittest
from pathlib import Path

from integrity.manifest import build_manifest
from integrity.reporter import format_report_json, format_report_text
from integrity.verifier import verify_directory
from integrity.watcher import watch_directory


class TestVerifier(unittest.TestCase):
    def test_verify_clean_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "file1.txt").write_text("one", encoding="utf-8")
            (root / "file2.txt").write_text("two", encoding="utf-8")

            manifest = build_manifest(root)
            report = verify_directory(manifest, root)

            self.assertTrue(report.is_clean)
            self.assertFalse(report.has_integrity_failure(strict=True))
            self.assertEqual(len(report.ok_files), 2)
            self.assertIn("PASSED", format_report_text(report, verbose=True))

    def test_verify_detects_modified_missing_and_added(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keep = root / "keep.txt"
            mod = root / "modify.txt"
            gone = root / "remove.txt"
            keep.write_text("steady", encoding="utf-8")
            mod.write_text("original", encoding="utf-8")
            gone.write_text("delete me", encoding="utf-8")

            manifest = build_manifest(root)

            mod.write_text("tampered!", encoding="utf-8")
            gone.unlink()
            (root / "extra.txt").write_text("unexpected", encoding="utf-8")

            report = verify_directory(manifest, root)
            self.assertFalse(report.is_clean)
            self.assertTrue(report.has_integrity_failure(strict=True))
            self.assertEqual(report.ok_files, ["keep.txt"])
            self.assertEqual([d.path for d in report.modified], ["modify.txt"])
            self.assertEqual([d.path for d in report.missing], ["remove.txt"])
            self.assertEqual([d.path for d in report.added], ["extra.txt"])

            text = format_report_text(report)
            self.assertIn("DRIFT DETECTED", text)
            self.assertIn("[MODIFIED]", text)
            self.assertIn("[MISSING]", text)
            self.assertIn("[ADDED]", text)
            self.assertIn('"is_clean": false', format_report_json(report))

    def test_allow_added_non_strict_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "base.txt").write_text("base", encoding="utf-8")
            manifest = build_manifest(root)
            (root / "new.txt").write_text("new file", encoding="utf-8")

            report = verify_directory(manifest, root)
            self.assertTrue(report.has_integrity_failure(strict=True))
            self.assertFalse(report.has_integrity_failure(strict=False))

    def test_watch_directory_detects_initial_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "config.ini"
            target.write_text("mode=safe", encoding="utf-8")
            manifest = build_manifest(root)

            target.write_text("mode=tampered", encoding="utf-8")
            events = []
            count = watch_directory(
                manifest=manifest,
                root=root,
                interval=0.01,
                on_change=events.append,
                max_cycles=1,
            )
            self.assertEqual(count, 1)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].modified[0].path, "config.ini")


if __name__ == "__main__":
    unittest.main()
