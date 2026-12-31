"""Unit and integration tests for v1.1 features."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from integrity.cli import main
from integrity.diff import compare_manifests
from integrity.duplicates import find_duplicates_in_directory, find_duplicates_in_manifest
from integrity.manifest import build_manifest, save_manifest
from integrity.reporter import format_duplicates_text, format_report_csv, format_report_html
from integrity.scanner import load_ignore_file, scan_directory
from integrity.verifier import verify_directory


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(args)
    return code, stdout.getvalue(), stderr.getvalue()


class TestExtras(unittest.TestCase):
    def test_fivignore_file_loading_and_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".fivignore").write_text("# Ignore temp files\n*.tmp\n\ncache\n", encoding="utf-8")
            (root / "keep.txt").write_text("ok", encoding="utf-8")
            (root / "skip.tmp").write_text("no", encoding="utf-8")
            cache = root / "cache"
            cache.mkdir()
            (cache / "blob.bin").write_bytes(b"123")

            self.assertEqual(load_ignore_file(root), ("*.tmp", "cache"))
            scanned = scan_directory(root)
            self.assertEqual([f.relative_path for f in scanned], [".fivignore", "keep.txt"])

    def test_quick_mode_skips_rehash_when_metadata_matches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "file.txt"
            target.write_text("hello", encoding="utf-8")
            manifest = build_manifest(root)

            with mock.patch("integrity.verifier.compute_file_hash") as mock_hash:
                report = verify_directory(manifest, root, quick=True)
                mock_hash.assert_not_called()
            self.assertTrue(report.is_clean)

    def test_compare_manifests_and_algorithm_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("v1", encoding="utf-8")
            m1 = build_manifest(root, algorithm="sha256")
            (root / "a.txt").write_text("v2", encoding="utf-8")
            (root / "b.txt").write_text("new", encoding="utf-8")
            m2 = build_manifest(root, algorithm="sha256")

            report = compare_manifests(m1, m2)
            self.assertEqual([d.path for d in report.modified], ["a.txt"])
            self.assertEqual([d.path for d in report.added], ["b.txt"])

            m_sha512 = build_manifest(root, algorithm="sha512")
            with self.assertRaises(ValueError):
                compare_manifests(m1, m_sha512)

    def test_csv_and_html_exporters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "note<1>.txt"
            f.write_text("old", encoding="utf-8")
            manifest = build_manifest(root)
            f.write_text("new", encoding="utf-8")
            report = verify_directory(manifest, root)

            csv_out = format_report_csv(report)
            self.assertIn("status,path,expected_digest", csv_out)
            self.assertIn("modified,note<1>.txt", csv_out)

            html_out = format_report_html(report)
            self.assertIn("DRIFT DETECTED", html_out)
            self.assertIn("note&lt;1&gt;.txt", html_out)

    def test_duplicate_detection_directory_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "one.txt").write_text("same-payload", encoding="utf-8")
            (root / "two.txt").write_text("same-payload", encoding="utf-8")
            (root / "unique.txt").write_text("different", encoding="utf-8")

            dir_dups = find_duplicates_in_directory(root)
            self.assertEqual(len(dir_dups), 1)
            self.assertEqual(dir_dups[0].paths, ("one.txt", "two.txt"))
            self.assertIn("Group 1", format_duplicates_text(dir_dups))

            manifest = build_manifest(root)
            man_dups = find_duplicates_in_manifest(manifest)
            self.assertEqual(man_dups, dir_dups)

    def test_cli_update_diff_duplicates_sign_and_check_sig(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            root.mkdir()
            (root / "a.txt").write_text("dup", encoding="utf-8")
            (root / "b.txt").write_text("dup", encoding="utf-8")
            m1 = Path(tmp) / "m1.json"
            m2 = Path(tmp) / "m2.json"

            self.assertEqual(_run_cli(["init", str(root), "-o", str(m1)])[0], 0)
            save_manifest(build_manifest(root), m2)

            code, out, _ = _run_cli(["duplicates", str(m1)])
            self.assertEqual(code, 1)
            self.assertIn("a.txt", out)

            (root / "c.txt").write_text("added", encoding="utf-8")
            self.assertEqual(_run_cli(["update", str(m2)])[0], 0)
            code, out, _ = _run_cli(["diff", str(m1), str(m2), "--format", "json"])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["summary"]["added"], 1)

            with mock.patch.dict(os.environ, {"FIV_SIGNING_KEY": "test-env-secret"}):
                self.assertEqual(_run_cli(["sign", str(m2)])[0], 0)
                self.assertEqual(_run_cli(["check-sig", str(m2)])[0], 0)

            html_file = Path(tmp) / "report.html"
            code, out, _ = _run_cli(
                ["verify", str(root), "-m", str(m1), "--format", "html", "--output-report", str(html_file)]
            )
            self.assertEqual(code, 1)
            self.assertTrue(html_file.is_file())
            self.assertIn("report.html", out)


if __name__ == "__main__":
    unittest.main()
