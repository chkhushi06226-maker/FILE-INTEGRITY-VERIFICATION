"""End-to-end integration tests for the CLI."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from integrity.cli import main


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(args)
    return code, stdout.getvalue(), stderr.getvalue()


class TestCLI(unittest.TestCase):
    def test_init_list_verify_and_tamper_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "project"
            root.mkdir()
            secret = root / "secret.txt"
            secret.write_text("trusted content", encoding="utf-8")
            manifest_path = Path(tmp) / "baseline.json"

            code, out, _ = _run_cli(
                ["init", str(root), "-o", str(manifest_path), "--algo", "sha256"]
            )
            self.assertEqual(code, 0)
            self.assertIn("Created manifest", out)

            code, out, _ = _run_cli(["list", str(manifest_path)])
            self.assertEqual(code, 0)
            self.assertIn("secret.txt", out)

            code, out, _ = _run_cli(
                ["verify", str(root), "-m", str(manifest_path), "--json"]
            )
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertTrue(payload["is_clean"])

            secret.write_text("altered content", encoding="utf-8")
            code, out, _ = _run_cli(
                ["verify", str(root), "-m", str(manifest_path), "--json"]
            )
            self.assertEqual(code, 1)
            payload = json.loads(out)
            self.assertFalse(payload["is_clean"])
            self.assertEqual(payload["summary"]["modified"], 1)

    def test_hash_command_and_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "hello.txt"
            target.write_text("hello", encoding="utf-8")

            code, out, _ = _run_cli(["hash", str(target), "--algo", "sha512"])
            self.assertEqual(code, 0)
            self.assertIn("hello.txt", out)

            code, _, err = _run_cli(["hash", str(Path(tmp) / "nope.txt")])
            self.assertEqual(code, 2)
            self.assertIn("Error:", err)


if __name__ == "__main__":
    unittest.main()
