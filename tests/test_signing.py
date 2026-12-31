"""Unit tests for integrity.signing."""

import tempfile
import unittest
from pathlib import Path

from integrity.manifest import build_manifest, save_manifest
from integrity.signing import (
    compute_manifest_signature,
    load_key_file,
    sign_manifest_file,
    verify_manifest_signature,
)


class TestSigning(unittest.TestCase):
    def test_sign_and_verify_manifest_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "data"
            root.mkdir()
            (root / "report.txt").write_text("trusted", encoding="utf-8")
            manifest_path = Path(tmp) / "baseline.json"
            key_path = Path(tmp) / "secret.key"
            key_path.write_bytes(b"super-secret-signing-key\n")

            save_manifest(build_manifest(root), manifest_path)
            key = load_key_file(key_path)
            sig_path = sign_manifest_file(manifest_path, key)

            self.assertTrue(sig_path.is_file())
            self.assertTrue(verify_manifest_signature(manifest_path, key, sig_path))
            self.assertFalse(verify_manifest_signature(manifest_path, b"wrong-key", sig_path))

            # Tampering with the manifest invalidates the signature.
            manifest_path.write_text(
                manifest_path.read_text(encoding="utf-8").replace("report.txt", "evil.txt"),
                encoding="utf-8",
            )
            self.assertFalse(verify_manifest_signature(manifest_path, key, sig_path))

    def test_empty_key_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("a", encoding="utf-8")
            manifest = build_manifest(root)
            with self.assertRaises(ValueError):
                compute_manifest_signature(manifest, b"")


if __name__ == "__main__":
    unittest.main()
