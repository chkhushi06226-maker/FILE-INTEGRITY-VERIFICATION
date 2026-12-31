"""Unit tests for integrity.hasher."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from integrity.hasher import (
    DEFAULT_ALGORITHM,
    compute_bytes_hash,
    compute_file_hash,
    constant_time_compare,
    normalize_algorithm,
)


class TestHasher(unittest.TestCase):
    def test_normalize_algorithm_case_and_whitespace(self) -> None:
        self.assertEqual(normalize_algorithm("  SHA256 "), "sha256")
        self.assertEqual(normalize_algorithm("Blake2B"), "blake2b")

    def test_normalize_algorithm_rejects_unknown(self) -> None:
        with self.assertRaises(ValueError):
            normalize_algorithm("not-a-hash")

    def test_compute_bytes_hash_matches_hashlib(self) -> None:
        payload = b"file-integrity-verification"
        expected = hashlib.sha256(payload).hexdigest()
        self.assertEqual(compute_bytes_hash(payload), expected)
        self.assertEqual(
            compute_bytes_hash(payload, algorithm="sha512"),
            hashlib.sha512(payload).hexdigest(),
        )

    def test_compute_file_hash_streaming_multiple_chunks(self) -> None:
        payload = b"A" * 2048 + b"B" * 513
        expected = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sample.bin"
            target.write_bytes(payload)
            self.assertEqual(
                compute_file_hash(target, algorithm=DEFAULT_ALGORITHM, chunk_size=128),
                expected,
            )

    def test_compute_file_hash_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                compute_file_hash(root / "missing.txt")
            with self.assertRaises(IsADirectoryError):
                compute_file_hash(root)
            sample = root / "file.txt"
            sample.write_text("ok", encoding="utf-8")
            with self.assertRaises(ValueError):
                compute_file_hash(sample, chunk_size=0)

    def test_constant_time_compare(self) -> None:
        digest = compute_bytes_hash(b"hello")
        self.assertTrue(constant_time_compare(digest, digest.upper()))
        self.assertFalse(constant_time_compare(digest, "0" * len(digest)))


if __name__ == "__main__":
    unittest.main()
