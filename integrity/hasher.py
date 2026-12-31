"""Cryptographic hashing utilities with streaming reads."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Final

SUPPORTED_ALGORITHMS: Final[tuple[str, ...]] = ("sha256", "sha512", "sha1", "md5", "blake2b")
DEFAULT_ALGORITHM: Final[str] = "sha256"
DEFAULT_CHUNK_SIZE: Final[int] = 65536


def normalize_algorithm(algorithm: str) -> str:
    """Validate and normalize a hash algorithm name."""
    normalized = algorithm.strip().lower()
    if normalized not in SUPPORTED_ALGORITHMS:
        allowed = ", ".join(SUPPORTED_ALGORITHMS)
        raise ValueError(f"Unsupported algorithm '{algorithm}'. Choose from: {allowed}.")
    return normalized


def compute_bytes_hash(data: bytes, algorithm: str = DEFAULT_ALGORITHM) -> str:
    """Return the lowercase hexadecimal digest for an in-memory bytes buffer."""
    algo = normalize_algorithm(algorithm)
    hasher = hashlib.new(algo)
    hasher.update(data)
    return hasher.hexdigest()


def compute_file_hash(
    file_path: str | Path,
    algorithm: str = DEFAULT_ALGORITHM,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> str:
    """Compute a file digest using bounded-memory streaming reads.

    Raises:
        FileNotFoundError: If ``file_path`` does not exist.
        IsADirectoryError: If ``file_path`` points to a directory.
        ValueError: If ``algorithm`` is unsupported or ``chunk_size`` <= 0.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")

    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    if path.is_dir():
        raise IsADirectoryError(f"Expected a file but found directory: {path}")

    algo = normalize_algorithm(algorithm)
    hasher = hashlib.new(algo)

    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)

    return hasher.hexdigest()


def constant_time_compare(digest_a: str, digest_b: str) -> bool:
    """Compare two hexadecimal digests safely against timing side channels."""
    import hmac

    return hmac.compare_digest(digest_a.strip().lower(), digest_b.strip().lower())
