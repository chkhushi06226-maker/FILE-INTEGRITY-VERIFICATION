"""File Integrity Verification toolkit."""

from integrity.hasher import (
    DEFAULT_ALGORITHM,
    SUPPORTED_ALGORITHMS,
    compute_bytes_hash,
    compute_file_hash,
    constant_time_compare,
)
from integrity.manifest import (
    MANIFEST_VERSION,
    Manifest,
    ManifestEntry,
    ManifestError,
    build_manifest,
    load_manifest,
    save_manifest,
)
from integrity.scanner import ScannedFile, is_ignored, scan_directory
from integrity.verifier import FileDiff, VerificationReport, verify_directory

__all__ = [
    "DEFAULT_ALGORITHM",
    "MANIFEST_VERSION",
    "SUPPORTED_ALGORITHMS",
    "FileDiff",
    "Manifest",
    "ManifestEntry",
    "ManifestError",
    "ScannedFile",
    "VerificationReport",
    "build_manifest",
    "compute_bytes_hash",
    "compute_file_hash",
    "constant_time_compare",
    "is_ignored",
    "load_manifest",
    "save_manifest",
    "scan_directory",
    "verify_directory",
]

__version__ = "1.0.0"
