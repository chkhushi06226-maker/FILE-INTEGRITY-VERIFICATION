"""File Integrity Verification toolkit."""

from integrity.diff import compare_manifests
from integrity.duplicates import (
    DuplicateGroup,
    find_duplicates_in_directory,
    find_duplicates_in_manifest,
)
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
from integrity.scanner import (
    DEFAULT_IGNORE_FILE,
    ScannedFile,
    is_ignored,
    load_ignore_file,
    scan_directory,
)
from integrity.signing import (
    SIGNATURE_SUFFIX,
    compute_manifest_signature,
    load_key_file,
    sign_manifest_file,
    verify_manifest_signature,
)
from integrity.verifier import FileDiff, VerificationReport, verify_directory

__all__ = [
    "DEFAULT_ALGORITHM",
    "DEFAULT_IGNORE_FILE",
    "MANIFEST_VERSION",
    "SIGNATURE_SUFFIX",
    "SUPPORTED_ALGORITHMS",
    "DuplicateGroup",
    "FileDiff",
    "Manifest",
    "ManifestEntry",
    "ManifestError",
    "ScannedFile",
    "VerificationReport",
    "build_manifest",
    "compare_manifests",
    "compute_bytes_hash",
    "compute_file_hash",
    "compute_manifest_signature",
    "constant_time_compare",
    "find_duplicates_in_directory",
    "find_duplicates_in_manifest",
    "is_ignored",
    "load_ignore_file",
    "load_key_file",
    "load_manifest",
    "save_manifest",
    "scan_directory",
    "sign_manifest_file",
    "verify_directory",
    "verify_manifest_signature",
]

__version__ = "1.1.0"
