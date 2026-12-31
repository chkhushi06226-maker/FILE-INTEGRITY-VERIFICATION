"""HMAC-SHA256 detached signing and verification for JSON manifests."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Final

from integrity.manifest import Manifest, ManifestError, load_manifest

SIGNATURE_SUFFIX: Final[str] = ".sig"


def canonical_manifest_bytes(manifest: Manifest) -> bytes:
    """Serialize a manifest deterministically for cryptographic signing."""
    payload = json.dumps(
        manifest.to_dict(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return payload.encode("utf-8")


def compute_manifest_signature(manifest: Manifest, key: bytes) -> str:
    """Return the hex HMAC-SHA256 signature for ``manifest``."""
    if not key:
        raise ValueError("Signing key must not be empty.")
    return hmac.new(key, canonical_manifest_bytes(manifest), hashlib.sha256).hexdigest()


def load_key_file(key_path: str | Path) -> bytes:
    """Read a signing key from disk."""
    path = Path(key_path)
    if not path.is_file():
        raise FileNotFoundError(f"Key file not found: {path}")
    data = path.read_bytes().strip()
    if not data:
        raise ValueError(f"Key file is empty: {path}")
    return data


def sign_manifest_file(
    manifest_path: str | Path,
    key: bytes,
    signature_path: str | Path | None = None,
) -> Path:
    """Generate and write a detached JSON HMAC signature sidecar file."""
    manifest = load_manifest(manifest_path)
    signature = compute_manifest_signature(manifest, key)
    target = (
        Path(signature_path)
        if signature_path is not None
        else Path(str(manifest_path) + SIGNATURE_SUFFIX)
    )
    record = {
        "algorithm": "hmac-sha256",
        "manifest": Path(manifest_path).name,
        "signed_at": datetime.now(timezone.utc).isoformat(),
        "signature": signature,
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return target


def verify_manifest_signature(
    manifest_path: str | Path,
    key: bytes,
    signature_path: str | Path | None = None,
) -> bool:
    """Verify a detached HMAC-SHA256 signature file against ``manifest_path``."""
    manifest = load_manifest(manifest_path)
    sig_file = (
        Path(signature_path)
        if signature_path is not None
        else Path(str(manifest_path) + SIGNATURE_SUFFIX)
    )
    if not sig_file.is_file():
        raise FileNotFoundError(f"Signature file not found: {sig_file}")

    try:
        record = json.loads(sig_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"Invalid JSON in signature file '{sig_file}': {exc}") from exc

    if not isinstance(record, dict) or record.get("algorithm") != "hmac-sha256":
        raise ManifestError("Unsupported or invalid signature record format.")

    expected_sig = record.get("signature")
    if not isinstance(expected_sig, str) or not expected_sig:
        raise ManifestError("Signature record missing 'signature' value.")

    actual_sig = compute_manifest_signature(manifest, key)
    return hmac.compare_digest(expected_sig.strip().lower(), actual_sig.lower())
