"""Human-readable and JSON report formatting utilities."""

from __future__ import annotations

import json

from integrity.manifest import Manifest
from integrity.verifier import VerificationReport


def _short_digest(digest: str | None, length: int = 12) -> str:
    if not digest:
        return "-"
    return digest[:length] + "..." if len(digest) > length else digest


def format_report_text(report: VerificationReport, verbose: bool = False) -> str:
    """Format a ``VerificationReport`` as a concise terminal-friendly summary."""
    lines: list[str] = [
        f"Integrity Check: {report.root}",
        f"Algorithm:       {report.algorithm.upper()}",
        f"Baseline files:  {report.total_baseline}",
        (
            f"Summary:         {len(report.ok_files)} ok, "
            f"{len(report.modified)} modified, "
            f"{len(report.missing)} missing, "
            f"{len(report.added)} added"
        ),
    ]

    if report.is_clean:
        lines.append("Status:          PASSED (all files match baseline)")
        if verbose and report.ok_files:
            lines.append("\nVerified files:")
            for rel_path in report.ok_files:
                lines.append(f"  [OK]       {rel_path}")
        return "\n".join(lines)

    lines.append("Status:          DRIFT DETECTED")

    if report.modified:
        lines.append("\nModified files:")
        for item in report.modified:
            lines.append(
                f"  [MODIFIED] {item.path} "
                f"(expected {_short_digest(item.expected_digest)}, "
                f"got {_short_digest(item.actual_digest)})"
            )

    if report.missing:
        lines.append("\nMissing files:")
        for item in report.missing:
            lines.append(f"  [MISSING]  {item.path}")

    if report.added:
        lines.append("\nAdded files:")
        for item in report.added:
            lines.append(f"  [ADDED]    {item.path} ({_short_digest(item.actual_digest)})")

    if verbose and report.ok_files:
        lines.append("\nUnchanged files:")
        for rel_path in report.ok_files:
            lines.append(f"  [OK]       {rel_path}")

    return "\n".join(lines)


def format_report_json(report: VerificationReport) -> str:
    """Serialize a ``VerificationReport`` as pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2)


def format_manifest_list(manifest: Manifest) -> str:
    """Format manifest entries as aligned text lines."""
    lines = [
        f"Manifest root: {manifest.root}",
        f"Algorithm:     {manifest.algorithm.upper()}",
        f"Created at:    {manifest.created_at}",
        f"Total files:   {len(manifest.entries)}",
        "",
    ]
    for rel_path, entry in sorted(manifest.entries.items()):
        lines.append(f"{entry.digest}  {entry.size:>10}  {rel_path}")
    return "\n".join(lines)
