"""Human-readable, JSON, CSV, and HTML report formatting utilities."""

from __future__ import annotations

import csv
import html
import io
import json

from integrity.duplicates import DuplicateGroup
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


def format_report_csv(report: VerificationReport) -> str:
    """Serialize all changed files in a ``VerificationReport`` as CSV."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["status", "path", "expected_digest", "actual_digest", "expected_size", "actual_size"])
    for item in (*report.modified, *report.missing, *report.added):
        writer.writerow([
            item.status,
            item.path,
            item.expected_digest or "",
            item.actual_digest or "",
            "" if item.expected_size is None else item.expected_size,
            "" if item.actual_size is None else item.actual_size,
        ])
    return buffer.getvalue().rstrip("\r\n")


def format_report_html(report: VerificationReport) -> str:
    """Render a standalone HTML verification report with escaped values."""
    status_label = "PASSED" if report.is_clean else "DRIFT DETECTED"
    status_color = "#15803d" if report.is_clean else "#b91c1c"
    rows: list[str] = []
    for item in (*report.modified, *report.missing, *report.added):
        rows.append(
            "<tr>"
            f"<td>{html.escape(item.status.upper())}</td>"
            f"<td><code>{html.escape(item.path)}</code></td>"
            f"<td><code>{html.escape(_short_digest(item.expected_digest))}</code></td>"
            f"<td><code>{html.escape(_short_digest(item.actual_digest))}</code></td>"
            "</tr>"
        )
    table_body = "\n".join(rows) if rows else '<tr><td colspan="4">No drift detected.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Integrity Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #1f2937; }}
  h1 {{ margin-bottom: 0.25rem; }}
  .badge {{ display: inline-block; padding: 0.2rem 0.6rem; border-radius: 4px; color: #fff; background: {status_color}; font-weight: 600; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
  th, td {{ border: 1px solid #d1d5db; padding: 0.5rem 0.75rem; text-align: left; }}
  th {{ background: #f3f4f6; }}
</style>
</head>
<body>
  <h1>File Integrity Report</h1>
  <p><span class="badge">{status_label}</span></p>
  <p><strong>Root:</strong> <code>{html.escape(report.root)}</code></p>
  <p><strong>Algorithm:</strong> {html.escape(report.algorithm.upper())} | <strong>Baseline:</strong> {report.total_baseline} | <strong>OK:</strong> {len(report.ok_files)} | <strong>Modified:</strong> {len(report.modified)} | <strong>Missing:</strong> {len(report.missing)} | <strong>Added:</strong> {len(report.added)}</p>
  <table>
    <thead><tr><th>Status</th><th>Path</th><th>Expected</th><th>Actual</th></tr></thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
</body>
</html>"""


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


def format_duplicates_text(groups: list[DuplicateGroup]) -> str:
    """Format duplicate file groups for terminal display."""
    if not groups:
        return "No duplicate files found."

    total_wasted = sum(g.wasted_bytes for g in groups)
    lines = [
        f"Found {len(groups)} duplicate group(s) ({total_wasted} recoverable bytes):",
    ]
    for idx, group in enumerate(groups, start=1):
        lines.append(
            f"\nGroup {idx}: {_short_digest(group.digest)} "
            f"({group.size} bytes each, {len(group.paths)} copies)"
        )
        for path in group.paths:
            lines.append(f"  - {path}")
    return "\n".join(lines)
