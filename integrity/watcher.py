"""Continuous polling watcher for real-time integrity monitoring."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Iterable

from integrity.manifest import Manifest
from integrity.verifier import VerificationReport, verify_directory


def _report_signature(report: VerificationReport) -> tuple:
    return (
        tuple((item.path, item.actual_digest) for item in report.modified),
        tuple(item.path for item in report.missing),
        tuple((item.path, item.actual_digest) for item in report.added),
    )


def watch_directory(
    manifest: Manifest,
    root: str | Path | None = None,
    interval: float = 2.0,
    ignore_patterns: Iterable[str] | None = None,
    on_change: Callable[[VerificationReport], None] | None = None,
    max_cycles: int | None = None,
) -> int:
    """Poll a directory against ``manifest`` and emit alerts when state changes.

    Args:
        manifest: Baseline manifest to verify against.
        root: Optional override root directory.
        interval: Seconds to sleep between polls.
        ignore_patterns: Extra glob patterns to exclude.
        on_change: Callback invoked whenever drift state changes.
        max_cycles: Optional limit on poll iterations (useful for testing).

    Returns:
        Total number of change events detected.
    """
    if interval <= 0:
        raise ValueError("Polling interval must be greater than zero.")

    last_signature: tuple | None = None
    change_events = 0
    cycles = 0

    try:
        while max_cycles is None or cycles < max_cycles:
            report = verify_directory(
                manifest=manifest,
                root=root,
                ignore_patterns=ignore_patterns,
            )
            signature = _report_signature(report)
            if last_signature is not None and signature != last_signature:
                change_events += 1
                if on_change is not None:
                    on_change(report)
            elif last_signature is None and not report.is_clean:
                change_events += 1
                if on_change is not None:
                    on_change(report)

            last_signature = signature
            cycles += 1

            if max_cycles is None or cycles < max_cycles:
                time.sleep(interval)
    except KeyboardInterrupt:
        pass

    return change_events
