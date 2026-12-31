"""Compare two saved integrity manifests without rescanning disk."""

from __future__ import annotations

from integrity.manifest import Manifest
from integrity.verifier import FileDiff, VerificationReport


def compare_manifests(baseline: Manifest, current: Manifest) -> VerificationReport:
    """Compute a ``VerificationReport`` between two saved ``Manifest`` objects.

    Raises:
        ValueError: If the two manifests were generated with different hash algorithms.
    """
    if baseline.algorithm != current.algorithm:
        raise ValueError(
            f"Algorithm mismatch: baseline uses '{baseline.algorithm}', "
            f"current uses '{current.algorithm}'."
        )

    report = VerificationReport(
        root=f"{baseline.root} -> {current.root}",
        algorithm=baseline.algorithm,
        total_baseline=len(baseline.entries),
    )

    for rel_path, expected in sorted(baseline.entries.items()):
        actual = current.entries.get(rel_path)
        if actual is None:
            report.missing.append(
                FileDiff(
                    path=rel_path,
                    status="missing",
                    expected_digest=expected.digest,
                    expected_size=expected.size,
                )
            )
            continue

        if expected.digest == actual.digest:
            report.ok_files.append(rel_path)
        else:
            report.modified.append(
                FileDiff(
                    path=rel_path,
                    status="modified",
                    expected_digest=expected.digest,
                    actual_digest=actual.digest,
                    expected_size=expected.size,
                    actual_size=actual.size,
                )
            )

    for rel_path in sorted(current.entries.keys() - baseline.entries.keys()):
        added_entry = current.entries[rel_path]
        report.added.append(
            FileDiff(
                path=rel_path,
                status="added",
                actual_digest=added_entry.digest,
                actual_size=added_entry.size,
            )
        )

    return report
