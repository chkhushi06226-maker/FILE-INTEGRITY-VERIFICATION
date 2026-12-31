"""Command-line interface for File Integrity Verification."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from integrity import __version__
from integrity.hasher import DEFAULT_ALGORITHM, SUPPORTED_ALGORITHMS, compute_file_hash
from integrity.manifest import (
    ManifestError,
    build_manifest,
    load_manifest,
    save_manifest,
)
from integrity.reporter import (
    format_manifest_list,
    format_report_json,
    format_report_text,
)
from integrity.verifier import verify_directory
from integrity.watcher import watch_directory

DEFAULT_MANIFEST_NAME = ".integrity.json"


def _add_ignore_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-i",
        "--ignore",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Glob pattern to exclude (can be passed multiple times).",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argument parser with all subcommands."""
    parser = argparse.ArgumentParser(
        prog="fiv",
        description="Generate cryptographic manifests and verify file integrity.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # init
    init_parser = subparsers.add_parser(
        "init",
        help="Create a baseline integrity manifest for a directory.",
    )
    init_parser.add_argument("directory", help="Target directory to hash.")
    init_parser.add_argument(
        "-o",
        "--output",
        help=f"Output manifest path (default: <directory>/{DEFAULT_MANIFEST_NAME}).",
    )
    init_parser.add_argument(
        "-a",
        "--algo",
        default=DEFAULT_ALGORITHM,
        choices=SUPPORTED_ALGORITHMS,
        help=f"Hash algorithm to use (default: {DEFAULT_ALGORITHM}).",
    )
    init_parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links while scanning.",
    )
    _add_ignore_arg(init_parser)

    # verify
    verify_parser = subparsers.add_parser(
        "verify",
        help="Verify a directory against a baseline manifest.",
    )
    verify_parser.add_argument(
        "directory",
        nargs="?",
        help="Directory to verify (defaults to manifest root).",
    )
    verify_parser.add_argument(
        "-m",
        "--manifest",
        help=f"Manifest path (default: <directory>/{DEFAULT_MANIFEST_NAME}).",
    )
    verify_parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    verify_parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Include unchanged files in text output.",
    )
    verify_parser.add_argument(
        "--allow-added",
        action="store_true",
        help="Exit 0 even if newly added files are present (only fail on modified/missing).",
    )
    verify_parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links while scanning.",
    )
    _add_ignore_arg(verify_parser)

    # hash
    hash_parser = subparsers.add_parser(
        "hash",
        help="Compute the cryptographic hash of a single file.",
    )
    hash_parser.add_argument("file", help="Path to the file to hash.")
    hash_parser.add_argument(
        "-a",
        "--algo",
        default=DEFAULT_ALGORITHM,
        choices=SUPPORTED_ALGORITHMS,
        help=f"Hash algorithm to use (default: {DEFAULT_ALGORITHM}).",
    )

    # list
    list_parser = subparsers.add_parser(
        "list",
        help="Display all files recorded in a manifest.",
    )
    list_parser.add_argument(
        "manifest",
        nargs="?",
        default=DEFAULT_MANIFEST_NAME,
        help=f"Path to manifest file (default: {DEFAULT_MANIFEST_NAME}).",
    )

    # watch
    watch_parser = subparsers.add_parser(
        "watch",
        help="Continuously monitor a directory against a baseline manifest.",
    )
    watch_parser.add_argument(
        "directory",
        nargs="?",
        help="Directory to monitor (defaults to manifest root).",
    )
    watch_parser.add_argument(
        "-m",
        "--manifest",
        help=f"Manifest path (default: <directory>/{DEFAULT_MANIFEST_NAME}).",
    )
    watch_parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="Polling interval in seconds (default: 2.0).",
    )
    _add_ignore_arg(watch_parser)

    return parser


def _resolve_manifest_path(directory: str | None, manifest_arg: str | None) -> Path:
    if manifest_arg:
        return Path(manifest_arg)
    if directory:
        return Path(directory) / DEFAULT_MANIFEST_NAME
    return Path(DEFAULT_MANIFEST_NAME)


def _cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.directory)
    output_path = Path(args.output) if args.output else root / DEFAULT_MANIFEST_NAME
    manifest = build_manifest(
        root=root,
        algorithm=args.algo,
        ignore_patterns=args.ignore,
        follow_symlinks=args.follow_symlinks,
    )
    saved = save_manifest(manifest, output_path)
    print(
        f"Created manifest: {saved} "
        f"({len(manifest.entries)} files, {manifest.algorithm.upper()})"
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    manifest_path = _resolve_manifest_path(args.directory, args.manifest)
    manifest = load_manifest(manifest_path)
    report = verify_directory(
        manifest=manifest,
        root=args.directory,
        ignore_patterns=args.ignore,
        follow_symlinks=args.follow_symlinks,
    )
    if args.json:
        print(format_report_json(report))
    else:
        print(format_report_text(report, verbose=args.verbose))

    strict = not args.allow_added
    return 1 if report.has_integrity_failure(strict=strict) else 0


def _cmd_hash(args: argparse.Namespace) -> int:
    digest = compute_file_hash(args.file, algorithm=args.algo)
    print(f"{digest}  {args.file}")
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    print(format_manifest_list(manifest))
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    manifest_path = _resolve_manifest_path(args.directory, args.manifest)
    manifest = load_manifest(manifest_path)
    target = args.directory or manifest.root
    print(f"Watching {target} every {args.interval}s (Ctrl+C to stop)...")

    def _alert(report):
        print("\n" + format_report_text(report), flush=True)

    watch_directory(
        manifest=manifest,
        root=args.directory,
        interval=args.interval,
        ignore_patterns=args.ignore,
        on_change=_alert,
    )
    print("\nStopped watching.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    handlers = {
        "init": _cmd_init,
        "verify": _cmd_verify,
        "hash": _cmd_hash,
        "list": _cmd_list,
        "watch": _cmd_watch,
    }

    try:
        return handlers[args.command](args)
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError, ManifestError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
