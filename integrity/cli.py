"""Command-line interface for File Integrity Verification."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Sequence

from integrity import __version__
from integrity.diff import compare_manifests
from integrity.duplicates import find_duplicates_in_directory, find_duplicates_in_manifest
from integrity.hasher import DEFAULT_ALGORITHM, SUPPORTED_ALGORITHMS, compute_file_hash
from integrity.manifest import (
    ManifestError,
    build_manifest,
    load_manifest,
    save_manifest,
)
from integrity.reporter import (
    format_duplicates_text,
    format_manifest_list,
    format_report_csv,
    format_report_html,
    format_report_json,
    format_report_text,
)
from integrity.signing import load_key_file, sign_manifest_file, verify_manifest_signature
from integrity.verifier import verify_directory
from integrity.watcher import watch_directory

DEFAULT_MANIFEST_NAME = ".integrity.json"
DEFAULT_KEY_ENV = "FIV_SIGNING_KEY"


def _add_ignore_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-i",
        "--ignore",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Glob pattern to exclude (can be passed multiple times).",
    )


def _add_key_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-k",
        "--key-file",
        help="Path to a secret key file for HMAC-SHA256 signing.",
    )
    parser.add_argument(
        "--key-env",
        default=DEFAULT_KEY_ENV,
        help=f"Environment variable holding the secret key (default: {DEFAULT_KEY_ENV}).",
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

    # update
    update_parser = subparsers.add_parser(
        "update",
        help="Refresh an existing manifest using its recorded root, algorithm, and ignores.",
    )
    update_parser.add_argument(
        "manifest",
        nargs="?",
        default=DEFAULT_MANIFEST_NAME,
        help=f"Path to manifest file to update (default: {DEFAULT_MANIFEST_NAME}).",
    )
    update_parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links while scanning.",
    )
    _add_ignore_arg(update_parser)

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
        help="Shorthand for --format json.",
    )
    verify_parser.add_argument(
        "--format",
        choices=("text", "json", "csv", "html"),
        default="text",
        help="Report output format (default: text).",
    )
    verify_parser.add_argument(
        "--output-report",
        help="Write the formatted report to a file instead of stdout.",
    )
    verify_parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Include unchanged files in text output.",
    )
    verify_parser.add_argument(
        "--quick",
        action="store_true",
        help="Skip re-hashing files whose size and mtime_ns match the baseline.",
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

    # diff
    diff_parser = subparsers.add_parser(
        "diff",
        help="Compare two saved manifests without rescanning disk.",
    )
    diff_parser.add_argument("baseline", help="Path to the older baseline manifest.")
    diff_parser.add_argument("current", help="Path to the newer manifest.")
    diff_parser.add_argument(
        "--format",
        choices=("text", "json", "csv", "html"),
        default="text",
        help="Report output format (default: text).",
    )

    # duplicates
    dup_parser = subparsers.add_parser(
        "duplicates",
        help="Detect duplicate files in a directory or existing manifest.",
    )
    dup_parser.add_argument("target", help="Directory path or manifest JSON file.")
    dup_parser.add_argument(
        "-a",
        "--algo",
        default=DEFAULT_ALGORITHM,
        choices=SUPPORTED_ALGORITHMS,
        help=f"Hash algorithm when scanning a directory (default: {DEFAULT_ALGORITHM}).",
    )
    _add_ignore_arg(dup_parser)

    # sign
    sign_parser = subparsers.add_parser(
        "sign",
        help="Create a detached HMAC-SHA256 signature for a manifest.",
    )
    sign_parser.add_argument("manifest", help="Path to the manifest JSON file.")
    sign_parser.add_argument(
        "-o",
        "--output",
        help="Signature output path (default: <manifest>.sig).",
    )
    _add_key_args(sign_parser)

    # check-sig
    check_sig_parser = subparsers.add_parser(
        "check-sig",
        help="Verify a detached HMAC-SHA256 signature against a manifest.",
    )
    check_sig_parser.add_argument("manifest", help="Path to the manifest JSON file.")
    check_sig_parser.add_argument(
        "-s",
        "--signature",
        help="Signature file path (default: <manifest>.sig).",
    )
    _add_key_args(check_sig_parser)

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


def _resolve_signing_key(args: argparse.Namespace) -> bytes:
    if args.key_file:
        return load_key_file(args.key_file)
    env_val = os.environ.get(args.key_env)
    if env_val:
        return env_val.encode("utf-8")
    raise ValueError(
        f"Provide a signing key via --key-file or environment variable '{args.key_env}'."
    )


def _format_report(report, fmt: str, verbose: bool = False) -> str:
    if fmt == "json":
        return format_report_json(report)
    if fmt == "csv":
        return format_report_csv(report)
    if fmt == "html":
        return format_report_html(report)
    return format_report_text(report, verbose=verbose)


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


def _cmd_update(args: argparse.Namespace) -> int:
    existing = load_manifest(args.manifest)
    combined_ignores = list(existing.ignore_patterns) + list(args.ignore)
    refreshed = build_manifest(
        root=existing.root,
        algorithm=existing.algorithm,
        ignore_patterns=combined_ignores,
        follow_symlinks=args.follow_symlinks,
    )
    save_manifest(refreshed, args.manifest)
    print(
        f"Updated manifest: {args.manifest} "
        f"({len(refreshed.entries)} files, {refreshed.algorithm.upper()})"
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
        quick=args.quick,
    )
    fmt = "json" if args.json else args.format
    rendered = _format_report(report, fmt=fmt, verbose=args.verbose)
    if args.output_report:
        out_path = Path(args.output_report)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
        print(f"Wrote {fmt.upper()} report to: {out_path}")
    else:
        print(rendered)

    strict = not args.allow_added
    return 1 if report.has_integrity_failure(strict=strict) else 0


def _cmd_diff(args: argparse.Namespace) -> int:
    baseline = load_manifest(args.baseline)
    current = load_manifest(args.current)
    report = compare_manifests(baseline, current)
    print(_format_report(report, fmt=args.format))
    return 0 if report.is_clean else 1


def _cmd_duplicates(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if target.is_dir():
        groups = find_duplicates_in_directory(
            root=target,
            algorithm=args.algo,
            ignore_patterns=args.ignore,
        )
    else:
        manifest = load_manifest(target)
        groups = find_duplicates_in_manifest(manifest)
    print(format_duplicates_text(groups))
    return 1 if groups else 0


def _cmd_sign(args: argparse.Namespace) -> int:
    key = _resolve_signing_key(args)
    sig_path = sign_manifest_file(
        manifest_path=args.manifest,
        key=key,
        signature_path=args.output,
    )
    print(f"Signed manifest: {sig_path}")
    return 0


def _cmd_check_sig(args: argparse.Namespace) -> int:
    key = _resolve_signing_key(args)
    ok = verify_manifest_signature(
        manifest_path=args.manifest,
        key=key,
        signature_path=args.signature,
    )
    if ok:
        print("Signature VALID.")
        return 0
    print("Signature INVALID: manifest may have been modified.", file=sys.stderr)
    return 1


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
        "update": _cmd_update,
        "verify": _cmd_verify,
        "diff": _cmd_diff,
        "duplicates": _cmd_duplicates,
        "sign": _cmd_sign,
        "check-sig": _cmd_check_sig,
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
