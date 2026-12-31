# Changelog

All notable changes to this project are documented in this file.

## [1.1.0] - 2026-12-31

### Added
- `.fivignore` file support for repository-local exclusion rules (plus `.fivignore.example`).
- `--quick` metadata pre-check mode in `verify` to skip re-hashing unchanged size + `mtime_ns`.
- Detached HMAC-SHA256 manifest signing (`sign`) and verification (`check-sig`) via `--key-file` or `FIV_SIGNING_KEY`.
- CSV and standalone HTML report exporters (`--format csv|html` and `--output-report`).
- Duplicate file detection (`duplicates`) for both directories and saved manifests.
- Offline manifest-to-manifest diffing (`diff`) and baseline refreshing (`update`).
- Unit and CLI integration tests covering all new modules and commands.

## [1.0.0] - 2026-12-31

### Added
- Initial release with streaming cryptographic hashing (`sha256`, `sha512`, `sha1`, `md5`, `blake2b`).
- Recursive directory scanning with glob ignore patterns and JSON manifest schema validation.
- CLI commands: `init`, `verify`, `hash`, `list`, and `watch`.
- GitHub Actions CI matrix for Python 3.10–3.12 and unit/integration test suite.
