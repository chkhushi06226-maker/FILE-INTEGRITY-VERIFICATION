# File Integrity Verification (`fiv`)

A lightweight, zero-dependency Python CLI tool for generating cryptographic file manifests and detecting unauthorized modification, deletion, or addition of files.

## Features

- **Streaming cryptographic hashing** (`sha256`, `sha512`, `sha1`, `md5`, `blake2b`) with constant-time digest comparison.
- **Recursive directory scanning** with sensible default ignores (`.git`, `__pycache__`, `*.pyc`, `*.manifest.json`) and custom glob exclusions.
- **Validated JSON manifests** capturing version, algorithm, UTC timestamp, root path, ignore rules, and per-file size, mtime, and digest.
- **Structured verification reports** in both human-readable text and machine-readable JSON formats, detecting `modified`, `missing`, and `added` files.
- **Continuous watch mode** for real-time polling alerts.
- **CI-friendly exit codes** (`0` clean, `1` drift detected, `2` operational/schema error).

## Installation

Requires Python 3.10+. No third-party runtime dependencies are needed.

```bash
git clone https://github.com/chkhushi06226-maker/FILE-INTEGRITY-VERIFICATION.git
cd FILE-INTEGRITY-VERIFICATION
pip install -e .
```

You can also run it directly without installing via `python -m integrity`.

## Usage

### 1. Create a baseline manifest

```bash
fiv init ./my-folder --algo sha256 --ignore "*.log" --ignore "tmp/*"
```

By default, the manifest is saved to `./my-folder/.integrity.json`. Use `-o` to specify a custom path.

### 2. Verify against the baseline

```bash
# Human-readable summary
fiv verify ./my-folder

# Verbose output including unchanged files
fiv verify ./my-folder --verbose

# Machine-readable JSON output
fiv verify ./my-folder --json

# Treat newly added files as non-fatal
fiv verify ./my-folder --allow-added
```

### 3. Hash a single file

```bash
fiv hash path/to/file.bin --algo sha512
```

### 4. List manifest entries

```bash
fiv list ./my-folder/.integrity.json
```

### 5. Watch for changes continuously

```bash
fiv watch ./my-folder --interval 2.0
```

## Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success / all files match baseline |
| `1` | Integrity drift detected (modified, missing, or added in strict mode) |
| `2` | Invalid arguments, missing file/directory, or malformed manifest |

## Project Structure

```text
FILE-INTEGRITY-VERIFICATION/
├── .github/workflows/ci.yml   # Automated test matrix (Python 3.10–3.12)
├── integrity/
│   ├── __init__.py            # Public API exports
│   ├── __main__.py            # `python -m integrity` entry point
│   ├── cli.py                 # Argument parser and subcommand handlers
│   ├── hasher.py              # Streaming hashing and timing-safe comparison
│   ├── manifest.py            # Manifest model, persistence, and validation
│   ├── reporter.py            # Text and JSON formatting helpers
│   ├── scanner.py             # Recursive traversal and glob ignore filters
│   ├── verifier.py            # Baseline diffing and report generation
│   └── watcher.py             # Continuous polling monitor
├── tests/
│   ├── test_cli.py            # End-to-end CLI integration tests
│   ├── test_hasher.py         # Hashing unit tests
│   ├── test_manifest.py       # Manifest schema & roundtrip tests
│   ├── test_scanner.py        # Directory scanner tests
│   └── test_verifier.py       # Verification, reporting & watcher tests
├── LICENSE
├── pyproject.toml
└── README.md
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
