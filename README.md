# File Integrity Verification (`fiv`)

A lightweight, zero-dependency Python CLI tool for generating cryptographic file manifests, signing baselines, and detecting unauthorized modification, deletion, or addition of files.

## Features

- **Streaming cryptographic hashing** (`sha256`, `sha512`, `sha1`, `md5`, `blake2b`) with constant-time digest comparison.
- **Recursive directory scanning** with default ignores (`.git`, `__pycache__`, `*.pyc`, `*.manifest.json`), custom globs, and `.fivignore` files.
- **Validated JSON manifests** capturing version, algorithm, UTC timestamp, root path, ignore rules, and per-file size, `mtime_ns`, and digest.
- **Detached HMAC-SHA256 signing** (`sign` / `check-sig`) to protect baseline manifests from tampering.
- **Multiple report formats**: terminal text, JSON, CSV, and standalone HTML (with `--output-report`).
- **Quick metadata mode** (`--quick`) to skip re-hashing unchanged size + `mtime_ns`.
- **Offline manifest tools**: refresh baselines (`update`), compare two snapshots (`diff`), and find duplicate files (`duplicates`).
- **Continuous watch mode** for real-time polling alerts.
- **CI-friendly exit codes** (`0` clean, `1` drift/duplicates/invalid signature, `2` operational/schema error).

## Installation

Requires Python 3.10+. No third-party runtime dependencies are needed.

```bash
git clone https://github.com/chkhushi06226-maker/FILE-INTEGRITY-VERIFICATION.git
cd FILE-INTEGRITY-VERIFICATION
pip install -e .
```

You can also run it directly without installing via `python -m integrity`.

## Usage

### Create & Update a Baseline Manifest

```bash
# Initialize a new baseline
fiv init ./my-folder --algo sha256 --ignore "*.log"

# Refresh an existing baseline in place
fiv update ./my-folder/.integrity.json
```

Drop a `.fivignore` file in your target directory (see [`.fivignore.example`](.fivignore.example)) to keep exclusion rules alongside your files.

### Verify Against the Baseline

```bash
# Terminal summary (with unchanged files)
fiv verify ./my-folder --verbose

# Fast check using size + mtime_ns pre-check
fiv verify ./my-folder --quick

# Export CSV or standalone HTML report
fiv verify ./my-folder --format csv --output-report report.csv
fiv verify ./my-folder --format html --output-report report.html

# Machine-readable JSON output
fiv verify ./my-folder --json

# Treat newly added files as non-fatal
fiv verify ./my-folder --allow-added
```

### Sign & Verify Manifest Authenticity

```bash
export FIV_SIGNING_KEY="your-secret-key"
fiv sign ./my-folder/.integrity.json
fiv check-sig ./my-folder/.integrity.json

# Or pass a key file
fiv sign ./my-folder/.integrity.json --key-file ./signing.key
fiv check-sig ./my-folder/.integrity.json --key-file ./signing.key
```

### Compare Manifests, Find Duplicates, Hash & Watch

```bash
# Compare two saved manifests offline
fiv diff baseline-old.json baseline-new.json --format text

# Detect duplicate files in a directory or manifest
fiv duplicates ./my-folder
fiv duplicates ./my-folder/.integrity.json

# Hash a single file
fiv hash path/to/file.bin --algo sha512

# List manifest entries
fiv list ./my-folder/.integrity.json

# Watch for changes continuously
fiv watch ./my-folder --interval 2.0
```

## Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success / clean / valid signature / no duplicates |
| `1` | Drift detected / invalid signature / duplicate files found |
| `2` | Invalid arguments, missing file/directory, missing key, or malformed manifest |

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

See [CHANGELOG.md](CHANGELOG.md) for release notes.

## License

MIT License — see [LICENSE](LICENSE).
