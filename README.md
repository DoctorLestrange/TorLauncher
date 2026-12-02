# TorLauncher (`tor-fetcher`)

[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-blue.svg)](#features)

A lightweight, security-focused Python 3.13 CLI and standalone launcher that discovers, downloads, verifies, caches, and optionally launches the latest official stable **Tor Browser** for Windows, macOS, and Linux.

---

## Features

- **Official Per-Platform Release Discovery:** Queries `https://aus1.torproject.org/torbrowser/update_3/release/download-<platform>.json` directly (no deprecated `downloads.json` or fragile HTML scraping).
- **Strict Transport & Origin Enforcement:** Permits only `https://` URLs under `torproject.org` (including every redirect hop and final destination) with TLS certificate and hostname verification, timeouts, and exponential-backoff retries.
- **Cryptographic Integrity & Optional GPG Verification:**
  - Matches exact artifact filenames in `https://dist.torproject.org/torbrowser/<version>/sha256sums-signed-build.txt` and verifies via streaming SHA-256 chunks.
  - Optional `--verify-gpg` verifies `sha256sums-signed-build.txt.asc` against the Tor Browser Developers signing key (`EF6E286DDA85EA2A4BA7DE684E2C6E8793298290`), validating `VALIDSIG` primary key lineage and rejecting revoked, expired, or bad signatures.
- **Atomic Caching & Safe Cleanup:** Streams updates into a `.part` temporary file, verifies SHA-256 before moving atomically via `os.replace`, and deletes stale or corrupted files **only after** the replacement succeeds.
- **Cross-Platform Extraction & Detached Launch:**
  - **Windows (`win64`, `win32`):** Silent NSIS extraction (`/S /D=<abs_path>`, properly unquoted for paths with spaces) and detached launch of `Browser\firefox.exe`.
  - **macOS (`macos` Universal):** Read-only `hdiutil attach`, symlink-preserving staged copy of `Tor Browser.app`, guaranteed `hdiutil detach` in `finally`, and detached `open`.
  - **Linux (`linux-x86_64`, `linux-aarch64`):** Path-traversal-safe `.tar.xz` extraction (`filter="data"`) and detached launch of `Browser/start-tor-browser`.
  - **Profile Preservation:** Automatically backs up and restores in-bundle user profile data (`Browser/TorBrowser/Data`) across updates.

---

## Quick Start

Choose whichever workflow fits best:

### Option 1: Zero-Install Python Script (No `pip install`, No Arguments)

Clone the repository and run `run_tor.py` directly with Python 3.13+:

```bash
git clone https://github.com/<owner>/TorLauncher.git
cd TorLauncher
python run_tor.py
```

`run_tor.py` requires **no installation and no arguments**—it auto-detects your OS and CPU architecture, downloads and verifies the latest stable Tor Browser into `downloads/<platform>/`, extracts it into `runtime/<platform>/`, and launches it. Optional flags like `--dry-run` or `--verify-gpg` are also forwarded if passed.

### Option 2: Prebuilt Native Executables (No Python Required)

Download the standalone native binary for your OS from the [**Releases**](../../releases) page:

- **Windows (x86_64):** Download `tor-fetcher-windows-x86_64.exe` and double-click it (or run `.\tor-fetcher-windows-x86_64.exe` in a terminal).
- **Linux (x86_64):**
  ```bash
  chmod +x tor-fetcher-linux-x86_64
  ./tor-fetcher-linux-x86_64
  ```

Verify release binaries against the attached `SHA256SUMS.txt` before running:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

### Option 3: Install as a Python Package (`pip`)

```bash
pip install .
# Or editable for development:
pip install -e .

tor-fetcher
# Or:
python -m tor_fetcher
```

---

## CLI Usage & Flags

```text
usage: tor-fetcher [-h] [--version] [--platform PLATFORM] [--no-launch]
                   [--verify-gpg] [--dry-run] [--root ROOT] [-v]
```

| Flag | Description |
| :--- | :--- |
| `--platform <target>` | Override auto-detection (`win64`, `win32`, `macos`, `linux-x86_64`, `linux-aarch64`; aliases like `windows-x86_64` and `darwin` are also accepted). |
| `--no-launch` | Download and verify the package without extracting or launching. |
| `--verify-gpg` | Verify `sha256sums-signed-build.txt.asc` against key `EF6E286DDA85EA2A4BA7DE684E2C6E8793298290` using `gpg` on `PATH`. |
| `--dry-run` | Query the latest remote version and inspect the local cache without downloading or modifying files. |
| `--root <path>` | Override the root directory used for `downloads/` and `runtime/`. |
| `-v`, `--verbose` | Enable debug logging. |
| `--version` | Show the `tor-fetcher` version and exit. |

### Examples

```bash
# Check latest version and local cache state without downloading anything
python run_tor.py --dry-run

# Verify GPG signature on the official checksum manifest before downloading
tor-fetcher --verify-gpg

# Fetch and verify the Linux ARM64 archive from Windows/macOS without launching
tor-fetcher --platform linux-aarch64 --no-launch
```

---

## Storage Layout

```text
<root>/
├── downloads/
│   └── <platform>/          # Cached official installer/archive (e.g., win64/, linux-x86_64/)
└── runtime/
    └── <platform>/          # Extracted Tor Browser runtime + .tor-fetcher-version marker
```

When run from a repository checkout, `<root>` defaults to the repository root; when run as an installed package or standalone executable, `<root>` defaults to the current working directory (falling back to the executable directory or `~/.tor-fetcher` if needed) unless `--root` is specified.

---

## Architecture

```text
src/tor_fetcher/
├── __init__.py       # Package metadata and exported exceptions
├── __main__.py       # `python -m tor_fetcher` and PyInstaller entry point
├── cli.py            # Argparse CLI, progress reporting, and workflow orchestration
├── exceptions.py     # Explicit TorFetcherError exception hierarchy
├── installer.py      # Atomic caching, OS extraction, profile backup/restore, detached launch
├── platform.py       # Host OS/arch detection and official endpoint mapping
├── remote.py         # Strict torproject.org HTTPS client, JSON & sha256sums parsers
└── verifier.py       # Streaming SHA-256 and GPG VALIDSIG verification
```

---

## Development & Releasing

### Running Checks Locally

```bash
pip install -e ".[dev]"
ruff check src tests run_tor.py
mypy src
python -m pytest -v
python -O -m pytest -q
```

---

## Security

See [SECURITY.md](SECURITY.md) for the cryptographic trust model and vulnerability reporting instructions.

## License

Released under the [MIT License](LICENSE).
