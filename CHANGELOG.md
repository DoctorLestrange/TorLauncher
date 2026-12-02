# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-02

### Added
- Official per-platform release discovery via `aus1.torproject.org` (`download-windows-x86_64.json`, `download-windows-i686.json`, `download-macos.json`, `download-linux-x86_64.json`, `download-linux-aarch64.json`).
- Strict `https://*.torproject.org` URL and redirect validation, TLS verification, timeouts, and retries.
- Exact-filename parsing of `sha256sums-signed-build.txt`, streaming SHA-256 verification, and optional `--verify-gpg` check against Tor Browser Developers key `EF6E286DDA85EA2A4BA7DE684E2C6E8793298290`.
- Atomic `.part` download caching under `downloads/<platform>/` with post-verification cleanup of stale/corrupted files.
- Host-platform extraction into `runtime/<platform>/` with in-bundle profile preservation (`Browser/TorBrowser/Data`) and detached process launch for Windows, macOS, and Linux.
- Zero-install, zero-argument `run_tor.py` launcher script and `tor-fetcher` / `python -m tor_fetcher` CLI (`--platform`, `--no-launch`, `--verify-gpg`, `--dry-run`, `--root`, `--version`, `-v`).
- GitHub Actions CI and release workflows building standalone Windows and Linux native executables.
