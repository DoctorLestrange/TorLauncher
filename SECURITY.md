# Security Policy

## Trust Model & Guarantees

`tor-fetcher` is built around strict origin and cryptographic verification:

1. **Official endpoints only:** Every request, redirect hop, and final response URL must use `https://` on `torproject.org` (or a subdomain such as `aus1.torproject.org` or `dist.torproject.org`) with TLS certificate and hostname verification enabled.
2. **Signed checksum manifest binding:** Downloads are matched by exact filename against `sha256sums-signed-build.txt` and verified via streaming SHA-256 in a temporary `.part` file before atomically replacing any existing cached binary.
3. **Optional GPG verification (`--verify-gpg`):** Validates `sha256sums-signed-build.txt.asc` using `gpg --batch --status-fd 1` and checks that `VALIDSIG` traces back to the official Tor Browser Developers primary key fingerprint `EF6E286DDA85EA2A4BA7DE684E2C6E8793298290` while rejecting expired, revoked, or bad signatures.
4. **Safe extraction:** Linux `.tar.xz` archives use Python's `tarfile(..., filter="data")` to block path traversal and escaping symlinks; Windows NSIS extraction passes `/D=<abs_path>` unquoted to avoid path-splitting issues; macOS DMG mounts are always detached in `finally`.

## Reporting a Vulnerability

If you discover a security vulnerability, **do not open a public issue**. Please report it privately via GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability**) with steps to reproduce and impact details.
