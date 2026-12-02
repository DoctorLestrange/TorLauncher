"""Streaming SHA-256 integrity checks and optional GPG signature verification."""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from tor_fetcher.exceptions import VerificationError

logger = logging.getLogger(__name__)

TOR_SIGNING_KEY_FINGERPRINT = "EF6E286DDA85EA2A4BA7DE684E2C6E8793298290"
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_BAD_GPG_STATUSES = {"BADSIG", "ERRSIG", "EXPKEYSIG", "EXPSIG", "REVKEYSIG"}


def compute_sha256(file_path: Path, *, chunk_size: int = 65536) -> str:
    """Compute the SHA-256 digest of ``file_path`` using streaming chunks."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    digest = hashlib.sha256()
    try:
        with file_path.open("rb") as handle:
            while chunk := handle.read(chunk_size):
                digest.update(chunk)
    except OSError as exc:
        raise VerificationError(
            f"Unable to read {file_path} for SHA-256 verification: {exc}"
        ) from exc
    return digest.hexdigest().lower()


def verify_sha256(
    file_path: Path,
    expected_sha256: str,
    *,
    chunk_size: int = 65536,
) -> tuple[bool, str]:
    """Compare the streaming SHA-256 digest of ``file_path`` to ``expected_sha256``."""
    cleaned = expected_sha256.strip().lower()
    if not _SHA256_HEX_RE.fullmatch(cleaned):
        raise ValueError(
            f"expected_sha256 must be a 64-character hex string, got {expected_sha256!r}"
        )

    actual = compute_sha256(file_path, chunk_size=chunk_size)
    matches = hmac.compare_digest(actual, cleaned)
    return matches, actual


def _extract_validsig_primary_fingerprint(status_output: str) -> str | None:
    """Extract the primary key fingerprint from GnuPG ``--status-fd`` ``VALIDSIG`` output.

    GnuPG formats ``VALIDSIG`` as:
    ``[GNUPG:] VALIDSIG <subkey_fpr> <date> <ts> <exp> <ver> <res> <pk> <hash> <class> [<fpr>]``
    """
    for line in status_output.splitlines():
        parts = line.strip().split()
        if len(parts) < 3 or parts[0] != "[GNUPG:]" or parts[1] != "VALIDSIG":
            continue
        # Primary fingerprint is field index 11 when signed by a subkey; otherwise field index 2.
        if len(parts) >= 12 and len(parts[11]) >= 40:
            return parts[11].upper()
        return parts[2].upper()
    return None


def _parse_gnupg_status_tokens(status_output: str) -> set[str]:
    tokens: set[str] = set()
    for line in status_output.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0] == "[GNUPG:]":
            tokens.add(parts[1])
    return tokens


def verify_gpg_signature(
    data_path: Path,
    sig_path: Path,
    *,
    expected_fingerprint: str = TOR_SIGNING_KEY_FINGERPRINT,
    gpg_executable: str | None = None,
) -> str:
    """Verify a detached ``.asc`` signature against Tor Browser's official signing key.

    Args:
        data_path: Path to the signed file (e.g. ``sha256sums-signed-build.txt``).
        sig_path: Path to the detached ASCII-armored signature (``.asc``).
        expected_fingerprint: Expected primary PGP key fingerprint (40 hex chars).
        gpg_executable: Optional override path to the ``gpg`` binary.

    Returns:
        The verified primary key fingerprint.

    Raises:
        VerificationError: If ``gpg`` is missing, the signature is invalid/expired/revoked,
            the signing key is missing from the keyring, or the primary fingerprint mismatches.
    """
    gpg_bin = gpg_executable or shutil.which("gpg")
    if not gpg_bin:
        raise VerificationError(
            "GPG verification requested (--verify-gpg), but 'gpg' was not found on PATH."
        )

    cmd = [
        gpg_bin,
        "--batch",
        "--status-fd",
        "1",
        "--verify",
        str(sig_path),
        str(data_path),
    ]
    logger.debug("Running GPG verification: %s", cmd)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except OSError as exc:
        raise VerificationError(f"Failed to execute gpg binary {gpg_bin!r}: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise VerificationError("Timed out while running gpg --verify.") from exc

    status_out = proc.stdout or ""
    stderr_out = (proc.stderr or "").strip()
    tokens = _parse_gnupg_status_tokens(status_out)

    if "NO_PUBKEY" in tokens:
        raise VerificationError(
            "Tor Browser Developers signing key is not in your GPG keyring. "
            f"Import key {expected_fingerprint} first, e.g.:\n"
            "  gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org\n"
            f"  # or: gpg --keyserver keyserver.ubuntu.com --recv-keys {expected_fingerprint}"
        )

    bad_tokens = sorted(tokens & _BAD_GPG_STATUSES)
    if bad_tokens:
        raise VerificationError(
            f"GPG signature rejected ({', '.join(bad_tokens)}): {stderr_out or status_out}"
        )

    if proc.returncode != 0:
        raise VerificationError(
            f"GPG signature verification failed (exit {proc.returncode}): "
            f"{stderr_out or status_out}"
        )

    primary_fpr = _extract_validsig_primary_fingerprint(status_out)
    expected_upper = expected_fingerprint.strip().upper()
    if primary_fpr != expected_upper:
        raise VerificationError(
            f"GPG signature did not match official Tor signing key {expected_upper}; "
            f"found {primary_fpr or 'none'}."
        )

    logger.info("Verified GPG signature with primary key %s", primary_fpr)
    return primary_fpr


def verify_manifest_gpg_from_text(
    manifest_text: str,
    sig_text: str,
    *,
    expected_fingerprint: str = TOR_SIGNING_KEY_FINGERPRINT,
    gpg_executable: str | None = None,
) -> str:
    """Write ``manifest_text`` and ``sig_text`` to a temp directory and verify GPG signature."""
    with tempfile.TemporaryDirectory(prefix="tor_fetcher_gpg_") as tmp_dir:
        tmp = Path(tmp_dir)
        manifest_path = tmp / "sha256sums-signed-build.txt"
        sig_path = tmp / "sha256sums-signed-build.txt.asc"
        manifest_path.write_text(manifest_text, encoding="utf-8")
        sig_path.write_text(sig_text, encoding="utf-8")
        return verify_gpg_signature(
            manifest_path,
            sig_path,
            expected_fingerprint=expected_fingerprint,
            gpg_executable=gpg_executable,
        )
