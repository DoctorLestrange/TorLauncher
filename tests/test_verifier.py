"""Tests for streaming SHA-256 verification and GPG signature checks."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tor_fetcher.exceptions import VerificationError
from tor_fetcher.verifier import (
    TOR_SIGNING_KEY_FINGERPRINT,
    compute_sha256,
    verify_gpg_signature,
    verify_sha256,
)


def test_streaming_compute_and_verify_sha256(tmp_path: Path) -> None:
    payload = b"tor-browser-stream-test-" * 5000
    target = tmp_path / "sample.bin"
    target.write_bytes(payload)

    expected = hashlib.sha256(payload).hexdigest()
    assert compute_sha256(target, chunk_size=1024) == expected

    matches, actual = verify_sha256(target, expected.upper(), chunk_size=1024)
    assert matches is True
    assert actual == expected

    matches_bad, actual_bad = verify_sha256(target, "0" * 64, chunk_size=1024)
    assert matches_bad is False
    assert actual_bad == expected


def test_verify_gpg_signature_missing_gpg_binary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("tor_fetcher.verifier.shutil.which", lambda _: None)
    data = tmp_path / "sums.txt"
    sig = tmp_path / "sums.txt.asc"
    data.write_text("dummy", encoding="utf-8")
    sig.write_text("dummy", encoding="utf-8")

    with pytest.raises(VerificationError, match="not found on PATH"):
        verify_gpg_signature(data, sig)


def test_verify_gpg_signature_accepts_subkey_with_matching_primary_fpr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = tmp_path / "sums.txt"
    sig = tmp_path / "sums.txt.asc"
    data.write_text("dummy", encoding="utf-8")
    sig.write_text("dummy", encoding="utf-8")

    subkey_fpr = "022DA248432D2A0E0F54E65E316C1FACD62D07D9"
    status = (
        f"[GNUPG:] VALIDSIG {subkey_fpr} 2026-01-01 1767225600 0 4 0 1 10 00 "
        f"{TOR_SIGNING_KEY_FINGERPRINT}\n"
    )

    def fake_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args[0], 0, stdout=status, stderr="")

    monkeypatch.setattr("tor_fetcher.verifier.subprocess.run", fake_run)
    fpr = verify_gpg_signature(data, sig, gpg_executable="gpg")
    assert fpr == TOR_SIGNING_KEY_FINGERPRINT


def test_verify_gpg_signature_rejects_wrong_key_and_no_pubkey(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = tmp_path / "sums.txt"
    sig = tmp_path / "sums.txt.asc"
    data.write_text("dummy", encoding="utf-8")
    sig.write_text("dummy", encoding="utf-8")

    wrong_fpr = "1" * 40
    wrong_status = f"[GNUPG:] VALIDSIG {wrong_fpr} 2026-01-01 1 0 4 0 1 10 00 {wrong_fpr}\n"
    monkeypatch.setattr(
        "tor_fetcher.verifier.subprocess.run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, stdout=wrong_status, stderr=""),
    )
    with pytest.raises(VerificationError, match="did not match official Tor signing key"):
        verify_gpg_signature(data, sig, gpg_executable="gpg")

    no_pubkey_status = "[GNUPG:] NO_PUBKEY 316C1FACD62D07D9\n"
    monkeypatch.setattr(
        "tor_fetcher.verifier.subprocess.run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 2, stdout=no_pubkey_status, stderr=""),
    )
    with pytest.raises(VerificationError, match="not in your GPG keyring"):
        verify_gpg_signature(data, sig, gpg_executable="gpg")


def test_verify_gpg_signature_rejects_expired_or_revoked_key_and_invalid_sha_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data = tmp_path / "sums.txt"
    sig = tmp_path / "sums.txt.asc"
    data.write_text("dummy", encoding="utf-8")
    sig.write_text("dummy", encoding="utf-8")

    revoked_status = (
        f"[GNUPG:] REVKEYSIG 316C1FACD62D07D9 Tor Browser\n"
        f"[GNUPG:] VALIDSIG {TOR_SIGNING_KEY_FINGERPRINT} 2026-01-01 1 0 4 0 1 10 00 "
        f"{TOR_SIGNING_KEY_FINGERPRINT}\n"
    )
    monkeypatch.setattr(
        "tor_fetcher.verifier.subprocess.run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, stdout=revoked_status, stderr=""),
    )
    with pytest.raises(VerificationError, match="REVKEYSIG"):
        verify_gpg_signature(data, sig, gpg_executable="gpg")

    with pytest.raises(ValueError, match="64-character hex"):
        verify_sha256(data, "not-a-sha256")

    with pytest.raises(VerificationError, match="Unable to read"):
        compute_sha256(tmp_path / "does-not-exist.bin")
