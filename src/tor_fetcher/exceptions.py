"""Explicit domain exceptions for tor_fetcher."""

from __future__ import annotations


class TorFetcherError(Exception):
    """Base exception for all tor_fetcher errors."""


class UnsupportedPlatformError(TorFetcherError):
    """Raised when the host or requested platform is unsupported."""


class InvalidUrlError(TorFetcherError):
    """Raised when a URL violates the torproject.org HTTPS-only policy."""


class RemoteFetchError(TorFetcherError):
    """Raised when fetching metadata, checksums, or binaries fails."""


class ChecksumNotFoundError(TorFetcherError):
    """Raised when the expected artifact checksum is missing from the manifest."""


class VerificationError(TorFetcherError):
    """Raised when SHA-256 or GPG signature verification fails."""


class InstallationError(TorFetcherError):
    """Raised when extracting or launching Tor Browser fails."""
