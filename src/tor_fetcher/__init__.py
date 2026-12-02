"""Official Tor Browser fetcher, verifier, cache manager, and launcher."""

from __future__ import annotations

from tor_fetcher.exceptions import (
    ChecksumNotFoundError,
    InstallationError,
    InvalidUrlError,
    RemoteFetchError,
    TorFetcherError,
    UnsupportedPlatformError,
    VerificationError,
)

__all__ = [
    "__version__",
    "ChecksumNotFoundError",
    "InstallationError",
    "InvalidUrlError",
    "RemoteFetchError",
    "TorFetcherError",
    "UnsupportedPlatformError",
    "VerificationError",
]

__version__ = "0.1.0"
