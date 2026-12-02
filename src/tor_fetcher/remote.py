"""Official Tor Project metadata discovery, checksum parsing, and HTTPS downloads."""

from __future__ import annotations

import http.client
import importlib
import json
import logging
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from tor_fetcher.exceptions import (
    ChecksumNotFoundError,
    InvalidUrlError,
    RemoteFetchError,
    VerificationError,
)
from tor_fetcher.platform import PlatformTarget

logger = logging.getLogger(__name__)

RELEASE_BASE_URL = "https://aus1.torproject.org/torbrowser/update_3/release/"
DIST_BASE_URL = "https://dist.torproject.org/torbrowser/"
ALLOWED_DOMAIN = "torproject.org"
USER_AGENT = "tor-fetcher/0.1.0 (+https://www.torproject.org/)"

_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]*$")
_SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")
_RETRYABLE_HTTP_CODES = {429, 500, 502, 503, 504}
_MAX_TEXT_BYTES = 8 * 1024 * 1024  # 8 MiB safety cap for JSON/checksum manifests


@dataclass(frozen=True, slots=True)
class ReleaseMetadata:
    """Validated per-platform release metadata parsed from ``download-*.json``."""

    version: str
    binary_url: str
    filename: str
    sig_url: str | None = None
    git_tag: str | None = None


@dataclass(frozen=True, slots=True)
class ReleaseInfo:
    """Verified metadata for the latest official stable Tor Browser release."""

    platform: str
    version: str
    binary_url: str
    filename: str
    expected_sha256: str
    checksums_url: str
    checksums_sig_url: str
    sig_url: str | None = None
    git_tag: str | None = None


def validate_tor_url(url: str) -> str:
    """Ensure ``url`` uses HTTPS and resolves strictly to ``torproject.org``.

    Args:
        url: Candidate URL string.

    Returns:
        The validated URL string.

    Raises:
        InvalidUrlError: If the URL is malformed, not HTTPS, or points outside ``torproject.org``.
    """
    if not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise InvalidUrlError(f"Invalid or empty URL: {url!r}")

    try:
        parsed = urllib.parse.urlparse(url)
        _ = parsed.port
    except ValueError as exc:
        raise InvalidUrlError(f"Malformed URL {url!r}: {exc}") from exc

    if parsed.scheme.lower() != "https":
        raise InvalidUrlError(f"Only HTTPS URLs are permitted, got {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise InvalidUrlError(f"Credentials in URLs are not permitted: {url!r}")

    hostname = (parsed.hostname or "").rstrip(".").lower()
    if hostname != ALLOWED_DOMAIN and not hostname.endswith(f".{ALLOWED_DOMAIN}"):
        raise InvalidUrlError(
            f"Refusing non-official host {hostname!r}; only *.{ALLOWED_DOMAIN} is allowed."
        )
    return url


def validate_version(version: str) -> str:
    """Validate a Tor Browser version string against path traversal or odd characters."""
    cleaned = version.strip()
    if not cleaned or ".." in cleaned or not _VERSION_RE.fullmatch(cleaned):
        raise RemoteFetchError(f"Invalid version string from remote metadata: {version!r}")
    return cleaned


class _StrictTorRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler enforcing torproject.org HTTPS policy on every redirect hop."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        validate_tor_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_default_ssl_context() -> ssl.SSLContext:
    """Create a strict TLS context with CA fallback for frozen Linux binaries."""
    ctx = ssl.create_default_context()
    if getattr(sys, "frozen", False) or ctx.cert_store_stats().get("x509_ca", 0) == 0:
        try:
            certifi_mod = importlib.import_module("certifi")
            where_fn = getattr(certifi_mod, "where", None)
            if callable(where_fn):
                cafile = where_fn()
                if isinstance(cafile, str):
                    ctx.load_verify_locations(cafile=cafile)
        except ImportError:
            for ca_bundle in (
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/cert.pem",
            ):
                if Path(ca_bundle).is_file():
                    ctx.load_verify_locations(cafile=ca_bundle)
                    break
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class TorHttpClient:
    """HTTPS client with strict TLS verification, host policy, timeouts, and retries."""

    def __init__(
        self,
        *,
        timeout: float = 30.0,
        max_retries: int = 3,
        backoff_seconds: float = 1.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if max_retries < 1:
            raise ValueError("max_retries must be at least 1")
        if backoff_seconds < 0:
            raise ValueError("backoff_seconds must be non-negative")

        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_seconds = backoff_seconds
        self.ssl_context = ssl_context or _build_default_ssl_context()
        self.ssl_context.check_hostname = True
        self.ssl_context.verify_mode = ssl.CERT_REQUIRED

        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.ssl_context),
            _StrictTorRedirectHandler(),
        )

    def _open_with_retries(self, url: str) -> Any:
        validate_tor_url(url)
        last_exc: Exception | None = None

        for attempt in range(1, self.max_retries + 1):
            request = urllib.request.Request(
                url,
                headers={"User-Agent": USER_AGENT},
                method="GET",
            )
            try:
                response = self._opener.open(request, timeout=self.timeout)
                validate_tor_url(response.geturl())
                return response
            except InvalidUrlError:
                raise
            except urllib.error.HTTPError as exc:
                last_exc = exc
                if exc.code not in _RETRYABLE_HTTP_CODES or attempt == self.max_retries:
                    raise RemoteFetchError(
                        f"HTTP {exc.code} while requesting {url}: {exc.reason}"
                    ) from exc
            except (urllib.error.URLError, TimeoutError, http.client.HTTPException, OSError) as exc:
                last_exc = exc
                if attempt == self.max_retries:
                    raise RemoteFetchError(f"Network error requesting {url}: {exc}") from exc

            delay = self.backoff_seconds * (2 ** (attempt - 1))
            logger.warning(
                "Request to %s failed (%s); retrying in %.1fs (%d/%d)...",
                url,
                last_exc,
                delay,
                attempt,
                self.max_retries,
            )
            time.sleep(delay)

        raise RemoteFetchError(f"Failed to fetch {url}: {last_exc}")

    def get_text(
        self,
        url: str,
        *,
        encoding: str = "utf-8",
        max_bytes: int = _MAX_TEXT_BYTES,
    ) -> str:
        """Fetch a small UTF-8 text/JSON resource from an official Tor endpoint."""
        with self._open_with_retries(url) as response:
            headers = getattr(response, "headers", None)
            header_len = headers.get("Content-Length") if headers is not None else None
            total_bytes = (
                int(header_len)
                if isinstance(header_len, str) and header_len.isdigit()
                else None
            )
            if total_bytes is not None and total_bytes > max_bytes:
                raise RemoteFetchError(
                    f"Response from {url} exceeds maximum allowed size "
                    f"({total_bytes} > {max_bytes})."
                )
            raw: bytes = response.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise RemoteFetchError(
                    f"Response from {url} exceeded maximum allowed size ({max_bytes} bytes)."
                )
            if total_bytes is not None and len(raw) != total_bytes:
                raise RemoteFetchError(
                    f"Truncated response from {url}: expected {total_bytes} bytes, got {len(raw)}."
                )
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError as exc:
            raise RemoteFetchError(f"Failed to decode response from {url} as {encoding}") from exc

    def download_file(
        self,
        url: str,
        part_path: Path,
        *,
        chunk_size: int = 65536,
        progress_callback: Callable[[int, int | None], None] | None = None,
    ) -> int:
        """Stream an official download to ``part_path`` with retries and size validation."""
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        validate_tor_url(url)
        part_path.parent.mkdir(parents=True, exist_ok=True)
        last_exc: Exception | None = None

        for attempt in range(1, self.max_retries + 1):
            bytes_written = 0
            try:
                with self._open_with_retries(url) as response:
                    header_len = response.headers.get("Content-Length")
                    total_bytes = (
                        int(header_len) if header_len is not None and header_len.isdigit() else None
                    )
                    with part_path.open("wb") as handle:
                        while True:
                            chunk = response.read(chunk_size)
                            if not chunk:
                                break
                            handle.write(chunk)
                            bytes_written += len(chunk)
                            if progress_callback is not None:
                                progress_callback(bytes_written, total_bytes)

                    if total_bytes is not None and bytes_written != total_bytes:
                        raise RemoteFetchError(
                            f"Incomplete download for {url}: "
                            f"expected {total_bytes} bytes, received {bytes_written}."
                        )
                return bytes_written
            except (InvalidUrlError, RemoteFetchError) as exc:
                _remove_quietly(part_path)
                last_exc = exc
                if isinstance(exc, InvalidUrlError) or attempt == self.max_retries:
                    raise
            except (http.client.IncompleteRead, OSError, TimeoutError) as exc:
                _remove_quietly(part_path)
                last_exc = exc
                if attempt == self.max_retries:
                    raise RemoteFetchError(f"Download failed for {url}: {exc}") from exc

            delay = self.backoff_seconds * (2 ** (attempt - 1))
            logger.warning(
                "Download stream interrupted (%s); retrying in %.1fs (%d/%d)...",
                last_exc,
                delay,
                attempt,
                self.max_retries,
            )
            time.sleep(delay)

        raise RemoteFetchError(f"Download failed for {url}: {last_exc}")


def _remove_quietly(path: Path) -> None:
    """Remove a temporary partial file if present without masking upstream errors."""
    try:
        path.unlink(missing_ok=True)
    except OSError:
        logger.debug("Could not remove partial file %s", path, exc_info=True)


def parse_release_json(raw_json: str, target: PlatformTarget) -> ReleaseMetadata:
    """Parse and validate a per-platform ``download-*.json`` payload."""
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise RemoteFetchError(
            f"Malformed JSON from endpoint {target.endpoint_filename}: {exc}"
        ) from exc

    if not isinstance(payload, dict):
        raise RemoteFetchError(
            f"Expected JSON object in {target.endpoint_filename}, got {type(payload).__name__}."
        )

    raw_version = payload.get("version")
    raw_binary = payload.get("binary")
    if not isinstance(raw_version, str) or not isinstance(raw_binary, str):
        raise RemoteFetchError(
            f"Missing required 'version' or 'binary' fields in {target.endpoint_filename}."
        )

    version = validate_version(raw_version)
    binary_url = validate_tor_url(raw_binary.strip())

    parsed_path = urllib.parse.urlparse(binary_url).path
    filename = Path(parsed_path).name
    if (
        not filename
        or filename in {".", ".."}
        or "/" in filename
        or "\\" in filename
        or not filename.endswith(target.package_ext)
    ):
        raise RemoteFetchError(
            f"Unexpected binary filename {filename!r} for target {target.name} "
            f"(expected suffix {target.package_ext!r})."
        )

    raw_sig = payload.get("sig")
    sig_url: str | None = None
    if raw_sig is not None:
        if not isinstance(raw_sig, str):
            raise RemoteFetchError(f"Invalid 'sig' field type in {target.endpoint_filename}.")
        sig_url = validate_tor_url(raw_sig.strip())

    raw_git_tag = payload.get("git_tag")
    git_tag = raw_git_tag.strip() if isinstance(raw_git_tag, str) and raw_git_tag.strip() else None

    return ReleaseMetadata(
        version=version,
        binary_url=binary_url,
        filename=filename,
        sig_url=sig_url,
        git_tag=git_tag,
    )


def parse_sha256sums(manifest_text: str, filename: str) -> str:
    """Extract the SHA-256 digest for ``filename`` from ``sha256sums-signed-build.txt``."""
    matched_digest: str | None = None
    for raw_line in manifest_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _SHA256_LINE_RE.fullmatch(line)
        if not match:
            continue
        digest, entry_name = match.groups()
        normalized_entry = entry_name.strip().lstrip("./")
        if normalized_entry == filename:
            lowered = digest.lower()
            if matched_digest is not None and matched_digest != lowered:
                raise VerificationError(
                    f"Conflicting SHA-256 entries for {filename!r} in sha256sums-signed-build.txt."
                )
            matched_digest = lowered

    if matched_digest is None:
        raise ChecksumNotFoundError(
            f"Checksum entry for {filename!r} was not found in sha256sums-signed-build.txt."
        )
    return matched_digest


def build_endpoint_url(target: PlatformTarget) -> str:
    """Build and validate the official per-platform release JSON URL."""
    url = urllib.parse.urljoin(RELEASE_BASE_URL, target.endpoint_filename)
    return validate_tor_url(url)


def build_checksums_urls(version: str) -> tuple[str, str]:
    """Build and validate official ``sha256sums-signed-build.txt`` and ``.asc`` URLs."""
    clean_version = validate_version(version)
    sums_url = validate_tor_url(f"{DIST_BASE_URL}{clean_version}/sha256sums-signed-build.txt")
    sig_url = validate_tor_url(f"{sums_url}.asc")
    return sums_url, sig_url


def fetch_release_metadata(
    target: PlatformTarget,
    *,
    client: TorHttpClient | None = None,
) -> ReleaseMetadata:
    """Fetch and validate the latest release JSON for ``target``."""
    http_client = client or TorHttpClient()
    endpoint_url = build_endpoint_url(target)
    logger.debug("Fetching release metadata from %s", endpoint_url)
    raw_json = http_client.get_text(endpoint_url)
    return parse_release_json(raw_json, target)


def fetch_checksum_manifest(
    version: str,
    *,
    include_sig: bool = False,
    client: TorHttpClient | None = None,
) -> tuple[str, str | None, str, str]:
    """Fetch ``sha256sums-signed-build.txt`` (and optionally ``.asc``) for ``version``."""
    http_client = client or TorHttpClient()
    sums_url, sig_url = build_checksums_urls(version)
    logger.debug("Fetching checksum manifest from %s", sums_url)
    manifest_text = http_client.get_text(sums_url)
    sig_text: str | None = None
    if include_sig:
        logger.debug("Fetching GPG signature from %s", sig_url)
        sig_text = http_client.get_text(sig_url)
    return manifest_text, sig_text, sums_url, sig_url


def discover_latest_release(
    target: PlatformTarget,
    *,
    include_checksum_sig: bool = False,
    client: TorHttpClient | None = None,
) -> tuple[ReleaseInfo, str, str | None]:
    """Discover the latest release metadata and checksum manifest for ``target``."""
    http_client = client or TorHttpClient()
    meta = fetch_release_metadata(target, client=http_client)

    manifest_text, sig_text, sums_url, sums_sig_url = fetch_checksum_manifest(
        meta.version,
        include_sig=include_checksum_sig,
        client=http_client,
    )
    expected_sha256 = parse_sha256sums(manifest_text, meta.filename)

    release = ReleaseInfo(
        platform=target.name,
        version=meta.version,
        binary_url=meta.binary_url,
        filename=meta.filename,
        expected_sha256=expected_sha256,
        checksums_url=sums_url,
        checksums_sig_url=sums_sig_url,
        sig_url=meta.sig_url,
        git_tag=meta.git_tag,
    )
    return release, manifest_text, sig_text
