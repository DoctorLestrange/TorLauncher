"""Tests for official Tor endpoint parsing, URL policy, and downloads."""

from __future__ import annotations

import http.client
import io
import json
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from tor_fetcher.exceptions import (
    ChecksumNotFoundError,
    InvalidUrlError,
    RemoteFetchError,
)
from tor_fetcher.platform import SUPPORTED_PLATFORMS
from tor_fetcher.remote import (
    TorHttpClient,
    _StrictTorRedirectHandler,
    discover_latest_release,
    parse_release_json,
    parse_sha256sums,
    validate_tor_url,
)


@pytest.mark.parametrize(
    "url",
    [
        "https://aus1.torproject.org/torbrowser/update_3/release/download-windows-x86_64.json",
        "https://dist.torproject.org/torbrowser/16.0.3/sha256sums-signed-build.txt",
        "https://torproject.org/download/",
    ],
)
def test_validate_tor_url_accepts_official_https(url: str) -> None:
    assert validate_tor_url(url) == url


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://dist.torproject.org/torbrowser/16.0.3/file.exe",
        "https://evil.example.com/tor.exe",
        "https://torproject.org.evil.com/tor.exe",
        "https://user:pass@dist.torproject.org/file.exe",
        "https://dist.torproject.org/file.exe\n",
        "https://dist.torproject.org/file.exe\x00",
        "https://dist.torproject.org:99999/file.exe",
    ],
)
def test_validate_tor_url_rejects_untrusted_or_insecure(bad_url: str) -> None:
    with pytest.raises(InvalidUrlError):
        validate_tor_url(bad_url)


def test_redirect_handler_blocks_off_domain_redirects() -> None:
    handler = _StrictTorRedirectHandler()
    req = urllib.request.Request("https://dist.torproject.org/torbrowser/file.exe")
    headers = http.client.HTTPMessage()

    with pytest.raises(InvalidUrlError):
        handler.redirect_request(
            req,
            io.BytesIO(),
            302,
            "Found",
            headers,
            "https://mirror.example.org/file.exe",
        )


def test_parse_release_json_valid_and_invalid() -> None:
    target = SUPPORTED_PLATFORMS["win64"]
    raw = json.dumps(
        {
            "version": "16.0.3",
            "binary": "https://dist.torproject.org/torbrowser/16.0.3/tor-browser-windows-x86_64-portable-16.0.3.exe",
            "sig": "https://dist.torproject.org/torbrowser/16.0.3/tor-browser-windows-x86_64-portable-16.0.3.exe.asc",
            "git_tag": "tbb-16.0.3-build1",
        }
    )
    parsed = parse_release_json(raw, target)
    assert parsed.version == "16.0.3"
    assert parsed.filename == "tor-browser-windows-x86_64-portable-16.0.3.exe"
    assert parsed.git_tag == "tbb-16.0.3-build1"

    wrong_ext = json.dumps(
        {
            "version": "16.0.3",
            "binary": "https://dist.torproject.org/torbrowser/16.0.3/tor-browser-linux-x86_64-16.0.3.tar.xz",
        }
    )
    with pytest.raises(RemoteFetchError, match="expected suffix '.exe'"):
        parse_release_json(wrong_ext, target)

    bad_version = json.dumps(
        {
            "version": "../16.0.3",
            "binary": "https://dist.torproject.org/torbrowser/16.0.3/file.exe",
        }
    )
    with pytest.raises(RemoteFetchError):
        parse_release_json(bad_version, target)

    bad_binary_host = json.dumps(
        {
            "version": "16.0.3",
            "binary": "https://cdn.example.net/tor-browser.exe",
        }
    )
    with pytest.raises(InvalidUrlError):
        parse_release_json(bad_binary_host, target)


def test_parse_sha256sums_exact_match() -> None:
    expected = "a" * 64
    other = "b" * 64
    manifest = "\n".join(
        [
            f"{other}  tor-browser-debug-symbols-windows-x86_64-16.0.3.zip",
            f"{other}  tor-browser-windows-x86_64-16.0.3.mar",
            f"{expected}  tor-browser-windows-x86_64-portable-16.0.3.exe",
        ]
    )
    assert parse_sha256sums(manifest, "tor-browser-windows-x86_64-portable-16.0.3.exe") == expected

    with pytest.raises(ChecksumNotFoundError):
        parse_sha256sums(manifest, "tor-browser-macos-16.0.3.dmg")

    conflicting = "\n".join(
        [
            f"{expected}  tor-browser-windows-x86_64-portable-16.0.3.exe",
            f"{other}  tor-browser-windows-x86_64-portable-16.0.3.exe",
        ]
    )
    with pytest.raises(Exception, match="Conflicting SHA-256"):
        parse_sha256sums(conflicting, "tor-browser-windows-x86_64-portable-16.0.3.exe")


class _FakeHttpClient(TorHttpClient):
    def __init__(self, responses: dict[str, str]) -> None:
        super().__init__(timeout=5.0, max_retries=1)
        self.responses = responses
        self.requested_urls: list[str] = []

    def get_text(self, url: str, *, encoding: str = "utf-8") -> str:
        validate_tor_url(url)
        self.requested_urls.append(url)
        if url not in self.responses:
            raise RemoteFetchError(f"Unexpected URL {url}")
        return self.responses[url]


def test_discover_latest_release_uses_per_platform_endpoint_and_checksums() -> None:
    target = SUPPORTED_PLATFORMS["linux-aarch64"]
    sha = "0123456789abcdef" * 4
    endpoint_url = (
        "https://aus1.torproject.org/torbrowser/update_3/release/download-linux-aarch64.json"
    )
    sums_url = "https://dist.torproject.org/torbrowser/16.0.3/sha256sums-signed-build.txt"
    sig_url = f"{sums_url}.asc"

    client = _FakeHttpClient(
        {
            endpoint_url: json.dumps(
                {
                    "version": "16.0.3",
                    "binary": "https://dist.torproject.org/torbrowser/16.0.3/tor-browser-linux-aarch64-16.0.3.tar.xz",
                    "sig": "https://dist.torproject.org/torbrowser/16.0.3/tor-browser-linux-aarch64-16.0.3.tar.xz.asc",
                    "git_tag": "tbb-16.0.3-build1",
                }
            ),
            sums_url: f"{sha.upper()}  tor-browser-linux-aarch64-16.0.3.tar.xz\n",
            sig_url: "-----BEGIN PGP SIGNATURE-----\nFAKE\n-----END PGP SIGNATURE-----\n",
        }
    )

    release, manifest, sig = discover_latest_release(
        target,
        include_checksum_sig=True,
        client=client,
    )
    assert release.version == "16.0.3"
    assert release.filename == "tor-browser-linux-aarch64-16.0.3.tar.xz"
    assert release.expected_sha256 == sha
    assert "tor-browser-linux-aarch64-16.0.3.tar.xz" in manifest
    assert sig is not None and "BEGIN PGP SIGNATURE" in sig
    assert client.requested_urls == [endpoint_url, sums_url, sig_url]


class _FakeResponse:
    def __init__(self, url: str, data: bytes, content_length: int | None) -> None:
        self._url = url
        self._buf = io.BytesIO(data)
        self.headers = (
            {"Content-Length": str(content_length)} if content_length is not None else {}
        )

    def geturl(self) -> str:
        return self._url

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: Any) -> None:
        return None


def test_download_file_detects_truncated_stream_and_cleans_part(tmp_path: Path) -> None:
    client = TorHttpClient(timeout=5.0, max_retries=1)
    url = "https://dist.torproject.org/torbrowser/16.0.3/tor-browser.exe"
    client._open_with_retries = lambda u: _FakeResponse(u, b"partial", content_length=100)  # type: ignore[method-assign]

    part_path = tmp_path / "tor-browser.exe.part"
    with pytest.raises(RemoteFetchError, match="Incomplete download"):
        client.download_file(url, part_path, chunk_size=4)

    assert not part_path.exists()


def test_get_text_rejects_oversized_and_truncated_responses() -> None:
    client = TorHttpClient(timeout=5.0, max_retries=1)
    url = "https://dist.torproject.org/torbrowser/16.0.3/sha256sums-signed-build.txt"

    client._open_with_retries = lambda u: _FakeResponse(u, b"0123456789", content_length=10)  # type: ignore[method-assign]
    with pytest.raises(RemoteFetchError, match="exceeds maximum allowed size"):
        client.get_text(url, max_bytes=5)

    client._open_with_retries = lambda u: _FakeResponse(u, b"short", content_length=20)  # type: ignore[method-assign]
    with pytest.raises(RemoteFetchError, match="Truncated response"):
        client.get_text(url, max_bytes=100)
