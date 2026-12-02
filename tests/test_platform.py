"""Tests for host platform detection and target resolution."""

from __future__ import annotations

import pytest

from tor_fetcher.exceptions import UnsupportedPlatformError
from tor_fetcher.platform import (
    SUPPORTED_PLATFORMS,
    detect_host_platform,
    is_host_platform,
    resolve_platform,
)


@pytest.mark.parametrize(
    ("system", "machine", "expected_name", "expected_endpoint"),
    [
        ("Windows", "AMD64", "win64", "download-windows-x86_64.json"),
        ("Windows", "x86_64", "win64", "download-windows-x86_64.json"),
        ("Windows", "x86", "win32", "download-windows-i686.json"),
        ("Windows", "i686", "win32", "download-windows-i686.json"),
        ("Darwin", "arm64", "macos", "download-macos.json"),
        ("Darwin", "x86_64", "macos", "download-macos.json"),
        ("Linux", "x86_64", "linux-x86_64", "download-linux-x86_64.json"),
        ("Linux", "amd64", "linux-x86_64", "download-linux-x86_64.json"),
        ("Linux", "aarch64", "linux-aarch64", "download-linux-aarch64.json"),
        ("Linux", "arm64", "linux-aarch64", "download-linux-aarch64.json"),
    ],
)
def test_detect_host_platform_supported(
    system: str,
    machine: str,
    expected_name: str,
    expected_endpoint: str,
) -> None:
    target = detect_host_platform(system=system, machine=machine)
    assert target.name == expected_name
    assert target.endpoint_filename == expected_endpoint


@pytest.mark.parametrize(
    ("system", "machine"),
    [
        ("Linux", "i686"),
        ("Linux", "i386"),
        ("Linux", "armv7l"),
        ("Windows", "ARM64"),
        ("FreeBSD", "amd64"),
        ("Darwin", "ppc64"),
    ],
)
def test_detect_host_platform_unsupported(system: str, machine: str) -> None:
    with pytest.raises(UnsupportedPlatformError):
        detect_host_platform(system=system, machine=machine)


def test_resolve_platform_aliases_and_invalid() -> None:
    assert resolve_platform("win64") == SUPPORTED_PLATFORMS["win64"]
    assert resolve_platform("windows-x86_64") == SUPPORTED_PLATFORMS["win64"]
    assert resolve_platform("windows-i686") == SUPPORTED_PLATFORMS["win32"]
    assert resolve_platform("darwin") == SUPPORTED_PLATFORMS["macos"]
    assert resolve_platform("LINUX-AARCH64") == SUPPORTED_PLATFORMS["linux-aarch64"]

    with pytest.raises(UnsupportedPlatformError):
        resolve_platform("linux-i686")


def test_is_host_platform_matches_and_handles_unsupported_host() -> None:
    win64 = SUPPORTED_PLATFORMS["win64"]
    macos = SUPPORTED_PLATFORMS["macos"]

    assert is_host_platform(win64, system="Windows", machine="AMD64") is True
    assert is_host_platform(macos, system="Windows", machine="AMD64") is False
    assert is_host_platform(win64, system="Linux", machine="i686") is False
