"""Host OS/architecture detection and Tor Browser release target mapping."""

from __future__ import annotations

import platform as std_platform
from dataclasses import dataclass

from tor_fetcher.exceptions import UnsupportedPlatformError


@dataclass(frozen=True, slots=True)
class PlatformTarget:
    """Canonical Tor Browser platform target and official endpoint mapping."""

    name: str
    os_family: str
    arch: str
    endpoint_filename: str
    package_ext: str


SUPPORTED_PLATFORMS: dict[str, PlatformTarget] = {
    "win64": PlatformTarget(
        name="win64",
        os_family="windows",
        arch="x86_64",
        endpoint_filename="download-windows-x86_64.json",
        package_ext=".exe",
    ),
    "win32": PlatformTarget(
        name="win32",
        os_family="windows",
        arch="i686",
        endpoint_filename="download-windows-i686.json",
        package_ext=".exe",
    ),
    "macos": PlatformTarget(
        name="macos",
        os_family="macos",
        arch="universal",
        endpoint_filename="download-macos.json",
        package_ext=".dmg",
    ),
    "linux-x86_64": PlatformTarget(
        name="linux-x86_64",
        os_family="linux",
        arch="x86_64",
        endpoint_filename="download-linux-x86_64.json",
        package_ext=".tar.xz",
    ),
    "linux-aarch64": PlatformTarget(
        name="linux-aarch64",
        os_family="linux",
        arch="aarch64",
        endpoint_filename="download-linux-aarch64.json",
        package_ext=".tar.xz",
    ),
}

PLATFORM_ALIASES: dict[str, str] = {
    "windows-x86_64": "win64",
    "windows-amd64": "win64",
    "windows-x64": "win64",
    "windows-i686": "win32",
    "windows-x86": "win32",
    "darwin": "macos",
    "macos-universal": "macos",
    "linux-amd64": "linux-x86_64",
    "linux64": "linux-x86_64",
    "linux-arm64": "linux-aarch64",
}


def detect_host_platform(
    system: str | None = None,
    machine: str | None = None,
) -> PlatformTarget:
    """Auto-detect the host OS and CPU architecture as a supported target.

    Args:
        system: Optional OS name override (defaults to ``platform.system()``).
        machine: Optional architecture override (defaults to ``platform.machine()``).

    Returns:
        The matching ``PlatformTarget``.

    Raises:
        UnsupportedPlatformError: If the OS or CPU architecture is unsupported.
    """
    raw_system = (system if system is not None else std_platform.system()).strip()
    raw_machine = (machine if machine is not None else std_platform.machine()).strip()
    norm_system = raw_system.lower()
    norm_machine = raw_machine.lower()

    if norm_system == "windows":
        if norm_machine in {"amd64", "x86_64", "x64"}:
            return SUPPORTED_PLATFORMS["win64"]
        if norm_machine in {"x86", "i386", "i686"}:
            return SUPPORTED_PLATFORMS["win32"]
        raise UnsupportedPlatformError(
            f"Unsupported Windows architecture {raw_machine!r}. "
            "Supported Windows architectures are x86_64 (win64) and i686 (win32)."
        )

    if norm_system in {"darwin", "macos"}:
        if norm_machine in {"arm64", "aarch64", "x86_64", "amd64"}:
            return SUPPORTED_PLATFORMS["macos"]
        raise UnsupportedPlatformError(
            f"Unsupported macOS architecture {raw_machine!r}. "
            "Supported macOS architectures are arm64 and x86_64 (universal)."
        )

    if norm_system == "linux":
        if norm_machine in {"x86_64", "amd64"}:
            return SUPPORTED_PLATFORMS["linux-x86_64"]
        if norm_machine in {"aarch64", "arm64"}:
            return SUPPORTED_PLATFORMS["linux-aarch64"]
        raise UnsupportedPlatformError(
            f"Unsupported Linux architecture {raw_machine!r}. "
            "Official stable Tor Browser supports only linux-x86_64 and linux-aarch64 "
            "(32-bit Linux is unsupported)."
        )

    raise UnsupportedPlatformError(
        f"Unsupported operating system {raw_system!r} ({raw_machine!r}). "
        f"Supported targets: {', '.join(SUPPORTED_PLATFORMS)}."
    )


def resolve_platform(
    target_name: str | None = None,
    *,
    system: str | None = None,
    machine: str | None = None,
) -> PlatformTarget:
    """Resolve an explicit ``--platform`` value or auto-detect the host target."""
    if target_name is None:
        return detect_host_platform(system=system, machine=machine)

    key = target_name.strip().lower()
    canonical = PLATFORM_ALIASES.get(key, key)
    if canonical not in SUPPORTED_PLATFORMS:
        valid = ", ".join(SUPPORTED_PLATFORMS)
        raise UnsupportedPlatformError(
            f"Unknown platform target {target_name!r}. Choose one of: {valid}."
        )
    return SUPPORTED_PLATFORMS[canonical]


def is_host_platform(
    target: PlatformTarget,
    *,
    system: str | None = None,
    machine: str | None = None,
) -> bool:
    """Return True if ``target`` matches the current host OS and architecture."""
    try:
        host = detect_host_platform(system=system, machine=machine)
    except UnsupportedPlatformError:
        return False
    return target == host
