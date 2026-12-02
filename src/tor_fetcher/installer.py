"""Download caching, atomic replacement, OS-specific extraction, and detached launching."""

from __future__ import annotations

import logging
import os
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from tor_fetcher.exceptions import InstallationError, VerificationError
from tor_fetcher.platform import PlatformTarget
from tor_fetcher.remote import ReleaseInfo, TorHttpClient
from tor_fetcher.verifier import verify_sha256

logger = logging.getLogger(__name__)

VERSION_MARKER_FILENAME = ".tor-fetcher-version"
_WIN_DETACHED_PROCESS: int = int(getattr(subprocess, "DETACHED_PROCESS", 0x00000008))
_WIN_CREATE_NEW_PROCESS_GROUP: int = int(
    getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
)

CacheStatus = Literal["up_to_date", "checksum_mismatch", "outdated", "missing"]


@dataclass(frozen=True, slots=True)
class CacheState:
    """Snapshot of the local download and runtime cache for a target platform."""

    downloads_dir: Path
    runtime_dir: Path
    expected_file: Path
    status: CacheStatus
    actual_sha256: str | None
    other_files: tuple[Path, ...]
    installed_version: str | None


@dataclass(frozen=True, slots=True)
class CacheSyncResult:
    """Result of synchronizing the local download cache against a remote release."""

    package_path: Path
    initial_state: CacheState
    downloaded: bool
    deleted_files: tuple[Path, ...]


@dataclass(frozen=True, slots=True)
class LaunchSpec:
    """OS-specific detached subprocess launch specification."""

    args: list[str]
    cwd: Path | None
    creationflags: int
    start_new_session: bool


def _is_usable_runtime_root(path: Path) -> bool:
    """Return True when ``path`` is a writable non-system directory."""
    if not path.is_dir() or not os.access(path, os.W_OK):
        return False
    norm = str(path.resolve()).rstrip("/\\").lower()
    if norm in {"", "/", "/bin", "/usr/bin", "/usr/local/bin"}:
        return False
    return not norm.endswith("\\windows\\system32") and not norm.endswith("\\windows")


def resolve_project_root(root: Path | None = None) -> Path:
    """Determine the project root under which ``downloads/`` and ``runtime/`` live."""
    if root is not None:
        resolved = root.resolve()
        if resolved.exists() and not resolved.is_dir():
            raise InstallationError(
                f"Project root path {resolved} exists and is not a directory."
            )
        return resolved

    if not getattr(sys, "frozen", False):
        resolved_file = Path(__file__).resolve()
        if len(resolved_file.parents) > 2:
            candidate = resolved_file.parents[2]
            if (candidate / "pyproject.toml").is_file():
                return candidate

    cwd = Path.cwd().resolve()
    if _is_usable_runtime_root(cwd):
        return cwd

    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        if _is_usable_runtime_root(exe_dir):
            return exe_dir

    return Path.home().resolve() / ".tor-fetcher"


def _read_installed_version(runtime_dir: Path) -> str | None:
    marker = runtime_dir / VERSION_MARKER_FILENAME
    if not marker.is_file():
        return None
    try:
        value = marker.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return value or None


def inspect_cache_state(
    target: PlatformTarget,
    release: ReleaseInfo,
    *,
    project_root: Path | None = None,
) -> CacheState:
    """Inspect ``downloads/<platform>/`` and ``runtime/<platform>/`` without modifying files."""
    root = resolve_project_root(project_root)
    downloads_dir = root / "downloads" / target.name
    runtime_dir = root / "runtime" / target.name
    expected_file = downloads_dir / release.filename

    other_files: list[Path] = []
    if downloads_dir.is_dir():
        for entry in sorted(downloads_dir.iterdir()):
            if not entry.is_file():
                continue
            if entry.name.endswith(".part"):
                continue
            if entry != expected_file:
                other_files.append(entry)

    actual_sha256: str | None = None
    status: CacheStatus
    if expected_file.is_file():
        matches, actual_sha256 = verify_sha256(expected_file, release.expected_sha256)
        status = "up_to_date" if matches else "checksum_mismatch"
    elif other_files:
        status = "outdated"
    else:
        status = "missing"

    return CacheState(
        downloads_dir=downloads_dir,
        runtime_dir=runtime_dir,
        expected_file=expected_file,
        status=status,
        actual_sha256=actual_sha256,
        other_files=tuple(other_files),
        installed_version=_read_installed_version(runtime_dir),
    )


def _cleanup_orphan_part_files(downloads_dir: Path) -> None:
    """Remove leftover ``*.part`` temporary files after a verified cache state is established."""
    if not downloads_dir.is_dir():
        return
    for entry in downloads_dir.iterdir():
        if entry.is_file() and entry.name.endswith(".part"):
            try:
                entry.unlink()
            except OSError:
                logger.debug("Could not remove leftover partial file %s", entry, exc_info=True)


def ensure_verified_package(
    target: PlatformTarget,
    release: ReleaseInfo,
    *,
    project_root: Path | None = None,
    http_client: TorHttpClient | None = None,
    dry_run: bool = False,
    progress_callback: Callable[[int, int | None], None] | None = None,
) -> CacheSyncResult:
    """Verify the cached package or atomically download and verify the latest release.

    Old or corrupted files are permanently deleted only after the newly downloaded
    ``.part`` file passes SHA-256 verification and is atomically moved into place.
    """
    state = inspect_cache_state(target, release, project_root=project_root)

    if state.status == "up_to_date":
        logger.info(
            "Cached package %s is up to date and SHA-256 valid; skipping download.",
            state.expected_file,
        )
        if not dry_run:
            _cleanup_orphan_part_files(state.downloads_dir)
        return CacheSyncResult(
            package_path=state.expected_file,
            initial_state=state,
            downloaded=False,
            deleted_files=(),
        )

    if state.status == "checksum_mismatch":
        logger.warning(
            "Cached file %s failed SHA-256 check (expected %s, got %s); "
            "downloading fresh copy before replacing.",
            state.expected_file.name,
            release.expected_sha256,
            state.actual_sha256,
        )
    elif state.status == "outdated":
        stale_names = ", ".join(p.name for p in state.other_files)
        logger.info(
            "Local cache has outdated package(s) (%s); updating to version %s.",
            stale_names,
            release.version,
        )
    else:
        logger.info(
            "No cached package found for %s; downloading version %s.",
            target.name,
            release.version,
        )

    if dry_run:
        return CacheSyncResult(
            package_path=state.expected_file,
            initial_state=state,
            downloaded=False,
            deleted_files=(),
        )

    client = http_client or TorHttpClient()
    state.downloads_dir.mkdir(parents=True, exist_ok=True)
    part_path = state.downloads_dir / f"{release.filename}.part"

    try:
        client.download_file(
            release.binary_url,
            part_path,
            progress_callback=progress_callback,
        )
        matches, actual_digest = verify_sha256(part_path, release.expected_sha256)
        if not matches:
            raise VerificationError(
                f"Downloaded file {release.filename} failed SHA-256 verification: "
                f"expected {release.expected_sha256}, got {actual_digest}. "
                "Existing cached files were preserved."
            )
        try:
            os.replace(part_path, state.expected_file)
        except OSError as exc:
            raise InstallationError(
                f"Verified download {part_path} could not be moved to {state.expected_file}: {exc}"
            ) from exc
    except Exception:
        try:
            part_path.unlink(missing_ok=True)
        except OSError:
            logger.debug("Failed to clean up partial file %s", part_path, exc_info=True)
        raise

    deleted: list[Path] = []
    for stale_file in state.other_files:
        try:
            stale_file.unlink()
            deleted.append(stale_file)
            logger.info("Removed superseded cached package: %s", stale_file)
        except OSError as exc:
            logger.warning("Could not delete old file %s: %s", stale_file, exc)

    _cleanup_orphan_part_files(state.downloads_dir)
    return CacheSyncResult(
        package_path=state.expected_file,
        initial_state=state,
        downloaded=True,
        deleted_files=tuple(deleted),
    )


def _find_profile_data_dir(target: PlatformTarget, runtime_dir: Path) -> Path | None:
    """Locate the in-bundle user profile Data directory for Windows or Linux."""
    if target.os_family == "windows":
        candidate = runtime_dir / "Browser" / "TorBrowser" / "Data"
        return candidate if candidate.is_dir() else None
    if target.os_family == "linux":
        for candidate in (
            runtime_dir / "tor-browser" / "Browser" / "TorBrowser" / "Data",
            runtime_dir / "Browser" / "TorBrowser" / "Data",
        ):
            if candidate.is_dir():
                return candidate
    return None


def _clear_directory_contents(directory: Path) -> None:
    """Remove all entries inside ``directory`` while leaving ``directory`` itself."""
    if not directory.exists():
        return
    for item in list(directory.iterdir()):
        try:
            if item.is_dir() and not item.is_symlink():
                shutil.rmtree(item)
            else:
                item.unlink()
        except PermissionError as exc:
            raise InstallationError(
                f"Cannot overwrite {item} because it is locked or in use. "
                "Close any running Tor Browser instances and try again."
            ) from exc
        except OSError as exc:
            raise InstallationError(f"Failed cleaning {directory}: {exc}") from exc


def _extract_linux_tarball(package_path: Path, runtime_dir: Path) -> None:
    runtime_dir.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(package_path, mode="r:xz") as archive:
            archive.extractall(path=runtime_dir, filter="data")
    except (tarfile.TarError, tarfile.FilterError, OSError) as exc:
        raise InstallationError(
            f"Failed to safely extract Linux archive {package_path}: {exc}"
        ) from exc


def _parse_hdiutil_mount_point(plist_bytes: bytes) -> Path:
    try:
        payload = plistlib.loads(plist_bytes)
    except Exception as exc:
        raise InstallationError(f"Could not parse hdiutil plist output: {exc}") from exc

    raw_entities = payload.get("system-entities", []) if isinstance(payload, dict) else []
    entities = raw_entities if isinstance(raw_entities, list) else []
    for entity in entities:
        if isinstance(entity, dict):
            mount_point = entity.get("mount-point")
            if isinstance(mount_point, str):
                return Path(mount_point)
    raise InstallationError("hdiutil attach succeeded but no mount-point was reported.")


def _extract_macos_dmg(package_path: Path, runtime_dir: Path) -> None:
    runtime_dir.mkdir(parents=True, exist_ok=True)
    mount_point: Path | None = None
    staging_app: Path | None = None
    try:
        attach_proc = subprocess.run(
            ["hdiutil", "attach", "-nobrowse", "-readonly", "-plist", str(package_path)],
            capture_output=True,
            check=False,
            timeout=120,
        )
        if attach_proc.returncode != 0:
            stderr = attach_proc.stderr.decode("utf-8", errors="replace").strip()
            raise InstallationError(
                f"Failed to mount macOS image {package_path}: {stderr or attach_proc.returncode}"
            )
        mount_point = _parse_hdiutil_mount_point(attach_proc.stdout)
        src_app = mount_point / "Tor Browser.app"
        if not src_app.is_dir():
            apps = [p for p in mount_point.glob("*.app") if p.is_dir()]
            if not apps:
                raise InstallationError(
                    f"No .app bundle found inside mounted image {mount_point}."
                )
            src_app = apps[0]

        dst_app = runtime_dir / src_app.name
        staging_app = runtime_dir / f".{src_app.name}.staging-{os.getpid()}"
        if staging_app.exists():
            shutil.rmtree(staging_app)
        shutil.copytree(src_app, staging_app, symlinks=True)

        if dst_app.exists():
            shutil.rmtree(dst_app)
        staging_app.rename(dst_app)
        staging_app = None
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise InstallationError(f"macOS DMG installation failed: {exc}") from exc
    finally:
        if staging_app is not None and staging_app.exists():
            shutil.rmtree(staging_app, ignore_errors=True)
        if mount_point is not None:
            try:
                detach_proc = subprocess.run(
                    ["hdiutil", "detach", str(mount_point)],
                    capture_output=True,
                    check=False,
                    timeout=60,
                )
                if detach_proc.returncode != 0:
                    logger.warning(
                        "Standard hdiutil detach failed for %s; retrying with -force.",
                        mount_point,
                    )
                    subprocess.run(
                        ["hdiutil", "detach", "-force", str(mount_point)],
                        capture_output=True,
                        check=False,
                        timeout=60,
                    )
            except (OSError, subprocess.TimeoutExpired):
                logger.warning("Failed to detach DMG mount point %s", mount_point, exc_info=True)


def build_windows_nsis_command(package_path: Path, runtime_dir: Path) -> str:
    """Build the Windows NSIS silent extraction command line.

    NSIS requires ``/D=<abs_path>`` to be the last parameter and unquoted even when
    the destination path contains spaces; passing a raw command string prevents
    ``subprocess.list2cmdline`` from wrapping ``/D=...`` in double quotes.
    """
    abs_installer = str(package_path.resolve())
    abs_target = str(runtime_dir.resolve())
    return f'"{abs_installer}" /S /D={abs_target}'


def _extract_windows_nsis(package_path: Path, runtime_dir: Path) -> None:
    runtime_dir.mkdir(parents=True, exist_ok=True)
    cmd = build_windows_nsis_command(package_path, runtime_dir)
    logger.debug("Running Windows NSIS silent extraction: %s", cmd)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            timeout=180,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise InstallationError(
            f"Silent Windows extraction failed to run ({exc}). "
            f"You can run the verified installer manually:\n  {package_path}"
        ) from exc

    expected_exe = runtime_dir / "Browser" / "firefox.exe"
    if proc.returncode != 0 or not expected_exe.is_file():
        detail = (proc.stderr or proc.stdout or "").strip()
        raise InstallationError(
            f"Silent Windows NSIS extraction did not produce {expected_exe} "
            f"(exit code {proc.returncode}{f': {detail}' if detail else ''}). "
            f"Please run the verified installer manually:\n  {package_path}"
        )


def _restore_profile_data(
    target: PlatformTarget,
    runtime_dir: Path,
    backup_data_dir: Path,
) -> None:
    """Restore a backed-up ``Data`` directory into the freshly extracted runtime tree."""
    destination = _find_profile_data_dir(target, runtime_dir)
    if destination is None:
        if target.os_family == "windows":
            destination = runtime_dir / "Browser" / "TorBrowser" / "Data"
        else:
            base = (
                runtime_dir / "tor-browser"
                if (runtime_dir / "tor-browser" / "Browser").is_dir()
                else runtime_dir
            )
            destination = base / "Browser" / "TorBrowser" / "Data"
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        shutil.rmtree(destination)
    shutil.move(str(backup_data_dir), str(destination))
    logger.info("Restored preserved user profile data to %s", destination)


def _cleanup_backup_dir(backup_parent: Path | None) -> None:
    if backup_parent is None or not backup_parent.is_dir():
        return
    try:
        if not any(backup_parent.iterdir()):
            backup_parent.rmdir()
    except OSError:
        logger.debug("Could not remove backup directory %s", backup_parent, exc_info=True)


def extract_package(
    target: PlatformTarget,
    release: ReleaseInfo,
    package_path: Path,
    runtime_dir: Path,
) -> LaunchSpec:
    """Extract ``package_path`` into ``runtime_dir`` while preserving user profile data."""
    installed_version = _read_installed_version(runtime_dir)
    if installed_version == release.version:
        try:
            spec = build_launch_spec(target, runtime_dir)
            logger.info(
                "Tor Browser %s is already installed in %s; skipping extraction.",
                release.version,
                runtime_dir,
            )
            return spec
        except InstallationError:
            logger.info(
                "Version marker %s found in %s, but launch binary is missing; re-extracting.",
                release.version,
                runtime_dir,
            )

    existing_nonempty = runtime_dir.is_dir() and any(runtime_dir.iterdir())
    backup_parent: Path | None = None
    backup_data_dir: Path | None = None

    if existing_nonempty:
        logger.warning(
            "Existing runtime directory %s (%s) will be updated to version %s.",
            runtime_dir,
            installed_version or "unknown version",
            release.version,
        )
        profile_dir = _find_profile_data_dir(target, runtime_dir)
        if profile_dir is not None:
            runtime_dir.parent.mkdir(parents=True, exist_ok=True)
            backup_parent = Path(
                tempfile.mkdtemp(
                    prefix=f".{target.name}-profile-backup-",
                    dir=runtime_dir.parent,
                )
            )
            backup_data_dir = backup_parent / "Data"
            logger.info("Backing up user profile data from %s before updating...", profile_dir)
            try:
                shutil.move(str(profile_dir), str(backup_data_dir))
            except PermissionError as exc:
                _cleanup_backup_dir(backup_parent)
                raise InstallationError(
                    f"Cannot move profile data at {profile_dir} because it is locked or in use. "
                    "Close any running Tor Browser instances and try again."
                ) from exc
            except OSError as exc:
                _cleanup_backup_dir(backup_parent)
                raise InstallationError(
                    f"Failed backing up user profile data from {profile_dir}: {exc}"
                ) from exc

    try:
        if existing_nonempty and target.os_family != "macos":
            _clear_directory_contents(runtime_dir)

        if target.os_family == "linux":
            _extract_linux_tarball(package_path, runtime_dir)
        elif target.os_family == "macos":
            _extract_macos_dmg(package_path, runtime_dir)
        elif target.os_family == "windows":
            _extract_windows_nsis(package_path, runtime_dir)
        else:
            raise InstallationError(f"Unsupported OS family for extraction: {target.os_family}")
    except Exception:
        if backup_data_dir is not None and backup_data_dir.is_dir():
            try:
                _restore_profile_data(target, runtime_dir, backup_data_dir)
            except OSError:
                logger.error(
                    "Extraction failed and profile backup remains at %s",
                    backup_data_dir,
                    exc_info=True,
                )
        _cleanup_backup_dir(backup_parent)
        raise

    if backup_data_dir is not None and backup_data_dir.is_dir():
        _restore_profile_data(target, runtime_dir, backup_data_dir)
    _cleanup_backup_dir(backup_parent)

    try:
        (runtime_dir / VERSION_MARKER_FILENAME).write_text(release.version, encoding="utf-8")
    except OSError as exc:
        raise InstallationError(
            f"Extracted Tor Browser but failed writing version marker in {runtime_dir}: {exc}"
        ) from exc

    return build_launch_spec(target, runtime_dir)


def build_launch_spec(target: PlatformTarget, runtime_dir: Path) -> LaunchSpec:
    """Construct the OS-specific detached launch command for an installed runtime."""
    if target.os_family == "windows":
        firefox_exe = runtime_dir / "Browser" / "firefox.exe"
        if not firefox_exe.is_file():
            raise InstallationError(
                f"Expected Windows Tor Browser executable missing: {firefox_exe}"
            )
        return LaunchSpec(
            args=[str(firefox_exe)],
            cwd=firefox_exe.parent,
            creationflags=_WIN_DETACHED_PROCESS | _WIN_CREATE_NEW_PROCESS_GROUP,
            start_new_session=False,
        )

    if target.os_family == "macos":
        app_bundle = runtime_dir / "Tor Browser.app"
        if not app_bundle.is_dir():
            raise InstallationError(f"Expected macOS bundle missing: {app_bundle}")
        return LaunchSpec(
            args=["open", str(app_bundle)],
            cwd=runtime_dir,
            creationflags=0,
            start_new_session=True,
        )

    if target.os_family == "linux":
        for launcher in (
            runtime_dir / "tor-browser" / "Browser" / "start-tor-browser",
            runtime_dir / "Browser" / "start-tor-browser",
        ):
            if launcher.is_file():
                return LaunchSpec(
                    args=[str(launcher)],
                    cwd=launcher.parent,
                    creationflags=0,
                    start_new_session=True,
                )
        for desktop_file in (
            runtime_dir / "tor-browser" / "start-tor-browser.desktop",
            runtime_dir / "start-tor-browser.desktop",
        ):
            if desktop_file.is_file():
                launcher_bin = shutil.which("gio")
                if launcher_bin:
                    return LaunchSpec(
                        args=["gio", "launch", str(desktop_file)],
                        cwd=desktop_file.parent,
                        creationflags=0,
                        start_new_session=True,
                    )
                fallback_bin = shutil.which("xdg-open")
                if fallback_bin:
                    return LaunchSpec(
                        args=["xdg-open", str(desktop_file)],
                        cwd=desktop_file.parent,
                        creationflags=0,
                        start_new_session=True,
                    )
                return LaunchSpec(
                    args=["gio", "launch", str(desktop_file)],
                    cwd=desktop_file.parent,
                    creationflags=0,
                    start_new_session=True,
                )
        raise InstallationError(
            f"No Tor Browser launcher script found in {runtime_dir}."
        )

    raise InstallationError(f"Unsupported OS family for launching: {target.os_family}")


def launch_tor_browser(
    spec: LaunchSpec,
    *,
    popen: Callable[..., Any] = subprocess.Popen,
) -> Any:
    """Spawn Tor Browser as a detached background process."""
    logger.info("Launching Tor Browser: %s", " ".join(spec.args))
    kwargs: dict[str, Any] = {
        "cwd": str(spec.cwd) if spec.cwd is not None else None,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
        "start_new_session": spec.start_new_session,
    }
    if spec.creationflags:
        kwargs["creationflags"] = spec.creationflags

    try:
        return popen(spec.args, **kwargs)
    except OSError as exc:
        raise InstallationError(f"Failed to launch Tor Browser ({spec.args[0]}): {exc}") from exc
