"""Tests for atomic cache management, OS-specific extraction, and launch specs."""

from __future__ import annotations

import hashlib
import io
import plistlib
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest

from tor_fetcher.exceptions import InstallationError, RemoteFetchError, VerificationError
from tor_fetcher.installer import (
    VERSION_MARKER_FILENAME,
    build_launch_spec,
    build_windows_nsis_command,
    ensure_verified_package,
    extract_package,
    launch_tor_browser,
    resolve_project_root,
)
from tor_fetcher.platform import SUPPORTED_PLATFORMS
from tor_fetcher.remote import ReleaseInfo, TorHttpClient


def _make_release(platform_name: str, version: str, filename: str, payload: bytes) -> ReleaseInfo:
    digest = hashlib.sha256(payload).hexdigest()
    return ReleaseInfo(
        platform=platform_name,
        version=version,
        binary_url=f"https://dist.torproject.org/torbrowser/{version}/{filename}",
        filename=filename,
        expected_sha256=digest,
        checksums_url=f"https://dist.torproject.org/torbrowser/{version}/sha256sums-signed-build.txt",
        checksums_sig_url=f"https://dist.torproject.org/torbrowser/{version}/sha256sums-signed-build.txt.asc",
    )


class _StubDownloadClient(TorHttpClient):
    def __init__(self, payload: bytes | None = None, error: Exception | None = None) -> None:
        super().__init__(timeout=5.0, max_retries=1)
        self.payload = payload
        self.error = error
        self.download_calls = 0

    def download_file(
        self,
        url: str,
        part_path: Path,
        *,
        chunk_size: int = 65536,
        progress_callback: Any = None,
    ) -> int:
        self.download_calls += 1
        if self.error is not None:
            raise self.error
        assert self.payload is not None
        part_path.parent.mkdir(parents=True, exist_ok=True)
        part_path.write_bytes(self.payload)
        return len(self.payload)


def test_cache_up_to_date_skips_download(tmp_path: Path) -> None:
    target = SUPPORTED_PLATFORMS["win64"]
    payload = b"valid-installer-bytes"
    release = _make_release("win64", "16.0.3", "tor-browser-16.0.3.exe", payload)

    downloads_dir = tmp_path / "downloads" / "win64"
    downloads_dir.mkdir(parents=True)
    cached_file = downloads_dir / release.filename
    cached_file.write_bytes(payload)

    client = _StubDownloadClient(payload=payload)
    result = ensure_verified_package(
        target,
        release,
        project_root=tmp_path,
        http_client=client,
    )

    assert result.downloaded is False
    assert result.initial_state.status == "up_to_date"
    assert client.download_calls == 0
    assert cached_file.read_bytes() == payload


def test_cache_outdated_deletes_old_file_only_after_new_verification(tmp_path: Path) -> None:
    target = SUPPORTED_PLATFORMS["win64"]
    old_payload = b"old-16.0.2"
    new_payload = b"new-16.0.3"
    release = _make_release("win64", "16.0.3", "tor-browser-16.0.3.exe", new_payload)

    downloads_dir = tmp_path / "downloads" / "win64"
    downloads_dir.mkdir(parents=True)
    old_file = downloads_dir / "tor-browser-16.0.2.exe"
    old_file.write_bytes(old_payload)

    client = _StubDownloadClient(payload=new_payload)
    result = ensure_verified_package(
        target,
        release,
        project_root=tmp_path,
        http_client=client,
    )

    assert result.downloaded is True
    assert result.initial_state.status == "outdated"
    assert not old_file.exists()
    assert result.deleted_files == (old_file,)
    assert (downloads_dir / release.filename).read_bytes() == new_payload
    assert not (downloads_dir / f"{release.filename}.part").exists()


def test_cache_preserves_old_file_when_download_or_verification_fails(tmp_path: Path) -> None:
    target = SUPPORTED_PLATFORMS["win64"]
    new_payload = b"expected-16.0.3"
    release = _make_release("win64", "16.0.3", "tor-browser-16.0.3.exe", new_payload)

    downloads_dir = tmp_path / "downloads" / "win64"
    downloads_dir.mkdir(parents=True)
    old_file = downloads_dir / "tor-browser-16.0.2.exe"
    old_file.write_bytes(b"old-16.0.2")

    corrupted_file = downloads_dir / release.filename
    corrupted_file.write_bytes(b"corrupted-16.0.3")

    # 1. Failed SHA-256 verification of newly downloaded .part
    bad_client = _StubDownloadClient(payload=b"tampered-bytes")
    with pytest.raises(VerificationError):
        ensure_verified_package(target, release, project_root=tmp_path, http_client=bad_client)

    assert old_file.exists()
    assert corrupted_file.exists()
    assert not (downloads_dir / f"{release.filename}.part").exists()

    # 2. Failed network download
    net_err_client = _StubDownloadClient(error=RemoteFetchError("network down"))
    with pytest.raises(RemoteFetchError):
        ensure_verified_package(target, release, project_root=tmp_path, http_client=net_err_client)

    assert old_file.exists()
    assert corrupted_file.exists()


def test_dry_run_does_not_create_files(tmp_path: Path) -> None:
    target = SUPPORTED_PLATFORMS["linux-x86_64"]
    release = _make_release("linux-x86_64", "16.0.3", "tor-browser-16.0.3.tar.xz", b"abc")
    client = _StubDownloadClient(payload=b"abc")

    result = ensure_verified_package(
        target,
        release,
        project_root=tmp_path,
        http_client=client,
        dry_run=True,
    )

    assert result.downloaded is False
    assert result.initial_state.status == "missing"
    assert client.download_calls == 0
    assert not (tmp_path / "downloads").exists()


def _create_tar_xz(archive_path: Path, entries: dict[str, tuple[bytes, int]]) -> None:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, mode="w:xz") as tf:
        for name, (content, mode) in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(content)
            info.mode = mode
            tf.addfile(info, io.BytesIO(content))


def test_linux_tarball_extract_preserves_profile_and_blocks_traversal(tmp_path: Path) -> None:
    target = SUPPORTED_PLATFORMS["linux-x86_64"]
    runtime_dir = tmp_path / "runtime" / "linux-x86_64"

    # Seed existing profile data from an earlier version
    old_profile = runtime_dir / "tor-browser" / "Browser" / "TorBrowser" / "Data" / "Browser"
    old_profile.mkdir(parents=True)
    (old_profile / "places.sqlite").write_bytes(b"user-bookmarks")
    (runtime_dir / VERSION_MARKER_FILENAME).write_text("16.0.2", encoding="utf-8")

    pkg = tmp_path / "downloads" / "linux-x86_64" / "tor-browser-16.0.3.tar.xz"
    _create_tar_xz(
        pkg,
        {
            "tor-browser/Browser/start-tor-browser": (b"#!/bin/sh\necho ok\n", 0o755),
            "tor-browser/Browser/TorBrowser/Data/Browser/places.sqlite": (b"blank", 0o644),
        },
    )
    release = _make_release("linux-x86_64", "16.0.3", pkg.name, pkg.read_bytes())

    spec = extract_package(target, release, pkg, runtime_dir)
    assert spec.args == [str(runtime_dir / "tor-browser" / "Browser" / "start-tor-browser")]
    assert spec.start_new_session is True
    assert (old_profile / "places.sqlite").read_bytes() == b"user-bookmarks"
    assert (runtime_dir / VERSION_MARKER_FILENAME).read_text(encoding="utf-8") == "16.0.3"

    # Path traversal archive must fail cleanly without writing outside runtime_dir
    evil_pkg = tmp_path / "evil.tar.xz"
    _create_tar_xz(evil_pkg, {"../escaped.txt": (b"evil", 0o644)})
    evil_release = _make_release("linux-x86_64", "16.0.4", evil_pkg.name, evil_pkg.read_bytes())
    with pytest.raises(InstallationError):
        extract_package(target, evil_release, evil_pkg, runtime_dir)
    assert not (tmp_path / "runtime" / "escaped.txt").exists()


def test_windows_nsis_command_and_extraction_with_spaces_and_profile_restore(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = SUPPORTED_PLATFORMS["win64"]
    spaced_root = tmp_path / "Path With Spaces"
    pkg = spaced_root / "downloads" / "win64" / "tor-browser-16.0.3.exe"
    pkg.parent.mkdir(parents=True)
    pkg.write_bytes(b"fake-exe")
    runtime_dir = spaced_root / "runtime" / "win64"

    # Existing profile data that must survive re-extraction
    profile_file = runtime_dir / "Browser" / "TorBrowser" / "Data" / "Browser" / "prefs.js"
    profile_file.parent.mkdir(parents=True)
    profile_file.write_text('user_pref("test", true);', encoding="utf-8")

    cmd = build_windows_nsis_command(pkg, runtime_dir)
    assert cmd == f'"{pkg.resolve()}" /S /D={runtime_dir.resolve()}'
    assert f'"/D=' not in cmd

    captured_cmds: list[str] = []

    def fake_nsis_run(command: str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_cmds.append(command)
        (runtime_dir / "Browser").mkdir(parents=True, exist_ok=True)
        (runtime_dir / "Browser" / "firefox.exe").write_bytes(b"MZ")
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("tor_fetcher.installer.subprocess.run", fake_nsis_run)
    release = _make_release("win64", "16.0.3", pkg.name, b"fake-exe")
    spec = extract_package(target, release, pkg, runtime_dir)

    assert captured_cmds == [cmd]
    assert spec.args == [str(runtime_dir / "Browser" / "firefox.exe")]
    assert profile_file.read_text(encoding="utf-8") == 'user_pref("test", true);'

    # Failure case: NSIS fails -> clear fallback error & profile backup restored
    fail_release = _make_release("win64", "16.0.4", pkg.name, b"fake-exe")
    monkeypatch.setattr(
        "tor_fetcher.installer.subprocess.run",
        lambda c, **kw: subprocess.CompletedProcess(c, 1, stdout="", stderr="Access denied"),
    )
    with pytest.raises(InstallationError, match="run the verified installer manually"):
        extract_package(target, fail_release, pkg, runtime_dir)
    assert profile_file.read_text(encoding="utf-8") == 'user_pref("test", true);'


def test_macos_dmg_mounts_copies_and_always_detaches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = SUPPORTED_PLATFORMS["macos"]
    pkg = tmp_path / "downloads" / "macos" / "tor-browser-16.0.3.dmg"
    pkg.parent.mkdir(parents=True)
    pkg.write_bytes(b"fake-dmg")
    runtime_dir = tmp_path / "runtime" / "macos"

    mounted_volume = tmp_path / "MountedTorVolume"
    app_src = mounted_volume / "Tor Browser.app" / "Contents" / "MacOS"
    app_src.mkdir(parents=True)
    (app_src / "firefox").write_bytes(b"macho")

    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append(cmd)
        if cmd[:2] == ["hdiutil", "attach"]:
            plist = plistlib.dumps({"system-entities": [{"mount-point": str(mounted_volume)}]})
            return subprocess.CompletedProcess(cmd, 0, stdout=plist, stderr=b"")
        if cmd[:2] == ["hdiutil", "detach"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")
        raise AssertionError(f"Unexpected command {cmd}")

    monkeypatch.setattr("tor_fetcher.installer.subprocess.run", fake_run)
    release = _make_release("macos", "16.0.3", pkg.name, b"fake-dmg")
    spec = extract_package(target, release, pkg, runtime_dir)

    assert spec.args == ["open", str(runtime_dir / "Tor Browser.app")]
    assert (runtime_dir / "Tor Browser.app" / "Contents" / "MacOS" / "firefox").is_file()
    assert calls[0] == ["hdiutil", "attach", "-nobrowse", "-readonly", "-plist", str(pkg)]
    assert calls[1] == ["hdiutil", "detach", str(mounted_volume)]


def test_build_launch_spec_and_detached_launch(tmp_path: Path) -> None:
    # Linux .desktop fallback when Browser/start-tor-browser is absent
    linux_rt = tmp_path / "rt_linux"
    linux_rt.mkdir()
    desktop = linux_rt / "start-tor-browser.desktop"
    desktop.write_text("[Desktop Entry]\n", encoding="utf-8")

    spec = build_launch_spec(SUPPORTED_PLATFORMS["linux-aarch64"], linux_rt)
    assert spec.args == ["gio", "launch", str(desktop)]
    assert spec.start_new_session is True

    recorded: dict[str, Any] = {}

    def fake_popen(args: list[str], **kwargs: Any) -> str:
        recorded["args"] = args
        recorded["kwargs"] = kwargs
        return "proc"

    proc = launch_tor_browser(spec, popen=fake_popen)
    assert proc == "proc"
    assert recorded["args"] == ["gio", "launch", str(desktop)]
    assert recorded["kwargs"]["start_new_session"] is True
    assert recorded["kwargs"]["stdin"] is subprocess.DEVNULL


def test_resolve_project_root_rejects_file_and_cleans_orphan_part_on_up_to_date(
    tmp_path: Path,
) -> None:
    file_root = tmp_path / "not_a_dir"
    file_root.write_text("x", encoding="utf-8")
    with pytest.raises(InstallationError, match="not a directory"):
        resolve_project_root(file_root)

    target = SUPPORTED_PLATFORMS["win64"]
    payload = b"valid-installer-bytes"
    release = _make_release("win64", "16.0.3", "tor-browser-16.0.3.exe", payload)
    downloads_dir = tmp_path / "downloads" / "win64"
    downloads_dir.mkdir(parents=True)
    (downloads_dir / release.filename).write_bytes(payload)
    orphan_part = downloads_dir / "old-crashed.exe.part"
    orphan_part.write_bytes(b"stale-part")

    ensure_verified_package(
        target,
        release,
        project_root=tmp_path,
        http_client=_StubDownloadClient(payload=payload),
    )
    assert not orphan_part.exists()


def test_extract_restores_profile_if_clear_directory_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = SUPPORTED_PLATFORMS["win64"]
    runtime_dir = tmp_path / "runtime" / "win64"
    profile_file = runtime_dir / "Browser" / "TorBrowser" / "Data" / "Browser" / "prefs.js"
    profile_file.parent.mkdir(parents=True)
    profile_file.write_text('user_pref("keep", true);', encoding="utf-8")

    pkg = tmp_path / "downloads" / "win64" / "tor-browser-16.0.3.exe"
    pkg.parent.mkdir(parents=True)
    pkg.write_bytes(b"exe")
    release = _make_release("win64", "16.0.3", pkg.name, b"exe")

    def fail_clear(_dir: Path) -> None:
        raise InstallationError("Locked by running Tor Browser")

    monkeypatch.setattr("tor_fetcher.installer._clear_directory_contents", fail_clear)

    with pytest.raises(InstallationError, match="Locked by running Tor Browser"):
        extract_package(target, release, pkg, runtime_dir)

    assert profile_file.read_text(encoding="utf-8") == 'user_pref("keep", true);'


def test_macos_dmg_preserves_existing_app_if_copytree_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = SUPPORTED_PLATFORMS["macos"]
    pkg = tmp_path / "downloads" / "macos" / "tor-browser-16.0.3.dmg"
    pkg.parent.mkdir(parents=True)
    pkg.write_bytes(b"fake-dmg")

    runtime_dir = tmp_path / "runtime" / "macos"
    existing_app_bin = runtime_dir / "Tor Browser.app" / "Contents" / "MacOS" / "firefox"
    existing_app_bin.parent.mkdir(parents=True)
    existing_app_bin.write_bytes(b"previous-working-app")
    (runtime_dir / VERSION_MARKER_FILENAME).write_text("16.0.2", encoding="utf-8")

    mounted_volume = tmp_path / "MountedTorVolume"
    (mounted_volume / "Tor Browser.app").mkdir(parents=True)

    detach_called: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        if cmd[:2] == ["hdiutil", "attach"]:
            plist = plistlib.dumps({"system-entities": [{"mount-point": str(mounted_volume)}]})
            return subprocess.CompletedProcess(cmd, 0, stdout=plist, stderr=b"")
        if cmd[:2] == ["hdiutil", "detach"]:
            detach_called.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")
        raise AssertionError(f"Unexpected command {cmd}")

    def failing_copytree(*args: Any, **kwargs: Any) -> None:
        raise OSError("Disk full")

    monkeypatch.setattr("tor_fetcher.installer.subprocess.run", fake_run)
    monkeypatch.setattr("tor_fetcher.installer.shutil.copytree", failing_copytree)

    release = _make_release("macos", "16.0.3", pkg.name, b"fake-dmg")
    with pytest.raises(InstallationError, match="Disk full"):
        extract_package(target, release, pkg, runtime_dir)

    assert existing_app_bin.read_bytes() == b"previous-working-app"
    assert detach_called == [["hdiutil", "detach", str(mounted_volume)]]


def test_resolve_project_root_frozen_fallback_when_cwd_unwritable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    exe_dir = tmp_path / "portable_dir"
    exe_dir.mkdir()
    fake_exe = exe_dir / "tor-fetcher.exe"
    fake_exe.write_bytes(b"exe")

    monkeypatch.setattr("tor_fetcher.installer.sys.frozen", True, raising=False)
    monkeypatch.setattr("tor_fetcher.installer.sys.executable", str(fake_exe))
    monkeypatch.setattr(
        "tor_fetcher.installer._is_usable_runtime_root",
        lambda p: p == exe_dir,
    )

    assert resolve_project_root() == exe_dir
