"""End-to-end CLI tests with mocked network, GPG, and subprocess execution."""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest

from tor_fetcher import __version__
from tor_fetcher.cli import _DownloadProgressReporter, main
from tor_fetcher.installer import LaunchSpec
from tor_fetcher.platform import SUPPORTED_PLATFORMS
from tor_fetcher.remote import ReleaseInfo


def test_cli_dry_run_and_verify_gpg(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    payload = b"tor-binary-data"
    release = ReleaseInfo(
        platform="win64",
        version="16.0.3",
        binary_url="https://dist.torproject.org/torbrowser/16.0.3/tor-browser-windows-x86_64-portable-16.0.3.exe",
        filename="tor-browser-windows-x86_64-portable-16.0.3.exe",
        expected_sha256=hashlib.sha256(payload).hexdigest(),
        checksums_url="https://dist.torproject.org/torbrowser/16.0.3/sha256sums-signed-build.txt",
        checksums_sig_url="https://dist.torproject.org/torbrowser/16.0.3/sha256sums-signed-build.txt.asc",
    )

    monkeypatch.setattr(
        "tor_fetcher.cli.discover_latest_release",
        lambda target, include_checksum_sig, client: (release, "manifest", "sig"),
    )
    monkeypatch.setattr(
        "tor_fetcher.cli.verify_manifest_gpg_from_text",
        lambda manifest, sig: "EF6E286DDA85EA2A4BA7DE684E2C6E8793298290",
    )

    exit_code = main(["--platform", "win64", "--verify-gpg", "--dry-run", "--root", str(tmp_path)])
    assert exit_code == 0

    out = capsys.readouterr().out
    assert "Latest version:   16.0.3" in out
    assert "GPG signature:    VALID" in out
    assert "Cache status:     missing" in out
    assert not (tmp_path / "downloads").exists()


def test_cli_cross_platform_skips_launch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    payload = b"linux-archive"
    release = ReleaseInfo(
        platform="linux-x86_64",
        version="16.0.3",
        binary_url="https://dist.torproject.org/torbrowser/16.0.3/tor-browser-linux-x86_64-16.0.3.tar.xz",
        filename="tor-browser-linux-x86_64-16.0.3.tar.xz",
        expected_sha256=hashlib.sha256(payload).hexdigest(),
        checksums_url="https://dist.torproject.org/torbrowser/16.0.3/sha256sums-signed-build.txt",
        checksums_sig_url="https://dist.torproject.org/torbrowser/16.0.3/sha256sums-signed-build.txt.asc",
    )

    monkeypatch.setattr(
        "tor_fetcher.cli.discover_latest_release",
        lambda target, include_checksum_sig, client: (release, "manifest", None),
    )
    monkeypatch.setattr(
        "tor_fetcher.cli.TorHttpClient.download_file",
        lambda self, url, part_path, **kw: part_path.write_bytes(payload),
    )
    monkeypatch.setattr("tor_fetcher.cli.is_host_platform", lambda target: False)

    exit_code = main(["--platform", "linux-x86_64", "--root", str(tmp_path)])
    assert exit_code == 0
    out = capsys.readouterr().out
    assert "does not match host platform" in out
    assert (tmp_path / "downloads" / "linux-x86_64" / release.filename).is_file()


def test_cli_host_platform_extracts_and_launches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = b"win-exe"
    release = ReleaseInfo(
        platform="win64",
        version="16.0.3",
        binary_url="https://dist.torproject.org/torbrowser/16.0.3/tor-browser-windows-x86_64-portable-16.0.3.exe",
        filename="tor-browser-windows-x86_64-portable-16.0.3.exe",
        expected_sha256=hashlib.sha256(payload).hexdigest(),
        checksums_url="https://dist.torproject.org/torbrowser/16.0.3/sha256sums-signed-build.txt",
        checksums_sig_url="https://dist.torproject.org/torbrowser/16.0.3/sha256sums-signed-build.txt.asc",
    )

    monkeypatch.setattr("tor_fetcher.cli.resolve_platform", lambda p: SUPPORTED_PLATFORMS["win64"])
    monkeypatch.setattr(
        "tor_fetcher.cli.discover_latest_release",
        lambda target, include_checksum_sig, client: (release, "manifest", None),
    )
    monkeypatch.setattr(
        "tor_fetcher.cli.TorHttpClient.download_file",
        lambda self, url, part_path, **kw: part_path.write_bytes(payload),
    )
    monkeypatch.setattr("tor_fetcher.cli.is_host_platform", lambda target: True)

    launched: list[LaunchSpec] = []

    def fake_extract(target: Any, rel: Any, pkg: Path, rt: Path) -> LaunchSpec:
        return LaunchSpec(args=[str(rt / "Browser" / "firefox.exe")], cwd=rt, creationflags=0, start_new_session=False)

    monkeypatch.setattr("tor_fetcher.cli.extract_package", fake_extract)
    monkeypatch.setattr("tor_fetcher.cli.launch_tor_browser", lambda spec: launched.append(spec))

    assert main(["--root", str(tmp_path)]) == 0
    assert len(launched) == 1
    assert launched[0].args[0].endswith("firefox.exe")


def test_cli_returns_nonzero_on_unsupported_platform() -> None:
    assert main(["--platform", "solaris-sparc"]) == 1


def test_cli_version_and_invalid_root_and_progress_reset(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    assert __version__ in capsys.readouterr().out

    bad_root = tmp_path / "file_not_dir"
    bad_root.write_text("x", encoding="utf-8")
    assert main(["--platform", "win64", "--dry-run", "--root", str(bad_root)]) == 1

    reporter = _DownloadProgressReporter("tor.exe", is_tty=False)
    reporter(50, 100)
    assert reporter._last_reported_pct == 50
    reporter(10, 100)  # simulated retry restarting from byte 10
    assert reporter._last_reported_pct == 10


def test_package_version_matches_pyproject_and_run_tor_script_works() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    with (repo_root / "pyproject.toml").open("rb") as handle:
        pyproject_version = tomllib.load(handle)["project"]["version"]
    assert __version__ == pyproject_version

    proc = subprocess.run(
        [sys.executable, str(repo_root / "run_tor.py"), "--version"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0
    assert __version__ in proc.stdout
