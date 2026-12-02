"""Command-line interface for tor_fetcher."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from tor_fetcher import __version__
from tor_fetcher.exceptions import TorFetcherError, VerificationError
from tor_fetcher.installer import (
    ensure_verified_package,
    extract_package,
    inspect_cache_state,
    launch_tor_browser,
    resolve_project_root,
)
from tor_fetcher.platform import (
    SUPPORTED_PLATFORMS,
    is_host_platform,
    resolve_platform,
)
from tor_fetcher.remote import TorHttpClient, discover_latest_release
from tor_fetcher.verifier import verify_manifest_gpg_from_text

logger = logging.getLogger(__name__)


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for ``tor-fetcher``."""
    parser = argparse.ArgumentParser(
        prog="tor-fetcher",
        description=(
            "Discover, download, verify, cache, and optionally launch "
            "the latest official stable Tor Browser."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--platform",
        dest="platform",
        default=None,
        help=(
            "Target platform override (default: auto-detect host). "
            f"Supported: {', '.join(SUPPORTED_PLATFORMS)}."
        ),
    )
    parser.add_argument(
        "--no-launch",
        action="store_true",
        help="Download and verify without extracting or launching.",
    )
    parser.add_argument(
        "--verify-gpg",
        action="store_true",
        help=(
            "Verify sha256sums-signed-build.txt.asc against the Tor Browser Developers "
            "signing key (EF6E286DDA85EA2A4BA7DE684E2C6E8793298290) using gpg on PATH."
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Check the latest remote version and local cache state without modifying files.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="Optional project root directory for downloads/ and runtime/.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging.",
    )
    return parser


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(levelname)s: %(message)s",
        force=True,
    )


class _DownloadProgressReporter:
    """Throttled download progress logger suitable for both TTYs and logs."""

    def __init__(self, filename: str, *, is_tty: bool | None = None) -> None:
        self.filename = filename
        self.is_tty = sys.stderr.isatty() if is_tty is None else is_tty
        self._last_downloaded = 0
        self._last_reported_pct = -10
        self._last_reported_mb = -5

    def __call__(self, downloaded: int, total: int | None) -> None:
        if downloaded < self._last_downloaded:
            if self.is_tty and self._last_reported_pct >= 0:
                sys.stderr.write("\n")
                sys.stderr.flush()
            self._last_reported_pct = -10
            self._last_reported_mb = -5
        self._last_downloaded = downloaded

        mb = downloaded / (1024 * 1024)
        if total and total > 0:
            pct = min(100, int((downloaded * 100) / total))
            if pct >= 100 or pct - self._last_reported_pct >= 10:
                self._last_reported_pct = pct
                total_mb = total / (1024 * 1024)
                if self.is_tty:
                    end = "\n" if pct >= 100 else "\r"
                    sys.stderr.write(
                        f"Downloading {self.filename}: {pct:3d}% ({mb:.1f}/{total_mb:.1f} MiB){end}"
                    )
                    sys.stderr.flush()
                else:
                    logger.info(
                        "Downloading %s: %d%% (%.1f / %.1f MiB)",
                        self.filename,
                        pct,
                        mb,
                        total_mb,
                    )
        else:
            whole_mb = int(mb)
            if whole_mb - self._last_reported_mb >= 5:
                self._last_reported_mb = whole_mb
                logger.info("Downloading %s: %.1f MiB", self.filename, mb)


def run(args: argparse.Namespace) -> int:
    """Execute the parsed CLI workflow and return an exit status code."""
    target = resolve_platform(args.platform)
    project_root = resolve_project_root(args.root)
    http_client = TorHttpClient()

    release, manifest_text, sig_text = discover_latest_release(
        target,
        include_checksum_sig=args.verify_gpg,
        client=http_client,
    )

    if args.verify_gpg:
        if sig_text is None:
            raise VerificationError("GPG signature file (.asc) was not fetched from remote host.")
        fpr = verify_manifest_gpg_from_text(manifest_text, sig_text)
    else:
        fpr = None

    print(f"Platform:         {target.name}")
    print(f"Latest version:   {release.version}")
    print(f"Package filename: {release.filename}")
    print(f"Expected SHA-256: {release.expected_sha256}")
    if fpr is not None:
        print(f"GPG signature:    VALID (primary key {fpr})")

    if args.dry_run:
        state = inspect_cache_state(target, release, project_root=project_root)
        print(f"Cache directory:  {state.downloads_dir}")
        print(f"Cache status:     {state.status}")
        if state.actual_sha256 is not None:
            print(f"Local SHA-256:    {state.actual_sha256}")
        if state.other_files:
            print(f"Other cached:     {', '.join(p.name for p in state.other_files)}")
        print(f"Runtime dir:      {state.runtime_dir}")
        print(f"Installed ver:    {state.installed_version or 'none'}")
        return 0

    reporter = _DownloadProgressReporter(release.filename)
    sync_result = ensure_verified_package(
        target,
        release,
        project_root=project_root,
        http_client=http_client,
        dry_run=False,
        progress_callback=reporter,
    )

    if sync_result.downloaded:
        print(f"Downloaded & verified: {sync_result.package_path}")
    else:
        print(f"Using verified cache:  {sync_result.package_path}")

    if sync_result.deleted_files:
        deleted_list = ", ".join(p.name for p in sync_result.deleted_files)
        print(f"Cleaned old cache:     {deleted_list}")

    if args.no_launch:
        print("Skipping extraction and launch (--no-launch).")
        return 0

    if not is_host_platform(target):
        print(
            f"Skipping extraction and launch: target {target.name!r} "
            "does not match host platform."
        )
        return 0

    launch_spec = extract_package(
        target,
        release,
        sync_result.package_path,
        sync_result.initial_state.runtime_dir,
    )
    launch_tor_browser(launch_spec)
    print(f"Launched Tor Browser {release.version} from {sync_result.initial_state.runtime_dir}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a POSIX/Windows process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose)

    try:
        return run(args)
    except TorFetcherError as exc:
        logger.error("%s", exc)
        return 1
    except KeyboardInterrupt:
        logger.error("Aborted by user.")
        return 130
