#!/usr/bin/env python3
"""Zero-install, zero-argument script to download, verify, and launch Tor Browser.

Run directly from a fresh repository checkout without pip-installing anything:
    python run_tor.py

Optional CLI flags (such as ``--dry-run`` or ``--verify-gpg``) are also forwarded.
"""

from __future__ import annotations

import sys
from pathlib import Path


def _bootstrap_src_path() -> None:
    src_dir = Path(__file__).resolve().parent / "src"
    if src_dir.is_dir():
        src_str = str(src_dir)
        if src_str not in sys.path:
            sys.path.insert(0, src_str)


def main() -> int:
    if sys.version_info < (3, 12):
        sys.stderr.write(
            f"Error: Python 3.13+ (minimum 3.12) is required, found "
            f"{sys.version_info.major}.{sys.version_info.minor}.\n"
        )
        return 1

    _bootstrap_src_path()
    try:
        from tor_fetcher.cli import main as cli_main
    except ImportError as exc:
        sys.stderr.write(
            "Error: Could not import tor_fetcher. Run this script from the repository "
            f"root or install the package first ({exc}).\n"
        )
        return 1

    return cli_main(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
