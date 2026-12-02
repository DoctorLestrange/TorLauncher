"""Module entry point for ``python -m tor_fetcher``."""

from __future__ import annotations

import sys

from tor_fetcher.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
