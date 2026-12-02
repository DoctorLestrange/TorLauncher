# Contributing to tor-fetcher

Thank you for contributing!

## Development Setup

```bash
git clone <your-fork-url>
cd TorLauncher
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows:     .venv\Scripts\activate
pip install -e ".[dev]"
```

## Checks Before Submitting a PR

Run linting, strict type checking, and the full test suite:

```bash
ruff check src tests run_tor.py
mypy src
python -m pytest -v
python -O -m pytest -q
```

## Guidelines

- Keep runtime dependencies at zero (`dependencies = []` in `pyproject.toml`); `certifi` is only an optional fallback for frozen executables.
- Enforce `https://*.torproject.org` URLs on all remote fetches and redirect hops.
- Never make network calls or launch a browser inside `pytest` tests—mock network responses and subprocesses cleanly.
- Maintain full type annotations compatible with `mypy --strict` and Python 3.13.
