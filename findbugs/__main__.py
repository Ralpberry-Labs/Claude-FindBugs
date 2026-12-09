"""Allow ``python -m findbugs``."""

from findbugs.cli import main

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
