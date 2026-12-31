"""Allow running the CLI with `python -m integrity`."""

from integrity.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
