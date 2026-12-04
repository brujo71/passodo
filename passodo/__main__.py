"""Allow ``python -m passodo`` invocation."""

from __future__ import annotations

from passodo.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
