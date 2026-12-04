"""Entry point and startup runtime checks for passodo (Phase 1 / NFR-01)."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

from passodo import __version__

MIN_PYTHON: tuple[int, int] = (3, 14)
DEFAULT_IDLE_TIMEOUT_SECONDS: int = 300
DIR_MODE: int = 0o700
FILE_MODE: int = 0o600

PLAINTEXT_METADATA_NOTICE: str = (
    "Security notice (SR-05 / SR-06):\n"
    "  Login names (logins.name), descriptions (logins.description), secret labels\n"
    "  (secrets.secret_key), and timestamps (secrets.created_at) are stored in\n"
    "  plaintext to enable locked browsing and text search.\n"
    "  NEVER place sensitive credentials inside a login description, and NEVER pass\n"
    "  secret values as command-line arguments."
)


class StartupError(RuntimeError):
    """Raised when an environment or filesystem startup precondition fails."""


def verify_python_version(
    version_info: tuple[int, int] | None = None,
) -> None:
    """Ensure the active Python runtime satisfies NFR-01 (>= 3.14)."""
    current = version_info if version_info is not None else sys.version_info[:2]
    if current < MIN_PYTHON:
        raise StartupError(
            f"passodo requires Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]} or newer "
            f"(detected Python {current[0]}.{current[1]})."
        )


def resolve_vault_path(
    explicit_path: Path | str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the vault SQLite database path.

    Precedence:
      1. Explicit CLI ``--vault`` path
      2. ``PASSODO_VAULT_PATH`` environment variable
      3. ``$XDG_DATA_HOME/passodo/vault.db`` (if ``XDG_DATA_HOME`` is set)
      4. ``~/.local/share/passodo/vault.db``
    """
    environ = env if env is not None else os.environ
    if explicit_path is not None:
        return Path(explicit_path).expanduser().resolve()

    env_vault = environ.get("PASSODO_VAULT_PATH", "").strip()
    if env_vault:
        return Path(env_vault).expanduser().resolve()

    xdg_data_home = environ.get("XDG_DATA_HOME", "").strip()
    if xdg_data_home:
        base_dir = Path(xdg_data_home).expanduser()
    else:
        base_dir = Path.home() / ".local" / "share"

    return (base_dir / "passodo" / "vault.db").resolve()


def _is_shared_system_dir(directory: Path) -> bool:
    """Avoid mutating permissions on shared system or top-level home directories."""
    resolved = directory.resolve()
    protected = {
        Path("/"),
        Path("/tmp").resolve(),
        Path("/var/tmp").resolve(),
        Path.home().resolve(),
    }
    return resolved in protected


def ensure_vault_parent_dir(db_path: Path) -> Path:
    """Create missing parent directories with 0700 permissions and enforce 0700."""
    parent = db_path.expanduser().resolve().parent

    missing: list[Path] = []
    cursor = parent
    while not cursor.exists() and cursor != cursor.parent:
        missing.append(cursor)
        cursor = cursor.parent

    try:
        for directory in reversed(missing):
            directory.mkdir(mode=DIR_MODE, exist_ok=True)
            os.chmod(directory, DIR_MODE)

        if not parent.is_dir():
            raise StartupError(f"Vault parent path is not a directory: {parent}")

        if not _is_shared_system_dir(parent) and parent.stat().st_uid == os.getuid():
            os.chmod(parent, DIR_MODE)
    except OSError as exc:
        raise StartupError(
            f"Unable to prepare vault directory '{parent}' with 0700 permissions: {exc}"
        ) from exc

    return parent


def enforce_vault_file_permissions(
    db_path: Path,
    *,
    create_if_missing: bool = False,
) -> Path:
    """Enforce 0600 permissions on the SQLite vault file upon creation or open."""
    resolved = db_path.expanduser().resolve()
    ensure_vault_parent_dir(resolved)

    try:
        if create_if_missing and not resolved.exists():
            fd = os.open(resolved, os.O_CREAT | os.O_RDWR, FILE_MODE)
            try:
                os.fchmod(fd, FILE_MODE)
            finally:
                os.close(fd)
        elif resolved.exists():
            if resolved.is_dir():
                raise StartupError(
                    f"Vault database path points to a directory: {resolved}"
                )
            os.chmod(resolved, FILE_MODE)
    except OSError as exc:
        raise StartupError(
            f"Unable to enforce 0600 permissions on vault file '{resolved}': {exc}"
        ) from exc

    return resolved


def run_startup_checks(
    vault_path: Path | str | None = None,
    *,
    create_vault_file: bool = False,
) -> Path:
    """Execute all Phase 1 startup checks and prepare vault path permissions."""
    verify_python_version()
    resolved_path = resolve_vault_path(vault_path)
    return enforce_vault_file_permissions(
        resolved_path,
        create_if_missing=create_vault_file,
    )


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected integer, got {raw!r}") from exc
    if value <= 0:
        raise argparse.ArgumentTypeError("timeout must be a positive integer")
    return value


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct the top-level CLI parser (no secrets accepted via CLI args per SR-06)."""
    parser = argparse.ArgumentParser(
        prog="passodo",
        description=(
            "passodo: Local interactive CLI password manager with login search "
            "and an append-only secret ledger."
        ),
        epilog=PLAINTEXT_METADATA_NOTICE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--vault",
        type=Path,
        default=None,
        metavar="PATH",
        help="Path to SQLite vault database (default: ~/.local/share/passodo/vault.db).",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_int,
        default=DEFAULT_IDLE_TIMEOUT_SECONDS,
        metavar="SECONDS",
        help=(
            "Idle timeout in seconds before zeroing the cached master key "
            f"(default: {DEFAULT_IDLE_TIMEOUT_SECONDS})."
        ),
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Run startup environment and vault permission checks, then exit.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _launch_repl_session(vault_path: Path, timeout_seconds: int) -> int:
    """Initialize or open ``VaultSession`` and enter the interactive REPL."""
    from passodo.repl import PassodoRepl
    from passodo.session import AuthenticationError, SessionError, VaultSession

    try:
        with VaultSession(
            vault_path,
            timeout_seconds=float(timeout_seconds),
        ) as session:
            if not session.is_initialized():
                print(
                    f"No initialized vault found at {vault_path}. "
                    "Creating a new passodo vault..."
                )
                session.initialize_vault(cache_key=True)
                print("Vault initialized and unlocked.")
            return PassodoRepl(session).run_interactive()
    except (AuthenticationError, SessionError) as exc:
        print(f"passodo: {exc}", file=sys.stderr)
        return 1


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for ``passodo``."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        vault_path = run_startup_checks(args.vault)
    except StartupError as exc:
        print(f"passodo: startup check failed: {exc}", file=sys.stderr)
        return 1

    if bool(args.check):
        print(f"passodo {__version__} environment verified. Vault path: {vault_path}")
        return 0

    return _launch_repl_session(vault_path, int(args.timeout))


if __name__ == "__main__":
    raise SystemExit(main())
