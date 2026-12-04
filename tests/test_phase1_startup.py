"""Phase 1 tests: startup checks, vault path resolution, and permissions."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from passodo import cli
from passodo.cli import (
    StartupError,
    build_arg_parser,
    enforce_vault_file_permissions,
    ensure_vault_parent_dir,
    main,
    resolve_vault_path,
    run_startup_checks,
    verify_python_version,
)


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_verify_python_version_accepts_314_and_newer() -> None:
    verify_python_version((3, 14))
    verify_python_version((3, 15))


def test_verify_python_version_rejects_older() -> None:
    with pytest.raises(StartupError, match="Python 3.14 or newer"):
        verify_python_version((3, 13))


def test_resolve_vault_path_precedence(tmp_path: Path) -> None:
    explicit = tmp_path / "custom" / "my.db"
    env_vault = tmp_path / "env" / "vault.db"
    xdg_dir = tmp_path / "xdg"

    env = {
        "PASSODO_VAULT_PATH": str(env_vault),
        "XDG_DATA_HOME": str(xdg_dir),
    }
    assert resolve_vault_path(explicit, env=env) == explicit.resolve()
    assert resolve_vault_path(None, env=env) == env_vault.resolve()
    assert (
        resolve_vault_path(None, env={"XDG_DATA_HOME": str(xdg_dir)})
        == (xdg_dir / "passodo" / "vault.db").resolve()
    )
    assert (
        resolve_vault_path(None, env={})
        == (Path.home() / ".local" / "share" / "passodo" / "vault.db").resolve()
    )


def test_parent_directory_and_vault_file_permissions(tmp_path: Path) -> None:
    vault_path = tmp_path / "nested" / "passodo" / "vault.db"

    parent = ensure_vault_parent_dir(vault_path)
    assert parent.is_dir()
    assert _mode(parent) == 0o700
    assert _mode(tmp_path / "nested") == 0o700
    assert not vault_path.exists()

    # Create file and verify 0600
    resolved = enforce_vault_file_permissions(vault_path, create_if_missing=True)
    assert resolved == vault_path.resolve()
    assert vault_path.is_file()
    assert _mode(vault_path) == 0o600

    # Weaken permissions and confirm startup checks tighten both back to 0700 / 0600
    os.chmod(parent, 0o755)
    os.chmod(vault_path, 0o644)
    checked = run_startup_checks(vault_path)
    assert checked == vault_path.resolve()
    assert _mode(parent) == 0o700
    assert _mode(vault_path) == 0o600


def test_enforce_vault_file_permissions_rejects_directory(tmp_path: Path) -> None:
    bad_target = tmp_path / "vault_is_dir"
    bad_target.mkdir()

    with pytest.raises(StartupError, match="directory"):
        enforce_vault_file_permissions(bad_target)


def test_help_contains_sr05_plaintext_metadata_notice() -> None:
    help_text = build_arg_parser().format_help()
    assert "logins.name" in help_text
    assert "logins.description" in help_text
    assert "secrets.secret_key" in help_text
    assert "secrets.created_at" in help_text


def test_cli_main_success_and_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vault_file = tmp_path / "app" / "vault.db"
    vault_file.parent.mkdir(mode=0o755)
    vault_file.write_bytes(b"")
    os.chmod(vault_file, 0o644)

    rc = main(["--vault", str(vault_file), "--timeout", "120", "--check"])
    captured = capsys.readouterr()
    assert rc == 0
    assert str(vault_file.resolve()) in captured.out
    assert _mode(vault_file.parent) == 0o700
    assert _mode(vault_file) == 0o600

    def fail_startup(*_args: object, **_kwargs: object) -> Path:
        raise StartupError("permission check failed")

    monkeypatch.setattr(cli, "run_startup_checks", fail_startup)
    rc_fail = main(["--vault", str(vault_file)])
    captured_fail = capsys.readouterr()
    assert rc_fail == 1
    assert "permission check failed" in captured_fail.err
