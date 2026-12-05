"""Phase 6 tests: PassodoRepl commands, quoting, SR-05/SR-06 guardrails, and CLI."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import stat
import string

from prompt_toolkit import PromptSession
import pytest

from passodo.cli import main
from passodo.crypto import KEY_BYTES, KdfParams, encrypt_secret
from passodo.db import append_secret_revision, append_tombstone
from passodo.repl import COMMANDS, PassodoRepl, format_human_datetime, generate_password
from passodo.session import ClipboardManager, VaultSession

FAST_PARAMS = KdfParams(n=1024, r=8, p=1)


class _QueuePrompter:
    def __init__(self, items: list[str] | None = None) -> None:
        self.items: deque[str] = deque(items or [])
        self.calls: list[str] = []

    def push(self, *values: str) -> None:
        self.items.extend(values)

    def __call__(self, prompt: str) -> str:
        self.calls.append(prompt)
        if not self.items:
            raise AssertionError(f"Unexpected prompt: {prompt!r}")
        return self.items.popleft()


class _MemClipboard:
    def __init__(self) -> None:
        self.value = ""

    def copy(self, text: str) -> None:
        self.value = text

    def paste(self) -> str:
        return self.value


def test_generate_password_constraints() -> None:
    pw_sym = generate_password(24, symbols=True)
    assert len(pw_sym) == 24
    assert any(c in string.ascii_lowercase for c in pw_sym)
    assert any(c in string.ascii_uppercase for c in pw_sym)
    assert any(c in string.digits for c in pw_sym)

    pw_alnum = generate_password(32, symbols=False)
    assert len(pw_alnum) == 32
    assert pw_alnum.isalnum()

    with pytest.raises(ValueError, match="between"):
        generate_password(4)


def test_repl_metadata_search_and_help_while_locked() -> None:
    pw_prompts = _QueuePrompter(["master-pw", "master-pw"])
    secret_prompts = _QueuePrompter()
    desc_prompts = _QueuePrompter(
        [
            "Corporate Google Workspace account used for Jira and SSO",
            "Shopping",
            "",
        ]
    )
    confirm_prompts = _QueuePrompter(["n", "y"])
    out = io.StringIO()
    err = io.StringIO()

    with VaultSession(
        ":memory:",
        kdf_params=FAST_PARAMS,
        password_prompter=pw_prompts,
        enable_background_idle_timer=False,
    ) as session:
        session.initialize_vault(cache_key=False)
        pw_prompts.calls.clear()
        assert not session.is_unlocked

        repl = PassodoRepl(
            session,
            stdout=out,
            stderr=err,
            secret_prompter=secret_prompts,
            description_prompter=desc_prompts,
            confirm_prompter=confirm_prompts,
        )

        assert repl.prompt_label() == "passodo [locked]> "
        assert repl.execute_line("list") is True
        assert "(no logins stored)" in out.getvalue()

        # Interactive description prompt: non-empty and empty descriptions
        assert "add" in COMMANDS
        assert "edit" in COMMANDS
        assert "add-login" not in COMMANDS
        assert "edit-login" not in COMMANDS
        assert repl.execute_line('add "work google email"') is True
        assert repl.execute_line('add "amazon access"') is True
        assert repl.execute_line('add "minimal login"') is True
        assert len(desc_prompts.calls) == 3

        # Duplicate login fails BEFORE prompting for description
        assert repl.execute_line('add "minimal login"') is True
        assert "already exists" in err.getvalue()
        assert len(desc_prompts.calls) == 3
        err.truncate(0)
        err.seek(0)

        # Legacy --desc flag on add is rejected
        assert repl.execute_line('add "other" --desc "nope"') is True
        assert "unrecognized arguments" in err.getvalue()
        err.truncate(0)
        err.seek(0)

        # Removed command names are rejected
        assert repl.execute_line('add-login "other"') is True
        assert "Unknown command 'add-login'" in err.getvalue()
        err.truncate(0)
        err.seek(0)
        assert repl.execute_line('edit-login "minimal login" --desc "x"') is True
        assert "Unknown command 'edit-login'" in err.getvalue()
        err.truncate(0)
        err.seek(0)

        # Empty description login has no ' — ' suffix in list
        out.truncate(0)
        out.seek(0)
        assert repl.execute_line("list") is True
        assert "minimal login (0 active secret(s))\n" in out.getvalue()

        out.truncate(0)
        out.seek(0)
        assert repl.execute_line("search corp*jira") is True
        assert "work google email" in out.getvalue()
        assert "amazon access" not in out.getvalue()

        # Edit login metadata
        assert repl.execute_line('edit "amazon access"') is True
        assert "edit: provide at least one of --name <new> or --desc <text>." in err.getvalue()
        err.truncate(0)
        err.seek(0)

        assert (
            repl.execute_line(
                'edit "amazon access" --name "aws console" --desc "Cloud infra"'
            )
            is True
        )
        out.truncate(0)
        out.seek(0)
        assert repl.execute_line("list") is True
        assert "aws console" in out.getvalue()

        # del-login cancelled on 'n', executed on 'y'
        assert repl.execute_line('del-login "aws console"') is True
        assert "Deletion cancelled." in out.getvalue()
        assert repl.execute_line('del-login "aws console"') is True
        assert "Deleted login 'aws console'." in out.getvalue()

        # Help & subcommand --help show SR-05 notice without exiting REPL
        out.truncate(0)
        out.seek(0)
        assert repl.execute_line("help") is True
        assert "logins.description" in out.getvalue()
        out.truncate(0)
        out.seek(0)
        assert repl.execute_line("help add") is True
        assert "--desc" not in out.getvalue()
        assert "logins.description" in out.getvalue()
        out.truncate(0)
        out.seek(0)
        assert repl.execute_line("help edit") is True
        assert "--desc" in out.getvalue()
        assert "logins.description" in out.getvalue()

        # Zero master password prompts occurred during locked metadata browsing!
        assert pw_prompts.calls == []
        assert err.getvalue() == ""


def test_repl_secret_lifecycle_guardrails_rotation_and_backup(tmp_path: Path) -> None:
    pw_prompts = _QueuePrompter(["master-1", "master-1"])
    secret_prompts = _QueuePrompter()
    passwd_prompts = _QueuePrompter()
    desc_prompts = _QueuePrompter(["Corp Workspace"])
    confirm_prompts = _QueuePrompter()
    mem_cb = _MemClipboard()
    clipboard = ClipboardManager(
        clear_after_seconds=15.0,
        copy_fn=mem_cb.copy,
        paste_fn=mem_cb.paste,
        enable_timer=False,
    )
    now = [10.0]
    out = io.StringIO()
    err = io.StringIO()

    with VaultSession(
        ":memory:",
        timeout_seconds=100.0,
        kdf_params=FAST_PARAMS,
        password_prompter=pw_prompts,
        clock=lambda: now[0],
        clipboard=clipboard,
        enable_background_idle_timer=False,
    ) as session:
        session.initialize_vault(cache_key=True)
        repl = PassodoRepl(
            session,
            stdout=out,
            stderr=err,
            secret_prompter=secret_prompts,
            password_prompter=passwd_prompts,
            description_prompter=desc_prompts,
            confirm_prompter=confirm_prompts,
        )

        repl.execute_line('add "work google email"')

        # SR-06: Reject secret passed as CLI argument!
        repl.execute_line('set "work google email" password leaked_cli_arg')
        assert "never pass secret values on the command line" in err.getvalue()
        err.truncate(0)
        err.seek(0)

        # SR-02: Reject empty secret value interactively
        secret_prompts.push("")
        repl.execute_line('set "work google email" password')
        assert "must not be empty" in err.getvalue()
        err.truncate(0)
        err.seek(0)

        # Set two revisions of password + generate rescue code
        secret_prompts.push("hunter2-v1", "hunter2-v2")
        repl.execute_line('set "work google email" password')
        repl.execute_line('set "work google email" password')
        repl.execute_line(
            'gen "work google email" "rescue code" --len 20 --no-symbols --clip'
        )
        assert len(mem_cb.value) == 20
        assert mem_cb.value.isalnum()

        # Lock zeroes key and wipes clipboard
        held_key = session.require_unlocked()
        repl.execute_line("lock")
        assert bytes(held_key) == b"\x00" * KEY_BYTES
        assert mem_cb.value == ""

        # Locked search also matches active secret key names without unlocking
        out.truncate(0)
        out.seek(0)
        repl.execute_line('search "rescue*"')
        assert "work google email" in out.getvalue()
        assert not session.is_unlocked

        # Invoking show while locked prompts for master password and displays secrets
        pw_prompts.push("master-1")
        out.truncate(0)
        out.seek(0)
        repl.execute_line('show "work google email"')
        assert repl.prompt_label() == "passodo [unlocked]> "
        unlocked_show = out.getvalue()
        assert "password: hunter2-v2" in unlocked_show
        assert "hunter2-v1" not in unlocked_show
        assert "<locked>" not in unlocked_show

        # get --clip copies without printing secret to stdout
        out.truncate(0)
        out.seek(0)
        repl.execute_line('get "work google email" password --clip')
        assert mem_cb.value == "hunter2-v2"
        assert "hunter2-v2" not in out.getvalue()

        # Lock and test FR-10: del-secret MUST require unlock!
        repl.execute_line("lock")
        pw_prompts.push("master-1")
        repl.execute_line('del-secret "work google email" "rescue code"')
        assert len(pw_prompts.calls) == 4  # 2 init + 1 show + 1 del-secret

        # Deleted secret is omitted from get and show, but visible as [DELETED] in history
        err.truncate(0)
        err.seek(0)
        repl.execute_line('get "work google email" "rescue code"')
        assert "Secret not found" in err.getvalue()

        out.truncate(0)
        out.seek(0)
        repl.execute_line('get "work google email" "rescue code" --history')
        rc_hist_out = out.getvalue()
        assert "[DELETED]" in rc_hist_out

        # Master password rotation via passwd command (FR-14)
        passwd_prompts.push("master-1", "master-2", "master-2")
        out.truncate(0)
        out.seek(0)
        repl.execute_line("passwd")
        assert "Master password updated" in out.getvalue()

        out.truncate(0)
        out.seek(0)
        repl.execute_line('history "work google email"')
        full_hist_out = out.getvalue()
        assert "hunter2-v1" in full_hist_out
        assert "hunter2-v2" in full_hist_out
        assert "[DELETED]" in full_hist_out

        # Backup command (FR-15) + timeout + idle auto-lock + exit
        bkp_file = tmp_path / "bkp" / "vault.db"
        repl.execute_line(f'backup "{bkp_file}"')
        assert bkp_file.is_file()
        assert stat.S_IMODE(bkp_file.stat().st_mode) == 0o600

        repl.execute_line("timeout 30")
        now[0] = 100.0  # Exceeds 30s idle window
        out.truncate(0)
        out.seek(0)
        repl.execute_line("timeout")
        assert "Session auto-locked due to inactivity." in out.getvalue()
        assert "status: locked" in out.getvalue()

        assert repl.execute_line("exit") is False


def test_repl_export_requires_unlock_and_confirmation(tmp_path: Path) -> None:
    pw_prompts = _QueuePrompter(["master-pw", "master-pw", "master-pw"])
    secret_prompts = _QueuePrompter(["s3cr3t-v1", "s3cr3t-v2", "temp-code"])
    desc_prompts = _QueuePrompter(["Main corporate account"])
    confirm_prompts = _QueuePrompter(["n", "y"])
    out = io.StringIO()
    err = io.StringIO()

    with VaultSession(
        ":memory:",
        kdf_params=FAST_PARAMS,
        password_prompter=pw_prompts,
        enable_background_idle_timer=False,
    ) as session:
        session.initialize_vault(cache_key=True)
        repl = PassodoRepl(
            session,
            stdout=out,
            stderr=err,
            secret_prompter=secret_prompts,
            description_prompter=desc_prompts,
            confirm_prompter=confirm_prompts,
        )

        repl.execute_line('add "corp sso"')
        repl.execute_line('set "corp sso" password')
        repl.execute_line('set "corp sso" password')
        repl.execute_line('set "corp sso" pin')
        repl.execute_line('del-secret "corp sso" pin')

        # Lock session so export must prompt to unlock first
        repl.execute_line("lock")
        assert not session.is_unlocked

        export_file = tmp_path / "out" / "vault_clear.json"

        # Answering 'n' unlocks (verifying authority) then cancels without writing file
        out.truncate(0)
        out.seek(0)
        assert repl.execute_line(f'export "{export_file}"') is True
        assert "Export cancelled." in out.getvalue()
        assert not export_file.exists()
        assert len(pw_prompts.calls) == 3

        # Answering 'y' writes cleartext JSON with 0600 permissions and only active secrets
        out.truncate(0)
        out.seek(0)
        assert repl.execute_line(f'export "{export_file}"') is True
        assert "Cleartext JSON export written to" in out.getvalue()
        assert export_file.is_file()
        assert stat.S_IMODE(export_file.stat().st_mode) == 0o600

        data = json.loads(export_file.read_text(encoding="utf-8"))
        assert len(data["logins"]) == 1
        assert data["logins"][0]["name"] == "corp sso"
        assert data["logins"][0]["description"] == "Main corporate account"
        assert [s["key"] for s in data["logins"][0]["secrets"]] == ["password"]
        assert data["logins"][0]["secrets"][0]["value"] == "s3cr3t-v2"
        assert err.getvalue() == ""


def test_cli_main_initializes_vault_and_runs_interactive_repl(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vault_file = tmp_path / "cli_vault" / "vault.db"
    pw_inputs = deque(["cli-master-pw", "cli-master-pw"])
    visible_inputs = deque(["Fastmail inbox", "visible-secret-pw"])
    repl_inputs = deque(
        [
            'add "personal email"',
            'set "personal email" password',
            'show "personal email"',
            "list",
            "exit",
        ]
    )

    monkeypatch.setattr("getpass.getpass", lambda _prompt="": pw_inputs.popleft())
    monkeypatch.setattr("builtins.input", lambda _prompt="": visible_inputs.popleft())

    def fake_prompt(self: PromptSession[str], *args: object, **kwargs: object) -> str:
        return repl_inputs.popleft()

    monkeypatch.setattr(PromptSession, "prompt", fake_prompt)

    rc = main(["--vault", str(vault_file), "--timeout", "180"])
    captured = capsys.readouterr()

    assert rc == 0
    assert "Vault initialized and unlocked." in captured.out
    assert "personal email" in captured.out
    assert "password: visible-secret-pw" in captured.out
    assert list(pw_inputs) == []
    assert list(visible_inputs) == []
    assert "Vault locked. Goodbye." in captured.out
    assert stat.S_IMODE(vault_file.stat().st_mode) == 0o600


def test_format_human_datetime_intervals_and_timezones() -> None:
    ref_now = datetime(2026, 12, 4, 10, 10, 0, tzinfo=timezone.utc)

    # Within 1 hour in the past -> n minutes ago
    assert (
        format_human_datetime("2026-12-04T10:10:00.000000+00:00", now=ref_now)
        == "0 minutes ago"
    )
    assert (
        format_human_datetime("2026-12-04T10:09:01.000000+00:00", now=ref_now)
        == "0 minutes ago"
    )
    assert (
        format_human_datetime("2026-12-04T10:09:00.000000+00:00", now=ref_now)
        == "1 minutes ago"
    )
    assert (
        format_human_datetime("2026-12-04T09:10:01.000000+00:00", now=ref_now)
        == "59 minutes ago"
    )

    # Within 24 hours in the past -> n hours ago
    assert (
        format_human_datetime("2026-12-04T09:10:00.000000+00:00", now=ref_now)
        == "1 hours ago"
    )
    assert (
        format_human_datetime("2026-12-04T04:25:00.000000+00:00", now=ref_now)
        == "5 hours ago"
    )
    assert (
        format_human_datetime("2026-12-03T10:10:01.000000+00:00", now=ref_now)
        == "23 hours ago"
    )

    # 24 hours or older, or in the future -> dd/mm/yyyy HH:mm
    assert (
        format_human_datetime(
            "2026-12-03T10:10:00.000000+00:00",
            now=ref_now,
            local_tz=timezone.utc,
        )
        == "03/12/2026 10:10"
    )
    assert (
        format_human_datetime(
            "2026-01-09T07:05:45.123456+00:00",
            now=ref_now,
            local_tz=timezone(timedelta(hours=1)),
        )
        == "09/01/2026 08:05"
    )
    assert (
        format_human_datetime(
            "2026-12-04T12:30:00.000000+00:00",
            now=ref_now,
            local_tz=timezone.utc,
        )
        == "04/12/2026 12:30"
    )

    # Defensive fallback for unparseable strings and naive ISO strings
    assert (
        format_human_datetime(
            "2026-05-20T14:00:00",
            now=ref_now,
            local_tz=timezone.utc,
        )
        == "20/05/2026 14:00"
    )
    assert format_human_datetime("not-a-timestamp", now=ref_now) == "not-a-timestamp"


def test_show_and_get_human_readable_datetimes() -> None:
    pw_prompts = _QueuePrompter(["master-pw", "master-pw"])
    out = io.StringIO()
    err = io.StringIO()
    ref_now = datetime(2026, 12, 4, 10, 10, 0, tzinfo=timezone.utc)

    with VaultSession(
        ":memory:",
        kdf_params=FAST_PARAMS,
        password_prompter=pw_prompts,
        enable_background_idle_timer=False,
    ) as session:
        session.initialize_vault(cache_key=True)
        key_buf = session.require_unlocked()

        with session.conn:
            cur = session.conn.execute(
                "INSERT INTO logins (name, description, created_at, updated_at) "
                "VALUES (?, ?, ?, ?);",
                (
                    "acme portal",
                    "Portal login",
                    "2026-11-15T08:05:00.000000+00:00",
                    "2026-12-04T07:10:00.000000+00:00",
                ),
            )
            login_id = int(cur.lastrowid or 0)

        ts_old = "2026-10-02T16:45:00.000000+00:00"
        ts_hours = "2026-12-04T05:10:00.000000+00:00"
        ts_minutes = "2026-12-04T09:55:00.000000+00:00"

        append_secret_revision(
            session.conn,
            login_id=login_id,
            secret_key="password",
            created_at=ts_old,
            ciphertext=encrypt_secret(
                key_buf,
                "pw-v1",
                login_id=login_id,
                secret_key="password",
                created_at=ts_old,
            ),
        )
        append_secret_revision(
            session.conn,
            login_id=login_id,
            secret_key="password",
            created_at=ts_minutes,
            ciphertext=encrypt_secret(
                key_buf,
                "pw-v2",
                login_id=login_id,
                secret_key="password",
                created_at=ts_minutes,
            ),
        )
        append_secret_revision(
            session.conn,
            login_id=login_id,
            secret_key="notes",
            created_at=ts_hours,
            ciphertext=encrypt_secret(
                key_buf,
                "line1\nline2",
                login_id=login_id,
                secret_key="notes",
                created_at=ts_hours,
                multiline=True,
            ),
        )
        append_secret_revision(
            session.conn,
            login_id=login_id,
            secret_key="api_key",
            created_at=ts_old,
            ciphertext=encrypt_secret(
                key_buf,
                "tok-old",
                login_id=login_id,
                secret_key="api_key",
                created_at=ts_old,
            ),
        )
        append_tombstone(
            session.conn,
            login_id=login_id,
            secret_key="temp_pin",
            created_at=ts_hours,
        )

        repl = PassodoRepl(
            session,
            stdout=out,
            stderr=err,
            now_fn=lambda: ref_now,
            local_tz=timezone.utc,
        )

        # Unlocked show formats login Created/Updated and each active secret timestamp
        repl.execute_line('show "acme portal"')
        unlocked_show = out.getvalue()
        assert "Created:     15/11/2026 08:05" in unlocked_show
        assert "Updated:     3 hours ago" in unlocked_show
        assert "  - api_key: tok-old (updated 02/10/2026 16:45)" in unlocked_show
        assert "  - notes: <multiline> (updated 5 hours ago)" in unlocked_show
        assert "  - password: pw-v2 (updated 15 minutes ago)" in unlocked_show

        # Invoking show while locked prompts for master password and formats timestamps cleanly
        repl.execute_line("lock")
        assert repl.prompt_label() == "passodo [locked]> "
        pw_prompts.push("master-pw")
        out.truncate(0)
        out.seek(0)
        repl.execute_line('show "acme portal"')
        assert repl.prompt_label() == "passodo [unlocked]> "
        relocked_show = out.getvalue()
        assert "  - password: pw-v2 (updated 15 minutes ago)" in relocked_show
        assert "  - api_key: tok-old (updated 02/10/2026 16:45)" in relocked_show

        # get single-line, multiline, and --history
        out.truncate(0)
        out.seek(0)
        repl.execute_line('get "acme portal" password')
        assert out.getvalue() == "pw-v2  (created_at: 15 minutes ago)\n"

        out.truncate(0)
        out.seek(0)
        repl.execute_line('get "acme portal" notes')
        assert out.getvalue() == "(created_at: 5 hours ago)\nline1\nline2\n"

        out.truncate(0)
        out.seek(0)
        repl.execute_line('get "acme portal" api_key')
        assert out.getvalue() == "tok-old  (created_at: 02/10/2026 16:45)\n"

        out.truncate(0)
        out.seek(0)
        repl.execute_line('get "acme portal" password --history')
        get_hist = out.getvalue()
        assert "02/10/2026 16:45 | password: pw-v1" in get_hist
        assert "15 minutes ago | password: pw-v2" in get_hist

        assert err.getvalue() == ""


def test_repl_import_merges_logins_preserves_history_and_unlocks(
    tmp_path: Path,
) -> None:
    pw_prompts = _QueuePrompter(["master-pw", "master-pw", "master-pw"])
    secret_prompts = _QueuePrompter(["initial-pw"])
    passwd_prompts = _QueuePrompter(["master-pw", "rotated-pw", "rotated-pw"])
    desc_prompts = _QueuePrompter(["Existing corp description"])
    out = io.StringIO()
    err = io.StringIO()

    import_file = tmp_path / "to_import.json"
    import_file.write_text(
        json.dumps(
            {
                "logins": [
                    {
                        "name": "corp sso",
                        "description": "Ignored replacement description",
                        "secrets": [
                            {"key": "password", "value": "imported-pw-v2"},
                            {"key": "recovery_notes", "value": "code-1\ncode-2"},
                        ],
                    },
                    {
                        "name": "github",
                        "secrets": [
                            {"key": "token", "value": "ghp_secret123"},
                        ],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    with VaultSession(
        ":memory:",
        kdf_params=FAST_PARAMS,
        password_prompter=pw_prompts,
        enable_background_idle_timer=False,
    ) as session:
        session.initialize_vault(cache_key=True)

        # Create existing login and set initial password revision via keyboard prompt
        repl_setup = PassodoRepl(
            session,
            stdout=out,
            stderr=err,
            secret_prompter=secret_prompts,
            description_prompter=desc_prompts,
            local_tz=timezone.utc,
        )
        repl_setup.execute_line('add "corp sso"')
        repl_setup.execute_line('set "corp sso" password')

        ref_now = datetime.now(timezone.utc) + timedelta(minutes=5)
        repl = PassodoRepl(
            session,
            stdout=out,
            stderr=err,
            secret_prompter=secret_prompts,
            password_prompter=passwd_prompts,
            description_prompter=desc_prompts,
            now_fn=lambda: ref_now,
            local_tz=timezone.utc,
        )

        # Lock session; import must prompt for master password and merge cleanly
        repl.execute_line("lock")
        assert repl.prompt_label() == "passodo [locked]> "

        out.truncate(0)
        out.seek(0)
        assert repl.execute_line(f'import "{import_file}"') is True
        assert repl.prompt_label() == "passodo [unlocked]> "
        assert (
            "1 login(s) created, 1 existing login(s) preserved, 3 secret revision(s) appended."
            in out.getvalue()
        )

        # Existing login kept its original description, and shows latest imported secrets
        out.truncate(0)
        out.seek(0)
        repl.execute_line('show "corp sso"')
        corp_show = out.getvalue()
        assert "Description: Existing corp description" in corp_show
        assert "  - password: imported-pw-v2 (updated 0 minutes ago)" in corp_show
        assert "  - recovery_notes: <multiline> (updated 0 minutes ago)" in corp_show

        # Historical audit trail contains both initial keyboard secret and imported secret
        out.truncate(0)
        out.seek(0)
        repl.execute_line('history "corp sso" password')
        hist_out = out.getvalue()
        assert "initial-pw" in hist_out
        assert "imported-pw-v2" in hist_out

        # Newly created login from import has missing timestamps defaulted to now
        out.truncate(0)
        out.seek(0)
        repl.execute_line('show "github"')
        gh_show = out.getvalue()
        assert "Created:     0 minutes ago" in gh_show
        assert "  - token: ghp_secret123 (updated 0 minutes ago)" in gh_show

        # Master password rotation succeeds across all imported revisions (verifying AAD binding)
        repl.execute_line("passwd")
        out.truncate(0)
        out.seek(0)
        repl.execute_line('get "github" token')
        assert out.getvalue() == "ghp_secret123  (created_at: 0 minutes ago)\n"

        # Help documents import
        out.truncate(0)
        out.seek(0)
        repl.execute_line("help import")
        assert "src_path" in out.getvalue()
        assert err.getvalue() == ""


def test_show_get_and_set_accept_numeric_login_id_and_name() -> None:
    pw_prompts = _QueuePrompter(["master-pw", "master-pw"])
    secret_prompts = _QueuePrompter(["pw-by-id-v1", "pw-by-name-v2"])
    multi_prompts = _QueuePrompter(["line-a\nline-b"])
    desc_prompts = _QueuePrompter(["First login", "Second login"])
    mem_cb = _MemClipboard()
    clipboard = ClipboardManager(
        clear_after_seconds=15.0,
        copy_fn=mem_cb.copy,
        paste_fn=mem_cb.paste,
        enable_timer=False,
    )
    out = io.StringIO()
    err = io.StringIO()
    ref_now = datetime(2026, 12, 5, 10, 50, 0, tzinfo=timezone.utc)

    with VaultSession(
        ":memory:",
        kdf_params=FAST_PARAMS,
        password_prompter=pw_prompts,
        clipboard=clipboard,
        enable_background_idle_timer=False,
    ) as session:
        session.initialize_vault(cache_key=True)
        repl = PassodoRepl(
            session,
            stdout=out,
            stderr=err,
            secret_prompter=secret_prompts,
            multiline_prompter=multi_prompts,
            description_prompter=desc_prompts,
            now_fn=lambda: ref_now,
            local_tz=timezone.utc,
        )

        repl.execute_line('add "alpha login"')
        repl.execute_line('add "beta login"')

        # set via numeric ID (single-line and multiline) and via login name
        assert repl.execute_line("set 2 password") is True
        assert "Saved revision" in out.getvalue()
        assert "'beta login'" in out.getvalue()

        assert repl.execute_line("set 2 notes -m") is True
        assert repl.execute_line('set "beta login" password') is True

        # Missing numeric ID while locked fails BEFORE prompting for master password
        repl.execute_line("lock")
        pw_prompts.calls.clear()
        err.truncate(0)
        err.seek(0)
        assert repl.execute_line("show 999") is True
        assert "Login '999' was not found." in err.getvalue()
        assert pw_prompts.calls == []
        err.truncate(0)
        err.seek(0)

        # show via numeric ID unlocks and shows latest secrets
        pw_prompts.push("master-pw")
        out.truncate(0)
        out.seek(0)
        assert repl.execute_line("show 2") is True
        shown = out.getvalue()
        assert "Login:       beta login (id=2)" in shown
        assert "  - password: pw-by-name-v2" in shown
        assert "  - notes: <multiline>" in shown

        # get via numeric ID (value, multiline, --clip, --history)
        out.truncate(0)
        out.seek(0)
        assert repl.execute_line("get 2 password") is True
        assert "pw-by-name-v2" in out.getvalue()

        out.truncate(0)
        out.seek(0)
        assert repl.execute_line("get 2 notes") is True
        assert "line-a\nline-b" in out.getvalue()

        assert repl.execute_line("get 2 password --clip") is True
        assert mem_cb.value == "pw-by-name-v2"

        out.truncate(0)
        out.seek(0)
        assert repl.execute_line("get 2 password --history") is True
        hist = out.getvalue()
        assert "pw-by-id-v1" in hist
        assert "pw-by-name-v2" in hist

        assert err.getvalue() == ""
