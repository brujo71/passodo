"""Tests for multiline secrets across crypto, session rotation, and REPL commands."""

from __future__ import annotations

from collections import deque
import io

import pytest

from passodo.crypto import (
    DecryptedSecret,
    InvalidToken,
    KdfParams,
    decrypt_secret_full,
    derive_key,
    encrypt_secret,
    unpack_context_payload_full,
)
from passodo.repl import MULTILINE_PLACEHOLDER, PassodoRepl
from passodo.session import ClipboardManager, VaultSession

FAST_PARAMS = KdfParams(n=1024, r=8, p=1)


class _Prompter:
    def __init__(self, values: list[str] | None = None) -> None:
        self.values: deque[str] = deque(values or [])

    def push(self, *items: str) -> None:
        self.values.extend(items)

    def __call__(self, _prompt: str) -> str:
        if not self.values:
            raise EOFError
        return self.values.popleft()


class _ClipboardBuf:
    def __init__(self) -> None:
        self.value = ""

    def copy(self, text: str) -> None:
        self.value = text

    def paste(self) -> str:
        return self.value


def test_crypto_multiline_envelope_and_legacy_compat() -> None:
    key = derive_key("pw", b"0123456789abcdef", FAST_PARAMS)
    ts = "2026-12-01T16:35:00.000000+00:00"

    ct_multi = encrypt_secret(
        key,
        "line-one\nline-two\nline-three",
        login_id=1,
        secret_key="ssh_key",
        created_at=ts,
        multiline=True,
    )
    assert decrypt_secret_full(
        key, ct_multi, login_id=1, secret_key="ssh_key", created_at=ts
    ) == DecryptedSecret(value="line-one\nline-two\nline-three", multiline=True)

    # Single-line text explicitly stored with multiline=True preserves multiline=True
    ct_flagged = encrypt_secret(
        key,
        "single-line-with-flag",
        login_id=1,
        secret_key="notes",
        created_at=ts,
        multiline=True,
    )
    assert decrypt_secret_full(
        key, ct_flagged, login_id=1, secret_key="notes", created_at=ts
    ) == DecryptedSecret(value="single-line-with-flag", multiline=True)

    # Legacy 4-field envelope compatibility
    legacy_payload = (
        f'{{"created_at":"{ts}","login_id":1,"secret_key":"pw","value":"plain"}}'
    ).encode("utf-8")
    assert unpack_context_payload_full(
        legacy_payload, login_id=1, secret_key="pw", created_at=ts
    ) == DecryptedSecret(value="plain", multiline=False)

    # Non-boolean multiline field is rejected as InvalidToken
    bad_payload = (
        f'{{"created_at":"{ts}","login_id":1,"multiline":"yes","secret_key":"pw","value":"plain"}}'
    ).encode("utf-8")
    with pytest.raises(InvalidToken, match="bool"):
        unpack_context_payload_full(
            bad_payload, login_id=1, secret_key="pw", created_at=ts
        )


def test_default_multiline_prompter_reads_until_eof(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pw = _Prompter(["master", "master"])
    out = io.StringIO()
    err = io.StringIO()

    stdin_lines = deque(["", "-----BEGIN KEY-----", "abc123xyz", "-----END KEY-----"])

    def fake_input(_prompt: str = "") -> str:
        if not stdin_lines:
            raise EOFError
        return stdin_lines.popleft()

    monkeypatch.setattr("builtins.input", fake_input)

    with VaultSession(
        ":memory:",
        kdf_params=FAST_PARAMS,
        password_prompter=pw,
        enable_background_idle_timer=False,
    ) as session:
        session.initialize_vault(cache_key=True)
        repl = PassodoRepl(session, stdout=out, stderr=err)
        repl.execute_line('add-login "server"')
        repl.execute_line('set "server" ssh_key --multiline')

        out.truncate(0)
        out.seek(0)
        repl.execute_line('show "server"')
        assert f"ssh_key: {MULTILINE_PLACEHOLDER}" in out.getvalue()
        assert "abc123xyz" not in out.getvalue()

        out.truncate(0)
        out.seek(0)
        repl.execute_line('get "server" ssh_key')
        assert "-----BEGIN KEY-----\nabc123xyz\n-----END KEY-----" in out.getvalue()


def test_multiline_show_get_history_clip_and_rotation() -> None:
    pw = _Prompter(["master-1", "master-1"])
    single_prompt = _Prompter()
    passwd_prompt = _Prompter()
    multi_prompt = _Prompter()
    desc_prompt = _Prompter(["SSH jump host"])
    cb_buf = _ClipboardBuf()
    clipboard = ClipboardManager(
        clear_after_seconds=15.0,
        copy_fn=cb_buf.copy,
        paste_fn=cb_buf.paste,
        enable_timer=False,
    )
    out = io.StringIO()
    err = io.StringIO()

    ssh_v1 = "-----BEGIN SSH KEY-----\nOLD_KEY_BODY\n-----END SSH KEY-----"
    ssh_v2 = "-----BEGIN SSH KEY-----\nNEW_KEY_BODY\n-----END SSH KEY-----"

    with VaultSession(
        ":memory:",
        kdf_params=FAST_PARAMS,
        password_prompter=pw,
        clipboard=clipboard,
        enable_background_idle_timer=False,
    ) as session:
        session.initialize_vault(cache_key=True)
        repl = PassodoRepl(
            session,
            stdout=out,
            stderr=err,
            secret_prompter=single_prompt,
            password_prompter=passwd_prompt,
            multiline_prompter=multi_prompt,
            description_prompter=desc_prompt,
        )

        repl.execute_line('add-login "prod bastion"')

        # Single-line secret alongside multiline secret
        single_prompt.push("ubuntu")
        repl.execute_line('set "prod bastion" username')

        # Single-line set rejects accidental embedded newlines
        single_prompt.push("bad\nvalue")
        repl.execute_line('set "prod bastion" bad_key')
        assert "pass --multiline (-m)" in err.getvalue()
        err.truncate(0)
        err.seek(0)

        # Multiline set (-m and --multiline) rejects empty input and extra CLI args
        repl.execute_line('set "prod bastion" ssh_key -m leaked_arg')
        assert "never pass secret values on the command line" in err.getvalue()
        err.truncate(0)
        err.seek(0)

        multi_prompt.push("")
        repl.execute_line('set "prod bastion" ssh_key -m')
        assert "must not be empty" in err.getvalue()
        err.truncate(0)
        err.seek(0)

        # Store two revisions of multiline ssh_key
        multi_prompt.push(ssh_v1, ssh_v2)
        repl.execute_line('set "prod bastion" ssh_key -m')
        repl.execute_line('set "prod bastion" ssh_key --multiline')

        # Locked show prompts for master password, unlocks, and displays single-line
        # value alongside <multiline> placeholder for multiline secrets!
        repl.execute_line("lock")
        assert repl.prompt_label() == "passodo [locked]> "
        pw.push("master-1")
        out.truncate(0)
        out.seek(0)
        repl.execute_line('show "prod bastion"')
        assert repl.prompt_label() == "passodo [unlocked]> "
        unlocked_out = out.getvalue()
        assert "username: ubuntu" in unlocked_out
        assert f"ssh_key: {MULTILINE_PLACEHOLDER}" in unlocked_out
        assert "NEW_KEY_BODY" not in unlocked_out
        assert "OLD_KEY_BODY" not in unlocked_out

        # history masks multiline values as <multiline>
        out.truncate(0)
        out.seek(0)
        repl.execute_line('history "prod bastion"')
        hist_out = out.getvalue()
        assert f"ssh_key: {MULTILINE_PLACEHOLDER}" in hist_out
        assert "NEW_KEY_BODY" not in hist_out
        assert "OLD_KEY_BODY" not in hist_out

        # get displays the full multiline secret (and --history expands revisions)
        out.truncate(0)
        out.seek(0)
        repl.execute_line('get "prod bastion" ssh_key')
        assert ssh_v2 in out.getvalue()

        out.truncate(0)
        out.seek(0)
        repl.execute_line('get "prod bastion" ssh_key --history')
        get_hist_out = out.getvalue()
        assert ssh_v1 in get_hist_out
        assert ssh_v2 in get_hist_out

        # get --clip copies full multiline secret without printing it
        out.truncate(0)
        out.seek(0)
        repl.execute_line('get "prod bastion" ssh_key --clip')
        assert cb_buf.value == ssh_v2
        assert "NEW_KEY_BODY" not in out.getvalue()

        # Master password rotation preserves multiline indicator and content
        passwd_prompt.push("master-1", "master-2", "master-2")
        repl.execute_line("passwd")

        out.truncate(0)
        out.seek(0)
        repl.execute_line('show "prod bastion"')
        assert f"ssh_key: {MULTILINE_PLACEHOLDER}" in out.getvalue()
        assert "NEW_KEY_BODY" not in out.getvalue()

        out.truncate(0)
        out.seek(0)
        repl.execute_line('get "prod bastion" ssh_key')
        assert ssh_v2 in out.getvalue()
        assert err.getvalue() == ""
