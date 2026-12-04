"""Phase 5 tests: VaultSession lifecycle, idle lock, clipboard clearing, and rotation."""

from __future__ import annotations

from collections import deque
from pathlib import Path
import time

import pyperclip
import pytest

from passodo.crypto import KEY_BYTES, KdfParams, decrypt_secret, encrypt_secret
from passodo.db import (
    append_secret_revision,
    append_tombstone,
    create_login,
    get_secret_history,
    list_logins,
)
from passodo.session import (
    AuthenticationError,
    ClipboardManager,
    ClipboardUnavailableError,
    VaultSession,
    requires_unlock,
)

FAST_PARAMS = KdfParams(n=1024, r=8, p=1)


class _PromptQueue:
    def __init__(self, responses: list[str]) -> None:
        self.queue: deque[str] = deque(responses)
        self.prompts: list[str] = []

    def __call__(self, prompt: str) -> str:
        self.prompts.append(prompt)
        if not self.queue:
            raise EOFError("No more queued responses")
        return self.queue.popleft()


class _FakeClipboard:
    def __init__(self) -> None:
        self.value: str = ""

    def copy(self, text: str) -> None:
        self.value = text

    def paste(self) -> str:
        return self.value


def test_vault_init_lazy_open_and_unlock_retry(tmp_path: Path) -> None:
    db_file = tmp_path / "vault.db"

    # First attempt mismatches, second attempt succeeds
    init_prompts = _PromptQueue(
        ["first-pw", "mismatch-pw", "correct-master", "correct-master"]
    )
    with VaultSession(
        db_file,
        kdf_params=FAST_PARAMS,
        password_prompter=init_prompts,
        enable_background_idle_timer=False,
    ) as session:
        created = session.ensure_initialized()
        assert created is True
        assert session.is_initialized() is True
        assert session.is_unlocked is True
        create_login(session.conn, "github", "Code hosting")

    # Second launch on existing vault starts LOCKED without prompting (FR-02)
    unlock_prompts = _PromptQueue(["wrong-pw", "correct-master"])
    with VaultSession(
        db_file,
        kdf_params=FAST_PARAMS,
        password_prompter=unlock_prompts,
        enable_background_idle_timer=False,
    ) as session2:
        assert session2.ensure_initialized() is False
        assert unlock_prompts.prompts == []
        assert session2.is_unlocked is False

        # Unauthenticated metadata browsing works without unlocking
        logins = list_logins(session2.conn)
        assert [item.name for item in logins] == ["github"]
        assert unlock_prompts.prompts == []

        # First secret operation unlocks (retrying after wrong-pw) and caches key
        @requires_unlock
        def _secret_action(sess: VaultSession) -> int:
            return len(sess.require_unlocked())

        assert _secret_action(session2) == KEY_BYTES
        assert len(unlock_prompts.prompts) == 2
        held_key = session2.require_unlocked()
        assert len(unlock_prompts.prompts) == 2  # Cached: no extra prompt

        # Manual lock zeroes the held bytearray in place
        session2.lock()
        assert session2.is_unlocked is False
        assert bytes(held_key) == b"\x00" * KEY_BYTES


def test_vault_init_and_unlock_failure_limits() -> None:
    bad_init = _PromptQueue(["a", "b", "c", "d", "e", "f"])
    with VaultSession(
        ":memory:",
        kdf_params=FAST_PARAMS,
        password_prompter=bad_init,
        enable_background_idle_timer=False,
    ) as session:
        with pytest.raises(AuthenticationError, match="did not match"):
            session.initialize_vault()

    good_init = _PromptQueue(["master-pw", "master-pw", "bad1", "bad2", "bad3"])
    with VaultSession(
        ":memory:",
        kdf_params=FAST_PARAMS,
        password_prompter=good_init,
        enable_background_idle_timer=False,
    ) as session2:
        session2.initialize_vault(cache_key=False)
        assert session2.is_unlocked is False
        with pytest.raises(AuthenticationError, match="Invalid master password"):
            session2.require_unlocked()


def test_idle_timeout_deterministic_and_proactive_background_timer() -> None:
    now = [100.0]
    prompts = _PromptQueue(["pw123", "pw123", "pw123"])

    with VaultSession(
        ":memory:",
        timeout_seconds=300.0,
        kdf_params=FAST_PARAMS,
        password_prompter=prompts,
        clock=lambda: now[0],
        enable_background_idle_timer=False,
    ) as session:
        session.initialize_vault()
        held_key = session.require_unlocked()

        now[0] = 250.0
        assert session.is_unlocked is True
        session.touch_activity()  # Resets idle window from t=250

        now[0] = 500.0  # Only 250s since last activity -> still unlocked
        assert session.is_unlocked is True

        # Shortening timeout to 60s immediately locks since 250s > 60s
        session.set_timeout(60.0)
        assert session.check_idle_timeout() is False  # Already locked by set_timeout
        assert not bool(session.is_unlocked)
        assert bytes(held_key) == b"\x00" * KEY_BYTES

    # Proactive background daemon timer zeroes memory with zero user interaction
    bg_prompts = _PromptQueue(["bg-pw", "bg-pw"])
    with VaultSession(
        ":memory:",
        timeout_seconds=0.06,
        kdf_params=FAST_PARAMS,
        password_prompter=bg_prompts,
        enable_background_idle_timer=True,
    ) as bg_session:
        bg_session.initialize_vault()
        bg_key_ref = bg_session.require_unlocked()
        assert any(b != 0 for b in bg_key_ref)

        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline and any(b != 0 for b in bg_key_ref):
            time.sleep(0.02)

        assert bytes(bg_key_ref) == b"\x00" * KEY_BYTES
        assert bg_session.is_unlocked is False


def test_clipboard_manager_sha256_matching_and_auto_clear() -> None:
    fake_cb = _FakeClipboard()
    mgr = ClipboardManager(
        clear_after_seconds=0.06,
        copy_fn=fake_cb.copy,
        paste_fn=fake_cb.paste,
        enable_timer=True,
    )

    mgr.copy_secret("s3cr3t-token")
    assert fake_cb.value == "s3cr3t-token"

    deadline = time.monotonic() + 1.5
    while time.monotonic() < deadline and fake_cb.value != "":
        time.sleep(0.02)
    assert fake_cb.value == ""

    # Unrelated clipboard copy made within window is NOT overwritten
    mgr_manual = ClipboardManager(
        clear_after_seconds=15.0,
        copy_fn=fake_cb.copy,
        paste_fn=fake_cb.paste,
        enable_timer=False,
    )
    mgr_manual.copy_secret("another-secret")
    fake_cb.copy("user-copied-url")
    wiped = mgr_manual.clear_if_matching()
    assert wiped is False
    assert fake_cb.value == "user-copied-url"

    #Unavailable clipboard backend raises ClipboardUnavailableError
    def broken_copy(_text: str) -> None:
        raise pyperclip.PyperclipException("no display")

    broken_mgr = ClipboardManager(copy_fn=broken_copy, paste_fn=fake_cb.paste)
    with pytest.raises(ClipboardUnavailableError, match="unavailable"):
        broken_mgr.copy_secret("secret")


def test_rotate_master_password_preserves_history_and_tombstones() -> None:
    prompts = _PromptQueue(["old-master", "old-master"])
    with VaultSession(
        ":memory:",
        kdf_params=FAST_PARAMS,
        password_prompter=prompts,
        enable_background_idle_timer=False,
    ) as session:
        session.initialize_vault()
        old_key_ref = session.require_unlocked()

        login = create_login(session.conn, "work email", "Corp account")
        t1 = "2026-12-01T10:00:00.000000+00:00"
        t2 = "2026-12-01T11:00:00.000000+00:00"
        t3 = "2026-12-01T12:00:00.000000+00:00"

        ct1 = encrypt_secret(
            old_key_ref,
            "pw-version-1",
            login_id=login.id,
            secret_key="password",
            created_at=t1,
        )
        ct2 = encrypt_secret(
            old_key_ref,
            "pw-version-2",
            login_id=login.id,
            secret_key="password",
            created_at=t2,
        )
        append_secret_revision(
            session.conn,
            login_id=login.id,
            secret_key="password",
            created_at=t1,
            ciphertext=ct1,
        )
        append_secret_revision(
            session.conn,
            login_id=login.id,
            secret_key="password",
            created_at=t2,
            ciphertext=ct2,
        )
        append_tombstone(
            session.conn,
            login_id=login.id,
            secret_key="rescue code",
            created_at=t3,
        )

        before_ids_ts = [
            (r.id, r.secret_key, r.created_at, r.is_tombstone)
            for r in get_secret_history(session.conn, login.id)
        ]

        with pytest.raises(AuthenticationError, match="incorrect"):
            session.rotate_master_password("wrong-current", "new-master")

        rotated = session.rotate_master_password("old-master", "new-master")
        assert rotated == 2
        assert bytes(old_key_ref) == b"\x00" * KEY_BYTES

        # Old password no longer unlocks; new password unlocks
        session.lock()
        with pytest.raises(AuthenticationError):
            session.unlock_with_password("old-master")
        new_key = session.unlock_with_password("new-master")

        after_history = get_secret_history(session.conn, login.id)
        after_ids_ts = [
            (r.id, r.secret_key, r.created_at, r.is_tombstone)
            for r in after_history
        ]
        assert after_ids_ts == before_ids_ts
        assert after_history[2].ciphertext == b""

        assert (
            decrypt_secret(
                new_key,
                after_history[0].ciphertext,
                login_id=login.id,
                secret_key="password",
                created_at=t1,
            )
            == "pw-version-1"
        )
        assert (
            decrypt_secret(
                new_key,
                after_history[1].ciphertext,
                login_id=login.id,
                secret_key="password",
                created_at=t2,
            )
            == "pw-version-2"
        )
