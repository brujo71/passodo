"""Master key session lifecycle, idle timeout locking, and clipboard hygiene (Phase 5)."""

from __future__ import annotations

import atexit
from collections.abc import Callable
from functools import wraps
import getpass
import hashlib
import hmac
from pathlib import Path
import select
import sqlite3
import threading
import time
from typing import Concatenate, ParamSpec, TypeVar
import weakref

from prompt_toolkit.eventloop import InputHookContext
import pyperclip

from passodo.crypto import (
    KdfParams,
    create_verifier,
    decrypt_secret_full,
    derive_key,
    encrypt_secret,
    generate_salt,
    verify_key,
    zero_bytearray,
)
from passodo.db import (
    ImportSummary,
    export_vault_json,
    get_vault_meta,
    import_vault_json,
    init_vault_meta,
    open_vault_db,
    secret_rotation_context,
)

__all__ = [
    "AuthenticationError",
    "CLIPBOARD_CLEAR_SECONDS",
    "ClipboardManager",
    "ClipboardUnavailableError",
    "DEFAULT_MAX_PASSWORD_ATTEMPTS",
    "DEFAULT_TIMEOUT_SECONDS",
    "PasswordPrompter",
    "SessionError",
    "VaultNotInitializedError",
    "VaultSession",
    "requires_unlock",
]

DEFAULT_TIMEOUT_SECONDS: float = 300.0
CLIPBOARD_CLEAR_SECONDS: float = 15.0
DEFAULT_MAX_PASSWORD_ATTEMPTS: int = 3

type PasswordPrompter = Callable[[str], str]

P = ParamSpec("P")
R = TypeVar("R")


class SessionError(RuntimeError):
    """Base exception for vault session lifecycle errors."""


class VaultNotInitializedError(SessionError):
    """Raised when attempting to unlock a vault without ``vault_meta``."""


class AuthenticationError(SessionError):
    """Raised when Master Password entry or confirmation fails."""


class ClipboardUnavailableError(SessionError):
    """Raised when system clipboard integration is unavailable."""


def _sha256_utf8(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


class ClipboardManager:
    """Copies secrets to clipboard and auto-clears after 15s using SHA-256 matching (SR-06)."""

    def __init__(
        self,
        *,
        clear_after_seconds: float = CLIPBOARD_CLEAR_SECONDS,
        copy_fn: Callable[[str], None] | None = None,
        paste_fn: Callable[[], str] | None = None,
        enable_timer: bool = True,
    ) -> None:
        if clear_after_seconds <= 0:
            raise ValueError("clear_after_seconds must be positive.")
        self._clear_after_seconds = clear_after_seconds
        self._copy_fn: Callable[[str], None] = (
            copy_fn if copy_fn is not None else pyperclip.copy
        )
        self._paste_fn: Callable[[], str] = (
            paste_fn if paste_fn is not None else pyperclip.paste
        )
        self._enable_timer = enable_timer
        self._lock = threading.RLock()
        self._active_digest: bytes | None = None
        self._timer: threading.Timer | None = None

    @property
    def clear_after_seconds(self) -> float:
        return self._clear_after_seconds

    @property
    def has_pending_clear(self) -> bool:
        with self._lock:
            return self._active_digest is not None

    def _cancel_timer_locked(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def copy_secret(self, secret: str) -> None:
        """Copy ``secret`` to clipboard and arm a 15-second auto-clear daemon timer."""
        if secret == "":
            raise ValueError("Refusing to copy an empty secret to clipboard.")

        with self._lock:
            self._cancel_timer_locked()
            try:
                self._copy_fn(secret)
            except pyperclip.PyperclipException as exc:
                raise ClipboardUnavailableError(
                    f"Clipboard backend is unavailable: {exc}"
                ) from exc

            self._active_digest = _sha256_utf8(secret)
            if self._enable_timer:
                timer = threading.Timer(
                    self._clear_after_seconds,
                    self._timer_callback,
                )
                timer.daemon = True
                self._timer = timer
                timer.start()

    def _timer_callback(self) -> None:
        self.clear_if_matching()

    def clear_if_matching(self) -> bool:
        """Clear clipboard only if its SHA-256 digest still matches the copied secret."""
        with self._lock:
            self._cancel_timer_locked()
            expected_digest = self._active_digest
            self._active_digest = None
            if expected_digest is None:
                return False

            try:
                current_text = self._paste_fn()
            except pyperclip.PyperclipException:
                return False

            if hmac.compare_digest(_sha256_utf8(current_text), expected_digest):
                try:
                    self._copy_fn("")
                except pyperclip.PyperclipException:
                    return False
                return True
            return False

    def close(self) -> None:
        """Cancel timer and wipe clipboard if it still holds a vault secret."""
        self.clear_if_matching()


class VaultSession:
    """Manages vault initialization, cached master key bytearray, idle lock, and clipboard."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        kdf_params: KdfParams | None = None,
        password_prompter: PasswordPrompter | None = None,
        max_password_attempts: int = DEFAULT_MAX_PASSWORD_ATTEMPTS,
        clock: Callable[[], float] = time.monotonic,
        clipboard: ClipboardManager | None = None,
        enable_background_idle_timer: bool = True,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive.")
        if max_password_attempts < 1:
            raise ValueError("max_password_attempts must be at least 1.")

        self._db_path = db_path
        self._conn: sqlite3.Connection = open_vault_db(db_path)
        self._timeout_seconds = float(timeout_seconds)
        self._kdf_params = kdf_params if kdf_params is not None else KdfParams()
        self._password_prompter: PasswordPrompter = (
            password_prompter if password_prompter is not None else getpass.getpass
        )
        self._max_password_attempts = max_password_attempts
        self._clock = clock
        self._clipboard = clipboard if clipboard is not None else ClipboardManager()
        self._enable_background_idle_timer = enable_background_idle_timer

        self._lock = threading.RLock()
        self._master_key: bytearray | None = None
        self._last_activity: float = self._clock()
        self._idle_timer: threading.Timer | None = None
        self._closed: bool = False

        self_ref = weakref.ref(self)

        def _atexit_cleanup() -> None:
            instance = self_ref()
            if instance is not None:
                instance.close()

        self._atexit_callback = _atexit_cleanup
        atexit.register(self._atexit_callback)

    def __enter__(self) -> VaultSession:
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()

    @property
    def db_path(self) -> Path | str:
        return self._db_path

    @property
    def conn(self) -> sqlite3.Connection:
        return self._conn

    @property
    def clipboard(self) -> ClipboardManager:
        return self._clipboard

    @property
    def timeout_seconds(self) -> float:
        with self._lock:
            return self._timeout_seconds

    @property
    def last_activity(self) -> float:
        with self._lock:
            return self._last_activity

    @property
    def is_unlocked(self) -> bool:
        with self._lock:
            self.check_idle_timeout()
            return self._master_key is not None

    def is_initialized(self) -> bool:
        """Return ``True`` when ``vault_meta`` has been populated."""
        with self._lock:
            return get_vault_meta(self._conn) is not None

    def _cancel_idle_timer_locked(self) -> None:
        if self._idle_timer is not None:
            self._idle_timer.cancel()
            self._idle_timer = None

    def _schedule_idle_timer_locked(self) -> None:
        self._cancel_idle_timer_locked()
        if not self._enable_background_idle_timer or self._master_key is None:
            return
        elapsed = max(0.0, self._clock() - self._last_activity)
        remaining = max(0.001, self._timeout_seconds - elapsed)
        timer = threading.Timer(remaining, self._on_idle_timer_fired)
        timer.daemon = True
        self._idle_timer = timer
        timer.start()

    def _on_idle_timer_fired(self) -> None:
        with self._lock:
            self.check_idle_timeout()

    def check_idle_timeout(self) -> bool:
        """Zero out ``master_key`` if the session has exceeded ``timeout_seconds``."""
        with self._lock:
            if self._master_key is None:
                return False
            if (self._clock() - self._last_activity) >= self._timeout_seconds:
                self.lock()
                return True
            return False

    def touch_activity(self) -> None:
        """Record user activity and refresh the proactive idle lock timer."""
        with self._lock:
            self._last_activity = self._clock()
            if self._master_key is not None:
                self._schedule_idle_timer_locked()

    def set_timeout(self, seconds: float) -> None:
        """Update the idle timeout duration in seconds (FR-04)."""
        if seconds <= 0:
            raise ValueError("Idle timeout must be greater than 0 seconds.")
        with self._lock:
            self._timeout_seconds = float(seconds)
            if not self.check_idle_timeout() and self._master_key is not None:
                self._schedule_idle_timer_locked()

    def _replace_master_key_locked(self, new_key: bytearray) -> None:
        if self._master_key is not None and self._master_key is not new_key:
            zero_bytearray(self._master_key)
        self._master_key = new_key
        self._last_activity = self._clock()
        self._schedule_idle_timer_locked()

    def lock(self, *, clear_clipboard: bool = True) -> None:
        """Zero the in-memory master key buffer and optionally wipe clipboard (FR-04, SR-06)."""
        with self._lock:
            self._cancel_idle_timer_locked()
            if self._master_key is not None:
                zero_bytearray(self._master_key)
                self._master_key = None
        if clear_clipboard:
            self._clipboard.clear_if_matching()

    def close(self) -> None:
        """Zero out sensitive memory, clear clipboard, and close SQLite connection."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self.lock(clear_clipboard=True)
            if self._conn.in_transaction:
                self._conn.rollback()
            self._conn.close()
        atexit.unregister(self._atexit_callback)

    def initialize_vault(self, *, cache_key: bool = True) -> None:
        """Prompt twice for a new Master Password and initialize ``vault_meta`` (FR-01)."""
        with self._lock:
            if self.is_initialized():
                raise SessionError("Vault is already initialized.")

            chosen_password: str | None = None
            for _attempt in range(self._max_password_attempts):
                try:
                    pw1 = self._password_prompter("Create Master Password: ")
                    pw2 = self._password_prompter("Confirm Master Password: ")
                except (EOFError, KeyboardInterrupt) as exc:
                    raise AuthenticationError(
                        "Master password setup aborted."
                    ) from exc

                if not pw1:
                    continue
                if not hmac.compare_digest(pw1, pw2):
                    continue
                chosen_password = pw1
                break

            if chosen_password is None:
                raise AuthenticationError(
                    "Failed to initialize vault: passwords were empty or did not match."
                )

            salt = generate_salt()
            key_buf = derive_key(chosen_password, salt, self._kdf_params)
            del chosen_password

            try:
                verifier_ct = create_verifier(key_buf)
                init_vault_meta(
                    self._conn,
                    kdf_salt=salt,
                    kdf_params=self._kdf_params,
                    verifier_ct=verifier_ct,
                )
            except Exception:
                zero_bytearray(key_buf)
                raise

            if cache_key:
                self._replace_master_key_locked(key_buf)
            else:
                zero_bytearray(key_buf)

    def ensure_initialized(self, *, cache_key: bool = True) -> bool:
        """Initialize the vault if ``vault_meta`` is empty; return ``True`` if newly created."""
        with self._lock:
            if self.is_initialized():
                return False
            self.initialize_vault(cache_key=cache_key)
            return True

    def unlock_with_password(self, password: str) -> bytearray:
        """Verify ``password`` against ``vault_meta`` and cache the derived key."""
        with self._lock:
            meta = get_vault_meta(self._conn)
            if meta is None:
                raise VaultNotInitializedError("Vault has not been initialized yet.")
            if not password:
                raise AuthenticationError("Master password must not be empty.")

            candidate = derive_key(password, meta.kdf_salt, meta.kdf_params)
            if not verify_key(candidate, meta.verifier_ct):
                zero_bytearray(candidate)
                raise AuthenticationError("Invalid master password.")

            self._replace_master_key_locked(candidate)
            return candidate

    def require_unlocked(self) -> bytearray:
        """Return cached master key or prompt via ``getpass`` to unlock (FR-03)."""
        with self._lock:
            self.check_idle_timeout()
            if self._master_key is not None:
                self.touch_activity()
                return self._master_key

            meta = get_vault_meta(self._conn)
            if meta is None:
                raise VaultNotInitializedError("Vault has not been initialized yet.")

            for _attempt in range(self._max_password_attempts):
                try:
                    password = self._password_prompter("Master Password: ")
                except (EOFError, KeyboardInterrupt) as exc:
                    raise AuthenticationError("Unlock cancelled.") from exc

                if not password:
                    continue

                candidate = derive_key(password, meta.kdf_salt, meta.kdf_params)
                del password
                if verify_key(candidate, meta.verifier_ct):
                    self._replace_master_key_locked(candidate)
                    return candidate
                zero_bytearray(candidate)

            raise AuthenticationError("Invalid master password.")

    def rotate_master_password(
        self,
        current_password: str,
        new_password: str,
    ) -> int:
        """Atomically re-encrypt all non-tombstone secret revisions under a new key (FR-14)."""
        with self._lock:
            meta = get_vault_meta(self._conn)
            if meta is None:
                raise VaultNotInitializedError("Vault has not been initialized yet.")
            if not current_password:
                raise AuthenticationError("Current master password must not be empty.")
            if not new_password:
                raise ValueError("New master password must not be empty.")

            old_key = derive_key(current_password, meta.kdf_salt, meta.kdf_params)
            if not verify_key(old_key, meta.verifier_ct):
                zero_bytearray(old_key)
                raise AuthenticationError("Current master password is incorrect.")

            new_salt = generate_salt()
            new_key = derive_key(new_password, new_salt, self._kdf_params)
            try:
                new_verifier_ct = create_verifier(new_key)

                # Ensure no leftover implicit transaction before BEGIN IMMEDIATE
                if self._conn.in_transaction:
                    self._conn.commit()

                self._conn.execute("BEGIN IMMEDIATE;")
                try:
                    with secret_rotation_context(self._conn):
                        rows = self._conn.execute(
                            "SELECT id, login_id, secret_key, created_at, ciphertext "
                            "FROM secrets WHERE length(ciphertext) > 0 "
                            "ORDER BY id ASC;"
                        ).fetchall()

                        rotated_count = 0
                        for row in rows:
                            sec_id = int(row["id"])
                            login_id = int(row["login_id"])
                            sec_key = str(row["secret_key"])
                            created_at = str(row["created_at"])
                            old_ct = bytes(row["ciphertext"])

                            decrypted = decrypt_secret_full(
                                old_key,
                                old_ct,
                                login_id=login_id,
                                secret_key=sec_key,
                                created_at=created_at,
                            )
                            new_ct = encrypt_secret(
                                new_key,
                                decrypted.value,
                                login_id=login_id,
                                secret_key=sec_key,
                                created_at=created_at,
                                multiline=decrypted.multiline,
                            )
                            self._conn.execute(
                                "UPDATE secrets SET ciphertext = ? WHERE id = ?;",
                                (new_ct, sec_id),
                            )
                            rotated_count += 1

                        self._conn.execute(
                            "UPDATE vault_meta "
                            "SET kdf_salt = ?, kdf_params = ?, verifier_ct = ? "
                            "WHERE id = 1;",
                            (new_salt, self._kdf_params.to_json(), new_verifier_ct),
                        )
                    self._conn.execute("COMMIT;")
                except Exception:
                    if self._conn.in_transaction:
                        self._conn.execute("ROLLBACK;")
                    raise
            except Exception:
                zero_bytearray(old_key)
                zero_bytearray(new_key)
                raise

            zero_bytearray(old_key)
            self._replace_master_key_locked(new_key)
            return rotated_count

    def export_json(self, dest_path: Path | str) -> Path:
        """Unlock if needed and export all logins and active secrets to cleartext JSON (0600)."""
        with self._lock:
            key_buf = self.require_unlocked()
            return export_vault_json(self._conn, key_buf, dest_path)

    def import_json(self, src_path: Path | str) -> ImportSummary:
        """Unlock if needed and merge logins and secrets from a JSON file (FR-17)."""
        with self._lock:
            key_buf = self.require_unlocked()
            return import_vault_json(self._conn, key_buf, src_path)

    def make_prompt_inputhook(
        self,
        poll_interval: float = 0.5,
    ) -> Callable[[InputHookContext], None]:
        """Build a ``prompt_toolkit`` inputhook that proactively enforces idle locking."""

        def _inputhook(context: InputHookContext) -> None:
            fd = context.fileno()
            while not context.input_is_ready():
                self.check_idle_timeout()
                select.select([fd], [], [], poll_interval)

        return _inputhook


def requires_unlock(
    func: Callable[Concatenate[VaultSession, P], R],
) -> Callable[Concatenate[VaultSession, P], R]:
    """Decorator ensuring ``VaultSession`` is unlocked before invoking ``func``."""

    @wraps(func)
    def _wrapper(
        session: VaultSession,
        /,
        *args: P.args,
        **kwargs: P.kwargs,
    ) -> R:
        session.require_unlocked()
        return func(session, *args, **kwargs)

    return _wrapper
