"""SQLite3 persistence layer, wildcard text search, and append-only query logic."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3

from passodo.cli import (
    FILE_MODE,
    enforce_vault_file_permissions,
    ensure_vault_parent_dir,
)
from passodo.crypto import KdfParams, decrypt_secret_full, encrypt_secret

__all__ = [
    "DatabaseError",
    "ImportSummary",
    "InvalidSearchQueryError",
    "LoginAlreadyExistsError",
    "LoginNotFoundError",
    "LoginRecord",
    "SecretRecord",
    "VaultMetaRecord",
    "append_secret_revision",
    "append_tombstone",
    "backup_vault_db",
    "connect_db",
    "create_login",
    "delete_login",
    "export_vault_json",
    "get_active_secrets",
    "get_login_by_id",
    "get_login_by_id_or_name",
    "get_login_by_name",
    "get_secret_history",
    "get_single_active_secret",
    "get_vault_meta",
    "import_vault_json",
    "init_vault_meta",
    "initialize_schema",
    "list_logins",
    "open_vault_db",
    "require_login_by_id_or_name",
    "require_login_by_name",
    "search_logins",
    "secret_rotation_context",
    "update_login",
    "utc_now_iso",
]


class DatabaseError(RuntimeError):
    """Base exception for data-access layer errors."""


class LoginAlreadyExistsError(DatabaseError):
    """Raised when creating or renaming a login collides with an existing name."""


class LoginNotFoundError(DatabaseError):
    """Raised when a login entry cannot be found."""


class InvalidSearchQueryError(DatabaseError):
    """Raised when a search query is empty or whitespace-only."""


@dataclass(frozen=True, slots=True)
class VaultMetaRecord:
    """Singleton row stored in ``vault_meta``."""

    kdf_salt: bytes
    kdf_params: KdfParams
    verifier_ct: bytes


@dataclass(frozen=True, slots=True)
class LoginRecord:
    """Plaintext login container metadata stored in ``logins``."""

    id: int
    name: str
    description: str
    created_at: str
    updated_at: str


@dataclass(frozen=True, slots=True)
class SecretRecord:
    """Immutable secret revision row stored in ``secrets``."""

    id: int
    login_id: int
    secret_key: str
    created_at: str
    ciphertext: bytes

    @property
    def is_tombstone(self) -> bool:
        """Return ``True`` when this revision marks a secret deletion (``b''``)."""
        return len(self.ciphertext) == 0


@dataclass(frozen=True, slots=True)
class ImportSummary:
    """Summary counts returned by ``import_vault_json`` (FR-17)."""

    source_path: Path
    logins_created: int
    logins_existing: int
    secrets_imported: int


@dataclass(frozen=True, slots=True)
class _ParsedSecretImport:
    key: str
    value: str
    multiline: bool
    created_at: str


@dataclass(frozen=True, slots=True)
class _ParsedLoginImport:
    name: str
    description: str
    created_at: str
    updated_at: str
    secrets: list[_ParsedSecretImport]


_SCHEMA_SQL: str = """
CREATE TABLE IF NOT EXISTS vault_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    kdf_salt BLOB NOT NULL,
    kdf_params TEXT NOT NULL,
    verifier_ct BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS logins (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS secrets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    login_id INTEGER NOT NULL,
    secret_key TEXT NOT NULL,
    created_at TEXT NOT NULL,
    ciphertext BLOB NOT NULL,
    FOREIGN KEY (login_id) REFERENCES logins(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_secrets_latest
ON secrets(login_id, secret_key, created_at DESC, id DESC);

DROP TRIGGER IF EXISTS trg_logins_ai;
DROP TRIGGER IF EXISTS trg_logins_ad;
DROP TRIGGER IF EXISTS trg_logins_au;
DROP TABLE IF EXISTS logins_fts;

CREATE TRIGGER IF NOT EXISTS trg_secrets_bd BEFORE DELETE ON secrets
WHEN EXISTS (SELECT 1 FROM logins WHERE id = OLD.login_id)
BEGIN
    SELECT RAISE(ABORT, 'Secrets are immutable; append a tombstone revision instead');
END;

CREATE TRIGGER IF NOT EXISTS trg_secrets_meta_bu BEFORE UPDATE ON secrets
WHEN NEW.id IS NOT OLD.id
  OR NEW.login_id IS NOT OLD.login_id
  OR NEW.secret_key IS NOT OLD.secret_key
  OR NEW.created_at IS NOT OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'Secrets metadata is immutable');
END;
"""

_TEMP_SESSION_SQL: str = """
CREATE TEMP TABLE IF NOT EXISTS _session_flags (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    allow_secret_rotation INTEGER NOT NULL DEFAULT 0
        CHECK (allow_secret_rotation IN (0, 1))
);
INSERT OR IGNORE INTO temp._session_flags (id, allow_secret_rotation) VALUES (1, 0);
"""

_TEMP_SECRET_ROTATION_TRIGGER_SQL: str = """
CREATE TEMP TRIGGER IF NOT EXISTS trg_secrets_ciphertext_bu
BEFORE UPDATE ON main.secrets
WHEN NEW.ciphertext IS NOT OLD.ciphertext
  AND COALESCE((SELECT allow_secret_rotation FROM _session_flags LIMIT 1), 0) != 1
BEGIN
    SELECT RAISE(ABORT, 'Secrets are immutable outside master password rotation');
END;
"""

_ACTIVE_SECRETS_SQL: str = """
WITH ranked AS (
    SELECT id, login_id, secret_key, created_at, ciphertext,
           ROW_NUMBER() OVER (
               PARTITION BY secret_key
               ORDER BY created_at DESC, id DESC
           ) AS rn
    FROM secrets
    WHERE login_id = ?
)
SELECT id, login_id, secret_key, created_at, ciphertext
FROM ranked
WHERE rn = 1 AND length(ciphertext) > 0
ORDER BY secret_key ASC;
"""

_SINGLE_ACTIVE_SECRET_SQL: str = """
WITH ranked AS (
    SELECT id, login_id, secret_key, created_at, ciphertext,
           ROW_NUMBER() OVER (
               PARTITION BY secret_key
               ORDER BY created_at DESC, id DESC
           ) AS rn
    FROM secrets
    WHERE login_id = ? AND secret_key = ?
)
SELECT id, login_id, secret_key, created_at, ciphertext
FROM ranked
WHERE rn = 1 AND length(ciphertext) > 0;
"""

_SEARCH_LOGINS_SQL: str = r"""
WITH active_secrets AS (
    SELECT login_id, secret_key
    FROM (
        SELECT login_id, secret_key, ciphertext,
               ROW_NUMBER() OVER (
                   PARTITION BY login_id, secret_key
                   ORDER BY created_at DESC, id DESC
               ) AS rn
        FROM secrets
    )
    WHERE rn = 1 AND length(ciphertext) > 0
)
SELECT l.id, l.name, l.description, l.created_at, l.updated_at
FROM logins AS l
WHERE l.name LIKE ? ESCAPE '\'
   OR l.description LIKE ? ESCAPE '\'
   OR EXISTS (
       SELECT 1
       FROM active_secrets AS s
       WHERE s.login_id = l.id
         AND s.secret_key LIKE ? ESCAPE '\'
   )
ORDER BY l.name COLLATE NOCASE ASC, l.id ASC;
"""


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with microsecond precision."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _secrets_table_exists(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM main.sqlite_master WHERE type = 'table' AND name = 'secrets';"
    ).fetchone()
    return row is not None


def _install_session_guardrails(conn: sqlite3.Connection) -> None:
    """Install transient session flags and the rotation-gated ciphertext trigger."""
    conn.executescript(_TEMP_SESSION_SQL)
    if _secrets_table_exists(conn):
        conn.executescript(_TEMP_SECRET_ROTATION_TRIGGER_SQL)


def connect_db(db_path: Path | str) -> sqlite3.Connection:
    """Open a SQLite connection with required pragmas and session guardrails (NFR-03)."""
    target_str = str(db_path)
    is_memory = target_str == ":memory:" or target_str.startswith("file::memory:")

    if not is_memory:
        resolved = enforce_vault_file_permissions(
            Path(db_path),
            create_if_missing=True,
        )
        conn = sqlite3.connect(resolved)
    else:
        conn = sqlite3.connect(target_str, uri=target_str.startswith("file:"))

    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        journal_row = conn.execute("PRAGMA journal_mode = DELETE;").fetchone()
        actual_mode = str(journal_row[0]).lower() if journal_row is not None else ""
        if not is_memory and actual_mode != "delete":
            raise DatabaseError(
                f"Unable to enforce single-file DELETE journal mode on '{db_path}' "
                f"(got {actual_mode!r})."
            )
        conn.execute("PRAGMA synchronous = FULL;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        _install_session_guardrails(conn)
    except Exception:
        conn.close()
        raise

    return conn


def initialize_schema(conn: sqlite3.Connection) -> None:
    """Initialize core tables, indexes, and immutability triggers."""
    conn.execute("PRAGMA foreign_keys = ON;")
    with conn:
        conn.executescript(_SCHEMA_SQL)
    _install_session_guardrails(conn)


def open_vault_db(db_path: Path | str) -> sqlite3.Connection:
    """Open (or create) a vault database and ensure schema & triggers are initialized."""
    conn = connect_db(db_path)
    try:
        initialize_schema(conn)
    except Exception:
        conn.close()
        raise
    return conn


@contextmanager
def secret_rotation_context(conn: sqlite3.Connection) -> Iterator[None]:
    """Temporarily permit ``secrets.ciphertext`` updates during key rotation (FR-14)."""
    conn.execute("UPDATE temp._session_flags SET allow_secret_rotation = 1;")
    try:
        yield
    finally:
        conn.execute("UPDATE temp._session_flags SET allow_secret_rotation = 0;")


def _row_to_login(row: sqlite3.Row) -> LoginRecord:
    return LoginRecord(
        id=int(row["id"]),
        name=str(row["name"]),
        description=str(row["description"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
    )


def _row_to_secret(row: sqlite3.Row) -> SecretRecord:
    return SecretRecord(
        id=int(row["id"]),
        login_id=int(row["login_id"]),
        secret_key=str(row["secret_key"]),
        created_at=str(row["created_at"]),
        ciphertext=bytes(row["ciphertext"]),
    )


def _validate_non_empty_label(value: str, field_name: str) -> None:
    if not value or not value.strip():
        raise ValueError(f"{field_name} must not be empty or whitespace-only.")


def get_vault_meta(conn: sqlite3.Connection) -> VaultMetaRecord | None:
    """Fetch singleton ``vault_meta`` row, or ``None`` if vault is uninitialized."""
    row = conn.execute(
        "SELECT kdf_salt, kdf_params, verifier_ct FROM vault_meta WHERE id = 1;"
    ).fetchone()
    if row is None:
        return None
    return VaultMetaRecord(
        kdf_salt=bytes(row["kdf_salt"]),
        kdf_params=KdfParams.from_json(str(row["kdf_params"])),
        verifier_ct=bytes(row["verifier_ct"]),
    )


def init_vault_meta(
    conn: sqlite3.Connection,
    *,
    kdf_salt: bytes,
    kdf_params: KdfParams,
    verifier_ct: bytes,
) -> VaultMetaRecord:
    """Insert singleton ``vault_meta`` row during initial vault creation (FR-01)."""
    if not verifier_ct:
        raise ValueError("verifier_ct must not be empty.")
    params_json = kdf_params.to_json()
    try:
        with conn:
            conn.execute(
                "INSERT INTO vault_meta (id, kdf_salt, kdf_params, verifier_ct) "
                "VALUES (1, ?, ?, ?);",
                (kdf_salt, params_json, verifier_ct),
            )
    except sqlite3.IntegrityError as exc:
        raise DatabaseError("Vault metadata is already initialized.") from exc

    return VaultMetaRecord(
        kdf_salt=bytes(kdf_salt),
        kdf_params=kdf_params,
        verifier_ct=bytes(verifier_ct),
    )


def create_login(
    conn: sqlite3.Connection,
    name: str,
    description: str = "",
) -> LoginRecord:
    """Create a named login container with optional plaintext description (FR-05)."""
    _validate_non_empty_label(name, "Login name")
    now = utc_now_iso()
    try:
        with conn:
            cur = conn.execute(
                "INSERT INTO logins (name, description, created_at, updated_at) "
                "VALUES (?, ?, ?, ?);",
                (name, description, now, now),
            )
            login_id = int(cur.lastrowid or 0)
    except sqlite3.IntegrityError as exc:
        raise LoginAlreadyExistsError(
            f"A login named {name!r} already exists."
        ) from exc

    return LoginRecord(
        id=login_id,
        name=name,
        description=description,
        created_at=now,
        updated_at=now,
    )


_MAX_SQLITE_INT64: int = (1 << 63) - 1


def get_login_by_id(conn: sqlite3.Connection, login_id: int) -> LoginRecord | None:
    """Return the login matching numeric ``login_id``, or ``None`` if absent."""
    if login_id <= 0 or login_id > _MAX_SQLITE_INT64:
        return None
    row = conn.execute(
        "SELECT id, name, description, created_at, updated_at "
        "FROM logins WHERE id = ?;",
        (login_id,),
    ).fetchone()
    return _row_to_login(row) if row is not None else None


def get_login_by_name(conn: sqlite3.Connection, name: str) -> LoginRecord | None:
    """Return the login matching ``name``, or ``None`` if absent."""
    row = conn.execute(
        "SELECT id, name, description, created_at, updated_at "
        "FROM logins WHERE name = ?;",
        (name,),
    ).fetchone()
    return _row_to_login(row) if row is not None else None


def get_login_by_id_or_name(
    conn: sqlite3.Connection,
    identifier: str,
) -> LoginRecord | None:
    """Return the login matching positive numeric ``id`` or exact ``name``, or ``None``."""
    if identifier.isascii() and identifier.isdigit() and not identifier.startswith("0"):
        login = get_login_by_id(conn, int(identifier))
        if login is not None:
            return login
    return get_login_by_name(conn, identifier)


def require_login_by_name(conn: sqlite3.Connection, name: str) -> LoginRecord:
    """Return the login matching ``name`` or raise ``LoginNotFoundError``."""
    login = get_login_by_name(conn, name)
    if login is None:
        raise LoginNotFoundError(f"Login {name!r} was not found.")
    return login


def require_login_by_id_or_name(
    conn: sqlite3.Connection,
    identifier: str,
) -> LoginRecord:
    """Return the login matching numeric ``id`` or ``name``, or raise ``LoginNotFoundError``."""
    login = get_login_by_id_or_name(conn, identifier)
    if login is None:
        raise LoginNotFoundError(f"Login {identifier!r} was not found.")
    return login


def list_logins(conn: sqlite3.Connection) -> list[LoginRecord]:
    """List all logins sorted case-insensitively by name without unlocking (FR-02)."""
    rows = conn.execute(
        "SELECT id, name, description, created_at, updated_at "
        "FROM logins ORDER BY name COLLATE NOCASE ASC, id ASC;"
    ).fetchall()
    return [_row_to_login(r) for r in rows]


def update_login(
    conn: sqlite3.Connection,
    name: str,
    *,
    new_name: str | None = None,
    new_description: str | None = None,
) -> LoginRecord:
    """Rename a login and/or update its description (FR-06)."""
    if new_name is None and new_description is None:
        raise ValueError("At least one of new_name or new_description must be provided.")
    if new_name is not None:
        _validate_non_empty_label(new_name, "New login name")

    existing = require_login_by_name(conn, name)
    target_name = new_name if new_name is not None else existing.name
    target_desc = (
        new_description if new_description is not None else existing.description
    )
    updated_at = utc_now_iso()

    try:
        with conn:
            conn.execute(
                "UPDATE logins SET name = ?, description = ?, updated_at = ? "
                "WHERE id = ?;",
                (target_name, target_desc, updated_at, existing.id),
            )
    except sqlite3.IntegrityError as exc:
        raise LoginAlreadyExistsError(
            f"Cannot rename login to {target_name!r}: name already exists."
        ) from exc

    return LoginRecord(
        id=existing.id,
        name=target_name,
        description=target_desc,
        created_at=existing.created_at,
        updated_at=updated_at,
    )


def delete_login(conn: sqlite3.Connection, name: str) -> LoginRecord:
    """Delete a login and cascade across ``secrets`` (FR-08)."""
    existing = require_login_by_name(conn, name)
    with conn:
        conn.execute("DELETE FROM logins WHERE id = ?;", (existing.id,))
    return existing


def _build_like_pattern(query: str) -> str:
    """Build an escaped SQLite ``LIKE`` pattern wrapped in ``%...%`` with ``*`` wildcard support."""
    stripped = query.strip()
    if not stripped:
        raise InvalidSearchQueryError("Search query must not be empty.")

    def _escape_literal(chunk: str) -> str:
        return chunk.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    literal_chunks = [_escape_literal(c) for c in stripped.split("*") if c]
    if not literal_chunks:
        return "%"
    return f"%{'%'.join(literal_chunks)}%"


def search_logins(conn: sqlite3.Connection, query: str) -> list[LoginRecord]:
    """Search logins by ``name``, ``description``, and active ``secret_key`` via ``LIKE`` (FR-07)."""
    pattern = _build_like_pattern(query)
    rows = conn.execute(
        _SEARCH_LOGINS_SQL,
        (pattern, pattern, pattern),
    ).fetchall()
    return [_row_to_login(row) for row in rows]


def get_active_secrets(conn: sqlite3.Connection, login_id: int) -> list[SecretRecord]:
    """Resolve latest active (non-tombstone) secret revisions for ``login_id`` (FR-11, NFR-02)."""
    rows = conn.execute(_ACTIVE_SECRETS_SQL, (login_id,)).fetchall()
    return [_row_to_secret(r) for r in rows]


def get_single_active_secret(
    conn: sqlite3.Connection,
    login_id: int,
    secret_key: str,
) -> SecretRecord | None:
    """Resolve the latest active revision for ``(login_id, secret_key)``, or ``None`` if deleted/absent."""
    row = conn.execute(
        _SINGLE_ACTIVE_SECRET_SQL,
        (login_id, secret_key),
    ).fetchone()
    return _row_to_secret(row) if row is not None else None


def append_secret_revision(
    conn: sqlite3.Connection,
    *,
    login_id: int,
    secret_key: str,
    created_at: str,
    ciphertext: bytes,
) -> SecretRecord:
    """Append a new encrypted secret revision without mutating prior rows (FR-09)."""
    _validate_non_empty_label(secret_key, "Secret key")
    if not created_at:
        raise ValueError("created_at must not be empty.")
    if len(ciphertext) == 0:
        raise ValueError(
            "Active secret ciphertext must not be empty; use append_tombstone() for deletions."
        )

    try:
        with conn:
            cur = conn.execute(
                "INSERT INTO secrets (login_id, secret_key, created_at, ciphertext) "
                "VALUES (?, ?, ?, ?);",
                (login_id, secret_key, created_at, ciphertext),
            )
            secret_id = int(cur.lastrowid or 0)
    except sqlite3.IntegrityError as exc:
        raise DatabaseError(
            f"Failed to append secret revision for login_id={login_id}: {exc}"
        ) from exc

    return SecretRecord(
        id=secret_id,
        login_id=login_id,
        secret_key=secret_key,
        created_at=created_at,
        ciphertext=bytes(ciphertext),
    )


def append_tombstone(
    conn: sqlite3.Connection,
    *,
    login_id: int,
    secret_key: str,
    created_at: str | None = None,
) -> SecretRecord:
    """Append a zero-length ``b''`` tombstone revision marking secret deletion (FR-10)."""
    _validate_non_empty_label(secret_key, "Secret key")
    ts = created_at if created_at is not None else utc_now_iso()
    if not ts:
        raise ValueError("created_at must not be empty.")

    try:
        with conn:
            cur = conn.execute(
                "INSERT INTO secrets (login_id, secret_key, created_at, ciphertext) "
                "VALUES (?, ?, ?, ?);",
                (login_id, secret_key, ts, b""),
            )
            secret_id = int(cur.lastrowid or 0)
    except sqlite3.IntegrityError as exc:
        raise DatabaseError(
            f"Failed to append tombstone for login_id={login_id}: {exc}"
        ) from exc

    return SecretRecord(
        id=secret_id,
        login_id=login_id,
        secret_key=secret_key,
        created_at=ts,
        ciphertext=b"",
    )


def get_secret_history(
    conn: sqlite3.Connection,
    login_id: int,
    secret_key: str | None = None,
) -> list[SecretRecord]:
    """Return complete chronological revision history (including tombstones) (FR-12)."""
    if secret_key is None:
        rows = conn.execute(
            "SELECT id, login_id, secret_key, created_at, ciphertext "
            "FROM secrets WHERE login_id = ? "
            "ORDER BY created_at ASC, id ASC;",
            (login_id,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, login_id, secret_key, created_at, ciphertext "
            "FROM secrets WHERE login_id = ? AND secret_key = ? "
            "ORDER BY created_at ASC, id ASC;",
            (login_id, secret_key),
        ).fetchall()
    return [_row_to_secret(r) for r in rows]


def backup_vault_db(conn: sqlite3.Connection, dest_path: Path | str) -> Path:
    """Safely export the vault database using ``sqlite3.Connection.backup()`` (FR-15)."""
    resolved_dest = enforce_vault_file_permissions(
        Path(dest_path),
        create_if_missing=True,
    )
    dest_conn = sqlite3.connect(resolved_dest)
    try:
        conn.backup(dest_conn)
        dest_conn.execute("PRAGMA journal_mode = DELETE;").fetchone()
    finally:
        dest_conn.close()
    enforce_vault_file_permissions(resolved_dest, create_if_missing=False)
    return resolved_dest


def export_vault_json(
    conn: sqlite3.Connection,
    key: bytearray,
    dest_path: Path | str,
) -> Path:
    """Export all logins and latest active secrets in cleartext JSON with 0600 permissions."""
    resolved_dest = Path(dest_path).expanduser().resolve()
    if resolved_dest.exists() and resolved_dest.is_dir():
        raise DatabaseError(
            f"Export destination path points to a directory: {resolved_dest}"
        )

    exported_logins: list[dict[str, object]] = []
    for login in list_logins(conn):
        active_records = get_active_secrets(conn, login.id)
        exported_secrets: list[dict[str, object]] = []
        for rec in active_records:
            decrypted = decrypt_secret_full(
                key,
                rec.ciphertext,
                login_id=login.id,
                secret_key=rec.secret_key,
                created_at=rec.created_at,
            )
            exported_secrets.append(
                {
                    "key": rec.secret_key,
                    "value": decrypted.value,
                    "multiline": decrypted.multiline,
                    "created_at": rec.created_at,
                }
            )
        exported_logins.append(
            {
                "id": login.id,
                "name": login.name,
                "description": login.description,
                "created_at": login.created_at,
                "updated_at": login.updated_at,
                "secrets": exported_secrets,
            }
        )

    payload_text = (
        json.dumps(
            {
                "exported_at": utc_now_iso(),
                "logins": exported_logins,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )

    ensure_vault_parent_dir(resolved_dest)
    try:
        fd = os.open(
            resolved_dest,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            FILE_MODE,
        )
        try:
            os.fchmod(fd, FILE_MODE)
        except Exception:
            os.close(fd)
            raise
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload_text)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        raise DatabaseError(
            f"Unable to write cleartext JSON export to '{resolved_dest}' "
            f"with 0600 permissions: {exc}"
        ) from exc

    return resolved_dest


def _resolve_import_timestamp(raw_value: object, *, fallback_now: str) -> str:
    """Normalize an optional import timestamp to ISO-8601 UTC microseconds, or return ``fallback_now``."""
    if raw_value is None:
        return fallback_now
    if not isinstance(raw_value, str):
        raise DatabaseError(
            f"Invalid datetime value {raw_value!r} in import JSON; expected a string."
        )

    stripped = raw_value.strip()
    if not stripped:
        return fallback_now

    parsed: datetime | None = None
    try:
        parsed = datetime.fromisoformat(stripped)
    except ValueError:
        for fmt in ("%d/%m/%Y %H:%M", "%d/%m/%Y"):
            try:
                parsed = datetime.strptime(stripped, fmt)
                break
            except ValueError:
                continue

    if parsed is None:
        raise DatabaseError(f"Invalid datetime format {raw_value!r} in import JSON.")

    utc_dt = (
        parsed.replace(tzinfo=timezone.utc)
        if parsed.tzinfo is None
        else parsed.astimezone(timezone.utc)
    )
    return utc_dt.isoformat(timespec="microseconds")


def _coerce_secret_value(raw_val: object, *, login_name: str, secret_key: str) -> str:
    if isinstance(raw_val, str):
        val_str = raw_val
    elif isinstance(raw_val, (int, float)) and not isinstance(raw_val, bool):
        val_str = str(raw_val)
    else:
        raise DatabaseError(
            f"Secret {secret_key!r} under login {login_name!r} is missing a valid 'value'."
        )

    if val_str == "":
        raise DatabaseError(
            f"Secret {secret_key!r} under login {login_name!r} must have a non-empty 'value' (SR-02)."
        )
    return val_str


def _parse_single_secret_dict(
    sec_dict: dict[object, object],
    *,
    login_name: str,
    default_key: str | None,
    now_provider: Callable[[], str],
) -> _ParsedSecretImport:
    raw_key = sec_dict.get("key")
    if raw_key is None:
        raw_key = sec_dict.get("secret_key")
    if raw_key is None and default_key is not None:
        raw_key = default_key

    if not isinstance(raw_key, str) or not raw_key.strip():
        raise DatabaseError(
            f"Secret entry under login {login_name!r} is missing a non-empty 'key'."
        )

    val_str = _coerce_secret_value(
        sec_dict.get("value"),
        login_name=login_name,
        secret_key=raw_key,
    )

    raw_multi = sec_dict.get("multiline")
    has_newline = "\n" in val_str or "\r" in val_str
    if raw_multi is None:
        is_multiline = has_newline
    elif isinstance(raw_multi, bool):
        is_multiline = raw_multi or has_newline
    else:
        raise DatabaseError(
            f"Secret {raw_key!r} under login {login_name!r} field 'multiline' must be a boolean."
        )

    created_at = _resolve_import_timestamp(
        sec_dict.get("created_at"),
        fallback_now=now_provider(),
    )
    return _ParsedSecretImport(
        key=raw_key,
        value=val_str,
        multiline=is_multiline,
        created_at=created_at,
    )


def _parse_import_payload(
    raw_root: object,
    *,
    now_provider: Callable[[], str],
) -> list[_ParsedLoginImport]:
    raw_logins: list[object]
    if isinstance(raw_root, list):
        raw_logins = raw_root
    elif isinstance(raw_root, dict):
        if "logins" in raw_root:
            logins_field = raw_root["logins"]
            if logins_field is None:
                raw_logins = []
            elif isinstance(logins_field, list):
                raw_logins = logins_field
            else:
                raise DatabaseError("Import JSON field 'logins' must be a list.")
        elif "name" in raw_root:
            raw_logins = [raw_root]
        else:
            raw_logins = []
    else:
        raise DatabaseError(
            "Import JSON root must be an object or a list of logins."
        )

    parsed_logins: list[_ParsedLoginImport] = []
    for idx, item in enumerate(raw_logins, start=1):
        if not isinstance(item, dict):
            raise DatabaseError(f"Login entry #{idx} in import JSON must be an object.")

        raw_name = item.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise DatabaseError(
                f"Login entry #{idx} in import JSON is missing a non-empty 'name'."
            )

        raw_desc = item.get("description")
        if raw_desc is None:
            description = ""
        elif isinstance(raw_desc, str):
            description = raw_desc
        elif isinstance(raw_desc, (int, float)) and not isinstance(raw_desc, bool):
            description = str(raw_desc)
        else:
            raise DatabaseError(
                f"Login {raw_name!r} field 'description' must be a string."
            )

        login_now = now_provider()
        created_at = _resolve_import_timestamp(
            item.get("created_at"),
            fallback_now=login_now,
        )
        updated_at = _resolve_import_timestamp(
            item.get("updated_at"),
            fallback_now=login_now,
        )

        raw_secrets = item.get("secrets")
        parsed_secrets: list[_ParsedSecretImport] = []
        if raw_secrets is None:
            pass
        elif isinstance(raw_secrets, list):
            for sec_idx, sec_item in enumerate(raw_secrets, start=1):
                if not isinstance(sec_item, dict):
                    raise DatabaseError(
                        f"Secret entry #{sec_idx} under login {raw_name!r} must be an object."
                    )
                parsed_secrets.append(
                    _parse_single_secret_dict(
                        sec_item,
                        login_name=raw_name,
                        default_key=None,
                        now_provider=now_provider,
                    )
                )
        elif isinstance(raw_secrets, dict):
            for map_key, map_val in raw_secrets.items():
                if not isinstance(map_key, str) or not map_key.strip():
                    raise DatabaseError(
                        f"Secret mapping under login {raw_name!r} contains an empty key."
                    )
                if isinstance(map_val, dict):
                    parsed_secrets.append(
                        _parse_single_secret_dict(
                            map_val,
                            login_name=raw_name,
                            default_key=map_key,
                            now_provider=now_provider,
                        )
                    )
                else:
                    val_str = _coerce_secret_value(
                        map_val,
                        login_name=raw_name,
                        secret_key=map_key,
                    )
                    parsed_secrets.append(
                        _ParsedSecretImport(
                            key=map_key,
                            value=val_str,
                            multiline="\n" in val_str or "\r" in val_str,
                            created_at=now_provider(),
                        )
                    )
        else:
            raise DatabaseError(
                f"Login {raw_name!r} field 'secrets' must be a list or object."
            )

        parsed_logins.append(
            _ParsedLoginImport(
                name=raw_name,
                description=description,
                created_at=created_at,
                updated_at=updated_at,
                secrets=parsed_secrets,
            )
        )

    return parsed_logins


def import_vault_json(
    conn: sqlite3.Connection,
    key: bytearray,
    src_path: Path | str,
    *,
    now_provider: Callable[[], str] = utc_now_iso,
) -> ImportSummary:
    """Leniently merge logins and append secrets from a JSON file into ``conn`` (FR-17)."""
    resolved_src = Path(src_path).expanduser().resolve()
    if not resolved_src.exists():
        raise DatabaseError(f"Import file was not found: {resolved_src}")
    if resolved_src.is_dir():
        raise DatabaseError(f"Import source path points to a directory: {resolved_src}")

    try:
        raw_text = resolved_src.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise DatabaseError(
            f"Unable to read import JSON file '{resolved_src}': {exc}"
        ) from exc

    try:
        raw_root: object = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise DatabaseError(
            f"Invalid JSON in '{resolved_src}': {exc.msg} (line {exc.lineno}, column {exc.colno})."
        ) from exc

    parsed_logins = _parse_import_payload(raw_root, now_provider=now_provider)

    logins_created = 0
    logins_existing = 0
    secrets_imported = 0

    with conn:
        for login_item in parsed_logins:
            existing_row = conn.execute(
                "SELECT id FROM logins WHERE name = ?;",
                (login_item.name,),
            ).fetchone()
            if existing_row is None:
                cur = conn.execute(
                    "INSERT INTO logins (name, description, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?);",
                    (
                        login_item.name,
                        login_item.description,
                        login_item.created_at,
                        login_item.updated_at,
                    ),
                )
                login_id = int(cur.lastrowid or 0)
                logins_created += 1
            else:
                login_id = int(existing_row["id"])
                logins_existing += 1

            for secret_item in login_item.secrets:
                ciphertext = encrypt_secret(
                    key,
                    secret_item.value,
                    login_id=login_id,
                    secret_key=secret_item.key,
                    created_at=secret_item.created_at,
                    multiline=secret_item.multiline,
                )
                conn.execute(
                    "INSERT INTO secrets (login_id, secret_key, created_at, ciphertext) "
                    "VALUES (?, ?, ?, ?);",
                    (
                        login_id,
                        secret_item.key,
                        secret_item.created_at,
                        ciphertext,
                    ),
                )
                secrets_imported += 1

    return ImportSummary(
        source_path=resolved_src,
        logins_created=logins_created,
        logins_existing=logins_existing,
        secrets_imported=secrets_imported,
    )
