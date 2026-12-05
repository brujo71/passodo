"""Phase 3 tests: SQLite schema, pragmas, legacy FTS cleanup, and SR-04 guardrails."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import stat

import pytest

from passodo.db import connect_db, initialize_schema, open_vault_db, secret_rotation_context


def test_file_connection_pragmas_and_permissions(tmp_path: Path) -> None:
    db_file = tmp_path / "vault_dir" / "vault.db"
    conn = open_vault_db(db_file)
    try:
        fk = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
        journal = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
        sync_mode = conn.execute("PRAGMA synchronous;").fetchone()[0]
        temp_store = conn.execute("PRAGMA temp_store;").fetchone()[0]
        flag = conn.execute(
            "SELECT allow_secret_rotation FROM temp._session_flags WHERE id = 1;"
        ).fetchone()[0]
        idx_row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_secrets_latest';"
        ).fetchone()

        assert fk == 1
        assert journal == "delete"
        assert sync_mode == 2  # FULL
        assert temp_store == 2  # MEMORY
        assert flag == 0
        assert idx_row is not None

        # Even while connection is open and after committed writes, only the single .db file exists
        with conn:
            conn.execute(
                "INSERT INTO logins (name, description, created_at, updated_at) "
                "VALUES (?, ?, ?, ?);",
                ("single-file-check", "", "2026-12-05T00:00:00+00:00", "2026-12-05T00:00:00+00:00"),
            )
        assert [p.name for p in db_file.parent.iterdir()] == ["vault.db"]
    finally:
        conn.close()

    assert [p.name for p in db_file.parent.iterdir()] == ["vault.db"]
    assert stat.S_IMODE(db_file.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(db_file.stat().st_mode) == 0o600

    # Re-opening with connect_db installs temp session guardrails cleanly
    conn2 = connect_db(db_file)
    try:
        flag2 = conn2.execute(
            "SELECT allow_secret_rotation FROM temp._session_flags WHERE id = 1;"
        ).fetchone()[0]
        assert flag2 == 0
        assert [p.name for p in db_file.parent.iterdir()] == ["vault.db"]
    finally:
        conn2.close()


def test_legacy_wal_vault_migrates_to_single_file_delete_mode(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy" / "vault.db"
    db_file.parent.mkdir(parents=True)

    # Create a legacy WAL-mode SQLite file first
    raw_conn = sqlite3.connect(db_file)
    raw_conn.execute("PRAGMA journal_mode = WAL;")
    with raw_conn:
        raw_conn.execute("CREATE TABLE sample (x INTEGER);")
        raw_conn.execute("INSERT INTO sample VALUES (1);")
    raw_conn.close()

    # Opening via open_vault_db checkpoints WAL, deletes -wal/-shm, and resets header to DELETE mode
    conn = open_vault_db(db_file)
    try:
        journal = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
        assert journal == "delete"
        assert [p.name for p in db_file.parent.iterdir()] == ["vault.db"]
        assert db_file.read_bytes()[18:20] == b"\x01\x01"
    finally:
        conn.close()


def test_vault_meta_singleton_and_logins_unique_constraints() -> None:
    conn = open_vault_db(":memory:")
    try:
        with conn:
            conn.execute(
                "INSERT INTO vault_meta (id, kdf_salt, kdf_params, verifier_ct) "
                "VALUES (1, ?, ?, ?);",
                (b"0123456789abcdef", '{"dklen":32,"n":1024,"p":1,"r":8}', b"token"),
            )

        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO vault_meta (id, kdf_salt, kdf_params, verifier_ct) "
                "VALUES (2, ?, ?, ?);",
                (b"0123456789abcdef", '{"dklen":32,"n":1024,"p":1,"r":8}', b"token"),
            )

        ts = "2026-12-01T15:35:00.000000+00:00"
        with conn:
            conn.execute(
                "INSERT INTO logins (name, description, created_at, updated_at) "
                "VALUES (?, ?, ?, ?);",
                ("github", "Personal GitHub", ts, ts),
            )

        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO logins (name, description, created_at, updated_at) "
                "VALUES (?, ?, ?, ?);",
                ("github", "Duplicate", ts, ts),
            )
    finally:
        conn.close()


def test_no_fts_tables_created_and_legacy_fts_dropped() -> None:
    conn = open_vault_db(":memory:")
    try:
        fts_objects = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE name LIKE 'logins_fts%' OR name LIKE 'trg_logins_%';"
        ).fetchall()
        assert fts_objects == []

        # Simulate a legacy database that still had logins_fts and sync triggers
        with conn:
            conn.executescript(
                """
                CREATE VIRTUAL TABLE logins_fts USING fts5(
                    name, description, content='logins', content_rowid='id'
                );
                CREATE TRIGGER trg_logins_ai AFTER INSERT ON logins BEGIN
                    INSERT INTO logins_fts(rowid, name, description)
                    VALUES (new.id, new.name, new.description);
                END;
                CREATE TRIGGER trg_logins_ad AFTER DELETE ON logins BEGIN
                    INSERT INTO logins_fts(logins_fts, rowid, name, description)
                    VALUES ('delete', old.id, old.name, old.description);
                END;
                CREATE TRIGGER trg_logins_au AFTER UPDATE ON logins BEGIN
                    INSERT INTO logins_fts(logins_fts, rowid, name, description)
                    VALUES ('delete', old.id, old.name, old.description);
                    INSERT INTO logins_fts(rowid, name, description)
                    VALUES (new.id, new.name, new.description);
                END;
                """
            )

        initialize_schema(conn)
        remaining_fts = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE name LIKE 'logins_fts%' OR name LIKE 'trg_logins_%';"
        ).fetchall()
        assert remaining_fts == []
    finally:
        conn.close()


def test_secrets_immutability_triggers_and_cascade_delete() -> None:
    conn = open_vault_db(":memory:")
    try:
        ts1 = "2026-12-01T15:35:00.000000+00:00"
        ts2 = "2026-12-01T15:36:00.000000+00:00"
        with conn:
            cur = conn.execute(
                "INSERT INTO logins (name, description, created_at, updated_at) "
                "VALUES (?, ?, ?, ?);",
                ("bank", "Checking account", ts1, ts1),
            )
            login_id = int(cur.lastrowid or 0)
            cur_sec = conn.execute(
                "INSERT INTO secrets (login_id, secret_key, created_at, ciphertext) "
                "VALUES (?, ?, ?, ?);",
                (login_id, "password", ts1, b"fernet-v1"),
            )
            secret_id = int(cur_sec.lastrowid or 0)

        # Direct DELETE on secrets is blocked while parent login exists
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("DELETE FROM secrets WHERE id = ?;", (secret_id,))

        # Direct UPDATE on metadata columns is blocked
        with pytest.raises(sqlite3.IntegrityError, match="metadata is immutable"):
            conn.execute(
                "UPDATE secrets SET secret_key = 'pin' WHERE id = ?;", (secret_id,)
            )
        with pytest.raises(sqlite3.IntegrityError, match="metadata is immutable"):
            conn.execute(
                "UPDATE secrets SET created_at = ? WHERE id = ?;", (ts2, secret_id)
            )

        # Direct UPDATE on ciphertext outside rotation mode is blocked
        with pytest.raises(sqlite3.IntegrityError, match="rotation"):
            conn.execute(
                "UPDATE secrets SET ciphertext = ? WHERE id = ?;",
                (b"fernet-tampered", secret_id),
            )

        # Inside secret_rotation_context: ciphertext update succeeds, metadata still blocked
        with secret_rotation_context(conn):
            conn.execute(
                "UPDATE secrets SET ciphertext = ? WHERE id = ?;",
                (b"fernet-rotated", secret_id),
            )
            with pytest.raises(sqlite3.IntegrityError, match="metadata is immutable"):
                conn.execute(
                    "UPDATE secrets SET created_at = ? WHERE id = ?;",
                    (ts2, secret_id),
                )

        # Flag resets automatically even after an exception inside context
        with pytest.raises(RuntimeError, match="abort rotation"):
            with secret_rotation_context(conn):
                raise RuntimeError("abort rotation")

        with pytest.raises(sqlite3.IntegrityError, match="rotation"):
            conn.execute(
                "UPDATE secrets SET ciphertext = ? WHERE id = ?;",
                (b"fernet-after-exit", secret_id),
            )

        row = conn.execute(
            "SELECT ciphertext FROM secrets WHERE id = ?;", (secret_id,)
        ).fetchone()
        assert bytes(row["ciphertext"]) == b"fernet-rotated"

        # Deleting the parent login cascades cleanly and AUTOINCREMENT never reuses IDs
        with conn:
            conn.execute("DELETE FROM logins WHERE id = ?;", (login_id,))

        remaining = conn.execute("SELECT COUNT(*) FROM secrets;").fetchone()[0]
        assert remaining == 0

        with conn:
            cur2 = conn.execute(
                "INSERT INTO logins (name, description, created_at, updated_at) "
                "VALUES (?, ?, ?, ?);",
                ("bank2", "Savings", ts2, ts2),
            )
            login2_id = int(cur2.lastrowid or 0)
            cur_sec2 = conn.execute(
                "INSERT INTO secrets (login_id, secret_key, created_at, ciphertext) "
                "VALUES (?, ?, ?, ?);",
                (login2_id, "password", ts2, b"fernet-new"),
            )
            secret2_id = int(cur_sec2.lastrowid or 0)

        assert secret2_id > secret_id
    finally:
        conn.close()
