"""Phase 4 tests: data-access layer, wildcard search, window queries, and backup."""

from __future__ import annotations

from datetime import datetime
import json
import os
from pathlib import Path
import stat

import pytest

from passodo.crypto import (
    DecryptedSecret,
    InvalidToken,
    KdfParams,
    create_verifier,
    decrypt_secret,
    decrypt_secret_full,
    derive_key,
    encrypt_secret,
)
from passodo.db import (
    DatabaseError,
    InvalidSearchQueryError,
    LoginAlreadyExistsError,
    LoginNotFoundError,
    append_secret_revision,
    append_tombstone,
    backup_vault_db,
    create_login,
    delete_login,
    export_vault_json,
    get_active_secrets,
    get_login_by_id,
    get_login_by_id_or_name,
    get_login_by_name,
    get_secret_history,
    get_single_active_secret,
    get_vault_meta,
    import_vault_json,
    init_vault_meta,
    list_logins,
    open_vault_db,
    require_login_by_id_or_name,
    require_login_by_name,
    search_logins,
    update_login,
    utc_now_iso,
)

FAST_PARAMS = KdfParams(n=1024, r=8, p=1)


def test_utc_now_iso_microsecond_precision_and_sorting() -> None:
    t1 = utc_now_iso()
    t2 = utc_now_iso()
    parsed = datetime.fromisoformat(t1)
    assert t1.endswith("+00:00")
    assert len(t1) == 32
    assert parsed.tzinfo is not None
    assert t1 <= t2


def test_vault_meta_lifecycle() -> None:
    conn = open_vault_db(":memory:")
    try:
        assert get_vault_meta(conn) is None

        salt = b"0123456789abcdef"
        key = derive_key("master-pw", salt, FAST_PARAMS)
        verifier = create_verifier(key)

        saved = init_vault_meta(
            conn,
            kdf_salt=salt,
            kdf_params=FAST_PARAMS,
            verifier_ct=verifier,
        )
        loaded = get_vault_meta(conn)
        assert loaded == saved

        with pytest.raises(DatabaseError, match="already initialized"):
            init_vault_meta(
                conn,
                kdf_salt=salt,
                kdf_params=FAST_PARAMS,
                verifier_ct=verifier,
            )
    finally:
        conn.close()


def test_login_crud_and_wildcard_search_across_name_desc_and_secret_keys() -> None:
    conn = open_vault_db(":memory:")
    try:
        l1 = create_login(
            conn,
            "work google email",
            "Corporate Google Workspace account used for Jira and SSO",
        )
        l2 = create_login(conn, "Amazon Access", "Personal shopping and 100% Prime")
        l3 = create_login(conn, "Jira Admin", "Jira administration console for corp")
        l4 = create_login(conn, "bastion", "Jump host")

        # Add active and tombstoned secrets on l4 to verify secret_key search
        append_secret_revision(
            conn,
            login_id=l4.id,
            secret_key="ssh_key",
            created_at="2026-12-01T15:30:00.000000+00:00",
            ciphertext=b"ct-ssh-1",
        )
        append_secret_revision(
            conn,
            login_id=l4.id,
            secret_key="ssh_cert",
            created_at="2026-12-01T15:30:01.000000+00:00",
            ciphertext=b"ct-ssh-2",
        )
        append_secret_revision(
            conn,
            login_id=l4.id,
            secret_key="legacy_token",
            created_at="2026-12-01T15:30:02.000000+00:00",
            ciphertext=b"ct-legacy",
        )
        append_tombstone(
            conn,
            login_id=l4.id,
            secret_key="legacy_token",
            created_at="2026-12-01T15:30:03.000000+00:00",
        )
        # Ensure literal '_' in ssh_key does not match 'sshXkey' on another login
        append_secret_revision(
            conn,
            login_id=l2.id,
            secret_key="sshXkey",
            created_at="2026-12-01T15:30:04.000000+00:00",
            ciphertext=b"ct-other",
        )

        assert [item.name for item in list_logins(conn)] == [
            "Amazon Access",
            "bastion",
            "Jira Admin",
            "work google email",
        ]
        assert get_login_by_name(conn, "missing") is None
        with pytest.raises(LoginNotFoundError):
            require_login_by_name(conn, "missing")

        with pytest.raises(LoginAlreadyExistsError):
            create_login(conn, "work google email", "duplicate")
        with pytest.raises(ValueError, match="empty"):
            create_login(conn, "   ")

        # Case-insensitive substring search across name and description
        hits = search_logins(conn, "jira")
        assert [h.name for h in hits] == ["Jira Admin", "work google email"]

        # '*' wildcard search on description
        corp_jira = search_logins(conn, "corp*jira")
        assert [h.name for h in corp_jira] == [l1.name]

        # Literal '%' and '_' escaping
        assert [h.name for h in search_logins(conn, "100%")] == ["Amazon Access"]
        assert [h.name for h in search_logins(conn, "ssh_key")] == ["bastion"]

        # Multiple matching active secret keys on one login return no duplicates
        assert [h.name for h in search_logins(conn, "ssh_*")] == ["bastion"]

        # Deleted (tombstoned) secret keys are excluded from search
        assert search_logins(conn, "legacy_token") == []

        # Empty search query raises InvalidSearchQueryError
        with pytest.raises(InvalidSearchQueryError, match="empty"):
            search_logins(conn, "   ")

        # Update login metadata -> updates searchable fields and updated_at
        updated = update_login(
            conn,
            l2.name,
            new_name="aws production",
            new_description="Cloud IAM root account",
        )
        assert updated.id == l2.id
        assert updated.created_at == l2.created_at
        assert updated.updated_at >= l2.updated_at
        assert search_logins(conn, "shopping") == []
        assert [h.name for h in search_logins(conn, "iam")] == ["aws production"]

        with pytest.raises(LoginAlreadyExistsError):
            update_login(conn, l3.name, new_name="aws production")

        # Delete login
        deleted = delete_login(conn, "aws production")
        assert deleted.name == "aws production"
        assert search_logins(conn, "iam") == []
    finally:
        conn.close()


def test_latest_state_window_query_tiebreaker_and_tombstone_lifecycle() -> None:
    conn = open_vault_db(":memory:")
    try:
        key = derive_key("vault-pw", b"fedcba9876543210", FAST_PARAMS)
        login = create_login(conn, "github", "Developer account")

        # Rapid sequential revisions within the EXACT same microsecond tick
        same_tick = "2026-12-01T15:40:00.500000+00:00"
        ct_v1 = encrypt_secret(
            key, "pw-v1", login_id=login.id, secret_key="password", created_at=same_tick
        )
        ct_v2 = encrypt_secret(
            key, "pw-v2", login_id=login.id, secret_key="password", created_at=same_tick
        )
        append_secret_revision(
            conn,
            login_id=login.id,
            secret_key="password",
            created_at=same_tick,
            ciphertext=ct_v1,
        )
        rev2 = append_secret_revision(
            conn,
            login_id=login.id,
            secret_key="password",
            created_at=same_tick,
            ciphertext=ct_v2,
        )

        latest_pw = get_single_active_secret(conn, login.id, "password")
        assert latest_pw is not None
        assert latest_pw.id == rev2.id
        assert (
            decrypt_secret(
                key,
                latest_pw.ciphertext,
                login_id=login.id,
                secret_key=latest_pw.secret_key,
                created_at=latest_pw.created_at,
            )
            == "pw-v2"
        )

        # Set -> Tombstone -> Re-set lifecycle on 'rescue code'
        t_add = "2026-12-01T15:41:00.000000+00:00"
        t_del = "2026-12-01T15:42:00.000000+00:00"
        t_readd = "2026-12-01T15:43:00.000000+00:00"

        ct_rc1 = encrypt_secret(
            key,
            "RC-1111",
            login_id=login.id,
            secret_key="rescue code",
            created_at=t_add,
        )
        append_secret_revision(
            conn,
            login_id=login.id,
            secret_key="rescue code",
            created_at=t_add,
            ciphertext=ct_rc1,
        )
        assert [s.secret_key for s in get_active_secrets(conn, login.id)] == [
            "password",
            "rescue code",
        ]

        # Delete via tombstone -> hidden from normal views
        tomb = append_tombstone(
            conn,
            login_id=login.id,
            secret_key="rescue code",
            created_at=t_del,
        )
        assert tomb.is_tombstone is True
        assert get_single_active_secret(conn, login.id, "rescue code") is None
        assert [s.secret_key for s in get_active_secrets(conn, login.id)] == [
            "password"
        ]

        # Re-add after deletion -> visible again
        ct_rc2 = encrypt_secret(
            key,
            "RC-2222",
            login_id=login.id,
            secret_key="rescue code",
            created_at=t_readd,
        )
        append_secret_revision(
            conn,
            login_id=login.id,
            secret_key="rescue code",
            created_at=t_readd,
            ciphertext=ct_rc2,
        )
        active_rc = get_single_active_secret(conn, login.id, "rescue code")
        assert active_rc is not None
        assert (
            decrypt_secret(
                key,
                active_rc.ciphertext,
                login_id=login.id,
                secret_key="rescue code",
                created_at=active_rc.created_at,
            )
            == "RC-2222"
        )

        # Full chronological audit trail preserves all 3 revisions including tombstone
        rc_history = get_secret_history(conn, login.id, "rescue code")
        assert len(rc_history) == 3
        assert [r.is_tombstone for r in rc_history] == [False, True, False]

        full_history = get_secret_history(conn, login.id)
        assert len(full_history) == 5
    finally:
        conn.close()


def test_backup_vault_db_preserves_search_and_history_with_0600(tmp_path: Path) -> None:
    src_path = tmp_path / "src" / "vault.db"
    dst_path = tmp_path / "backups" / "vault_backup.db"

    conn = open_vault_db(src_path)
    try:
        login = create_login(conn, "gitlab", "Self-hosted GitLab instance")
        append_secret_revision(
            conn,
            login_id=login.id,
            secret_key="token",
            created_at="2026-12-01T15:45:00.000000+00:00",
            ciphertext=b"opaque-fernet-bytes",
        )
        append_tombstone(
            conn,
            login_id=login.id,
            secret_key="token",
            created_at="2026-12-01T15:46:00.000000+00:00",
        )
        exported = backup_vault_db(conn, dst_path)
    finally:
        conn.close()

    assert exported == dst_path.resolve()
    assert stat.S_IMODE(dst_path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(dst_path.stat().st_mode) == 0o600

    bkp_conn = open_vault_db(dst_path)
    try:
        hits = search_logins(bkp_conn, "gitlab")
        assert len(hits) == 1
        hist = get_secret_history(bkp_conn, hits[0].id, "token")
        assert len(hist) == 2
        assert hist[1].is_tombstone is True
    finally:
        bkp_conn.close()


def test_export_vault_json_writes_active_secrets_only_with_0600(tmp_path: Path) -> None:
    conn = open_vault_db(":memory:")
    try:
        key = derive_key("vault-pw", b"0123456789abcdef", FAST_PARAMS)
        wrong_key = derive_key("wrong-pw", b"0123456789abcdef", FAST_PARAMS)

        l_server = create_login(conn, "prod server", "Production SSH bastion")
        create_login(conn, "empty login", "")

        t1 = "2026-12-02T10:00:00.000000+00:00"
        t2 = "2026-12-02T10:01:00.000000+00:00"
        t3 = "2026-12-02T10:02:00.000000+00:00"

        # Superseded v1 + active v2
        append_secret_revision(
            conn,
            login_id=l_server.id,
            secret_key="password",
            created_at=t1,
            ciphertext=encrypt_secret(
                key, "old-pw", login_id=l_server.id, secret_key="password", created_at=t1
            ),
        )
        append_secret_revision(
            conn,
            login_id=l_server.id,
            secret_key="password",
            created_at=t2,
            ciphertext=encrypt_secret(
                key, "current-pw", login_id=l_server.id, secret_key="password", created_at=t2
            ),
        )
        # Multiline active secret
        append_secret_revision(
            conn,
            login_id=l_server.id,
            secret_key="ssh_key",
            created_at=t2,
            ciphertext=encrypt_secret(
                key,
                "-----BEGIN KEY-----\nabc\n-----END KEY-----",
                login_id=l_server.id,
                secret_key="ssh_key",
                created_at=t2,
                multiline=True,
            ),
        )
        # Deleted secret (tombstone) must NOT appear in export
        append_secret_revision(
            conn,
            login_id=l_server.id,
            secret_key="old_token",
            created_at=t1,
            ciphertext=encrypt_secret(
                key, "tok-1", login_id=l_server.id, secret_key="old_token", created_at=t1
            ),
        )
        append_tombstone(
            conn,
            login_id=l_server.id,
            secret_key="old_token",
            created_at=t3,
        )

        # Wrong key fails BEFORE creating destination file
        aborted_path = tmp_path / "never_created" / "out.json"
        with pytest.raises(InvalidToken):
            export_vault_json(conn, wrong_key, aborted_path)
        assert not aborted_path.exists()

        # Exporting to a directory fails cleanly
        dir_target = tmp_path / "existing_dir"
        dir_target.mkdir()
        with pytest.raises(DatabaseError, match="directory"):
            export_vault_json(conn, key, dir_target)

        # Pre-existing file with weak 0644 permissions is tightened to 0600
        json_path = tmp_path / "exports" / "clear.json"
        json_path.parent.mkdir(mode=0o755)
        json_path.write_text("stale", encoding="utf-8")
        os.chmod(json_path, 0o644)

        written = export_vault_json(conn, key, json_path)
        assert written == json_path.resolve()
        assert stat.S_IMODE(json_path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(json_path.stat().st_mode) == 0o600

        parsed = json.loads(json_path.read_text(encoding="utf-8"))
        assert "exported_at" in parsed
        assert [item["name"] for item in parsed["logins"]] == [
            "empty login",
            "prod server",
        ]
        assert parsed["logins"][0]["secrets"] == []
        assert parsed["logins"][1]["description"] == "Production SSH bastion"
        assert parsed["logins"][1]["secrets"] == [
            {
                "key": "password",
                "value": "current-pw",
                "multiline": False,
                "created_at": t2,
            },
            {
                "key": "ssh_key",
                "value": "-----BEGIN KEY-----\nabc\n-----END KEY-----",
                "multiline": True,
                "created_at": t2,
            },
        ]
    finally:
        conn.close()


def test_import_vault_json_merge_lenient_defaults_and_history(tmp_path: Path) -> None:
    src_conn = open_vault_db(":memory:")
    dst_conn = open_vault_db(":memory:")
    try:
        src_key = derive_key("src-pw", b"0123456789abcdef", FAST_PARAMS)
        dst_key = derive_key("dst-pw", b"fedcba9876543210", FAST_PARAMS)

        # Build export file from source vault
        l_src = create_login(src_conn, "shared login", "Source description")
        create_login(src_conn, "new from export", "Imported login")
        t_export = "2026-12-03T12:00:00.000000+00:00"
        append_secret_revision(
            src_conn,
            login_id=l_src.id,
            secret_key="password",
            created_at=t_export,
            ciphertext=encrypt_secret(
                src_key,
                "imported-pw-v2",
                login_id=l_src.id,
                secret_key="password",
                created_at=t_export,
            ),
        )
        append_secret_revision(
            src_conn,
            login_id=l_src.id,
            secret_key="ssh_key",
            created_at=t_export,
            ciphertext=encrypt_secret(
                src_key,
                "line-a\nline-b",
                login_id=l_src.id,
                secret_key="ssh_key",
                created_at=t_export,
                multiline=True,
            ),
        )
        export_file = tmp_path / "exported.json"
        export_vault_json(src_conn, src_key, export_file)

        # Populate destination vault with existing login + existing secrets
        with dst_conn:
            cur = dst_conn.execute(
                "INSERT INTO logins (name, description, created_at, updated_at) "
                "VALUES (?, ?, ?, ?);",
                (
                    "shared login",
                    "Original local description",
                    "2026-11-01T08:00:00.000000+00:00",
                    "2026-11-02T09:00:00.000000+00:00",
                ),
            )
            shared_dst_id = int(cur.lastrowid or 0)
        l_local_only = create_login(dst_conn, "local only", "Stays untouched")

        t_prior = "2026-12-01T10:00:00.000000+00:00"
        append_secret_revision(
            dst_conn,
            login_id=shared_dst_id,
            secret_key="password",
            created_at=t_prior,
            ciphertext=encrypt_secret(
                dst_key,
                "local-pw-v1",
                login_id=shared_dst_id,
                secret_key="password",
                created_at=t_prior,
            ),
        )
        append_secret_revision(
            dst_conn,
            login_id=shared_dst_id,
            secret_key="local_token",
            created_at=t_prior,
            ciphertext=encrypt_secret(
                dst_key,
                "keep-local-tok",
                login_id=shared_dst_id,
                secret_key="local_token",
                created_at=t_prior,
            ),
        )

        # Merge export file into destination vault
        summary = import_vault_json(dst_conn, dst_key, export_file)
        assert summary.logins_created == 1
        assert summary.logins_existing == 1
        assert summary.secrets_imported == 2

        # Unrelated local login is still present; existing login metadata was NOT replaced
        assert get_login_by_name(dst_conn, l_local_only.name) == l_local_only
        shared_after = require_login_by_name(dst_conn, "shared login")
        assert shared_after.id == shared_dst_id
        assert shared_after.description == "Original local description"
        assert shared_after.created_at == "2026-11-01T08:00:00.000000+00:00"
        assert shared_after.updated_at == "2026-11-02T09:00:00.000000+00:00"

        # Newly added login exists
        imported_login = require_login_by_name(dst_conn, "new from export")
        assert imported_login.description == "Imported login"

        # Historical trace preserved on shared login's password + new multiline secret added
        pw_hist = get_secret_history(dst_conn, shared_dst_id, "password")
        assert [
            decrypt_secret(
                dst_key,
                r.ciphertext,
                login_id=shared_dst_id,
                secret_key="password",
                created_at=r.created_at,
            )
            for r in pw_hist
        ] == ["local-pw-v1", "imported-pw-v2"]

        active_ssh = get_single_active_secret(dst_conn, shared_dst_id, "ssh_key")
        assert active_ssh is not None
        assert decrypt_secret_full(
            dst_key,
            active_ssh.ciphertext,
            login_id=shared_dst_id,
            secret_key="ssh_key",
            created_at=active_ssh.created_at,
        ) == DecryptedSecret(value="line-a\nline-b", multiline=True)

        active_tok = get_single_active_secret(dst_conn, shared_dst_id, "local_token")
        assert active_tok is not None

        # Lenient hand-crafted JSON: missing optional fields, missing datetimes -> now,
        # bare list or dict secrets shorthand, extra fields ignored
        fixed_now = "2026-12-04T11:05:13.000000+00:00"
        lenient_file = tmp_path / "lenient.json"
        lenient_file.write_text(
            json.dumps(
                [
                    {
                        "name": "minimal-login",
                        "extra_ignored": True,
                        "secrets": [
                            {"key": "user", "value": "andrea"},
                            {"secret_key": "cert", "value": "BEGIN\nEND"},
                            {"key": "pin", "value": 9876, "created_at": "01/12/2026 14:30"},
                        ],
                    },
                    {
                        "name": "dict-secrets-login",
                        "created_at": "2026-12-01T09:00:00Z",
                        "secrets": {
                            "api_key": "abc-123",
                        },
                    },
                ]
            ),
            encoding="utf-8",
        )
        summary_lenient = import_vault_json(
            dst_conn,
            dst_key,
            lenient_file,
            now_provider=lambda: fixed_now,
        )
        assert summary_lenient.logins_created == 2
        assert summary_lenient.logins_existing == 0
        assert summary_lenient.secrets_imported == 4

        min_login = require_login_by_name(dst_conn, "minimal-login")
        assert min_login.description == ""
        assert min_login.created_at == fixed_now
        assert min_login.updated_at == fixed_now

        user_rec = get_single_active_secret(dst_conn, min_login.id, "user")
        assert user_rec is not None
        assert user_rec.created_at == fixed_now
        assert decrypt_secret_full(
            dst_key,
            user_rec.ciphertext,
            login_id=min_login.id,
            secret_key="user",
            created_at=user_rec.created_at,
        ) == DecryptedSecret(value="andrea", multiline=False)

        cert_rec = get_single_active_secret(dst_conn, min_login.id, "cert")
        assert cert_rec is not None
        assert decrypt_secret_full(
            dst_key,
            cert_rec.ciphertext,
            login_id=min_login.id,
            secret_key="cert",
            created_at=cert_rec.created_at,
        ) == DecryptedSecret(value="BEGIN\nEND", multiline=True)

        pin_rec = get_single_active_secret(dst_conn, min_login.id, "pin")
        assert pin_rec is not None
        assert pin_rec.created_at == "2026-12-01T14:30:00.000000+00:00"

        dict_login = require_login_by_name(dst_conn, "dict-secrets-login")
        assert dict_login.created_at == "2026-12-01T09:00:00.000000+00:00"
        assert dict_login.updated_at == fixed_now

        # Invalid payloads fail atomically without partial insertion
        bad_file = tmp_path / "bad.json"
        bad_file.write_text(
            json.dumps(
                {
                    "logins": [
                        {"name": "should-not-persist", "secrets": [{"key": "pw", "value": "ok"}]},
                        {"name": "broken-login", "secrets": [{"key": "pw", "value": ""}]},
                    ]
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(DatabaseError, match="non-empty 'value'"):
            import_vault_json(dst_conn, dst_key, bad_file)
        assert get_login_by_name(dst_conn, "should-not-persist") is None

        with pytest.raises(DatabaseError, match="not found"):
            import_vault_json(dst_conn, dst_key, tmp_path / "missing.json")
    finally:
        src_conn.close()
        dst_conn.close()


def test_login_resolution_by_id_or_name() -> None:
    conn = open_vault_db(":memory:")
    try:
        l1 = create_login(conn, "work email", "Work")
        l2 = create_login(conn, "99999", "Numeric account name")
        l3 = create_login(conn, "007", "Leading zeros name")
        huge_num = str((1 << 70) + 123)
        l4 = create_login(conn, huge_num, "Exceeds SQLite int64")

        # Direct ID lookups
        assert get_login_by_id(conn, l1.id) == l1
        assert get_login_by_id(conn, 0) is None
        assert get_login_by_id(conn, -5) is None
        assert get_login_by_id(conn, 1 << 70) is None
        assert get_login_by_id(conn, 4242) is None

        # Combined ID or name resolution
        assert require_login_by_id_or_name(conn, str(l1.id)) == l1
        assert require_login_by_id_or_name(conn, "work email") == l1
        assert require_login_by_id_or_name(conn, str(l2.id)) == l2
        assert require_login_by_id_or_name(conn, "99999") == l2
        assert require_login_by_id_or_name(conn, "007") == l3
        assert require_login_by_id_or_name(conn, huge_num) == l4
        assert get_login_by_id_or_name(conn, "4242") is None

        with pytest.raises(LoginNotFoundError, match="'4242'"):
            require_login_by_id_or_name(conn, "4242")
        with pytest.raises(LoginNotFoundError, match="'0'"):
            require_login_by_id_or_name(conn, "0")
    finally:
        conn.close()
