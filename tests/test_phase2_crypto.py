"""Phase 2 tests: scrypt KDF, context-bound Fernet encryption, verifier, and zeroing."""

from __future__ import annotations

import ast
import base64
from pathlib import Path

from cryptography.fernet import Fernet
import pytest

from passodo import crypto
from passodo.crypto import (
    InvalidToken,
    KEY_BYTES,
    KdfParams,
    SALT_BYTES,
    create_verifier,
    decrypt_secret,
    derive_key,
    encrypt_secret,
    generate_salt,
    pack_context_payload,
    unpack_context_payload,
    verify_key,
    zero_bytearray,
)

FAST_PARAMS = KdfParams(n=1024, r=8, p=1)


def _derive_fast_key(password: str = "correct horse battery staple") -> bytearray:
    salt = b"0123456789abcdef"
    return derive_key(password, salt, FAST_PARAMS)


def test_crypto_module_has_zero_hazmat_imports() -> None:
    source_path = Path(crypto.__file__).resolve()
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    imported_modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported_modules.append(node.module)

    assert all("hazmat" not in mod for mod in imported_modules)


def test_kdf_params_roundtrip_and_validation() -> None:
    default = KdfParams()
    assert default.n == 65_536
    assert default.r == 8
    assert default.p == 1
    assert default.dklen == 32
    assert KdfParams.from_json(default.to_json()) == default

    with pytest.raises(ValueError, match="power of 2"):
        KdfParams(n=1000)
    with pytest.raises(ValueError, match="power of 2"):
        KdfParams(n=True)
    with pytest.raises(ValueError, match="dklen"):
        KdfParams(dklen=16)
    with pytest.raises(ValueError, match="Invalid KDF params JSON"):
        KdfParams.from_json("{bad")
    with pytest.raises(ValueError, match="exact keys"):
        KdfParams.from_json('{"n":1024,"r":8,"p":1}')


def test_derive_key_default_64mib_and_determinism() -> None:
    salt = generate_salt()
    assert len(salt) == SALT_BYTES

    key1 = derive_key("master-secret-passphrase", salt)
    key2 = derive_key("master-secret-passphrase", salt)
    other_pw = derive_key("different-passphrase", salt, FAST_PARAMS)
    other_salt = derive_key("master-secret-passphrase", generate_salt(), FAST_PARAMS)

    assert isinstance(key1, bytearray)
    assert len(key1) == KEY_BYTES
    assert key1 == key2
    assert key1 != other_pw
    assert key1 != other_salt

    with pytest.raises(ValueError, match="empty"):
        derive_key("", salt, FAST_PARAMS)
    with pytest.raises(ValueError, match="at least"):
        derive_key("valid-password", b"short", FAST_PARAMS)


def test_encrypt_and_decrypt_secret_with_context() -> None:
    key = _derive_fast_key()
    ts = "2026-12-01T15:30:00.123456+00:00"
    secret = 'p@ss:w0rd!{"unicode":"🔐"}'

    ct1 = encrypt_secret(
        key,
        secret,
        login_id=42,
        secret_key="password:main",
        created_at=ts,
    )
    ct2 = encrypt_secret(
        key,
        secret,
        login_id=42,
        secret_key="password:main",
        created_at=ts,
    )

    assert len(ct1) > 0
    assert ct1 != ct2  # Fresh CSPRNG IV per Fernet encryption
    assert (
        decrypt_secret(
            key,
            ct1,
            login_id=42,
            secret_key="password:main",
            created_at=ts,
        )
        == secret
    )


def test_historical_fernet_tokens_do_not_expire() -> None:
    key = _derive_fast_key()
    ts = "2020-01-01T00:00:00.000000+00:00"
    payload = pack_context_payload(1, "api_token", ts, "vintage-secret")
    fernet = Fernet(base64.urlsafe_b64encode(key))
    old_token = fernet.encrypt_at_time(payload, current_time=1_577_836_800)

    assert (
        decrypt_secret(key, old_token, login_id=1, secret_key="api_token", created_at=ts)
        == "vintage-secret"
    )


def test_empty_plaintext_and_tombstone_guardrails() -> None:
    key = _derive_fast_key()
    ts = "2026-12-01T15:30:00.000000+00:00"

    with pytest.raises(ValueError, match="empty"):
        pack_context_payload(1, "password", ts, "")

    with pytest.raises(ValueError, match="empty"):
        encrypt_secret(key, "", login_id=1, secret_key="password", created_at=ts)

    with pytest.raises(ValueError, match="tombstone"):
        decrypt_secret(key, b"", login_id=1, secret_key="password", created_at=ts)


def test_context_mismatch_and_tampering_raise_invalid_token() -> None:
    key = _derive_fast_key("vault-key-1")
    wrong_key = _derive_fast_key("vault-key-2")
    ts_old = "2026-12-01T10:00:00.000000+00:00"
    ts_new = "2026-12-01T11:00:00.000000+00:00"

    ct = encrypt_secret(
        key,
        "super-secret",
        login_id=7,
        secret_key="password",
        created_at=ts_old,
    )

    # Wrong decryption key
    with pytest.raises(InvalidToken):
        decrypt_secret(
            wrong_key, ct, login_id=7, secret_key="password", created_at=ts_old
        )

    # Swapped login_id
    with pytest.raises(InvalidToken, match="mismatch"):
        decrypt_secret(key, ct, login_id=8, secret_key="password", created_at=ts_old)

    # Swapped secret_key
    with pytest.raises(InvalidToken, match="mismatch"):
        decrypt_secret(key, ct, login_id=7, secret_key="username", created_at=ts_old)

    # Timestamp rollback / swap attack (SR-03)
    with pytest.raises(InvalidToken, match="mismatch"):
        decrypt_secret(key, ct, login_id=7, secret_key="password", created_at=ts_new)

    # Corrupted ciphertext bytes
    tampered = bytearray(ct)
    tampered[-5] ^= 0x01
    with pytest.raises(InvalidToken):
        decrypt_secret(
            key, bytes(tampered), login_id=7, secret_key="password", created_at=ts_old
        )

    # Valid Fernet token with invalid JSON envelope
    raw_token = Fernet(base64.urlsafe_b64encode(key)).encrypt(b"not-json")
    with pytest.raises(InvalidToken, match="Malformed"):
        decrypt_secret(
            key, raw_token, login_id=7, secret_key="password", created_at=ts_old
        )

    with pytest.raises(InvalidToken, match="unexpected fields"):
        unpack_context_payload(
            b'{"only":"one"}', login_id=7, secret_key="password", created_at=ts_old
        )


def test_master_password_verifier() -> None:
    key = _derive_fast_key("alpha-password")
    wrong_key = _derive_fast_key("beta-password")

    verifier_ct = create_verifier(key)
    assert verify_key(key, verifier_ct) is True
    assert verify_key(wrong_key, verifier_ct) is False
    assert verify_key(key, b"") is False
    assert verify_key(key, b"corrupt-token") is False

    # User secret ciphertext must never pass as vault verifier
    secret_ct = encrypt_secret(
        key,
        "my-secret",
        login_id=1,
        secret_key="password",
        created_at="2026-12-01T15:30:00.000000+00:00",
    )
    assert verify_key(key, secret_ct) is False


def test_zero_bytearray_memory_hygiene() -> None:
    key = _derive_fast_key("session-secret")
    held_reference = key
    assert any(b != 0 for b in held_reference)

    zero_bytearray(key)

    assert len(held_reference) == KEY_BYTES
    assert bytes(held_reference) == b"\x00" * KEY_BYTES

    # Zeroed key buffer cannot be reused accidentally
    with pytest.raises(ValueError, match="zeroed"):
        create_verifier(key)
    with pytest.raises(ValueError, match="zeroed"):
        encrypt_secret(
            key,
            "secret",
            login_id=1,
            secret_key="pw",
            created_at="2026-12-01T15:30:00.000000+00:00",
        )
