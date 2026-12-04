"""Cryptographic primitives: hashlib.scrypt KDF, Fernet encryption, and memory zeroing.

Strictly uses high-level ``cryptography.fernet.Fernet`` and Python's standard
library ``hashlib.scrypt`` with zero ``cryptography.hazmat`` imports (SR-01..SR-03, SR-06).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from cryptography.fernet import Fernet, InvalidToken

__all__ = [
    "DEFAULT_SCRYPT_N",
    "DEFAULT_SCRYPT_P",
    "DEFAULT_SCRYPT_R",
    "DecryptedSecret",
    "InvalidToken",
    "KEY_BYTES",
    "KdfParams",
    "SALT_BYTES",
    "VERIFIER_CONSTANT",
    "create_verifier",
    "decrypt_secret",
    "decrypt_secret_full",
    "derive_key",
    "encrypt_secret",
    "generate_salt",
    "pack_context_payload",
    "unpack_context_payload",
    "unpack_context_payload_full",
    "verify_key",
    "zero_bytearray",
]

SALT_BYTES: int = 16
KEY_BYTES: int = 32
DEFAULT_SCRYPT_N: int = 65_536  # 2**16 -> 64 MiB with r=8 (128 * r * n)
DEFAULT_SCRYPT_R: int = 8
DEFAULT_SCRYPT_P: int = 1
VERIFIER_CONSTANT: bytes = b"PASSODO_VERIFIER_V1"

_LEGACY_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {"created_at", "login_id", "secret_key", "value"}
)
_EXPECTED_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {"created_at", "login_id", "multiline", "secret_key", "value"}
)


@dataclass(frozen=True, slots=True)
class DecryptedSecret:
    """Decrypted secret value together with its authenticated multiline indicator."""

    value: str
    multiline: bool


@dataclass(frozen=True, slots=True)
class KdfParams:
    """Parameters for ``hashlib.scrypt`` key derivation stored in ``vault_meta``."""

    n: int = DEFAULT_SCRYPT_N
    r: int = DEFAULT_SCRYPT_R
    p: int = DEFAULT_SCRYPT_P
    dklen: int = KEY_BYTES

    def __post_init__(self) -> None:
        if (
            isinstance(self.n, bool)
            or self.n <= 1
            or (self.n & (self.n - 1)) != 0
        ):
            raise ValueError("scrypt parameter 'n' must be a power of 2 greater than 1.")
        if isinstance(self.r, bool) or self.r < 1:
            raise ValueError("scrypt parameter 'r' must be a positive integer.")
        if isinstance(self.p, bool) or self.p < 1:
            raise ValueError("scrypt parameter 'p' must be a positive integer.")
        if isinstance(self.dklen, bool) or self.dklen != KEY_BYTES:
            raise ValueError(f"scrypt parameter 'dklen' must equal {KEY_BYTES}.")

    @property
    def maxmem(self) -> int:
        """OpenSSL maxmem allowance comfortably covering ``128 * r * n * p``."""
        required = 128 * self.r * self.n * self.p
        return max(134_217_728, required * 2 + 16_777_216)

    def to_json(self) -> str:
        """Serialize KDF parameters as canonical JSON for ``vault_meta.kdf_params``."""
        return json.dumps(
            {
                "dklen": self.dklen,
                "n": self.n,
                "p": self.p,
                "r": self.r,
            },
            separators=(",", ":"),
            sort_keys=True,
        )

    @classmethod
    def from_json(cls, raw: str) -> KdfParams:
        """Deserialize and validate ``KdfParams`` from ``vault_meta.kdf_params``."""
        try:
            parsed: object = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid KDF params JSON: {exc}") from exc

        if not isinstance(parsed, dict):
            raise ValueError("KDF params JSON must represent an object.")

        expected_keys = {"n", "r", "p", "dklen"}
        if set(parsed.keys()) != expected_keys:
            raise ValueError(
                f"KDF params JSON must contain exact keys {sorted(expected_keys)}."
            )

        n_val: object = parsed["n"]
        r_val: object = parsed["r"]
        p_val: object = parsed["p"]
        dklen_val: object = parsed["dklen"]
        if not (
            isinstance(n_val, int)
            and isinstance(r_val, int)
            and isinstance(p_val, int)
            and isinstance(dklen_val, int)
        ):
            raise ValueError("All KDF parameter fields must be integers.")

        return cls(n=n_val, r=r_val, p=p_val, dklen=dklen_val)


def generate_salt() -> bytes:
    """Generate a fresh 16-byte CSPRNG salt for master key derivation."""
    return os.urandom(SALT_BYTES)


def zero_bytearray(buf: bytearray) -> None:
    """Overwrite every byte of ``buf`` in place with ``0x00`` (SR-06)."""
    for idx in range(len(buf)):
        buf[idx] = 0


def derive_key(
    password: str,
    salt: bytes,
    params: KdfParams | None = None,
) -> bytearray:
    """Derive a mutable 32-byte master key ``bytearray`` via ``hashlib.scrypt`` (SR-01)."""
    if not password:
        raise ValueError("Master password must not be empty.")
    if len(salt) < SALT_BYTES:
        raise ValueError(f"KDF salt must be at least {SALT_BYTES} bytes.")

    effective_params = params if params is not None else KdfParams()
    pw_buf = bytearray(password.encode("utf-8"))
    try:
        derived = hashlib.scrypt(
            pw_buf,
            salt=salt,
            n=effective_params.n,
            r=effective_params.r,
            p=effective_params.p,
            maxmem=effective_params.maxmem,
            dklen=effective_params.dklen,
        )
        key_buf = bytearray(derived)
        del derived
        return key_buf
    finally:
        zero_bytearray(pw_buf)
        del pw_buf


def _validate_key(key: bytearray) -> None:
    key_obj: object = key
    if not isinstance(key_obj, bytearray):
        raise TypeError("Master key must be stored as a mutable bytearray.")
    if len(key) != KEY_BYTES:
        raise ValueError(f"Master key must be {KEY_BYTES} bytes, got {len(key)}.")
    if all(b == 0 for b in key):
        raise ValueError("Master key buffer is zeroed (vault is locked).")


def _make_fernet(key: bytearray) -> Fernet:
    """Construct a transient ``Fernet`` cipher from the 32-byte raw key buffer."""
    _validate_key(key)
    encoded_key = base64.urlsafe_b64encode(key)
    return Fernet(encoded_key)


def pack_context_payload(
    login_id: int,
    secret_key: str,
    created_at: str,
    plaintext: str,
    *,
    multiline: bool = False,
) -> bytes:
    """Bind ``(login_id, secret_key, created_at, multiline)`` with ``plaintext`` into UTF-8 JSON."""
    if isinstance(login_id, bool) or login_id < 1:
        raise ValueError("login_id must be a positive integer.")
    if not secret_key:
        raise ValueError("secret_key must not be empty.")
    if not created_at:
        raise ValueError("created_at must not be empty.")
    if plaintext == "":
        raise ValueError("Active secret plaintext must not be empty (SR-02).")

    effective_multiline = bool(multiline) or ("\n" in plaintext) or ("\r" in plaintext)
    envelope = {
        "created_at": created_at,
        "login_id": login_id,
        "multiline": effective_multiline,
        "secret_key": secret_key,
        "value": plaintext,
    }
    return json.dumps(
        envelope,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def unpack_context_payload_full(
    payload: bytes,
    *,
    login_id: int,
    secret_key: str,
    created_at: str,
) -> DecryptedSecret:
    """Unpack and verify context-bound secret metadata, returning ``DecryptedSecret``."""
    try:
        decoded = payload.decode("utf-8")
        parsed: object = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidToken("Malformed secret context envelope.") from exc

    if not isinstance(parsed, dict):
        raise InvalidToken("Secret context envelope is not a JSON object.")

    keys = set(parsed.keys())
    if keys not in (_EXPECTED_ENVELOPE_KEYS, _LEGACY_ENVELOPE_KEYS):
        raise InvalidToken("Secret context envelope has unexpected fields.")

    env_login_id: object = parsed["login_id"]
    env_secret_key: object = parsed["secret_key"]
    env_created_at: object = parsed["created_at"]
    env_value: object = parsed["value"]

    if (
        isinstance(env_login_id, bool)
        or not isinstance(env_login_id, int)
        or not isinstance(env_secret_key, str)
        or not isinstance(env_created_at, str)
        or not isinstance(env_value, str)
        or env_value == ""
    ):
        raise InvalidToken("Secret context envelope field types are invalid.")

    has_newlines = ("\n" in env_value) or ("\r" in env_value)
    if "multiline" in parsed:
        env_multiline: object = parsed["multiline"]
        if not isinstance(env_multiline, bool):
            raise InvalidToken("Secret context envelope 'multiline' field must be bool.")
        multiline_flag = env_multiline or has_newlines
    else:
        multiline_flag = has_newlines

    login_matches = env_login_id == login_id
    key_matches = hmac.compare_digest(env_secret_key, secret_key)
    ts_matches = hmac.compare_digest(env_created_at, created_at)
    if not (login_matches and key_matches and ts_matches):
        raise InvalidToken("Secret context metadata mismatch (possible row tampering).")

    return DecryptedSecret(value=env_value, multiline=multiline_flag)


def unpack_context_payload(
    payload: bytes,
    *,
    login_id: int,
    secret_key: str,
    created_at: str,
) -> str:
    """Unpack and strictly verify context-bound secret metadata (SR-03)."""
    return unpack_context_payload_full(
        payload,
        login_id=login_id,
        secret_key=secret_key,
        created_at=created_at,
    ).value


def encrypt_secret(
    key: bytearray,
    plaintext: str,
    *,
    login_id: int,
    secret_key: str,
    created_at: str,
    multiline: bool = False,
) -> bytes:
    """Encrypt a non-empty secret into a context-bound Fernet token (SR-02, SR-03)."""
    if plaintext == "":
        raise ValueError("Active secret plaintext must not be empty (SR-02).")
    payload = pack_context_payload(
        login_id,
        secret_key,
        created_at,
        plaintext,
        multiline=multiline,
    )
    fernet = _make_fernet(key)
    return fernet.encrypt(payload)


def decrypt_secret_full(
    key: bytearray,
    ciphertext: bytes,
    *,
    login_id: int,
    secret_key: str,
    created_at: str,
) -> DecryptedSecret:
    """Decrypt a Fernet token and return both its plaintext value and multiline flag."""
    if not ciphertext:
        raise ValueError("Cannot decrypt an empty tombstone ciphertext.")
    fernet = _make_fernet(key)
    payload = fernet.decrypt(ciphertext, ttl=None)
    return unpack_context_payload_full(
        payload,
        login_id=login_id,
        secret_key=secret_key,
        created_at=created_at,
    )


def decrypt_secret(
    key: bytearray,
    ciphertext: bytes,
    *,
    login_id: int,
    secret_key: str,
    created_at: str,
) -> str:
    """Decrypt a Fernet token and verify its ``(login_id, secret_key, created_at)`` context."""
    return decrypt_secret_full(
        key,
        ciphertext,
        login_id=login_id,
        secret_key=secret_key,
        created_at=created_at,
    ).value


def create_verifier(key: bytearray) -> bytes:
    """Create a Fernet verifier token for ``vault_meta.verifier_ct``."""
    return _make_fernet(key).encrypt(VERIFIER_CONSTANT)


def verify_key(key: bytearray, verifier_ct: bytes) -> bool:
    """Verify whether ``key`` decrypts ``vault_meta.verifier_ct`` to ``VERIFIER_CONSTANT``."""
    _validate_key(key)
    if not verifier_ct:
        return False
    fernet = _make_fernet(key)
    try:
        decrypted = fernet.decrypt(verifier_ct, ttl=None)
    except InvalidToken:
        return False
    return hmac.compare_digest(decrypted, VERIFIER_CONSTANT)
