Implementing **passodo** requires a modular architecture that strictly separates cryptographic memory handling, append-only SQLite persistence, and the interactive REPL shell. All symmetric encryption uses high-level `cryptography.fernet.Fernet` paired with Python's standard library `hashlib.scrypt` KDF (no `cryptography.hazmat` usage). The implementation is structured into seven sequential phases.

## **Phase 1: Project Scaffolding & Environment Verification**

> 1. **Initialize Project Structure & Dependencies:**  
   * Set up `pyproject.toml` requiring Python `>=3.14` configuration.  
   * Add runtime dependencies: `cryptography` (for `cryptography.fernet.Fernet` authenticated encryption, without `cryptography.hazmat`), `prompt_toolkit` (for rich interactive REPL, command parsing, and idle timeout management), and `pyperclip` (optional clipboard support).  
   * Define the package layout:  
     * `passodo/cli.py` (Entry point & startup checks)  
     * `passodo/crypto.py` (`hashlib.scrypt` KDF, `Fernet` context-bound encryption, and memory zeroing)  
     * `passodo/db.py` (Schema, triggers, and queries)  
     * `passodo/session.py` (Master key lifecycle, idle timer, clipboard clearing)  
     * `passodo/repl.py` (Interactive command handlers)  
> 2. **Startup Runtime Checks (NFR-01):**  
   * Verify Python `>=3.14` at startup.  
   * Resolve the default vault path (e.g., `~/.local/share/passodo/vault.db`), create parent directories with `0700` permissions, and enforce `0600` (`os.chmod(db_path, 0o600)`) on the database file upon creation or open.

## **Phase 2: Cryptographic Engine & Memory Hygiene (crypto.py)**

> 1. **Key Derivation without `hazmat` (SR-01):**  
   * Implement `derive_key(password: str, salt: bytes, params: KdfParams) -> bytearray` using Python's standard library `hashlib.scrypt` (defaulting to `n=65536`, `r=8`, `p=1`, `maxmem=134_217_728` [64 MiB memory], `dklen=32`), with zero `cryptography.hazmat` imports.  
   * Convert the returned immutable `bytes` object immediately into a mutable `bytearray` so it can be zeroed out later; zero/delete temporary password buffers promptly.  
   * Build `Fernet` instances transiently on demand via `Fernet(base64.urlsafe_b64encode(key))` so no long-lived `Fernet` instance retains immutable key copies in session state.  
> 2. **Context-Bound Fernet Encryption (SR-02, SR-03):**  
   * Implement `pack_context_payload(login_id: int, secret_key: str, created_at: str, plaintext: str) -> bytes` and `unpack_context_payload(payload: bytes, *, login_id: int, secret_key: str, created_at: str) -> str` using canonical UTF-8 JSON (`{"created_at": ..., "login_id": ..., "secret_key": ..., "value": ...}`).  
   * Implement `encrypt_secret(key: bytearray, plaintext: str, *, login_id: int, secret_key: str, created_at: str) -> bytes`:  
     * Reject empty strings (`""`) explicitly at both the crypto and CLI layers.  
     * Serialize the context-bound JSON payload and encrypt it via `Fernet.encrypt(...)` (which generates a fresh 16-byte CSPRNG IV and signs with HMAC-SHA256), returning the `ciphertext` token (`bytes`).  
   * Implement `decrypt_secret(key: bytearray, ciphertext: bytes, *, login_id: int, secret_key: str, created_at: str) -> str` using `Fernet.decrypt(ciphertext, ttl=None)`, verifying that the unpacked `(login_id, secret_key, created_at)` strictly match the expected row metadata (raising `cryptography.fernet.InvalidToken` on mismatch or malformed payload) and returning the UTF-8 plaintext `value`.  
> 3. **Master Password Verifier (vault_meta):**  
   * Define a fixed constant (e.g., `b"PASSODO_VERIFIER_V1"`).  
   * Provide `create_verifier(key: bytearray) -> bytes` and `verify_key(key: bytearray, verifier_ct: bytes) -> bool` using `Fernet.encrypt` and `Fernet.decrypt` (catching `InvalidToken`) to validate master password attempts without touching user secrets.  
> 4. **Zeroization Utility (SR-06):**  
   * Implement `zero_bytearray(buf: bytearray) -> None` that overwrites every index (`buf[i] = 0`) before clearing references.

## **Phase 3: Database Schema & Immutability Guardrails (db.py)**

> 1. **Connection Setup & Pragmas (NFR-03):**  
   * Configure a connection factory that executes `PRAGMA foreign_keys = ON;`, `PRAGMA journal_mode = DELETE;` (verifying `"delete"` on file-backed vaults so `-wal` and `-shm` sidecar files are never created or retained), `PRAGMA synchronous = FULL;`, and `PRAGMA temp_store = MEMORY;` on every connection.  
   * Create a transient in-memory state table on connection open (`CREATE TEMP TABLE IF NOT EXISTS _session_flags (allow_secret_rotation INTEGER NOT NULL DEFAULT 0); INSERT OR IGNORE INTO _session_flags VALUES (0);`) to control the SR-04 trigger safely during key rotation.  
> 2. **Core Tables & Index Creation:**  
   * Create `vault_meta` (`id`, `kdf_salt`, `kdf_params`, `verifier_ct`, with `CHECK (id = 1)`), `logins`, and `secrets` (`id INTEGER PRIMARY KEY AUTOINCREMENT`, `login_id`, `secret_key`, `created_at`, `ciphertext`, with `FOREIGN KEY (login_id) REFERENCES logins(id) ON DELETE CASCADE`).  
   * Create `idx_secrets_latest` on `secrets(login_id, secret_key, created_at DESC, id DESC)`.  
> 3. **Immutability Trigger on secrets (SR-04):**  
   * Add a `BEFORE DELETE` trigger on `secrets` that raises `ABORT` unless the parent login is being cascade-deleted (`EXISTS (SELECT 1 FROM logins WHERE id = OLD.login_id)` check—if parent still exists, block direct secret row deletion).  
   * Add a `BEFORE UPDATE` trigger on `secrets`:  
     * Always `RAISE(ABORT, 'Secrets metadata is immutable')` if `NEW.id != OLD.id`, `NEW.login_id != OLD.login_id`, `NEW.secret_key != OLD.secret_key`, or `NEW.created_at != OLD.created_at`.  
     * Raise `ABORT` on `ciphertext` updates unless `(SELECT allow_secret_rotation FROM temp._session_flags LIMIT 1) = 1`.

## **Phase 4: Data Access Layer & Query Logic (db.py)**

> 1. **Timestamp Utility:**  
   * Implement `utc_now_iso() -> str` using `datetime.now(timezone.utc).isoformat(timespec='microseconds')` to ensure lexicographical sorting matches chronological order.  
> 2. **Unauthenticated Metadata & Search Queries (FR-02, FR-05–FR-08):**  
   * `create_login(name, description)`, `update_login(name, new_name, new_desc)`, `delete_login(name)` wrapped in `with conn:` atomic transactions.  
   * `search_logins(query: str)`: Build an escaped SQLite `LIKE` pattern (`%...%`, translating `*` wildcards to `%`) and query `logins` matching `name`, `description`, or any active `secrets.secret_key` (`rn = 1 AND length(ciphertext) > 0`), ordered by `name COLLATE NOCASE ASC, id ASC`.  
> 3. **Deterministic Latest-State Resolution (FR-11, NFR-02):**  
   * Implement `get_active_secrets(login_id: int)` and `get_single_active_secret(login_id: int, secret_key: str)` using the exact window query:

```sql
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
```

> 4. **Append-Only Mutations & History Queries (FR-09, FR-10, FR-12):**  
   * `append_secret_revision(login_id, secret_key, created_at, ciphertext)`: Strictly `INSERT INTO secrets (...)`.  
   * `append_tombstone(login_id, secret_key, created_at)`: Inserts `ciphertext = b''`.  
   * `get_secret_history(login_id, secret_key: str | None = None)`: Returns all rows ordered by `created_at ASC, id ASC` (or `DESC` with clear revision numbering).

## **Phase 5: Session Lifecycle, Unlock & Clipboard Hygiene (session.py)**

> 1. **Vault Initialization Flow (FR-01):**  
   * On launch, if `vault.db` does not exist or `vault_meta` is empty, prompt twice for a new Master Password via `getpass.getpass()`, derive the key with a fresh 16-byte `kdf_salt`, write `vault_meta`, and initialize schema.  
> 2. **Lazy Unlock & Idle Timeout (FR-02, FR-03, FR-04):**  
   * Maintain `master_key: bytearray | None = None` and `last_activity: float` inside a `VaultSession` class.  
   * Before executing any command, check `time.monotonic() - last_activity > timeout_seconds` (default 300). If expired, invoke `session.lock()` (which calls `zero_bytearray(master_key)` and sets `master_key = None`). Also configure `prompt_toolkit` input timeout/background hook so an idle prompt zeroes memory proactively even before the next keystroke.  
   * Implement `require_unlocked()` decorator/helper: if locked, prompt via `getpass`, derive key using `vault_meta`, verify `verifier_ct`, and cache the `bytearray`.  
> 3. **Auto-Clearing Clipboard Manager (SR-06):**  
   * When copying a secret to clipboard via `pyperclip.copy(secret)`, spawn a daemon `threading.Timer(15.0, clear_fn)` (canceling any prior timer).  
   * In `clear_fn` (and in `atexit` / REPL exit cleanup), check if current clipboard content still equals a SHA-256 digest of the copied secret; if so, overwrite clipboard with `""` so unrelated user copies made within those 15 seconds aren't wiped, and ensure cleanup runs on shell exit.

## **Phase 6: Interactive REPL & Command Implementation (repl.py)**

Use `shlex.split()` paired with `argparse` (configured with `exit_on_error=False`) inside a `prompt_toolkit.PromptSession` loop to parse multi-word quoted strings cleanly while prohibiting secret values as CLI arguments (SR-06).

| Command Group | Commands & Syntax | Auth Required? | Implementation Details |
| :---- | :---- | :---- | :---- |
| **Metadata & Search** | `list`, `add <name>`, `edit <name> [--name <new>] [--desc <text>]`, `search <query>`, `del-login <name>` | No (`add` prompts interactively for an optional description; `del-login` requires interactive `y/N` confirmation) | Operates on `logins` and active `secrets.secret_key` metadata via `LIKE` wildcards. Clearly warns in `--help` that names, descriptions, and secret keys are plaintext (SR-05). |
| **Secret Inspection** | `show <login\|id>` | Optional (Masked if locked; decrypted if unlocked or with `--unlock`) | Queries latest active secrets (`rn = 1 AND length(ciphertext) > 0`). Displays `<locked>` when locked; when unlocked, decrypts single-line secrets and displays constant `<multiline>` for multiline secrets. |
| **Secret Retrieval** | `get <login\|id> <key> [--clip] [--history]` | Yes | Resolves latest active revision (or full audit trail if `--history`), verifies Fernet HMAC and context metadata, and prints full single-line or multiline secret values (or copies to clipboard for 15s). |
| **Secret Mutation** | `set <login\|id> <key> [-m\|--multiline]`, `gen <login> <key> [--len 24] [--no-symbols]`, `del-secret <login> <key>` | Yes (Mandated even for `del-secret` per FR-10) | `set` prompts interactively without obscuring input (standard `input` for single-line, `EOF`/`Ctrl-D`-terminated multiline input with `-m`/`--multiline`, rejecting `""`). `gen` uses `secrets.choice` over configurable character sets. `del-secret` verifies an active secret exists before inserting a `b''` tombstone. |
| **Audit Trail** | `history <login> [key]` | Yes | Lists revision ID, `created_at`, `secret_key`, and decrypted value or `[DELETED]` marker for `length(ciphertext) == 0`. |
| **Maintenance & Session** | `passwd`, `backup <dest_path>`, `export <dest_path>`, `lock`, `timeout [seconds]`, `help`, `exit` | `passwd` requires current Master Password; `export` requires unlock + `y/N` confirmation | `backup` uses `sqlite3.Connection.backup()` and applies `0600` permissions. `export` decrypts all logins and latest active secrets to UTF-8 JSON with `0600` permissions. `lock` and `exit` immediately zero out `master_key` and clear clipboard. |

### **Master Password Rotation (`passwd` — FR-14)**

> 1. Prompt and verify current Master Password; prompt and confirm new Master Password.  
> 2. Generate new `kdf_salt`, derive `new_key` (`bytearray`), and generate new `verifier_ct`.  
> 3. Within a single `BEGIN IMMEDIATE` transaction:  
   * Set `UPDATE temp._session_flags SET allow_secret_rotation = 1;`.  
   * Select `id, login_id, secret_key, created_at, ciphertext` from `secrets WHERE length(ciphertext) > 0`.  
   * For each row: decrypt with `old_key` (verifying the `(login_id, secret_key, created_at)` context envelope), re-encrypt with `new_key` into a fresh Fernet token bound to the identical `(login_id, secret_key, created_at)`, and `UPDATE secrets SET ciphertext = ? WHERE id = ?`.  
   * Update `vault_meta` with new salt, params, and `verifier_ct`.  
   * Reset `UPDATE temp._session_flags SET allow_secret_rotation = 0;` in a `finally` block.  
> 4. On commit, zero out `old_key` and replace session key with `new_key`.

## **Phase 7: Verification, Security Testing & Performance Benchmarking**

> 1. **Cryptographic & Tamper Resistance Tests (SR-03, SR-04):**  
   * Verify direct SQL `UPDATE` on `secrets.secret_key`, `secrets.created_at`, or `secrets.ciphertext` (outside rotation) raises `sqlite3.IntegrityError` / `ABORT`.  
   * Simulate an offline attacker opening the SQLite file directly (bypassing session triggers or recreating tables) and swapping `ciphertext` between two historical revisions or altering `created_at`—confirm `decrypt_secret` raises `cryptography.fernet.InvalidToken` due to context envelope mismatch.  
> 2. **Functional Edge-Case Suite:**  
   * Rapid sequential updates to the same `secret_key` within the same microsecond tick (verifying `id DESC` tie-breaker in `ROW_NUMBER()`).  
   * Set $\rightarrow$ Delete (tombstone) $\rightarrow$ Re-set lifecycle: confirm `show`/`get` hides deleted secrets, restores re-added secrets, and `history` displays the unbroken sequence including `[DELETED]`.  
   * Master password rotation (`passwd`) with active secrets and tombstones: verify tombstones remain `b''`, timestamps remain identical, and all historical revisions decrypt under the new password.  
   * Memory hygiene tests: assert the `bytearray` reference held prior to `lock()` consists purely of `\x00` bytes afterward.
