# passodo

python cli password manager

## **1. System Overview & Technical Stack**

This specification defines a local, interactive Command-Line Interface (CLI) password manager with wildcard login search and an append-only (immutable) secret ledger. Data is organized hierarchically by **Login** entries—each carrying a searchable description—and an arbitrary number of versioned **Secrets**. Secret revisions are never mutated or deleted in place; every update or deletion appends a timestamped record.

* **Runtime:** Python 3.14 (strictly local execution; zero network dependencies).  
* **Storage Engine:** SQLite3 (via Python standard library `sqlite3`).  
* **Execution Model:** Interactive REPL (Read-Eval-Print Loop) shell that caches the derived master key in volatile process memory after first secret access.  
* **Recommended Dependencies:** `cryptography` (using exclusively high-level `cryptography.fernet.Fernet` authenticated encryption, with zero `cryptography.hazmat` usage) paired with Python standard library `hashlib.scrypt` KDF, `prompt_toolkit` or `cmd` (interactive CLI), `pyperclip` (optional clipboard integration).

## **2. Data Model & Database Schema**

Data resides in a single local SQLite file (e.g., `~/.local/share/passodo/vault.db`) with `0600` permissions and `PRAGMA foreign_keys = ON;`.

### **Core Tables**

| Table | Column | Type | Description |
| :---- | :---- | :---- | :---- |
| **vault_meta** | id | INTEGER PRIMARY KEY | Singleton row (`id = 1`). |
|  | kdf_salt | BLOB NOT NULL | 16-byte CSPRNG salt for master key derivation. |
|  | kdf_params | TEXT NOT NULL | JSON string storing `scrypt` KDF parameters (`n`, `r`, `p`, `dklen`). |
|  | verifier_ct | BLOB NOT NULL | Fernet token encrypting a known constant to verify master password validity on unlock. |
| **logins** | id | INTEGER PRIMARY KEY | Unique identifier for the login entry. |
|  | name | TEXT UNIQUE NOT NULL | Plaintext login label (e.g., `work google email`, `amazon access`). |
|  | description | TEXT NOT NULL DEFAULT '' | Plaintext free-form notes/description searchable via `LIKE` wildcards. |
|  | created_at | TEXT NOT NULL | ISO-8601 UTC creation timestamp. |
|  | updated_at | TEXT NOT NULL | ISO-8601 UTC last-modified timestamp. |
| **secrets** | id | INTEGER PRIMARY KEY | Monotonically increasing revision ID (`AUTOINCREMENT` to enforce strict insertion order). |
|  | login_id | INTEGER NOT NULL | Foreign key referencing `logins(id) ON DELETE CASCADE`. |
|  | secret_key | TEXT NOT NULL | Plaintext label (e.g., `user`, `password`, `rescue code`). Non-unique per `login_id` to allow history. |
|  | created_at | TEXT NOT NULL | ISO-8601 UTC high-precision timestamp (microsecond resolution) of this specific secret version. |
|  | ciphertext | BLOB NOT NULL | Fernet token (embedding CSPRNG IV, timestamp, AES-128-CBC ciphertext, and HMAC-SHA256 authentication tag) for active revisions, OR empty blob (`b''` / `X''`) to mark a deleted secret (tombstone). |

### **Indexing Structures**

> 1. **Latest-Revision Index (`idx_secrets_latest`):**  
   * `CREATE INDEX idx_secrets_latest ON secrets(login_id, secret_key, created_at DESC, id DESC);`  
   * Ensures $O(\log N)$ lookup of the latest version per `secret_key` without scanning historical rows. Use `(created_at DESC, id DESC)` as a deterministic tie-breaker if two revisions occur within the same clock tick.

## **3. Functional Requirements**

### **Vault Initialization & Session Lifecycle**

* **FR-01 (Vault Creation):** On first run, if the SQLite file is absent, prompt to create and confirm a Master Password (`getpass`), generate `kdf_salt`, store `vault_meta`, and initialize all tables, indexes, and immutability triggers.  
* **FR-02 (Lazy Master Password Prompt):** Users can list, inspect metadata, and execute wildcard text searches across `logins.name`, `logins.description`, and active `secrets.secret_key` names without unlocking the vault.  
* **FR-03 (First-Access Unlock & Memory Persistence):** On the first operation requiring encryption or decryption (adding a non-empty secret, viewing current secret values, or viewing secret history), prompt for the Master Password, verify against `verifier_ct`, and cache the derived key in volatile memory.  
* **FR-04 (Manual & Idle Lock):** Provide a `lock` command and configurable idle timeout (default: 5 minutes) that zeroes out the in-memory key buffer.

### **Login Management & Search**

* **FR-05 (Create Login with Description):** Create a named login container (`add "work google email"`) and interactively prompt for an optional plaintext description (which the user may leave empty by pressing Enter).  
* **FR-06 (Edit Login Metadata):** Rename a login or update its description (`edit "work google email" --name ... --desc ...`), updating `logins.updated_at`.  
* **FR-07 (Wildcard Text Search):** Provide a `search <query>` command using SQLite `WHERE ... LIKE` matching (automatically wrapping `<query>` as `%<query>%` and translating `*` wildcards to `%`, while escaping literal `%`, `_`, and `\`) across `logins.name`, `logins.description`, and active `secrets.secret_key` names, ordered case-insensitively by login name. Does not require the master password.  
* **FR-08 (Delete Login):** Deleting a login container prompts for explicit confirmation and cascades hard deletion across `logins` and all historical `secrets` belonging to that `login_id`.

### **Immutable Secret Management & History**

* **FR-09 (Append-Only Set Secret & Multiline Support):** Setting a secret (`set "work google email" password`, `set 1 password`, or `set "work google email" ssh_key --multiline`, accepting either the login name or numeric ID) never executes an SQL `UPDATE`. It unlocks the vault (if locked), reads the secret interactively without obscuring input (standard line `input` for single-line secrets, or multi-line interactive input terminated by `EOF` / `Ctrl-D` when `-m` / `--multiline` is specified), encrypts the new value and its `multiline` attribute into a fresh Fernet token bound to the current UTC `created_at` timestamp, and executes an `INSERT` into `secrets`.  
* **FR-10 (Tombstone Secret Deletion):** Deleting a secret (`del-secret "work google email" "rescue code"`) never executes an SQL `DELETE`. Instead, it inserts a new row into `secrets` with the current UTC `created_at` timestamp and `ciphertext = b''` (zero-length blob). Because no plaintext is encrypted, tombstone insertion may optionally execute without unlocking, or require unlock to prevent unauthorized tampering; **requiring unlock is mandated** so unauthenticated local users cannot mask active secrets.  
* **FR-11 (Normal View — Latest Active Only & Multiline Masking):** Standard inspection and retrieval commands (`show "work google email"` / `show 1`, `get "work google email" password` / `get 1 password`, accepting either the login name or numeric ID) resolve only the most recent row per `secret_key` (ordered by `created_at DESC, id DESC`):  
  * If the latest row for a `secret_key` has `length(ciphertext) > 0`, it is treated as **active**:  
    * `show <login|id>` prompts to unlock the vault if locked, then displays login metadata and active single-line secret values, rendering `<multiline>` (instead of the secret body) for multiline secrets to keep summary output concise.  
    * `get <login|id> <key>` is the sole command that displays full multiline secret values (or copies them via `--clip`).  
    * Both `show` and `get` format timestamps into a human-readable representation (`<n> minutes ago` within 1 hour in the past, `<n> hours ago` within 24 hours in the past, and `dd/mm/yyyy HH:mm` otherwise).  
  * If the latest row for a `secret_key` has `length(ciphertext) == 0`, the secret is treated as **deleted** and omitted completely from normal output (or returns `"Secret not found"` on direct `get`).  
* **FR-12 (Full History View):** Provide a history flag or subcommand (`history "work google email"` or `get "work google email" password --history`) that unlocks the vault and displays the complete chronological audit trail for all secrets (or a specific `secret_key`) under that login:  
  * Each entry outputs its revision number/ID, `created_at` timestamp, `secret_key`, and either the decrypted value (with `history` rendering `<multiline>` for multiline revisions and `get <login> <key> --history` rendering full multiline values) or an explicit `[DELETED]` status marker (for empty `ciphertext`).  
* **FR-13 (Password Generator):** Built-in `gen` command using Python's `secrets` module that appends a newly generated secret revision directly via FR-09.

### **Master Password Rotation, Backup, Cleartext Export & Import**

* **FR-14 (History-Preserving Master Password Change):** Changing the master password (`passwd`) must preserve all historical revisions and exact `created_at` timestamps. Within a single atomic SQLite transaction, the CLI:  
  1. Iterates through all rows in `secrets` where `length(ciphertext) > 0`.  
  2. Decrypts each historical Fernet token using the old key and verifies its bound context metadata (`login_id`, `secret_key`, `created_at`).  
  3. Re-encrypts each value using the newly derived key into a fresh Fernet token, updating `ciphertext` in place *solely* for cryptographic key rotation while keeping `id`, `secret_key`, and `created_at` untouched. Rows with empty `ciphertext` (tombstones) remain `b''`.  
* **FR-15 (Vault Backup):** Safely export the encrypted SQLite database file (including full secret history) via `sqlite3.Connection.backup()` with `0600` permissions.  
* **FR-16 (Cleartext JSON Export):** Provide an `export <dest_path>` command (requiring vault unlock and an interactive `[y/N]` confirmation prompt) that decrypts all logins and their latest active secrets and writes them to a UTF-8 JSON file created/truncated with strict `0600` permissions (`os.fchmod(fd, 0o600)` before writing cleartext bytes).  
* **FR-17 (Lenient JSON Merge Import):** Provide an `import <src_path>` command (requiring vault unlock) that merges a JSON file compatible with the `export` format into the vault within a single atomic SQLite transaction without replacing existing database contents:  
  * **Lenient Parsing:** Optional export fields (`exported_at`, `id`, `description`, `created_at`, `updated_at`, `multiline`, `secrets`) may be omitted, unknown fields are ignored, and top-level JSON may be either `{"logins": [...]}` or a bare list of login objects (`[...]`), with `secrets` accepted as either a list of secret objects or a `{key: value}` mapping.  
  * **Non-Destructive Login Merge:** Logins absent from the vault are created; pre-existing logins (matched by `name`) are preserved untouched and never replaced.  
  * **Append-Only Secret Insertion:** Secrets for both newly created and pre-existing logins are encrypted via `encrypt_secret` and appended as immutable revisions in `secrets` (`INSERT INTO secrets`), preserving complete historical audit trails identically to interactive keyboard entry (FR-09).  
  * **Timestamp Defaults:** Missing or empty `created_at` / `updated_at` timestamps on logins or secrets default to the current UTC timestamp (`utc_now_iso()`), while provided timestamps are normalized to canonical ISO-8601 UTC microsecond format.

## **4. Security & Cryptographic Requirements**

* **SR-01 (Key Derivation without `hazmat`):** Derive a 256-bit (32-byte) raw key from the Master Password using Python's standard library **`hashlib.scrypt`** (minimum 64 MiB memory via `n=65536, r=8, p=1, dklen=32`) with a 16-byte CSPRNG salt (`os.urandom(16)`). No `cryptography.hazmat` modules may be imported. Convert the 32-byte raw key to URL-safe Base64 (`base64.urlsafe_b64encode`) transiently on demand when constructing `Fernet` instances.  
* **SR-02 (Authenticated Encryption via Fernet):** Encrypt all non-empty secret values exclusively using **`cryptography.fernet.Fernet`** (AES-128-CBC with PKCS7 padding, 128-bit CSPRNG IV, and HMAC-SHA256 authentication). Empty plaintext values (`""`) are disallowed as active secrets to avoid ambiguity with `b''` deletion tombstones (a Fernet token is always non-empty, whereas a tombstone is strictly 0 bytes; rejecting empty secret inputs at both the crypto and CLI layers avoids user confusion).  
* **SR-03 (Extended Context Binding):** Bind `login_id`, `secret_key`, `created_at`, and the boolean `multiline` flag inside a canonical JSON envelope (`{"created_at": ..., "login_id": ..., "multiline": ..., "secret_key": ..., "value": ...}`) before calling `Fernet.encrypt()`, and verify on `Fernet.decrypt(..., ttl=None)` that the unpacked metadata strictly matches the row's `(login_id, secret_key, created_at)` (raising `cryptography.fernet.InvalidToken` on any mismatch). Authenticating `created_at`, `login_id`, and `secret_key` inside the HMAC-protected Fernet token prevents an attacker with write access to the SQLite file from rolling back a secret to an older compromised password by tampering with timestamps or swapping ciphertexts across historical rows.  
* **SR-04 (Database Trigger Guardrails):** Enforce append-only semantics at the database layer via an SQLite `BEFORE UPDATE` trigger on `secrets` that blocks mutations to `login_id`, `secret_key`, or `created_at` (`RAISE(ABORT, 'Secrets are immutable')`), allowing updates to `ciphertext` only when a transient session pragma/flag is set during Master Password rotation (FR-14).  
* **SR-05 (Plaintext Metadata Awareness):** Document clearly in user help text (`--help`) that `logins.name`, `logins.description`, `secrets.secret_key`, and `secrets.created_at` are stored in plaintext to enable locked browsing and text search—sensitive credentials must never be placed inside the login description.  
* **SR-06 (Zero Plaintext Leakage & Memory Hygiene):**  
  * Never accept secret values via shell command-line arguments; read interactively inside the REPL.  
  * Store the 32-byte derived master key in a mutable `bytearray` and overwrite it with `0x00` bytes on lock or exit.  
  * Auto-clear clipboard contents after 15 seconds when copying secrets.

## **5. Non-Functional & Usability Requirements**

* **NFR-01 (Python 3.14 Compatibility):** Strictly typed Python 3.14 codebase (`mypy --strict`).  
* **NFR-02 (Query Accuracy for Latest State):** Normal-mode queries must use deterministic SQLite window functions (`ROW_NUMBER() OVER (PARTITION BY secret_key ORDER BY created_at DESC, id DESC) AS rn`) filtered by `rn = 1 AND length(ciphertext) > 0` to guarantee accurate state resolution regardless of insertion frequency.  
* **NFR-03 (Transactional & Single-File Integrity):** Enforce `PRAGMA journal_mode = DELETE;`, `PRAGMA synchronous = FULL;`, and `PRAGMA temp_store = MEMORY;` so the vault remains a single self-contained SQLite file on disk (avoiding persistent `-wal` and `-shm` sidecar files that can compromise file-level backups), and wrap all login/secret mutations in short-lived atomic transactions.  
* **NFR-04 (Performance):** Wildcard `LIKE` search across hundreds of logins and latest-secret resolution across historical secret rows must execute in less than 10 ms on local SSD storage.
