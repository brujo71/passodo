# passodo

`passodo` is a strictly local, interactive CLI password manager written in Python with wildcard login search and an append-only encrypted secret ledger.

Credentials are stored in a single local SQLite database (`~/.local/share/passodo/vault.db` by default, enforced with `0600` permissions) with zero network dependencies. Secret updates and deletions never overwrite or erase historical values — every change appends an immutable, timestamped revision so the full history remains auditable.

## Key Features

- **Interactive REPL shell:** Powered by `prompt_toolkit` with tab completion; secret values are never passed as command-line arguments.
- **Locked metadata browsing & search:** List logins and run wildcard searches across login names, descriptions, and secret key names without unlocking the vault.
- **Authenticated encryption:** Master key derivation via `hashlib.scrypt` paired with `cryptography.fernet.Fernet` encryption and context-bound metadata (`login_id`, `secret_key`, `created_at`, `multiline`).
- **Immutable secret history:** Built-in `history` audit trail, tombstoned deletions, multiline secret support, random password generation (`gen`), and history-preserving master password rotation (`passwd`).
- **Session hygiene:** Configurable idle auto-lock timeout (5 minutes by default) that zeroes the cached master key in memory, plus 15-second clipboard auto-clear when copying secrets (`--clip`).
- **Backup, export & merge import:** Encrypted SQLite backups (`backup`), `0600`-protected JSON exports (`export`), and non-destructive JSON merge imports (`import`).

## Requirements

- **Python 3.14 or newer**
- *(Optional, Linux)* A system clipboard utility (`wl-clipboard` on Wayland, or `xclip` / `xsel` on X11) if using `--clip`.

## Installation

### Option 1: Install as an isolated CLI tool (`pipx` or `uv`)

Directly from GitHub:

```bash
# Using uv
uv tool install --python 3.14 git+https://github.com/brujo71/passodo.git

# Or using pipx
pipx install --python python3.14 git+https://github.com/brujo71/passodo.git
```

Or from a local clone:

```bash
git clone https://github.com/brujo71/passodo.git
cd passodo
pipx install --python python3.14 .
```

### Option 2: Install in a Python virtual environment

```bash
git clone https://github.com/brujo71/passodo.git
cd passodo
python3.14 -m venv .venv
source .venv/bin/activate
pip install .
```

For development (includes `pytest` and `mypy`):

```bash
pip install -e ".[dev]"
```

## Quick Start

Verify your Python environment and vault path permissions:

```bash
passodo --check
```

Launch the interactive shell (initializes a new vault on first run):

```bash
passodo
```

Optional startup flags:

- `--vault PATH` — Use a custom SQLite vault file (can also be set via `PASSODO_VAULT_PATH`).
- `--timeout SECONDS` — Set the idle auto-lock timeout in seconds (default: `300`).

Inside the `passodo` prompt, run `help` (or `help <command>`) to view all available commands.

## Security Note

To support browsing and wildcard search while the vault is locked, login names, login descriptions, secret labels (key names), and timestamps are stored in plaintext. **Never place sensitive credentials inside login descriptions** — store all sensitive values as secrets via `set` or `gen`.
