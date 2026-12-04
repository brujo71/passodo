"""Interactive REPL shell and command handlers (Phase 6)."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from datetime import datetime, timezone, tzinfo
import getpass
import hmac
from pathlib import Path
import secrets
import shlex
import string
import sys
from typing import NoReturn, Protocol, TextIO

from prompt_toolkit import PromptSession
from prompt_toolkit.completion import WordCompleter
from prompt_toolkit.history import InMemoryHistory

from passodo.cli import PLAINTEXT_METADATA_NOTICE, StartupError
from passodo.crypto import InvalidToken, decrypt_secret_full, encrypt_secret
from passodo.db import (
    DatabaseError,
    LoginAlreadyExistsError,
    LoginNotFoundError,
    SecretRecord,
    append_secret_revision,
    append_tombstone,
    backup_vault_db,
    create_login,
    delete_login,
    export_vault_json,
    get_active_secrets,
    get_login_by_name,
    get_secret_history,
    get_single_active_secret,
    import_vault_json,
    list_logins,
    require_login_by_name,
    search_logins,
    update_login,
    utc_now_iso,
)
from passodo.session import (
    AuthenticationError,
    ClipboardUnavailableError,
    SessionError,
    VaultSession,
)

__all__ = [
    "COMMANDS",
    "DEFAULT_GEN_LENGTH",
    "MIN_GEN_LENGTH",
    "MULTILINE_PLACEHOLDER",
    "PassodoRepl",
    "format_human_datetime",
    "generate_password",
]

DEFAULT_GEN_LENGTH: int = 24
MIN_GEN_LENGTH: int = 8
MAX_GEN_LENGTH: int = 1024
MULTILINE_PLACEHOLDER: str = "<multiline>"
_SYMBOLS: str = "!@#$%^&*()-_=+[]{};:,.<>?/|"

COMMANDS: tuple[str, ...] = (
    "list",
    "add-login",
    "edit-login",
    "search",
    "del-login",
    "show",
    "get",
    "set",
    "gen",
    "del-secret",
    "history",
    "passwd",
    "backup",
    "export",
    "import",
    "lock",
    "timeout",
    "help",
    "exit",
    "quit",
)

_OVERVIEW_HELP: str = f"""Available commands:
  Metadata & Search (no unlock required):
    list                                         List all stored logins
    add-login <name>                             Create a login container
    edit-login <name> [--name <new>] [--desc <text>]
                                                 Rename or update a login description
    search <query>                               Search logins by name, description, or secret key
    del-login <name>                             Delete a login and all its history

  Secret Inspection, Retrieval & Audit (requires unlock):
    show <login>                                 Inspect login and active secrets
    get <login> <key> [--clip] [--history]       Retrieve active secret (or key history)
    history <login> [key]                        Display chronological secret audit trail

  Append-Only Secret Mutation (requires unlock):
    set <login> <key> [-m|--multiline]           Interactively set a secret revision
    gen <login> <key> [--len 24] [--no-symbols] [--clip]
                                                 Generate and store a random password
    del-secret <login> <key>                     Append a [DELETED] tombstone revision

  Maintenance & Session:
    passwd                                       Rotate Master Password preserving history
    backup <dest_path>                           Export vault database (0600 permissions)
    export <dest_path>                           Export logins and active secrets to clear JSON (0600)
    import <src_path>                            Merge logins and secrets from a JSON file
    lock                                         Zero cached master key and wipe clipboard
    timeout [seconds]                            Show or set idle auto-lock timeout
    help [command]                               Show general or per-command help
    exit / quit                                  Lock vault and exit shell

{PLAINTEXT_METADATA_NOTICE}
"""


class _ReplHelpSignal(Exception):
    """Internal signal raised when ``-h`` / ``--help`` is passed to a REPL command."""


class _ReplParseError(Exception):
    """Internal signal raised when REPL command argument parsing fails."""


class _SupportsWriteStr(Protocol):
    def write(self, s: str, /) -> object: ...


class _ReplArgumentParser(argparse.ArgumentParser):
    """``ArgumentParser`` subclass that writes to REPL streams without exiting process."""

    def __init__(
        self,
        *,
        prog: str,
        description: str,
        stdout: TextIO,
        epilog: str | None = None,
    ) -> None:
        super().__init__(
            prog=prog,
            description=description,
            epilog=epilog,
            formatter_class=argparse.RawDescriptionHelpFormatter,
            exit_on_error=False,
        )
        self._repl_stdout = stdout

    def print_usage(self, file: _SupportsWriteStr | None = None) -> None:
        super().print_usage(file=file if file is not None else self._repl_stdout)

    def print_help(self, file: _SupportsWriteStr | None = None) -> None:
        super().print_help(file=file if file is not None else self._repl_stdout)

    def exit(self, status: int = 0, message: str | None = None) -> NoReturn:
        if message:
            raise _ReplParseError(message.strip())
        raise _ReplHelpSignal

    def error(self, message: str) -> NoReturn:
        raise _ReplParseError(f"{self.prog}: {message}")


def generate_password(length: int = DEFAULT_GEN_LENGTH, *, symbols: bool = True) -> str:
    """Generate a cryptographically strong password using Python's ``secrets`` module (FR-13)."""
    if length < MIN_GEN_LENGTH or length > MAX_GEN_LENGTH:
        raise ValueError(
            f"Password length must be between {MIN_GEN_LENGTH} and {MAX_GEN_LENGTH}."
        )

    pools: list[str] = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        pools.append(_SYMBOLS)

    alphabet = "".join(pools)
    # Guarantee at least one character from each enabled character class
    chars: list[str] = [secrets.choice(pool) for pool in pools]
    remaining = length - len(chars)
    chars.extend(secrets.choice(alphabet) for _ in range(remaining))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _default_line_prompter(prompt: str) -> str:
    """Read a single visible line from standard input."""
    return input(prompt)


def _default_password_prompter(prompt: str) -> str:
    """Read an obscured password line via ``getpass``."""
    return getpass.getpass(prompt)


def _default_now() -> datetime:
    """Return the current UTC datetime."""
    return datetime.now(timezone.utc)


def format_human_datetime(
    iso_timestamp: str,
    *,
    now: datetime | None = None,
    local_tz: tzinfo | None = None,
) -> str:
    """Format an ISO-8601 timestamp for human-readable display.

    - Within 1 hour in the past: ``"<n> minutes ago"``
    - Within 24 hours in the past: ``"<n> hours ago"``
    - Otherwise: ``"dd/mm/yyyy HH:mm"`` (in local timezone unless ``local_tz`` is set)
    """
    try:
        parsed = datetime.fromisoformat(iso_timestamp)
    except ValueError:
        return iso_timestamp

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    ref_now = now if now is not None else datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)

    elapsed_seconds = (ref_now - parsed).total_seconds()
    if 0 <= elapsed_seconds < 3600:
        minutes = int(elapsed_seconds // 60)
        return f"{minutes} minutes ago"
    if 3600 <= elapsed_seconds < 86400:
        hours = int(elapsed_seconds // 3600)
        return f"{hours} hours ago"

    return parsed.astimezone(local_tz).strftime("%d/%m/%Y %H:%M")


class PassodoRepl:
    """Interactive REPL shell executing ``passodo`` commands against a ``VaultSession``."""

    def __init__(
        self,
        session: VaultSession,
        *,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
        secret_prompter: Callable[[str], str] | None = None,
        password_prompter: Callable[[str], str] | None = None,
        multiline_prompter: Callable[[str], str] | None = None,
        description_prompter: Callable[[str], str] | None = None,
        confirm_prompter: Callable[[str], str] | None = None,
        now_fn: Callable[[], datetime] | None = None,
        local_tz: tzinfo | None = None,
    ) -> None:
        self._session = session
        self._out: TextIO = stdout if stdout is not None else sys.stdout
        self._err: TextIO = stderr if stderr is not None else sys.stderr
        self._secret_prompter: Callable[[str], str] = (
            secret_prompter if secret_prompter is not None else _default_line_prompter
        )
        self._password_prompter: Callable[[str], str] = (
            password_prompter
            if password_prompter is not None
            else _default_password_prompter
        )
        self._multiline_prompter: Callable[[str], str] = (
            multiline_prompter
            if multiline_prompter is not None
            else self._default_multiline_prompter
        )
        self._description_prompter: Callable[[str], str] = (
            description_prompter
            if description_prompter is not None
            else _default_line_prompter
        )
        self._confirm_prompter: Callable[[str], str] = (
            confirm_prompter if confirm_prompter is not None else _default_line_prompter
        )
        self._now_fn: Callable[[], datetime] = (
            now_fn if now_fn is not None else _default_now
        )
        self._local_tz: tzinfo | None = local_tz

    def _default_multiline_prompter(self, prompt: str) -> str:
        """Read multiple lines interactively until EOF (Ctrl-D on a new line)."""
        print(prompt, file=self._out, flush=True)
        lines: list[str] = []
        while True:
            try:
                line = input()
            except EOFError:
                break
            lines.append(line)
        return "\n".join(lines)

    @property
    def session(self) -> VaultSession:
        return self._session

    def _println(self, text: str = "") -> None:
        print(text, file=self._out)

    def _errln(self, text: str) -> None:
        print(f"Error: {text}", file=self._err)

    def prompt_label(self) -> str:
        """Dynamic prompt label reflecting live vault lock status."""
        state = "unlocked" if self._session.is_unlocked else "locked"
        return f"passodo [{state}]> "

    def execute_line(self, raw_line: str) -> bool:
        """Execute a single REPL input line.

        Returns ``False`` when the REPL loop should terminate (``exit`` / ``quit``),
        and ``True`` to continue reading commands.
        """
        # Enforce idle timeout check BEFORE executing any command (Phase 5 / FR-04)
        if self._session.check_idle_timeout():
            self._println("Session auto-locked due to inactivity.")

        stripped = raw_line.strip()
        if not stripped:
            return True

        try:
            tokens = shlex.split(stripped)
        except ValueError as exc:
            self._errln(f"Malformed command quoting: {exc}")
            return True

        if not tokens:
            return True

        cmd = tokens[0]
        args = tokens[1:]

        if cmd in {"exit", "quit"}:
            if args:
                self._errln(f"{cmd} takes no arguments.")
                return True
            self._session.lock(clear_clipboard=True)
            self._println("Vault locked. Goodbye.")
            return False

        dispatch: dict[str, Callable[[list[str]], None]] = {
            "list": self._cmd_list,
            "add-login": self._cmd_add_login,
            "edit-login": self._cmd_edit_login,
            "search": self._cmd_search,
            "del-login": self._cmd_del_login,
            "show": self._cmd_show,
            "get": self._cmd_get,
            "set": self._cmd_set,
            "gen": self._cmd_gen,
            "del-secret": self._cmd_del_secret,
            "history": self._cmd_history,
            "passwd": self._cmd_passwd,
            "backup": self._cmd_backup,
            "export": self._cmd_export,
            "import": self._cmd_import,
            "lock": self._cmd_lock,
            "timeout": self._cmd_timeout,
            "help": self._cmd_help,
        }

        handler = dispatch.get(cmd)
        if handler is None:
            self._errln(f"Unknown command {cmd!r}. Type 'help' to list commands.")
            return True

        try:
            handler(args)
        except _ReplHelpSignal:
            pass
        except _ReplParseError as exc:
            self._errln(str(exc))
        except (
            AuthenticationError,
            ClipboardUnavailableError,
            DatabaseError,
            SessionError,
            StartupError,
            ValueError,
        ) as exc:
            self._errln(str(exc))
        except InvalidToken:
            self._errln(
                "Cryptographic verification failed: secret ciphertext or context "
                "metadata has been tampered with."
            )
        else:
            if self._session.is_unlocked:
                self._session.touch_activity()

        return True

    def run_interactive(self) -> int:
        """Run the interactive ``prompt_toolkit.PromptSession`` loop."""
        completer = WordCompleter(list(COMMANDS), ignore_case=True, sentence=False)
        prompt_session: PromptSession[str] = PromptSession(
            history=InMemoryHistory(),
            completer=completer,
        )
        inputhook = self._session.make_prompt_inputhook()

        self._println(
            f"passodo interactive shell ({self._session.db_path}). "
            "Type 'help' for commands or 'exit' to quit."
        )
        while True:
            try:
                line = prompt_session.prompt(
                    self.prompt_label,
                    inputhook=inputhook,
                )
            except KeyboardInterrupt:
                self._println("^C (type 'exit' or press Ctrl-D to quit)")
                continue
            except EOFError:
                self._session.lock(clear_clipboard=True)
                self._println("Vault locked. Goodbye.")
                break

            if not self.execute_line(line):
                break

        return 0

    def _make_parser(
        self,
        prog: str,
        description: str,
        *,
        include_plaintext_notice: bool = False,
    ) -> _ReplArgumentParser:
        return _ReplArgumentParser(
            prog=prog,
            description=description,
            epilog=PLAINTEXT_METADATA_NOTICE if include_plaintext_notice else None,
            stdout=self._out,
        )

    def _parse(
        self,
        parser: _ReplArgumentParser,
        args: list[str],
        *,
        forbid_extra_secret_hint: bool = False,
    ) -> argparse.Namespace:
        try:
            return parser.parse_args(args)
        except (argparse.ArgumentError, _ReplParseError) as exc:
            msg = (
                str(exc)
                if isinstance(exc, _ReplParseError)
                else f"{parser.prog}: {exc}"
            )
            if forbid_extra_secret_hint and "unrecognized arguments" in msg:
                raise _ReplParseError(
                    f"{msg} (Note: never pass secret values on the command line; "
                    f"'{parser.prog}' prompts interactively.)"
                ) from exc
            raise _ReplParseError(msg) from exc

    def _cmd_help(self, args: list[str]) -> None:
        if not args:
            self._println(_OVERVIEW_HELP.rstrip())
            return
        if len(args) == 1 and args[0] in COMMANDS and args[0] not in {"help", "exit", "quit"}:
            self.execute_line(f"{args[0]} --help")
            return
        if len(args) == 1 and args[0] in {"exit", "quit", "help"}:
            self._println(f"Usage: {args[0]}")
            return
        raise _ReplParseError("help: usage: help [command]")

    def _cmd_list(self, args: list[str]) -> None:
        parser = self._make_parser(
            "list",
            "List all login entries without unlocking the vault.",
            include_plaintext_notice=True,
        )
        self._parse(parser, args)

        logins = list_logins(self._session.conn)
        if not logins:
            self._println("(no logins stored)")
            return

        for login in logins:
            active_count = len(get_active_secrets(self._session.conn, login.id))
            desc_suffix = f" — {login.description}" if login.description else ""
            self._println(
                f"[{login.id}] {login.name} ({active_count} active secret(s)){desc_suffix}"
            )

    def _cmd_add_login(self, args: list[str]) -> None:
        parser = self._make_parser(
            "add-login",
            "Create a named login container and prompt for an optional plaintext description.",
            include_plaintext_notice=True,
        )
        parser.add_argument("name", help="Unique plaintext login name.")
        ns = self._parse(parser, args)

        login_name = str(ns.name)
        if not login_name or not login_name.strip():
            raise ValueError("Login name must not be empty or whitespace-only.")
        if get_login_by_name(self._session.conn, login_name) is not None:
            raise LoginAlreadyExistsError(
                f"A login named {login_name!r} already exists."
            )

        try:
            raw_desc = self._description_prompter(
                "Description (optional, press Enter to skip): "
            )
        except (EOFError, KeyboardInterrupt):
            self._println("Login creation cancelled.")
            return

        created = create_login(self._session.conn, login_name, raw_desc.strip())
        self._println(f"Created login [{created.id}] {created.name!r}.")

    def _cmd_edit_login(self, args: list[str]) -> None:
        parser = self._make_parser(
            "edit-login",
            "Rename a login and/or update its plaintext description.",
            include_plaintext_notice=True,
        )
        parser.add_argument("name", help="Existing login name.")
        parser.add_argument("--name", dest="new_name", default=None, metavar="NEW")
        parser.add_argument("--desc", dest="new_desc", default=None, metavar="TEXT")
        ns = self._parse(parser, args)

        if ns.new_name is None and ns.new_desc is None:
            raise _ReplParseError(
                "edit-login: provide at least one of --name <new> or --desc <text>."
            )

        new_name: str | None = str(ns.new_name) if ns.new_name is not None else None
        new_desc: str | None = str(ns.new_desc) if ns.new_desc is not None else None
        updated = update_login(
            self._session.conn,
            str(ns.name),
            new_name=new_name,
            new_description=new_desc,
        )
        self._println(f"Updated login [{updated.id}] {updated.name!r}.")

    def _cmd_search(self, args: list[str]) -> None:
        parser = self._make_parser(
            "search",
            "Search logins across name, description, and active secret keys (supports '*' wildcard).",
            include_plaintext_notice=True,
        )
        parser.add_argument(
            "query",
            nargs="+",
            help="Substring or '*' wildcard pattern to match.",
        )
        ns = self._parse(parser, args)
        query = " ".join(str(part) for part in ns.query)

        matches = search_logins(self._session.conn, query)
        if not matches:
            self._println("No matching logins found.")
            return

        for login in matches:
            active_count = len(get_active_secrets(self._session.conn, login.id))
            desc_suffix = f" — {login.description}" if login.description else ""
            self._println(
                f"[{login.id}] {login.name} ({active_count} active secret(s)){desc_suffix}"
            )

    def _cmd_del_login(self, args: list[str]) -> None:
        parser = self._make_parser(
            "del-login",
            "Delete a login container and cascade-delete all its secret revisions.",
        )
        parser.add_argument("name", help="Login name to delete.")
        ns = self._parse(parser, args)

        target = require_login_by_name(self._session.conn, str(ns.name))
        try:
            answer = self._confirm_prompter(
                f"Delete login {target.name!r} and ALL its secret history? [y/N]: "
            )
        except (EOFError, KeyboardInterrupt):
            self._println("Deletion cancelled.")
            return

        if answer.strip().lower() not in {"y", "yes"}:
            self._println("Deletion cancelled.")
            return

        delete_login(self._session.conn, target.name)
        self._println(f"Deleted login {target.name!r}.")

    def _cmd_show(self, args: list[str]) -> None:
        parser = self._make_parser(
            "show",
            "Unlock vault if needed and display login metadata and latest active secrets.",
        )
        parser.add_argument("login", help="Login name to inspect.")
        ns = self._parse(parser, args)

        login = require_login_by_name(self._session.conn, str(ns.login))
        key_buf = self._session.require_unlocked()

        active = get_active_secrets(self._session.conn, login.id)
        now = self._now_fn()

        self._println(f"Login:       {login.name} (id={login.id})")
        self._println(f"Description: {login.description or '(none)'}")
        self._println(
            f"Created:     {format_human_datetime(login.created_at, now=now, local_tz=self._local_tz)}"
        )
        self._println(
            f"Updated:     {format_human_datetime(login.updated_at, now=now, local_tz=self._local_tz)}"
        )

        if not active:
            self._println("Secrets:     (no active secrets)")
            return

        self._println("Secrets:")
        for record in active:
            formatted_ts = format_human_datetime(
                record.created_at, now=now, local_tz=self._local_tz
            )
            decrypted = decrypt_secret_full(
                key_buf,
                record.ciphertext,
                login_id=login.id,
                secret_key=record.secret_key,
                created_at=record.created_at,
            )
            shown_value = (
                MULTILINE_PLACEHOLDER if decrypted.multiline else decrypted.value
            )
            self._println(
                f"  - {record.secret_key}: {shown_value} (updated {formatted_ts})"
            )

    def _render_history_records(
        self,
        login_id: int,
        login_name: str,
        records: list[SecretRecord],
        key_buf: bytearray,
        *,
        expand_multiline: bool = False,
        human_timestamps: bool = False,
        now: datetime | None = None,
    ) -> None:
        if not records:
            self._println(f"No secret history found for {login_name!r}.")
            return

        ref_now = now if now is not None else self._now_fn()
        for idx, rec in enumerate(records, start=1):
            ts_display = (
                format_human_datetime(
                    rec.created_at, now=ref_now, local_tz=self._local_tz
                )
                if human_timestamps
                else rec.created_at
            )
            if rec.is_tombstone:
                self._println(
                    f"  #{idx} [id={rec.id}] {ts_display} | {rec.secret_key}: [DELETED]"
                )
            else:
                decrypted = decrypt_secret_full(
                    key_buf,
                    rec.ciphertext,
                    login_id=login_id,
                    secret_key=rec.secret_key,
                    created_at=rec.created_at,
                )
                if decrypted.multiline and not expand_multiline:
                    self._println(
                        f"  #{idx} [id={rec.id}] {ts_display} | "
                        f"{rec.secret_key}: {MULTILINE_PLACEHOLDER}"
                    )
                elif decrypted.multiline:
                    self._println(
                        f"  #{idx} [id={rec.id}] {ts_display} | {rec.secret_key}:\n"
                        f"{decrypted.value}"
                    )
                else:
                    self._println(
                        f"  #{idx} [id={rec.id}] {ts_display} | "
                        f"{rec.secret_key}: {decrypted.value}"
                    )

    def _cmd_get(self, args: list[str]) -> None:
        parser = self._make_parser(
            "get",
            "Retrieve the latest active secret value (including multiline secrets) or its history.",
        )
        parser.add_argument("login", help="Login name.")
        parser.add_argument("key", help="Secret key label.")
        parser.add_argument(
            "--clip",
            action="store_true",
            help="Copy secret to clipboard (auto-clears after 15 seconds).",
        )
        parser.add_argument(
            "--history",
            action="store_true",
            help="Show complete chronological history for this secret key.",
        )
        ns = self._parse(parser, args)

        if bool(ns.clip) and bool(ns.history):
            raise _ReplParseError("get: --clip and --history cannot be used together.")

        login = require_login_by_name(self._session.conn, str(ns.login))
        secret_key = str(ns.key)
        key_buf = self._session.require_unlocked()
        now = self._now_fn()

        if bool(ns.history):
            records = get_secret_history(self._session.conn, login.id, secret_key)
            self._render_history_records(
                login.id,
                login.name,
                records,
                key_buf,
                expand_multiline=True,
                human_timestamps=True,
                now=now,
            )
            return

        record = get_single_active_secret(self._session.conn, login.id, secret_key)
        if record is None:
            raise _secret_not_found_error(secret_key)

        decrypted = decrypt_secret_full(
            key_buf,
            record.ciphertext,
            login_id=login.id,
            secret_key=record.secret_key,
            created_at=record.created_at,
        )
        formatted_ts = format_human_datetime(
            record.created_at, now=now, local_tz=self._local_tz
        )
        if bool(ns.clip):
            self._session.clipboard.copy_secret(decrypted.value)
            self._println(
                f"Copied {secret_key!r} to clipboard "
                f"(auto-clears in {int(self._session.clipboard.clear_after_seconds)}s)."
            )
        elif decrypted.multiline:
            self._println(f"(created_at: {formatted_ts})\n{decrypted.value}")
        else:
            self._println(f"{decrypted.value}  (created_at: {formatted_ts})")

    def _cmd_set(self, args: list[str]) -> None:
        parser = self._make_parser(
            "set",
            "Prompt interactively for a secret value and append an encrypted revision.",
        )
        parser.add_argument("login", help="Login name.")
        parser.add_argument("key", help="Secret key label (e.g., user, password).")
        parser.add_argument(
            "-m",
            "--multiline",
            action="store_true",
            help="Enter a multiline secret value (finish with Ctrl-D on a new line).",
        )
        ns = self._parse(parser, args, forbid_extra_secret_hint=True)

        login = require_login_by_name(self._session.conn, str(ns.login))
        secret_key = str(ns.key)
        is_multiline = bool(ns.multiline)
        if not secret_key.strip():
            raise ValueError("Secret key must not be empty or whitespace-only.")

        key_buf = self._session.require_unlocked()
        try:
            if is_multiline:
                secret_value = self._multiline_prompter(
                    f"Enter multiline value for {secret_key!r} "
                    "(press Ctrl-D on a new line to finish):"
                )
            else:
                secret_value = self._secret_prompter(
                    f"Enter value for {secret_key!r}: "
                )
        except (EOFError, KeyboardInterrupt) as exc:
            raise SessionError("Secret entry cancelled.") from exc

        if secret_value == "":
            raise ValueError("Secret value must not be empty (SR-02).")
        if not is_multiline and ("\n" in secret_value or "\r" in secret_value):
            raise ValueError(
                "Single-line secret cannot contain newlines; pass --multiline (-m)."
            )

        created_at = utc_now_iso()
        ciphertext = encrypt_secret(
            key_buf,
            secret_value,
            login_id=login.id,
            secret_key=secret_key,
            created_at=created_at,
            multiline=is_multiline,
        )
        del secret_value
        rev = append_secret_revision(
            self._session.conn,
            login_id=login.id,
            secret_key=secret_key,
            created_at=created_at,
            ciphertext=ciphertext,
        )
        self._println(
            f"Saved revision [id={rev.id}] for {login.name!r} / {secret_key!r} "
            f"at {rev.created_at}."
        )

    def _cmd_gen(self, args: list[str]) -> None:
        parser = self._make_parser(
            "gen",
            "Generate a random secret using Python's secrets module and append it.",
        )
        parser.add_argument("login", help="Login name.")
        parser.add_argument("key", help="Secret key label.")
        parser.add_argument(
            "--len",
            dest="length",
            type=int,
            default=DEFAULT_GEN_LENGTH,
            metavar="N",
            help=f"Generated password length (default: {DEFAULT_GEN_LENGTH}).",
        )
        parser.add_argument(
            "--no-symbols",
            action="store_true",
            help="Use alphanumeric characters only (omit punctuation symbols).",
        )
        parser.add_argument(
            "--clip",
            action="store_true",
            help="Copy generated secret to clipboard instead of printing it.",
        )
        ns = self._parse(parser, args)

        login = require_login_by_name(self._session.conn, str(ns.login))
        secret_key = str(ns.key)
        if not secret_key.strip():
            raise ValueError("Secret key must not be empty or whitespace-only.")

        generated = generate_password(
            int(ns.length),
            symbols=not bool(ns.no_symbols),
        )
        key_buf = self._session.require_unlocked()
        created_at = utc_now_iso()
        ciphertext = encrypt_secret(
            key_buf,
            generated,
            login_id=login.id,
            secret_key=secret_key,
            created_at=created_at,
        )
        rev = append_secret_revision(
            self._session.conn,
            login_id=login.id,
            secret_key=secret_key,
            created_at=created_at,
            ciphertext=ciphertext,
        )

        if bool(ns.clip):
            self._session.clipboard.copy_secret(generated)
            self._println(
                f"Generated and copied {secret_key!r} [id={rev.id}] to clipboard "
                f"(auto-clears in {int(self._session.clipboard.clear_after_seconds)}s)."
            )
        else:
            self._println(
                f"Generated [id={rev.id}] ({rev.created_at}): {generated}"
            )

    def _cmd_del_secret(self, args: list[str]) -> None:
        parser = self._make_parser(
            "del-secret",
            "Mark an active secret as deleted by appending a b'' tombstone revision.",
        )
        parser.add_argument("login", help="Login name.")
        parser.add_argument("key", help="Secret key label to delete.")
        ns = self._parse(parser, args)

        # Mandated by FR-10: require unlock so unauthenticated local users cannot mask secrets
        self._session.require_unlocked()
        login = require_login_by_name(self._session.conn, str(ns.login))
        secret_key = str(ns.key)

        active = get_single_active_secret(self._session.conn, login.id, secret_key)
        if active is None:
            raise _secret_not_found_error(secret_key)

        tomb = append_tombstone(
            self._session.conn,
            login_id=login.id,
            secret_key=secret_key,
        )
        self._println(
            f"Deleted secret {secret_key!r} under {login.name!r} "
            f"(tombstone revision id={tomb.id} at {tomb.created_at})."
        )

    def _cmd_history(self, args: list[str]) -> None:
        parser = self._make_parser(
            "history",
            "Display full chronological revision history (including [DELETED] tombstones).",
        )
        parser.add_argument("login", help="Login name.")
        parser.add_argument("key", nargs="?", default=None, help="Optional secret key.")
        ns = self._parse(parser, args)

        login = require_login_by_name(self._session.conn, str(ns.login))
        key_filter: str | None = str(ns.key) if ns.key is not None else None
        key_buf = self._session.require_unlocked()

        records = get_secret_history(self._session.conn, login.id, key_filter)
        self._render_history_records(login.id, login.name, records, key_buf)

    def _cmd_passwd(self, args: list[str]) -> None:
        parser = self._make_parser(
            "passwd",
            "Change the Master Password while preserving all historical revisions.",
        )
        self._parse(parser, args, forbid_extra_secret_hint=True)

        try:
            current_pw = self._password_prompter("Current Master Password: ")
            new_pw = self._password_prompter("New Master Password: ")
            confirm_pw = self._password_prompter("Confirm New Master Password: ")
        except (EOFError, KeyboardInterrupt) as exc:
            raise SessionError("Master password rotation cancelled.") from exc

        if not new_pw:
            raise ValueError("New master password must not be empty.")
        if not hmac.compare_digest(new_pw, confirm_pw):
            raise ValueError("New master passwords did not match.")

        rotated = self._session.rotate_master_password(current_pw, new_pw)
        self._println(
            f"Master password updated. Re-encrypted {rotated} historical secret revision(s)."
        )

    def _cmd_backup(self, args: list[str]) -> None:
        parser = self._make_parser(
            "backup",
            "Export a consistent backup of the SQLite vault (0600 permissions).",
        )
        parser.add_argument("dest_path", type=Path, help="Destination backup file path.")
        ns = self._parse(parser, args)

        dest = backup_vault_db(self._session.conn, Path(ns.dest_path))
        self._println(f"Vault backup written to {dest} (permissions 0600).")

    def _cmd_export(self, args: list[str]) -> None:
        parser = self._make_parser(
            "export",
            "Export all logins and latest active secrets in cleartext JSON (0600 permissions).",
        )
        parser.add_argument("dest_path", type=Path, help="Destination JSON file path.")
        ns = self._parse(parser, args)

        dest_target = Path(ns.dest_path)
        key_buf = self._session.require_unlocked()
        try:
            answer = self._confirm_prompter(
                f"WARNING: Export all logins and active secrets IN CLEARTEXT to "
                f"'{dest_target}'? [y/N]: "
            )
        except (EOFError, KeyboardInterrupt):
            self._println("Export cancelled.")
            return

        if answer.strip().lower() not in {"y", "yes"}:
            self._println("Export cancelled.")
            return

        dest = export_vault_json(self._session.conn, key_buf, dest_target)
        self._println(f"Cleartext JSON export written to {dest} (permissions 0600).")

    def _cmd_import(self, args: list[str]) -> None:
        parser = self._make_parser(
            "import",
            "Leniently merge logins and append secrets from a JSON file into the vault.",
        )
        parser.add_argument("src_path", type=Path, help="Source JSON file path.")
        ns = self._parse(parser, args)

        src_target = Path(ns.src_path)
        key_buf = self._session.require_unlocked()
        summary = import_vault_json(
            self._session.conn,
            key_buf,
            src_target,
            now_provider=lambda: (
                self._now_fn()
                .astimezone(timezone.utc)
                .isoformat(timespec="microseconds")
            ),
        )
        self._println(
            f"Imported from {summary.source_path}: "
            f"{summary.logins_created} login(s) created, "
            f"{summary.logins_existing} existing login(s) preserved, "
            f"{summary.secrets_imported} secret revision(s) appended."
        )

    def _cmd_lock(self, args: list[str]) -> None:
        parser = self._make_parser(
            "lock",
            "Immediately zero cached master key and clear vault secret from clipboard.",
        )
        self._parse(parser, args)
        self._session.lock(clear_clipboard=True)
        self._println("Vault locked.")

    def _cmd_timeout(self, args: list[str]) -> None:
        parser = self._make_parser(
            "timeout",
            "Display or update the session idle auto-lock timeout in seconds.",
        )
        parser.add_argument(
            "seconds",
            nargs="?",
            type=float,
            default=None,
            help="New idle timeout in seconds (must be > 0).",
        )
        ns = self._parse(parser, args)

        if ns.seconds is None:
            self._println(
                f"Idle timeout: {self._session.timeout_seconds:g}s "
                f"(status: {'unlocked' if self._session.is_unlocked else 'locked'})."
            )
            return

        self._session.set_timeout(float(ns.seconds))
        self._println(f"Idle timeout set to {self._session.timeout_seconds:g}s.")


def _secret_not_found_error(secret_key: str) -> DatabaseError:
    """Construct a consistent 'Secret not found' error per FR-11."""
    return DatabaseError(f"Secret not found: {secret_key!r}")
