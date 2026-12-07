"""``ioc-scanner config ...`` and ``ioc-scanner setup``: show settings and manage API keys.

Keys are stored in the OS keyring (the optional ``[keyring]`` extra) and never printed in full.
"""

from __future__ import annotations

import asyncio
import sys
import webbrowser
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from ioc_scanner.config import (
    DOTENV_PATH,
    KEYS,
    KeyringUnavailableError,
    KeySpec,
    config_path,
    key_origins,
    key_spec,
    keyring_available,
    keyring_delete,
    keyring_set,
    load_settings,
    mask,
)
from ioc_scanner.engine.cache import Cache
from ioc_scanner.sources.registry import available_sources
from ioc_scanner.storage import Database, SchemaTooNewError, default_db_path

config_app = typer.Typer(
    help="Show settings and manage API keys.", no_args_is_help=True, add_completion=False
)


def _spec_or_fail(name: str) -> KeySpec:
    try:
        return key_spec(name)
    except KeyError as exc:
        raise typer.BadParameter(str(exc.args[0])) from exc


def _quota_today() -> dict[str, int]:
    path = default_db_path()
    if not path.exists():
        return {}
    try:
        db = Database(path)
    except SchemaTooNewError:
        return {}
    try:
        cache = Cache(db)
        used: dict[str, int] = {}
        for cls in available_sources():
            if cls.rate.per_day is not None:
                used[cls.name] = asyncio.run(cache.quota_used(cls.name))
        return used
    finally:
        db.close()


@config_app.command("show")
def show_cmd() -> None:
    """Show each source, whether its key is set (masked) and where it comes from."""
    console = Console(highlight=False)
    settings = load_settings()
    keys = settings.keys()
    origins = key_origins()
    quota = _quota_today()

    table = Table(title="Sources")
    table.add_column("Source", style="cyan", no_wrap=True)
    table.add_column("Key setting", no_wrap=True)
    table.add_column("Status")
    table.add_column("From", style="dim")
    table.add_column("Quota today", justify="right")
    for cls in available_sources():
        setting = cls.key_setting
        if setting is None:
            status = Text("no key needed", style="green")
            origin = ""
        elif keys.get(setting):
            status = Text(f"set {mask(keys[setting])}", style="green")
            origin = origins.get(setting) or ""
        else:
            spec = next((k for k in KEYS if k.setting == setting), None)
            optional = spec is not None and spec.aliases[0] == "greynoise"
            status = Text(
                "not set (works keyless)" if optional else "not set: skipped",
                style="dim" if optional else "yellow",
            )
            origin = ""
        limit = cls.rate.per_day
        used = f"{quota.get(cls.name, 0)}/{limit}" if limit is not None else ""
        table.add_row(cls.display_name, setting or "", status, origin, used)
    console.print(table)

    cfg = config_path()
    lines = [
        f"Config file: {cfg}" + ("" if cfg.exists() else " (not created)"),
        f".env file:   {DOTENV_PATH.resolve()}" + ("" if DOTENV_PATH.exists() else " (none)"),
        f"Database:    {default_db_path()}",
        "Keyring:     "
        + ("available" if keyring_available() else "not installed (ioc-scanner[keyring])"),
        f"Full URLs:   {'on' if settings.full_urls else 'off (query and fragment stripped)'}",
    ]
    if settings.rules_file:
        lines.append(f"Rules file:  {settings.rules_file}")
    if settings.allowlist_file:
        lines.append(f"Allowlist:   {settings.allowlist_file}")
    for line in lines:
        console.print(Text(line))


def _read_secret(prompt: str) -> str:
    if not sys.stdin.isatty():
        return sys.stdin.readline().strip()
    return str(typer.prompt(prompt, hide_input=True, default="", show_default=False)).strip()


@config_app.command("set-key")
def set_key_cmd(
    name: Annotated[str, typer.Argument(help="vt, abuseipdb, abusech (or urlhaus), greynoise")],
) -> None:
    """Store an API key in the OS keyring. The key is read without echo (or from stdin)."""
    spec = _spec_or_fail(name)
    value = _read_secret(f"{spec.label} key")
    if not value:
        typer.echo("No key given; nothing stored.")
        raise typer.Exit(1)
    try:
        keyring_set(spec.setting, value)
    except KeyringUnavailableError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"Stored {spec.label} key {mask(value)} in the keyring as {spec.setting}.")
    origin = key_origins().get(spec.setting)
    if origin not in (None, "keyring"):
        typer.echo(f"Note: a key from {origin} takes priority over the keyring.")


@config_app.command("delete-key")
def delete_key_cmd(
    name: Annotated[str, typer.Argument(help="vt, abuseipdb, abusech (or urlhaus), greynoise")],
) -> None:
    """Remove an API key from the OS keyring."""
    spec = _spec_or_fail(name)
    try:
        removed = keyring_delete(spec.setting)
    except KeyringUnavailableError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"Removed {spec.setting} from the keyring." if removed else "No key was stored.")


def setup_cmd() -> None:
    """Walk through each source's free key: open the signup page, paste the key, store it in
    the OS keyring. Every key is optional; press Enter to skip one."""
    console = Console(highlight=False)
    if not keyring_available():
        console.print(
            "The keyring package isn't installed, so keys can't be stored securely here.\n"
            "Install ioc-scanner[keyring], or set these in your environment or a .env file:"
        )
        for spec in KEYS:
            console.print(Text(f"  {spec.setting}    {spec.label}: {spec.signup_url}"))
        raise typer.Exit(1)

    keys = load_settings().keys()
    origins = key_origins()
    console.print(
        "Each user brings their own free keys and follows each source's terms. "
        "The tool works with none of them.\n"
    )
    for spec in KEYS:
        console.print(Text(spec.label, style="bold cyan"))
        console.print(Text(f"  {spec.note}"))
        current = keys.get(spec.setting)
        if current:
            console.print(
                Text(f"  Current key: {mask(current)} (from {origins.get(spec.setting)})")
            )
            if not typer.confirm("  Replace it?", default=False):
                console.print()
                continue
        if typer.confirm(f"  Open {spec.signup_url} in your browser?", default=False):
            webbrowser.open(spec.signup_url)
        value = str(
            typer.prompt(
                "  Paste the key (Enter to skip)", hide_input=True, default="", show_default=False
            )
        ).strip()
        if value:
            keyring_set(spec.setting, value)
            console.print(Text(f"  Stored {mask(value)} in the keyring.", style="green"))
        else:
            console.print(Text("  Skipped.", style="dim"))
        console.print()
    console.print("Done. `ioc-scanner config show` lists what is set.")
