"""Typer command-line interface (``triage``)."""

from __future__ import annotations

import codecs
import json
import sys
from pathlib import Path
from typing import Annotated

import typer
from pydantic import TypeAdapter
from rich.console import Console
from rich.table import Table
from rich.text import Text

from ioc_triage import __version__
from ioc_triage.extract import Allowlist, extract
from ioc_triage.models import Indicator

app = typer.Typer(
    name="triage",
    help="Extract indicators from alert text and triage them against free intel sources.",
    no_args_is_help=True,
    add_completion=False,
)

_INDICATORS = TypeAdapter(list[Indicator])


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"ioc-triage {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """IOC Triage Workbench."""


def decode_input(data: bytes) -> str:
    """Decode file/stdin bytes: honour UTF-16/UTF-8 BOMs (PowerShell writes UTF-16), else
    UTF-8 with replacement characters for anything undecodable."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16")
    return data.decode("utf-8-sig", errors="replace")


def _read_input(text: str | None, file: Path | None) -> str:
    if text is not None and file is not None:
        raise typer.BadParameter("Give either TEXT or --file, not both.")
    if text is not None:
        return text
    if file is not None:
        if str(file) == "-":
            return decode_input(sys.stdin.buffer.read())
        try:
            return decode_input(file.read_bytes())
        except OSError as exc:
            raise typer.BadParameter(f"Cannot read {file}: {exc.strerror}") from exc
    if not sys.stdin.isatty():
        return decode_input(sys.stdin.buffer.read())
    raise typer.BadParameter("Give some TEXT, --file PATH, or pipe text on stdin.")


@app.command("extract")
def extract_cmd(
    text: Annotated[
        str | None, typer.Argument(help="Text to scan. Omit to use --file or stdin.")
    ] = None,
    file: Annotated[
        Path | None,
        typer.Option("--file", "-f", help="Read text from this file ('-' for stdin)."),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON instead of a table.")] = False,
    allow: Annotated[
        list[str] | None,
        typer.Option(
            "--allow",
            "-a",
            help="Never report this domain (and its subdomains), IP or CIDR. Repeatable.",
        ),
    ] = None,
    allowlist_file: Annotated[
        Path | None,
        typer.Option(
            "--allowlist",
            help="File of allowlist entries, one per line ('#' starts a comment).",
            exists=True,
            dir_okay=False,
        ),
    ] = None,
    no_derived: Annotated[
        bool,
        typer.Option("--no-derived", help="Don't add email domains and URL hosts."),
    ] = False,
) -> None:
    """Extract indicators (hashes, IPs, domains, URLs, emails) from text. Works offline."""
    content = _read_input(text, file)
    entries = list(allow or [])
    if allowlist_file is not None:
        entries += allowlist_file.read_text(encoding="utf-8-sig").splitlines()
    indicators = extract(content, allowlist=Allowlist(entries), derived=not no_derived)

    if as_json:
        # ensure_ascii keeps output safe on any console code page; JSON readers decode it.
        typer.echo(json.dumps(_INDICATORS.dump_python(indicators, mode="json"), indent=2))
        return

    console = Console()
    if not indicators:
        console.print("No indicators found.")
        return
    table = Table(title=f"{len(indicators)} indicator(s)")
    table.add_column("Type", style="cyan", no_wrap=True)
    table.add_column("Value", overflow="fold")
    table.add_column("As written", overflow="fold", style="dim")
    table.add_column("Derived from", overflow="fold", style="dim")
    for ind in indicators:
        # Text(), not str: defanged input is full of [brackets] Rich would read as markup.
        table.add_row(
            Text(ind.type.value),
            Text(ind.value),
            Text(ind.original if ind.original != ind.value else ""),
            Text(ind.derived_from or ""),
        )
    console.print(table)
