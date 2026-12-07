"""``ioc-scanner history list`` and ``ioc-scanner history clear``."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from ioc_scanner.history import History
from ioc_scanner.storage import Database, SchemaTooNewError, default_db_path

history_app = typer.Typer(
    help=(
        "Past scans saved in the local database, including the text you scanned. "
        "Scans with --no-cache are not saved."
    ),
    no_args_is_help=True,
)


@contextmanager
def _history() -> Iterator[History | None]:
    path = default_db_path()
    if not path.exists():
        yield None
        return
    try:
        db = Database(path)
    except SchemaTooNewError as exc:
        raise typer.BadParameter(str(exc)) from exc
    try:
        yield History(db)
    finally:
        db.close()


@history_app.command("list")
def list_cmd(
    limit: Annotated[int, typer.Option("--limit", "-n", min=1, help="How many to show.")] = 20,
) -> None:
    """List recent scans, newest first."""
    console = Console(highlight=False)
    with _history() as history:
        runs = history.list(limit=limit) if history else []
        total = history.count() if history else 0
    if not runs:
        console.print("No saved scans.")
        return
    table = Table(title=f"{len(runs)} of {total} saved scan(s)")
    table.add_column("When (UTC)", no_wrap=True)
    table.add_column("Indicators", justify="right")
    table.add_column("Verdicts", min_width=20)
    table.add_column("Input", overflow="ellipsis", no_wrap=True, max_width=60)
    for r in runs:
        table.add_row(
            Text(r.created_at.strftime("%Y-%m-%d %H:%M")),
            Text(str(r.indicator_count)),
            Text(r.tally_text()),
            Text(r.preview),
        )
    console.print(table)
    console.print(Text(f"Database: {default_db_path()}", style="dim"))


@history_app.command("clear")
def clear_cmd(
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask for confirmation.")] = False,
) -> None:
    """Delete every saved scan and the text that was scanned. The lookup cache is kept."""
    with _history() as history:
        total = history.count() if history else 0
        if history is None or total == 0:
            typer.echo("No saved scans.")
            return
        if not yes and not typer.confirm(f"Delete all {total} saved scan(s)?", default=False):
            typer.echo("Nothing deleted.")
            raise typer.Exit(1)
        deleted = history.clear()
    typer.echo(f"Deleted {deleted} saved scan(s).")
