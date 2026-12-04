"""Typer command-line interface (``triage``)."""

from __future__ import annotations

import asyncio
import codecs
import json
import sys
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer
from pydantic import TypeAdapter
from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text
from typer.core import TyperGroup

from ioc_triage import __version__
from ioc_triage.config import load_settings
from ioc_triage.config_cli import config_app, setup_cmd
from ioc_triage.engine.cache import Cache
from ioc_triage.engine.runner import Runner
from ioc_triage.extract import Allowlist, extract
from ioc_triage.models import Indicator, SourceResult, SourceStatus
from ioc_triage.sources.base import Source, SourceOptions
from ioc_triage.sources.registry import build_sources
from ioc_triage.storage import Database, SchemaTooNewError, default_db_path

DEFAULT_COMMAND = "scan"
# Options the top-level group itself understands; anything else goes to the default command.
_GROUP_OPTIONS = frozenset({"--help", "--version", "-V"})


class DefaultCommandGroup(TyperGroup):
    """Lets a bare ``triage "text"`` (or ``triage -f file``) mean ``triage scan ...``.

    If the first argument is neither a subcommand name nor a group option, ``scan`` is put in
    front. To scan text that is exactly a subcommand's name, write ``triage scan extract``.
    """

    def parse_args(self, ctx: Any, args: list[str]) -> list[str]:
        if args and args[0] not in self.commands and args[0] not in _GROUP_OPTIONS:
            args = [DEFAULT_COMMAND, *args]
        return super().parse_args(ctx, args)


app = typer.Typer(
    name="triage",
    cls=DefaultCommandGroup,
    help=(
        "Extract indicators from alert text and triage them against free intel sources.\n\n"
        'A bare `triage "TEXT"` is short for `triage scan "TEXT"`.'
    ),
    no_args_is_help=True,
    add_completion=False,
)

_INDICATORS = TypeAdapter(list[Indicator])
_RESULTS = TypeAdapter(list[SourceResult])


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


TextArg = Annotated[str | None, typer.Argument(help="Text to scan. Omit to use --file or stdin.")]
FileOpt = Annotated[
    Path | None,
    typer.Option("--file", "-f", help="Read text from this file ('-' for stdin)."),
]
AllowOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--allow",
        "-a",
        help="Never report this domain (and its subdomains), IP or CIDR. Repeatable.",
    ),
]
AllowlistOpt = Annotated[
    Path | None,
    typer.Option(
        "--allowlist",
        help="File of allowlist entries, one per line ('#' starts a comment).",
        exists=True,
        dir_okay=False,
    ),
]
NoDerivedOpt = Annotated[
    bool,
    typer.Option("--no-derived", help="Don't add email domains and URL hosts."),
]


def _load_indicators(
    text: str | None,
    file: Path | None,
    allow: list[str] | None,
    allowlist_file: Path | None,
    no_derived: bool,
) -> list[Indicator]:
    content = _read_input(text, file)
    entries = list(allow or [])
    if allowlist_file is not None:
        entries += allowlist_file.read_text(encoding="utf-8-sig").splitlines()
    return extract(content, allowlist=Allowlist(entries), derived=not no_derived)


@app.command("extract")
def extract_cmd(
    text: TextArg = None,
    file: FileOpt = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON instead of a table.")] = False,
    allow: AllowOpt = None,
    allowlist_file: AllowlistOpt = None,
    no_derived: NoDerivedOpt = False,
) -> None:
    """Extract indicators (hashes, IPs, domains, URLs, emails) from text. Works offline."""
    indicators = _load_indicators(text, file, allow, allowlist_file, no_derived)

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


# --- scan ----------------------------------------------------------------------------------

_STATUS_STYLE: dict[SourceStatus, tuple[str, str]] = {
    SourceStatus.OK: ("found", "green"),
    SourceStatus.NOT_FOUND: ("not seen", "dim"),
    SourceStatus.SKIPPED_NO_KEY: ("no key", "yellow"),
    SourceStatus.UNSUPPORTED: ("unsupported", "dim"),
    SourceStatus.RATE_LIMITED: ("rate limited", "yellow"),
    SourceStatus.QUOTA_EXHAUSTED: ("quota used up", "yellow"),
    SourceStatus.ERROR: ("error", "red"),
}


def _http_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=httpx.Timeout(20.0, connect=10.0),
        headers={"User-Agent": f"ioc-triage/{__version__}"},
        follow_redirects=False,
    )


def _result_row(result: SourceResult, ind_width: int) -> Table:
    label, style = _STATUS_STYLE[result.status]
    row = Table.grid(padding=(0, 1))
    row.add_column(width=13, no_wrap=True)
    row.add_column(width=ind_width, no_wrap=True, overflow="ellipsis")
    row.add_column(width=12, no_wrap=True)
    row.add_column(overflow="fold")
    detail = Text(result.summary or result.error or "")
    if result.queried_as:
        detail.append(f" (queried as {result.queried_as})", style="dim")
    if result.from_cache:
        detail.append(" (cached)", style="dim")
    row.add_row(
        Text(label, style=style),
        Text(result.indicator.value),
        Text(result.source, style="cyan"),
        detail,
    )
    return row


FullUrlsOpt = Annotated[
    bool,
    typer.Option(
        "--full-urls",
        help="Send URLs with their query string and fragment (stripped by default).",
    ),
]


@app.command("scan")
def scan_cmd(
    text: TextArg = None,
    file: FileOpt = None,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print the results as JSON when done.")
    ] = False,
    allow: AllowOpt = None,
    allowlist_file: AllowlistOpt = None,
    no_derived: NoDerivedOpt = False,
    full_urls: FullUrlsOpt = False,
    refresh: Annotated[
        bool,
        typer.Option("--refresh", help="Ignore cached answers (fresh answers are still cached)."),
    ] = False,
    no_cache: Annotated[
        bool, typer.Option("--no-cache", help="Neither read nor write the local cache.")
    ] = False,
) -> None:
    """Extract indicators and look each one up in every source that supports it.

    Results print as they arrive. Answers are cached locally, so a repeat scan is instant.
    Sources without a configured key are skipped; see `triage setup`.
    """
    settings = load_settings()
    if allowlist_file is None:
        allowlist_file = settings.allowlist_file
    indicators = _load_indicators(text, file, allow, allowlist_file, no_derived)
    console = Console(highlight=False)
    options = SourceOptions(full_urls=full_urls or settings.full_urls)

    with _open_cache(no_cache) as cache:
        _scan(
            indicators,
            cache,
            keys=settings.keys(),
            options=options,
            read_cache=not refresh,
            as_json=as_json,
            console=console,
        )


@contextmanager
def _open_cache(disabled: bool) -> Iterator[Cache | None]:
    if disabled:
        yield None
        return
    try:
        db = Database(default_db_path())
    except SchemaTooNewError as exc:
        raise typer.BadParameter(str(exc)) from exc
    try:
        yield Cache(db)
    finally:
        db.close()


def _scan(
    indicators: list[Indicator],
    cache: Cache | None,
    *,
    keys: Mapping[str, str | None],
    options: SourceOptions,
    read_cache: bool,
    as_json: bool,
    console: Console,
) -> None:
    if as_json:
        results = asyncio.run(_scan_async(indicators, cache, keys, options, read_cache, None))
        typer.echo(json.dumps(_RESULTS.dump_python(results, mode="json"), indent=2))
        return
    if not indicators:
        console.print("No indicators found.")
        return
    results = asyncio.run(_scan_async(indicators, cache, keys, options, read_cache, console))
    shown = [r for r in results if r.status != SourceStatus.SKIPPED_NO_KEY]
    if not shown:
        return
    counts = Counter(r.status for r in shown)
    cached = sum(r.from_cache for r in shown)
    # Fixed status order (not arrival order), so the line reads the same on every run.
    parts = [f"{counts[st]} {label}" for st, (label, _) in _STATUS_STYLE.items() if counts[st]]
    console.print(
        Text(f"{len(shown)} result(s): {', '.join(parts)}; {cached} from cache", style="bold")
    )


async def _scan_async(
    indicators: list[Indicator],
    cache: Cache | None,
    keys: Mapping[str, str | None],
    options: SourceOptions,
    read_cache: bool,
    console: Console | None,
) -> list[SourceResult]:
    """Run the lookups. With a console, print a header and each result as it arrives.
    Sources skipped for want of a key are named in the header, not printed per indicator."""
    async with _http_client() as client:
        sources = build_sources(client, keys, options=options)
        runner = Runner(sources, cache, read_cache=read_cache)
        if console is None:
            return await runner.collect(indicators)

        def applies(src: Source) -> bool:
            return any(src.supports_indicator(i) for i in indicators)

        active = [s for s in sources if s.enabled()]
        skipped = [s.display_name for s in sources if not s.enabled() and applies(s)]
        total = Runner.plan(active, indicators)
        used = [s.display_name for s in active if applies(s)]
        uncovered = Counter(
            i.type.value for i in indicators if not any(s.supports_indicator(i) for s in sources)
        )
        console.print(
            f"{len(indicators)} indicator(s), {total} lookup(s)"
            + (f" via {', '.join(used)}" if used else "")
        )
        if skipped:
            console.print(
                Text(
                    f"Skipped (no API key): {', '.join(skipped)}. Run `triage setup` to add keys.",
                    style="yellow",
                )
            )
        if uncovered:
            kinds = ", ".join(f"{n} {kind}" for kind, n in sorted(uncovered.items()))
            console.print(Text(f"No source for these yet: {kinds}", style="dim"))
        if total == 0:
            return await runner.collect(indicators)

        covered = [i for i in indicators if any(s.supports_indicator(i) for s in active)]
        ind_width = min(45, max(len(i.value) for i in covered))
        results: list[SourceResult] = []
        with Progress(
            SpinnerColumn(),
            TextColumn("Looking up"),
            BarColumn(),
            MofNCompleteColumn(),
            console=console,
            transient=True,
        ) as progress:
            task = progress.add_task("lookups", total=total)
            async for result in runner.run(indicators):
                results.append(result)
                if result.status == SourceStatus.SKIPPED_NO_KEY:
                    continue
                progress.console.print(_result_row(result, ind_width))
                progress.advance(task)
        return results


app.add_typer(config_app, name="config")
app.command("setup")(setup_cmd)
