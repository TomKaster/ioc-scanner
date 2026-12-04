"""Typer command-line interface (``triage``)."""

from __future__ import annotations

import asyncio
import codecs
import json
import sys
import uuid
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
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
from ioc_triage.export import FORMATS as EXPORT_FORMATS
from ioc_triage.export import render as render_export
from ioc_triage.extract import Allowlist, extract
from ioc_triage.hashing import FileHashes, hash_file, human_size
from ioc_triage.models import (
    Indicator,
    IndicatorType,
    ReasonSeverity,
    Run,
    SourceResult,
    SourceStatus,
    Verdict,
    VerdictLevel,
)
from ioc_triage.sources.base import (
    QuotaExhausted,
    RateLimited,
    Source,
    SourceError,
    SourceOptions,
)
from ioc_triage.sources.registry import build_sources
from ioc_triage.sources.virustotal import QUOTA_RETRY_AFTER, VirusTotal
from ioc_triage.storage import Database, SchemaTooNewError, default_db_path
from ioc_triage.verdict import RulesError, RuleSet, load_rules, score_all
from ioc_triage.verdict.rules import default_rules_text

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


RulesOpt = Annotated[
    Path | None,
    typer.Option(
        "--rules",
        help="Verdict rules file merged over the defaults (see `triage rules`).",
        exists=True,
        dir_okay=False,
    ),
]


@app.command("scan")
def scan_cmd(
    text: TextArg = None,
    file: FileOpt = None,
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Same as --format json."),
    ] = False,
    fmt: Annotated[
        str | None,
        typer.Option(
            "--format",
            help="md (ticket-ready Markdown), txt, csv or json. Printed instead of the table, "
            "or written to --output.",
            case_sensitive=False,
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Write the export to this file (format from --format or the file extension; "
            "default md). The table still prints.",
            dir_okay=False,
        ),
    ] = None,
    defang_opt: Annotated[
        bool | None,
        typer.Option(
            "--defang/--no-defang",
            help="Defang indicators in the export (default: on for md and txt, off for csv "
            "and json).",
            show_default=False,
        ),
    ] = None,
    hash_files: Annotated[
        list[Path] | None,
        typer.Option(
            "--hash-file",
            help="Hash this local file (MD5, SHA-1, SHA-256) and look up its SHA-256. "
            "The file itself is never sent unless you add --upload. Repeatable.",
            exists=True,
            dir_okay=False,
            readable=True,
        ),
    ] = None,
    upload: Annotated[
        bool,
        typer.Option(
            "--upload",
            help="With --hash-file: offer to upload each file VirusTotal has never seen. "
            "Each upload needs you to type 'upload'.",
        ),
    ] = False,
    allow: AllowOpt = None,
    allowlist_file: AllowlistOpt = None,
    no_derived: NoDerivedOpt = False,
    full_urls: FullUrlsOpt = False,
    rules_file: RulesOpt = None,
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Don't print each source's answer as it arrives."),
    ] = False,
    refresh: Annotated[
        bool,
        typer.Option("--refresh", help="Ignore cached answers (fresh answers are still cached)."),
    ] = False,
    no_cache: Annotated[
        bool, typer.Option("--no-cache", help="Neither read nor write the local cache.")
    ] = False,
) -> None:
    """Extract indicators, look each one up in every source that supports it, and give one
    verdict per indicator with its reasons.

    Each source's answer prints as it arrives, then the verdict table. Answers are cached
    locally, so a repeat scan is instant. Sources without a key are skipped; see `triage setup`.
    """
    export_fmt = _export_format(fmt, as_json, output)
    to_stdout = export_fmt is not None and output is None
    if upload and not hash_files:
        raise typer.BadParameter("--upload only works with --hash-file", param_hint="--upload")
    if upload and to_stdout:
        raise typer.BadParameter(
            "--upload asks for confirmation, which can't share stdout with an export; "
            "write the export with -o instead",
            param_hint="--upload",
        )
    settings = load_settings()
    vt_key = settings.keys().get(VirusTotal.key_setting or "")
    if upload and not vt_key:
        raise typer.BadParameter(
            "--upload needs a VirusTotal key (see `triage setup`)", param_hint="--upload"
        )
    rules = _load_rules_or_fail(rules_file or settings.rules_file)
    if allowlist_file is None:
        allowlist_file = settings.allowlist_file
    files = _hash_files(hash_files or [])
    indicators: list[Indicator] = []
    if not files or text is not None or file is not None:
        indicators = _load_indicators(text, file, allow, allowlist_file, no_derived)
    known = {i.key for i in indicators}
    for fh in files:
        hashed = _file_indicator(fh)
        if hashed.key not in known:
            known.add(hashed.key)
            indicators.append(hashed)
    console = Console(highlight=False)
    if files and not to_stdout:
        _print_file_hashes(files, console)
    options = SourceOptions(full_urls=full_urls or settings.full_urls)

    if not indicators and not to_stdout:
        console.print("No indicators found.")
        if output is None:
            return
    with _open_cache(no_cache) as cache:
        live = None if (to_stdout or quiet) else console
        results, names = asyncio.run(
            _scan_async(indicators, cache, settings.keys(), options, not refresh, live)
        )
    run = _make_run(indicators, results, rules, names)

    if to_stdout:
        assert export_fmt is not None
        _emit(render_export(run, export_fmt, names, defang=defang_opt))
        return
    if live is not None:
        _print_counts(results, console)
    if indicators:
        _print_verdicts(run, console, names)
    if output is not None and export_fmt is not None:
        _write_export(output, render_export(run, export_fmt, names, defang=defang_opt))
        console.print(Text(f"Wrote {export_fmt} to {output}", style="bold"))
    if upload and vt_key:
        with _open_cache(no_cache) as cache:
            _offer_uploads(files, results, vt_key, cache, console)


# --- local files (M7) -----------------------------------------------------------------------

UPLOAD_WORD = "upload"


def _hash_files(paths: list[Path]) -> list[FileHashes]:
    out: list[FileHashes] = []
    for path in paths:
        try:
            out.append(hash_file(path))
        except OSError as exc:
            raise typer.BadParameter(
                f"Cannot read {path}: {exc.strerror}", param_hint="--hash-file"
            ) from exc
    return out


def _file_indicator(fh: FileHashes) -> Indicator:
    return Indicator(type=IndicatorType.SHA256, value=fh.sha256, original=fh.path.name)


def _print_file_hashes(files: list[FileHashes], console: Console) -> None:
    for fh in files:
        console.print(Text(f"{fh.path} ({human_size(fh.size)})", style="bold"))
        console.print(Text(f"  MD5     {fh.md5}\n  SHA-1   {fh.sha1}\n  SHA-256 {fh.sha256}"))


def _offer_uploads(
    files: list[FileHashes],
    results: list[SourceResult],
    api_key: str,
    cache: Cache | None,
    console: Console,
) -> None:
    """Decision 4: only files VirusTotal answered "not found" for, one typed confirmation
    each, no batch and no way to skip the question."""
    vt_status = {
        r.indicator.value: r.status
        for r in results
        if r.source == VirusTotal.name and r.indicator.type == IndicatorType.SHA256
    }
    done: set[str] = set()
    for fh in files:
        if fh.sha256 in done:
            continue
        done.add(fh.sha256)
        status = vt_status.get(fh.sha256)
        if status == SourceStatus.OK:
            console.print(Text(f"{fh.path.name}: already known to VirusTotal, not uploading."))
            continue
        if status != SourceStatus.NOT_FOUND:
            why = status.value.replace("_", " ") if status else "no answer"
            console.print(
                Text(
                    f"{fh.path.name}: not uploading, because VirusTotal's lookup didn't come back "
                    f"'not found' ({why}). Scan again once it answers.",
                    style="yellow",
                )
            )
            continue
        console.print()
        console.print(
            Text(
                f"{fh.path} ({human_size(fh.size)}) is not known to VirusTotal.\n"
                "Uploading shares the file with VirusTotal and its community: paying VirusTotal "
                "subscribers can download it. Don't upload anything that may hold confidential, "
                "personal or customer data.",
                style="yellow",
            )
        )
        try:
            answer = typer.prompt(
                f"Type '{UPLOAD_WORD}' to upload {fh.path.name}, or press Enter to skip",
                default="",
                show_default=False,
            )
        except typer.Abort:
            console.print("No answer; nothing more will be uploaded.")
            return
        if answer.strip() != UPLOAD_WORD:
            console.print(f"Skipped {fh.path.name}.")
            continue
        try:
            analysis = asyncio.run(_upload_async(fh, api_key, cache, console))
        except SourceError as exc:
            console.print(Text(f"Upload of {fh.path.name} failed: {exc}", style="red"))
            continue
        except OSError as exc:
            console.print(Text(f"Cannot read {fh.path}: {exc.strerror}", style="red"))
            continue
        console.print(
            Text(
                f"Uploaded {fh.path.name} (analysis {analysis}). Analysis usually takes a few "
                f"minutes; then run: triage {fh.sha256}",
                style="green",
            )
        )
        console.print(Text(f"https://www.virustotal.com/gui/file/{fh.sha256}", style="dim"))


async def _upload_async(fh: FileHashes, api_key: str, cache: Cache | None, console: Console) -> str:
    async with _http_client() as client:
        vt = VirusTotal(client, api_key)
        for attempt in range(2):
            limit = vt.rate.per_day
            if cache is not None and limit and not await cache.try_consume_quota(vt.name, limit):
                raise QuotaExhausted(f"daily quota of {limit} used up (resets 00:00 UTC)")
            try:
                analysis = await vt.upload(fh.path)
            except RateLimited as exc:
                if attempt:
                    raise
                wait = exc.retry_after or QUOTA_RETRY_AFTER
                console.print(f"VirusTotal rate limit; waiting {wait:.0f} s before retrying.")
                await _sleep(wait)
                continue
            if cache is not None:
                # The cached "not found" is now wrong; the next scan should ask again.
                await cache.forget(vt.name, IndicatorType.SHA256, fh.sha256)
            return analysis
    raise AssertionError("unreachable")


_sleep = asyncio.sleep


def _export_format(fmt: str | None, as_json: bool, output: Path | None) -> str | None:
    """The export format, or None for the plain console table."""
    if as_json:
        if fmt not in (None, "json"):
            raise typer.BadParameter("--json and --format disagree", param_hint="--format")
        fmt = "json"
    if fmt is None and output is not None:
        fmt = _SUFFIX_FORMATS.get(output.suffix.lower(), "md")
    if fmt is not None:
        fmt = fmt.lower()
        if fmt not in EXPORT_FORMATS:
            choices = ", ".join(EXPORT_FORMATS)
            raise typer.BadParameter(f"{fmt!r} is not one of {choices}", param_hint="--format")
    return fmt


_SUFFIX_FORMATS = {".md": "md", ".markdown": "md", ".txt": "txt", ".csv": "csv", ".json": "json"}


def _write_export(path: Path, content: str) -> None:
    try:
        # utf-8-sig for CSV so Excel reads non-ASCII correctly; plain UTF-8 otherwise.
        encoding = "utf-8-sig" if path.suffix.lower() == ".csv" else "utf-8"
        path.write_text(content, encoding=encoding, newline="")
    except OSError as exc:
        raise typer.BadParameter(f"Cannot write {path}: {exc.strerror}") from exc


def _emit(content: str) -> None:
    """Print export text even on a console code page that can't encode all of it."""
    try:
        sys.stdout.write(content)
    except UnicodeEncodeError:
        encoding = sys.stdout.encoding or "ascii"
        sys.stdout.write(content.encode(encoding, errors="replace").decode(encoding))
    sys.stdout.flush()


def _load_rules_or_fail(path: Path | None) -> RuleSet:
    try:
        return load_rules(path)
    except RulesError as exc:
        raise typer.BadParameter(str(exc), param_hint="--rules") from exc


def _make_run(
    indicators: list[Indicator],
    results: list[SourceResult],
    rules: RuleSet,
    names: dict[str, str],
) -> Run:
    return Run(
        id=uuid.uuid4().hex,
        created_at=datetime.now(UTC),
        indicators=indicators,
        results=results,
        verdicts=score_all(indicators, results, rules, names),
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


def _print_counts(results: list[SourceResult], console: Console) -> None:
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


VERDICT_STYLE: dict[VerdictLevel, str] = {
    VerdictLevel.MALICIOUS: "bold white on red",
    VerdictLevel.SUSPICIOUS: "bold black on yellow",
    VerdictLevel.NO_DETECTIONS: "green",
    VerdictLevel.UNKNOWN: "dim",
}


def _print_verdicts(run: Run, console: Console, names: Mapping[str, str]) -> None:
    table = Table(title=f"{len(run.verdicts)} indicator(s)", show_lines=True)
    table.add_column("Indicator", overflow="fold", ratio=3)
    table.add_column("Type", style="cyan", no_wrap=True)
    table.add_column("Verdict", no_wrap=True)
    table.add_column("Reasons", overflow="fold", ratio=5)
    table.add_column("Sources", justify="right", no_wrap=True)
    for verdict in run.verdicts:
        reasons = Text()
        for i, reason in enumerate(verdict.reasons):
            if i:
                reasons.append("\n")
            style = "dim" if reason.severity == ReasonSeverity.INFO else ""
            reasons.append(reason.text, style=style)
        if not verdict.reasons:
            reasons.append(_no_reason_text(verdict, run.results, names), style="dim")
        ind = Text(verdict.indicator.value)
        if verdict.indicator.derived_from:
            ind.append(f"\nfrom {verdict.indicator.derived_from}", style="dim")
        table.add_row(
            ind,
            Text(verdict.indicator.type.value),
            Text(f" {verdict.level.label.upper()} ", style=VERDICT_STYLE[verdict.level]),
            reasons,
            Text(str(verdict.coverage)),
        )
    console.print(table)
    tally = Counter(v.level for v in run.verdicts)
    console.print(
        Text(
            ", ".join(f"{tally[level]} {level.label}" for level in VerdictLevel if tally[level]),
            style="bold",
        )
    )


def _no_reason_text(verdict: Verdict, results: list[SourceResult], names: Mapping[str, str]) -> str:
    """Why there is no reason: what answered, and what didn't and why."""
    mine = [r for r in results if r.indicator.key == verdict.indicator.key]
    lines: list[str] = []
    if verdict.level == VerdictLevel.NO_DETECTIONS:
        lines.append("seen by VirusTotal with no detections; no rule matched")
    elif verdict.coverage.answered:
        lines.append("no rule matched")
    for r in mine:
        if r.status in (SourceStatus.OK, SourceStatus.NOT_FOUND, SourceStatus.SKIPPED_NO_KEY):
            continue
        detail = r.summary or r.error or r.status.value
        name = names.get(r.source, r.source)
        lines.append(detail if detail.startswith(name) else f"{name}: {detail}")
    skipped = [
        names.get(r.source, r.source) for r in mine if r.status == SourceStatus.SKIPPED_NO_KEY
    ]
    if skipped:
        lines.append(f"no API key for {', '.join(skipped)}")
    if not mine:
        lines.append("no source checks this indicator type")
    return "\n".join(lines) or "no source answered"


async def _scan_async(
    indicators: list[Indicator],
    cache: Cache | None,
    keys: Mapping[str, str | None],
    options: SourceOptions,
    read_cache: bool,
    console: Console | None,
) -> tuple[list[SourceResult], dict[str, str]]:
    """Run the lookups; return the results and each source's display name. With a console,
    print a header and each result as it arrives. Sources skipped for want of a key are named
    in the header, not printed per indicator."""
    async with _http_client() as client:
        sources = build_sources(client, keys, options=options)
        names = {s.name: s.display_name for s in sources}
        runner = Runner(sources, cache, read_cache=read_cache)
        if console is None:
            return await runner.collect(indicators), names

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
            return await runner.collect(indicators), names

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
        return results, names


@app.command("rules")
def rules_cmd(
    rules_file: RulesOpt = None,
    dump: Annotated[
        bool, typer.Option("--dump", help="Print the default rules file, to copy and edit.")
    ] = False,
) -> None:
    """List the verdict rules in effect (the defaults merged with --rules or rules_file)."""
    if dump:
        typer.echo(default_rules_text(), nl=False)
        return
    path = rules_file or load_settings().rules_file
    ruleset = _load_rules_or_fail(path)
    console = Console(highlight=False)
    table = Table(title="Verdict rules" + (f" (defaults + {path})" if path else " (defaults)"))
    table.add_column("Id", style="cyan", no_wrap=True)
    table.add_column("Source", no_wrap=True)
    table.add_column("Condition")
    table.add_column("Verdict", no_wrap=True)
    for rule in ruleset.rules:
        value = json.dumps(rule.value)
        style = "" if rule.enabled else "dim strike"
        table.add_row(
            Text(rule.id, style=style),
            Text(" then ".join(rule.source), style=style),
            Text(f"{rule.signal} {rule.op} {value}", style=style),
            Text(rule.verdict.value if rule.enabled else "off", style=style),
        )
    console.print(table)
    nd = ruleset.no_detections
    console.print(
        Text(
            f"no detections: seen by {', '.join(nd.require_sources) or '(nothing)'} with at most "
            f"{nd.max_flags} flag(s) and at least {nd.min_engines} engine(s), and no rule matched."
            " Otherwise unknown."
        )
    )


app.add_typer(config_app, name="config")
app.command("setup")(setup_cmd)
