"""Shared pieces for the exporters: defanging, per-indicator views, the summary line."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from ioc_scanner.models import (
    Indicator,
    IndicatorType,
    Reason,
    Run,
    SourceResult,
    SourceStatus,
    Verdict,
    VerdictLevel,
)

_HASHES = frozenset({IndicatorType.MD5, IndicatorType.SHA1, IndicatorType.SHA256})


def defang(ind: Indicator) -> str:
    """Make an indicator safe to paste where text gets auto-linked: ``hxxps://evil[.]com/a``,
    ``8.8.8[.]8``, ``user[@]evil[.]com``. Hashes are left alone. ``ioc-scanner`` refangs all
    of these."""
    value = ind.value
    if ind.type in _HASHES:
        return value
    if ind.type == IndicatorType.URL:
        parts = urlsplit(value)
        scheme = parts.scheme.replace("http", "hxxp").replace("ftp", "fxp")
        netloc = parts.netloc.replace(".", "[.]")
        return urlunsplit((scheme, netloc, parts.path, parts.query, parts.fragment))
    if ind.type == IndicatorType.IPV4:
        head, _, last = value.rpartition(".")
        return f"{head}[.]{last}"
    if ind.type == IndicatorType.IPV6:
        return value.replace(":", "[:]", 1)
    if ind.type == IndicatorType.EMAIL:
        local, _, domain = value.partition("@")
        return f"{local}[@]{domain.replace('.', '[.]')}"
    return value.replace(".", "[.]")


def defang_url(url: str) -> str:
    return defang(Indicator(type=IndicatorType.URL, value=url, original=url))


def defang_derived(value: str, run: Run) -> str:
    """Defang a ``derived_from`` value using the type of the indicator it names."""
    for ind in run.indicators:
        if ind.value == value:
            return defang(ind)
    return value


@dataclass
class Row:
    """Everything an exporter needs about one indicator."""

    verdict: Verdict
    results: list[SourceResult] = field(default_factory=list)

    @property
    def indicator(self) -> Indicator:
        return self.verdict.indicator

    @property
    def reasons(self) -> list[Reason]:
        return self.verdict.reasons

    def links(self, names: Mapping[str, str]) -> list[tuple[str, str]]:
        """(source display name, page URL) for sources that answered."""
        out: list[tuple[str, str]] = []
        for r in self.results:
            if r.link and r.status in (SourceStatus.OK, SourceStatus.NOT_FOUND):
                out.append((names.get(r.source, r.source), r.link))
        return out

    def queried_as(self) -> str | None:
        """What URL sources were sent instead of the full URL, if it was stripped."""
        if self.indicator.type != IndicatorType.URL:
            return None
        return next((r.queried_as for r in self.results if r.queried_as), None)

    def notes(self, names: Mapping[str, str]) -> list[str]:
        """Why sources didn't answer (errors, quota, unsupported, no key)."""
        notes: list[str] = []
        skipped: list[str] = []
        for r in self.results:
            name = names.get(r.source, r.source)
            if r.status == SourceStatus.SKIPPED_NO_KEY:
                skipped.append(name)
            elif r.status not in (SourceStatus.OK, SourceStatus.NOT_FOUND):
                detail = r.summary or r.error or r.status.value
                notes.append(detail if detail.startswith(name) else f"{name}: {detail}")
        if skipped:
            notes.append(f"no API key for {', '.join(skipped)}")
        return notes


def rows(run: Run) -> list[Row]:
    by_key: dict[object, list[SourceResult]] = {}
    for result in run.results:
        by_key.setdefault(result.indicator.key, []).append(result)
    return [Row(v, by_key.get(v.indicator.key, [])) for v in run.verdicts]


def tally(run: Run) -> str:
    counts = Counter(v.level for v in run.verdicts)
    parts = [f"{counts[level]} {level.label}" for level in VerdictLevel if counts[level]]
    return ", ".join(parts) or "no indicators"


def timestamp(run: Run) -> str:
    return run.created_at.strftime("%Y-%m-%d %H:%M UTC")
