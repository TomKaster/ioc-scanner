"""Which sources exist. Built-ins are listed here; third-party sources register under the
``ioc_scanner.sources`` entry-point group and must subclass ``Source``."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from importlib.metadata import entry_points

import httpx

from ioc_scanner.sources.abuseipdb import AbuseIPDB
from ioc_scanner.sources.base import Source, SourceOptions
from ioc_scanner.sources.greynoise import GreyNoise
from ioc_scanner.sources.internetdb import InternetDB
from ioc_scanner.sources.malwarebazaar import MalwareBazaar
from ioc_scanner.sources.rdap import RDAP
from ioc_scanner.sources.urlhaus import URLhaus
from ioc_scanner.sources.virustotal import VirusTotal

log = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "ioc_scanner.sources"

# Order matters for display only; the runner queues every source at once.
BUILTIN_SOURCES: tuple[type[Source], ...] = (
    VirusTotal,
    AbuseIPDB,
    URLhaus,
    MalwareBazaar,
    RDAP,
    GreyNoise,
    InternetDB,
)


def plugin_sources() -> list[type[Source]]:
    """Sources from installed plugins. A broken plugin is logged and skipped."""
    found: list[type[Source]] = []
    for ep in entry_points(group=ENTRY_POINT_GROUP):
        try:
            cls = ep.load()
        except Exception as exc:  # a third-party import can fail in any way
            log.warning("Skipping source plugin %r: %s", ep.name, exc)
            continue
        if not (isinstance(cls, type) and issubclass(cls, Source)):
            log.warning("Skipping source plugin %r: not a Source subclass", ep.name)
            continue
        found.append(cls)
    return found


def available_sources(include_plugins: bool = True) -> list[type[Source]]:
    """Built-ins first, then plugins; a plugin can't shadow a name that's already taken."""
    classes = list(BUILTIN_SOURCES)
    if include_plugins:
        taken = {c.name for c in classes}
        for cls in plugin_sources():
            if cls.name in taken:
                log.warning("Skipping source plugin %r: name already in use", cls.name)
                continue
            taken.add(cls.name)
            classes.append(cls)
    return classes


def build_sources(
    client: httpx.AsyncClient,
    keys: Mapping[str, str | None] | None = None,
    *,
    classes: list[type[Source]] | None = None,
    options: SourceOptions | None = None,
) -> list[Source]:
    """Instantiate every source with its key (looked up by ``key_setting``)."""
    keys = keys or {}
    return [
        cls(client, keys.get(cls.key_setting) if cls.key_setting else None, options)
        for cls in (classes if classes is not None else available_sources())
    ]
