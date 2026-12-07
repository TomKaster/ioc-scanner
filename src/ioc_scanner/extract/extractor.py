"""Text -> list[Indicator].

Pipeline:
1. Refang the text, keeping a map back to the original characters.
2. Find candidates in a fixed order (URLs, emails, IPv6, IPv4, hashes, domains). Each accepted
   span is blanked out of the working text, so a domain inside a URL or an email is not
   reported again as a direct indicator.
3. Validate and normalize (``ipaddress``; the Public Suffix List through tldextract's bundled
   snapshot with network access disabled).
4. Add derived indicators: an email's domain and a URL's host (decision 6).
5. Apply the allowlist, then dedupe: direct indicators in text order, then derived ones.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import tldextract

from ioc_scanner.extract import patterns
from ioc_scanner.extract.refang import RefangedText, refang_with_map
from ioc_scanner.models import Indicator, IndicatorType

# Real TLDs that are also common file extensions. A bare match like ``invoice.zip`` or
# ``setup.py`` is far more often a filename than a domain, so it is dropped unless the text
# defanged it (``evil[.]zip``) or it is the host of a URL or the domain of an email.
FILENAME_LIKE_TLDS = frozenset(
    {
        "ai", "app", "bz", "cab", "cat", "gs", "md", "mov", "ms", "one", "pl", "pm",
        "ps", "pt", "py", "rs", "sc", "sh", "so", "ws", "zip",
    }
)  # fmt: skip


@lru_cache(maxsize=1)
def _psl() -> tldextract.TLDExtract:
    # suffix_list_urls=() -> never fetch; cache_dir=None -> never write. Bundled snapshot only.
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, fallback_to_snapshot=True)


def registrable_domain(domain: str) -> str | None:
    """``a.b.example.co.uk`` -> ``example.co.uk``, using the bundled PSL snapshot only."""
    parts = _psl()(domain)
    if not parts.domain or not parts.suffix:
        return None
    return f"{parts.domain}.{parts.suffix}".lower()


# --- Allowlist --------------------------------------------------------------------------------


class Allowlist:
    """Domains (suffix match: ``corp.example.com`` also covers ``a.corp.example.com``),
    IP addresses and CIDR networks that should never be reported."""

    def __init__(self, entries: Iterable[str] = ()) -> None:
        self.domains: set[str] = set()
        self.networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in entries:
            entry = raw.split("#", 1)[0].strip()
            if not entry:
                continue
            try:
                self.networks.append(ipaddress.ip_network(entry, strict=False))
                continue
            except ValueError:
                pass
            domain = normalize_domain(entry.lstrip("*").lstrip("."))
            if domain:
                self.domains.add(domain)

    @classmethod
    def from_file(cls, path: str | Path) -> Allowlist:
        return cls(Path(path).read_text(encoding="utf-8-sig").splitlines())

    def __bool__(self) -> bool:
        return bool(self.domains or self.networks)

    def covers_domain(self, domain: str) -> bool:
        return any(domain == d or domain.endswith("." + d) for d in self.domains)

    def covers_ip(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in net for net in self.networks if net.version == address.version)

    def covers(self, ind: Indicator) -> bool:
        if ind.type is IndicatorType.DOMAIN:
            return self.covers_domain(ind.value)
        if ind.type in (IndicatorType.IPV4, IndicatorType.IPV6):
            return self.covers_ip(ind.value)
        if ind.type is IndicatorType.EMAIL:
            return self.covers_domain(ind.value.rsplit("@", 1)[1])
        if ind.type is IndicatorType.URL:
            host = _url_host(ind.value)
            if host is None:
                return False
            return self.covers_ip(host) or self.covers_domain(normalize_domain(host) or host)
        return False


# --- Validation / normalization ---------------------------------------------------------------


def normalize_ip(candidate: str) -> tuple[IndicatorType, str] | None:
    """Return (type, normalized value) for a public IP, ``None`` for invalid, private or
    reserved addresses. IPv6 zone ids are dropped from the value."""
    try:
        address = ipaddress.ip_address(candidate.split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if not address.is_global or address.is_multicast:
        return None
    kind = IndicatorType.IPV4 if address.version == 4 else IndicatorType.IPV6
    return kind, address.compressed


def normalize_domain(candidate: str) -> str | None:
    """Lowercase, strip a trailing dot, IDNA-encode, then require a registrable domain under a
    public suffix (ICANN section of the PSL). Returns ``None`` if it is not a valid domain."""
    name = candidate.strip().rstrip(".").lower()
    if not name or ".." in name:
        return None
    try:
        name = name.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if len(name) > 253 or any(
        not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
        for label in name.split(".")
    ):
        return None
    parts = _psl()(name)
    if not parts.suffix or not parts.domain:
        return None
    return name


def _url_host(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def normalize_url(candidate: str) -> str | None:
    """Lowercase the scheme and host; keep path, query and fragment exactly (decision 5)."""
    try:
        parts = urlsplit(candidate)
        host = parts.hostname
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError:
        return None
    if not host:
        return None
    userinfo, _, hostport = parts.netloc.rpartition("@")
    netloc = f"{userinfo}@{hostport.lower()}" if userinfo else hostport.lower()
    return urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, parts.fragment))


def _is_hash_noise(value: str) -> bool:
    return len(set(value)) == 1  # 000...0, fff...f


# --- Extraction -------------------------------------------------------------------------------


@dataclass
class _Found:
    start: int
    indicator: Indicator


class _Work:
    def __init__(self, refanged: RefangedText) -> None:
        self.refanged = refanged
        self.text = refanged.text  # gets blanked out as spans are consumed

    def find(self, pattern: re.Pattern[str]) -> list[tuple[int, int, str]]:
        return [(m.start(), m.end(), m.group()) for m in pattern.finditer(self.text)]

    def consume(self, start: int, end: int) -> None:
        self.text = self.text[:start] + " " * (end - start) + self.text[end:]

    def original(self, start: int, end: int) -> str:
        return self.refanged.original_span(start, end)


def _derive_from_host(host: str, parent: str) -> Indicator | None:
    ip = normalize_ip(host)
    if ip is not None:
        return Indicator(type=ip[0], value=ip[1], original=host, derived_from=parent)
    domain = normalize_domain(host)
    if domain is not None:
        return Indicator(
            type=IndicatorType.DOMAIN, value=domain, original=host, derived_from=parent
        )
    return None


def extract(
    text: str,
    *,
    allowlist: Allowlist | Iterable[str] | None = None,
    derived: bool = True,
) -> list[Indicator]:
    """Extract, validate, normalize and dedupe indicators from free text."""
    if allowlist is None:
        allow = Allowlist()
    elif isinstance(allowlist, Allowlist):
        allow = allowlist
    else:
        allow = Allowlist(allowlist)

    work = _Work(refang_with_map(text))
    direct: list[_Found] = []
    derived_found: list[Indicator] = []

    # URLs
    for start, _end, raw in work.find(patterns.URL):
        candidate = patterns.strip_trailing(raw)
        end = start + len(candidate)
        work.consume(start, end)
        value = normalize_url(candidate)
        if value is None:
            continue
        ind = Indicator(type=IndicatorType.URL, value=value, original=work.original(start, end))
        direct.append(_Found(start, ind))
        host = _url_host(value)
        if host:
            child = _derive_from_host(host, value)
            if child is not None:
                derived_found.append(child)

    # Emails
    for start, end, raw in work.find(patterns.EMAIL):
        work.consume(start, end)
        local, _, domain_part = raw.rpartition("@")
        domain = normalize_domain(domain_part)
        if domain is None or local.startswith(".") or local.endswith("."):
            continue
        value = f"{local.lower()}@{domain}"
        ind = Indicator(type=IndicatorType.EMAIL, value=value, original=work.original(start, end))
        direct.append(_Found(start, ind))
        derived_found.append(
            Indicator(
                type=IndicatorType.DOMAIN, value=domain, original=domain_part, derived_from=value
            )
        )

    # IP addresses (IPv6 first: an IPv4-mapped IPv6 contains a dotted quad)
    for pattern in (patterns.IPV6, patterns.IPV4):
        for start, end, raw in work.find(pattern):
            try:
                ipaddress.ip_address(raw.split("%", 1)[0])
            except ValueError:
                continue  # not an IP at all (a time, a MAC...): leave the text for others
            work.consume(start, end)
            normalized = normalize_ip(raw)
            if normalized is None:
                continue  # private / reserved
            kind, value = normalized
            ind = Indicator(type=kind, value=value, original=work.original(start, end))
            direct.append(_Found(start, ind))

    # Hashes (longest first so a SHA256 is never re-read as something shorter)
    for pattern, kind in (
        (patterns.SHA256, IndicatorType.SHA256),
        (patterns.SHA1, IndicatorType.SHA1),
        (patterns.MD5, IndicatorType.MD5),
    ):
        for start, end, raw in work.find(pattern):
            work.consume(start, end)
            value = raw.lower()
            if _is_hash_noise(value):
                continue
            direct.append(_Found(start, Indicator(type=kind, value=value, original=raw)))

    # Domains
    for start, end, raw in work.find(patterns.DOMAIN):
        work.consume(start, end)
        domain = normalize_domain(raw)
        if domain is None:
            continue
        original = work.original(start, end)
        defanged = original != raw
        if domain.rsplit(".", 1)[1] in FILENAME_LIKE_TLDS and not defanged:
            continue
        ind = Indicator(type=IndicatorType.DOMAIN, value=domain, original=original)
        direct.append(_Found(start, ind))

    # Order, allowlist, dedupe. Direct indicators win over derived duplicates.
    direct.sort(key=lambda f: f.start)
    results: list[Indicator] = []
    seen: set[tuple[IndicatorType, str]] = set()
    candidates = [f.indicator for f in direct] + (derived_found if derived else [])
    for ind in candidates:
        if ind.key in seen or allow.covers(ind):
            continue
        seen.add(ind.key)
        results.append(ind)
    return results
