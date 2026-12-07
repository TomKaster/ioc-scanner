"""Exporters over a hand-built run (no sources, no HTTP)."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from typing import Any

import pytest

from helpers import ind
from ioc_scanner.export import DEFANG_BY_DEFAULT, FORMATS, defang, render
from ioc_scanner.export.csv_ import safe
from ioc_scanner.models import Indicator, Run, Signal, SourceResult, SourceStatus
from ioc_scanner.verdict import load_rules, score_all

NAMES = {"virustotal": "VirusTotal", "internetdb": "Shodan InternetDB", "abuseipdb": "AbuseIPDB"}

URL = ind("url", "https://evil.example.com/login?x=1")
DOMAIN = ind("domain", "evil.example.com", derived_from=URL.value)
IP = ind("ipv4", "203.0.113.7")
HASH = ind("sha256", "a" * 64)


def ok(source: str, indicator: Indicator, link: str | None = None, **signals: Any) -> SourceResult:
    return SourceResult(
        source=source,
        indicator=indicator,
        status=SourceStatus.OK,
        link=link,
        signals=[Signal(source=source, name=k, value=v) for k, v in signals.items()],
    )


def vt(indicator: Indicator, malicious: int, **kw: Any) -> SourceResult:
    return ok(
        "virustotal",
        indicator,
        link=f"https://www.virustotal.com/gui/search/{indicator.value}",
        malicious_count=malicious,
        suspicious_count=0,
        engine_count=90,
        **kw,
    )


def make_run(results: list[SourceResult], indicators: list[Indicator] | None = None) -> Run:
    if indicators is None:
        indicators = [URL, DOMAIN, IP, HASH]
    return Run(
        id="r1",
        created_at=datetime(2026, 12, 4, 9, 30, tzinfo=UTC),
        indicators=indicators,
        results=results,
        verdicts=score_all(indicators, results, load_rules(), NAMES),
    )


@pytest.fixture
def run() -> Run:
    return make_run(
        [
            vt(URL, 12).model_copy(update={"queried_as": "https://evil.example.com/login"}),
            vt(DOMAIN, 0),
            vt(IP, 1),
            SourceResult(
                source="abuseipdb",
                indicator=IP,
                status=SourceStatus.ERROR,
                error="HTTP 500",
            ),
            SourceResult(source="virustotal", indicator=HASH, status=SourceStatus.SKIPPED_NO_KEY),
        ]
    )


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        ("url", "https://evil.example.com/a.b?c=d.e", "hxxps://evil[.]example[.]com/a.b?c=d.e"),
        ("url", "ftp://files.example.org/x", "fxp://files[.]example[.]org/x"),
        ("ipv4", "8.8.8.8", "8.8.8[.]8"),
        ("ipv6", "2001:db8::1", "2001[:]db8::1"),
        ("domain", "evil.example.com", "evil[.]example[.]com"),
        ("email", "user@phish.net", "user[@]phish[.]net"),
        ("md5", "44d88612fea8a8f36de82e1278abb02f", "44d88612fea8a8f36de82e1278abb02f"),
    ],
)
def test_defang(kind: str, value: str, expected: str) -> None:
    assert defang(ind(kind, value)) == expected


def test_defanged_values_refang() -> None:
    from ioc_scanner.extract import extract

    # 203.0.113.0/24 is documentation space the extractor drops, so use a public address.
    for indicator in (URL, ind("ipv4", "8.8.8.8"), DOMAIN, ind("email", "user@phish.net")):
        found = extract(defang(indicator), derived=False)
        assert [i.value for i in found] == [indicator.value]


def test_markdown(run: Run) -> None:
    out = render(run, "md", NAMES)
    assert out.startswith("**IOC Scanner: 1 malicious, 1 suspicious, 1 no detections, 1 unknown**")
    assert "(4 indicator(s), 2026-12-04 09:30 UTC)" in out
    assert "| `hxxps://evil[.]example[.]com/login?x=1` | url | **MALICIOUS** |" in out
    # Only the source links (to virustotal.com) carry the raw value.
    body = [line for line in out.splitlines() if not line.startswith("- Links:")]
    assert not any("evil.example.com" in line for line in body)
    assert "_Derived from `hxxps://evil[.]example[.]com/login?x=1`_" in out
    assert "_Queried as stripped URL: `hxxps://evil[.]example[.]com/login`_" in out
    assert "- _AbuseIPDB: HTTP 500_" in out
    assert "- _no API key for VirusTotal_" in out
    # A row with no reasons shows why in the table instead of an empty cell.
    assert "| unknown | _no API key for VirusTotal_ | 0/0 |" in out
    assert "- Links: [VirusTotal](https://www.virustotal.com/gui/search/" in out
    assert out.isascii()


def test_markdown_no_defang(run: Run) -> None:
    out = render(run, "md", NAMES, defang=False)
    assert "| `https://evil.example.com/login?x=1` | url |" in out
    assert "[.]" not in out


def test_markdown_escapes_table_cells() -> None:
    weird = ind("domain", "pipe.example")
    result = SourceResult(
        source="abuseipdb", indicator=weird, status=SourceStatus.ERROR, summary="a|b"
    )
    run = make_run([result], [weird])
    out = render(run, "md", NAMES)
    row = next(line for line in out.splitlines() if line.startswith("| `pipe"))
    assert row.count(" | ") == 4  # five columns, no stray separators


def test_markdown_empty_run() -> None:
    out = render(make_run([], []), "md", NAMES)
    assert "no indicators" in out
    assert "|" not in out


def test_text(run: Run) -> None:
    out = render(run, "txt", NAMES)
    lines = out.splitlines()
    assert lines[0].startswith("IOC Scanner: 1 malicious")
    assert any(
        line.startswith("MALICIOUS") and "hxxps://evil[.]example[.]com" in line for line in lines
    )
    assert "  derived from hxxps://evil[.]example[.]com/login?x=1" in lines
    assert "  - AbuseIPDB: HTTP 500" in lines
    assert any(line.startswith("  VirusTotal: https://www.virustotal.com/") for line in lines)


def test_csv(run: Run) -> None:
    out = render(run, "csv", NAMES)
    table = list(csv.DictReader(io.StringIO(out)))
    assert [r["indicator"] for r in table] == [URL.value, DOMAIN.value, IP.value, HASH.value]
    first = table[0]
    assert first["verdict"] == "malicious"
    assert first["derived_from"] == ""
    assert table[1]["derived_from"] == URL.value
    assert table[2]["notes"] == "AbuseIPDB: HTTP 500"
    assert (table[2]["sources_answered"], table[2]["sources_applicable"]) == ("1", "2")
    assert first["links"].startswith("https://www.virustotal.com/")


def test_csv_can_be_defanged(run: Run) -> None:
    table = list(csv.DictReader(io.StringIO(render(run, "csv", NAMES, defang=True))))
    assert table[0]["indicator"] == "hxxps://evil[.]example[.]com/login?x=1"
    assert table[1]["derived_from"] == "hxxps://evil[.]example[.]com/login?x=1"
    assert table[2]["indicator"] == "203.0.113[.]7"


@pytest.mark.parametrize("value", ['=HYPERLINK("x")', "+1", "-2", "@SUM(A1)", "\tx", "\rx"])
def test_csv_formula_injection(value: str) -> None:
    assert safe(value) == "'" + value


def test_csv_formula_injection_in_output() -> None:
    # The "as written" column is text from the alert itself.
    target = Indicator(type="domain", value="x.example", original="=cmd|' /C calc'!A0")
    out = render(make_run([], [target]), "csv", {})
    row = next(iter(csv.DictReader(io.StringIO(out))))
    assert row["as_written"] == "'=cmd|' /C calc'!A0"
    assert row["indicator"] == "x.example"


def test_json_roundtrips(run: Run) -> None:
    out = render(run, "json", NAMES)
    assert Run.model_validate_json(out) == run
    assert json.loads(out)["verdicts"][0]["level"] == "malicious"


def test_defaults() -> None:
    assert set(FORMATS) == {"md", "txt", "csv", "json"}
    assert {"md", "txt"} == DEFANG_BY_DEFAULT
    with pytest.raises(ValueError, match="unknown format"):
        render(make_run([], []), "xml", NAMES)
