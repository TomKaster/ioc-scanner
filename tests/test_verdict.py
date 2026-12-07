"""Verdict rules and scorer over hand-built signals (no sources, no HTTP)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from helpers import ind
from ioc_scanner.cli import app
from ioc_scanner.models import (
    Indicator,
    ReasonSeverity,
    Signal,
    SourceResult,
    SourceStatus,
    VerdictLevel,
)
from ioc_scanner.verdict import RulesError, load_rules, score, score_all
from ioc_scanner.verdict.scorer import compare

DEFAULTS = load_rules()
IP = ind("ipv4", "203.0.113.7")
DOMAIN = ind("domain", "evil.example")
HASH = ind("md5", "44d88612fea8a8f36de82e1278abb02f")


def ok(source: str, indicator: Indicator = IP, **signals: Any) -> SourceResult:
    return SourceResult(
        source=source,
        indicator=indicator,
        status=SourceStatus.OK,
        signals=[Signal(source=source, name=k, value=v) for k, v in signals.items()],
    )


def status(source: str, st: SourceStatus, indicator: Indicator = IP) -> SourceResult:
    return SourceResult(source=source, indicator=indicator, status=st)


def vt(
    indicator: Indicator = IP, malicious: int = 0, suspicious: int = 0, engines: int = 90, **kw: Any
) -> SourceResult:
    return ok(
        "virustotal",
        indicator,
        malicious_count=malicious,
        suspicious_count=suspicious,
        engine_count=engines,
        **kw,
    )


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "rules.toml"
    path.write_text(text, encoding="utf-8")
    return path


# --- compare ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("actual", "op", "expected", "result"),
    [
        (3, ">=", 3, True),
        (2, ">=", 3, False),
        (2.5, "<", 3, True),
        (5, ">", 4.5, True),
        (5, "<=", 5, True),
        (True, ">=", 1, False),  # booleans are not numbers
        ("12", ">", 3, False),  # nor are numeric strings
        (True, "==", True, True),
        (True, "==", 1, False),
        (1, "==", True, False),
        ("Malicious", "==", "malicious", True),  # text compares case-insensitively
        ("benign", "!=", "malicious", True),
        (["Tor", "vpn"], "contains", "tor", True),
        ([22, 80], "contains", 80, True),
        ([22, 80], "contains", 443, False),
        ("Data Center/Web Hosting", "contains", "hosting", True),
        (5, "contains", 5, False),
        ("RU", "in", ["ru", "cn"], True),
        (443, "in", [80, 443], True),
        (True, "in", [1], False),
        (3, "in", 3, False),
        (3, "nope", 3, False),
    ],
)
def test_compare(actual: Any, op: str, expected: Any, result: bool) -> None:
    assert compare(actual, op, expected) is result


# --- loading ----------------------------------------------------------------------------------


def test_defaults_load() -> None:
    ids = [r.id for r in DEFAULTS.rules]
    assert len(ids) == len(set(ids)) >= 10
    assert "vt_malicious" in ids and "young_domain" in ids
    young = next(r for r in DEFAULTS.rules if r.id == "young_domain")
    assert young.source == ("rdap", "virustotal")
    assert DEFAULTS.no_detections.require_sources == ("virustotal",)


def test_user_file_merges_by_id(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        """
[[rule]]
id = "vt_malicious"
source = "virustotal"
signal = "malicious_count"
op = ">="
value = 10
verdict = "malicious"

[[rule]]
id = "abuseipdb_tor"
source = "abuseipdb"
signal = "is_tor"
op = "=="
value = true
verdict = "suspicious"
enabled = false

[[rule]]
id = "my_country"
source = "abuseipdb"
signal = "country"
op = "in"
value = ["KP"]
verdict = "suspicious"
types = ["ipv4"]
""",
    )
    rules = load_rules(path)
    by_id = {r.id: r for r in rules.rules}
    assert by_id["vt_malicious"].value == 10
    assert not by_id["abuseipdb_tor"].enabled
    assert "abuseipdb_tor" not in {r.id for r in rules.active}
    assert by_id["my_country"].types == {"ipv4"}
    assert len(rules.rules) == len(DEFAULTS.rules) + 1
    assert rules.no_detections == DEFAULTS.no_detections


def test_replace_defaults(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        """
replace_defaults = true
[[rule]]
id = "only"
source = "urlhaus"
signal = "listed"
op = "=="
value = true
verdict = "malicious"
[no_detections]
require_sources = ["virustotal", "urlhaus"]
""",
    )
    rules = load_rules(path)
    assert [r.id for r in rules.rules] == ["only"]
    assert rules.no_detections.require_sources == ("virustotal", "urlhaus")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("this is not toml [", "not valid TOML"),
        ('[[rule]]\nid="x"\nsource="vt"\nsignal="s"\nop="~="\nvalue=1\nverdict="malicious"', "op"),
        (
            '[[rule]]\nid="x"\nsource="vt"\nsignal="s"\nop=">"\nvalue="high"\nverdict="malicious"',
            "needs a number",
        ),
        (
            '[[rule]]\nid="x"\nsource="vt"\nsignal="s"\nop="in"\nvalue=1\nverdict="malicious"',
            "needs a list",
        ),
        ('[[rule]]\nid="x"\nsource="vt"\nsignal="s"\nop="=="\nvalue=1\nverdict="clean"', "verdict"),
        (
            '[[rule]]\nid="x"\nsource="vt"\nsignal="s"\nop="=="\nvalue=1\nverdict="info"\ncolour="red"',
            "colour",
        ),
        ('[[rule]]\nid="x"\nsource=[]\nsignal="s"\nop="=="\nvalue=1\nverdict="info"', "source"),
        (
            '[[rule]]\nid="x"\nsource="a"\nsignal="s"\nop="=="\nvalue=1\nverdict="info"\n'
            '[[rule]]\nid="x"\nsource="a"\nsignal="s"\nop="=="\nvalue=1\nverdict="info"',
            "appears twice",
        ),
        ("[clean]\nrequire_sources=[]", "clean"),
    ],
)
def test_invalid_rules_files(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(RulesError, match=message):
        load_rules(write(tmp_path, text))


def test_missing_rules_file(tmp_path: Path) -> None:
    with pytest.raises(RulesError, match="cannot read"):
        load_rules(tmp_path / "nope.toml")


# --- scoring --------------------------------------------------------------------------------------


def test_vt_malicious_with_reason_text() -> None:
    v = score(HASH, [vt(HASH, malicious=7, engines=72)], DEFAULTS, {"virustotal": "VirusTotal"})
    assert v.level == VerdictLevel.MALICIOUS
    assert [r.text for r in v.reasons] == ["VirusTotal: 7/72 engines flag as malicious"]
    assert v.reasons[0].rule_id == "vt_malicious"  # vt_some_detections folded into it


def test_one_detection_is_suspicious() -> None:
    v = score(HASH, [vt(HASH, malicious=1, engines=72)], DEFAULTS)
    assert v.level == VerdictLevel.SUSPICIOUS
    assert v.reasons[0].text == "VirusTotal: 1/72 engine(s) flag as malicious"


def test_highest_severity_wins_and_reasons_sorted() -> None:
    results = [
        vt(IP, malicious=1),
        ok("abuseipdb", confidence=90, total_reports=12, is_tor=True),
        ok("greynoise", riot=True, name="Example CDN", noise=False),
    ]
    v = score(IP, results, DEFAULTS)
    assert v.level == VerdictLevel.MALICIOUS
    severities = [r.severity for r in v.reasons]
    assert severities == sorted(severities, key=["malicious", "suspicious", "info"].index)
    texts = [r.text for r in v.reasons]
    assert "AbuseIPDB: abuse confidence 90% (12 reports)" in texts
    assert "AbuseIPDB: Tor exit node" in texts
    assert "GreyNoise: known benign service (Example CDN)" in texts


def test_no_detections_needs_vt_with_engines() -> None:
    assert score(IP, [vt(IP)], DEFAULTS).level == VerdictLevel.NO_DETECTIONS
    # Seen but no engine results yet (a queued URL): unknown, never "clean".
    assert score(IP, [vt(IP, engines=0)], DEFAULTS).level == VerdictLevel.UNKNOWN
    # VT not configured: other sources' silence is not "no detections".
    others = [
        ok("abuseipdb", confidence=0, total_reports=0),
        status("virustotal", SourceStatus.SKIPPED_NO_KEY),
    ]
    assert score(IP, others, DEFAULTS).level == VerdictLevel.UNKNOWN
    # VT has never seen it.
    assert (
        score(IP, [status("virustotal", SourceStatus.NOT_FOUND)], DEFAULTS).level
        == VerdictLevel.UNKNOWN
    )


def test_info_reason_does_not_block_no_detections() -> None:
    results = [vt(IP), ok("internetdb", vuln_count=2)]
    v = score(IP, results, DEFAULTS)
    assert v.level == VerdictLevel.NO_DETECTIONS
    assert [r.severity for r in v.reasons] == [ReasonSeverity.INFO]
    assert v.reasons[0].text == "Shodan InternetDB: 2 known CVE(s) on exposed services"


def test_unknown_when_nothing_answered() -> None:
    v = score(IP, [status("virustotal", SourceStatus.ERROR)], DEFAULTS)
    assert v.level == VerdictLevel.UNKNOWN
    assert v.coverage.answered == 0 and v.coverage.applicable == 1


def test_young_domain_prefers_rdap() -> None:
    results = [
        ok("rdap", DOMAIN, domain_age_days=400),
        vt(DOMAIN, domain_age_days=5),
    ]
    v = score(DOMAIN, results, DEFAULTS)
    # RDAP has the signal, so it decides (400 days: not young) and VT's value is ignored.
    assert not any(r.rule_id == "young_domain" for r in v.reasons)


def test_young_domain_falls_back_to_vt() -> None:
    results = [
        status("rdap", SourceStatus.UNSUPPORTED, DOMAIN),
        vt(DOMAIN, domain_age_days=12),
    ]
    v = score(DOMAIN, results, DEFAULTS, {"virustotal": "VirusTotal"})
    assert v.level == VerdictLevel.SUSPICIOUS
    assert v.reasons[0].text == "Domain registered 12 days ago (VirusTotal)"
    assert v.reasons[0].source == "virustotal"


def test_template_missing_signal_says_unknown() -> None:
    v = score(HASH, [ok("malwarebazaar", HASH, listed=True)], DEFAULTS)
    assert v.reasons[0].text == "MalwareBazaar: known malware sample (unknown)"


def test_rule_without_text_gets_generated_one(tmp_path: Path) -> None:
    rules = load_rules(
        write(
            tmp_path,
            '[[rule]]\nid="tags"\nsource="urlhaus"\nsignal="tags"\nop="contains"\nvalue="emotet"\nverdict="suspicious"',
        )
    )
    v = score(IP, [ok("urlhaus", tags=["Emotet"], listed=False)], rules, {"urlhaus": "URLhaus"})
    assert any(r.text == "URLhaus: tags contains emotet" for r in v.reasons)


def test_types_filter(tmp_path: Path) -> None:
    text = (
        '[[rule]]\nid="ports"\nsource="internetdb"\nsignal="port_count"\nop=">="\nvalue=1\n'
        'verdict="suspicious"\ntypes=["ipv6"]'
    )
    rules = load_rules(write(tmp_path, text))
    assert score(IP, [ok("internetdb", port_count=3)], rules).level == VerdictLevel.UNKNOWN


def test_coverage_counts() -> None:
    results = [
        vt(IP),
        status("abuseipdb", SourceStatus.SKIPPED_NO_KEY),
        status("greynoise", SourceStatus.NOT_FOUND),
        status("internetdb", SourceStatus.ERROR),
    ]
    v = score(IP, results, DEFAULTS)
    assert (v.coverage.answered, v.coverage.applicable) == (2, 3)
    assert str(v.coverage) == "2/3"


def test_score_all_keeps_order_and_separates_indicators() -> None:
    results = [vt(IP, malicious=5), vt(HASH)]
    verdicts = score_all([HASH, DOMAIN, IP], results, DEFAULTS)
    assert [v.indicator for v in verdicts] == [HASH, DOMAIN, IP]
    assert [v.level for v in verdicts] == [
        VerdictLevel.NO_DETECTIONS,
        VerdictLevel.UNKNOWN,
        VerdictLevel.MALICIOUS,
    ]
    assert verdicts[1].coverage.applicable == 0


def test_never_clean() -> None:
    assert "clean" not in {level.value for level in VerdictLevel}


# --- CLI ------------------------------------------------------------------------------------------

runner = CliRunner()


def test_rules_command_lists_defaults() -> None:
    result = runner.invoke(app, ["rules"], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    assert "vt_malicious" in result.output and "rdap then virustotal" in result.output


def test_rules_dump_is_the_default_file() -> None:
    result = runner.invoke(app, ["rules", "--dump"])
    assert result.exit_code == 0
    assert "[no_detections]" in result.output
    assert 'id = "young_domain"' in result.output


def test_bad_rules_file_fails_before_lookups(tmp_path: Path) -> None:
    path = write(tmp_path, '[[rule]]\nid="x"')
    result = runner.invoke(app, ["scan", "--rules", str(path), "8.8.8.8"])
    assert result.exit_code == 2
    assert "rules" in result.output


def test_scan_prints_verdict_table(monkeypatch: pytest.MonkeyPatch, no_rate_limits: None) -> None:
    import respx

    from helpers import fx

    monkeypatch.setenv("VT_API_KEY", "vt-test-key-0000")
    with respx.mock(assert_all_called=False) as router:
        router.get(url__startswith="https://www.virustotal.com/api/v3/files/").respond(
            200, json=fx("virustotal", "file_eicar.json")
        )
        router.get(url__startswith="https://www.virustotal.com/api/v3/ip_addresses/").respond(
            200, json=fx("virustotal", "ip_8.8.8.8.json")
        )
        router.get(url__startswith="https://internetdb.shodan.io/").respond(
            200, json=fx("internetdb", "8.8.8.8.json")
        )
        router.get(url__startswith="https://api.greynoise.io/").respond(
            404, json=fx("greynoise", "not_observed.json")
        )
        result = runner.invoke(
            app,
            ["44d88612fea8a8f36de82e1278abb02f seen with 8.8.8.8"],
            env={"COLUMNS": "200"},
        )
        as_json = runner.invoke(app, ["--json", "44d88612fea8a8f36de82e1278abb02f"])
    assert result.exit_code == 0, result.output
    assert "MALICIOUS" in result.output
    assert "VirusTotal: 66/71 engines flag as malicious" in result.output
    assert "NO DETECTIONS" in result.output
    assert "1 malicious, 1 no detections" in result.output
    verdicts = json.loads(as_json.output)["verdicts"]
    assert verdicts[0]["level"] == "malicious"
    assert verdicts[0]["coverage"] == {"answered": 1, "applicable": 1}


def test_scan_quiet_skips_live_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    import respx

    from helpers import fx

    with respx.mock(assert_all_called=False) as router:
        router.get(url__startswith="https://internetdb.shodan.io/").respond(
            200, json=fx("internetdb", "8.8.8.8.json")
        )
        router.get(url__startswith="https://api.greynoise.io/").respond(
            404, json=fx("greynoise", "not_observed.json")
        )
        result = runner.invoke(app, ["-q", "8.8.8.8"], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    assert "internetdb   ports" not in result.output  # no live row
    assert "UNKNOWN" in result.output  # no VT key: never "no detections"


def test_unknown_rows_explain_why() -> None:
    import respx

    from helpers import fx

    with respx.mock(assert_all_called=False) as router:
        router.get("https://data.iana.org/rdap/dns.json").respond(
            200, json=fx("rdap", "dns_bootstrap.json")
        )
        result = runner.invoke(
            app, ["-q", "evil[.]example[.]de and hxxp://x[.]example[.]de/a"], env={"COLUMNS": "200"}
        )
    assert result.exit_code == 0, result.output
    assert "RDAP: no RDAP service for .de; age unknown" in result.output
    assert "no API key for VirusTotal, URLhaus" in result.output
