from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import respx
from typer.testing import CliRunner

from ioc_scanner import __version__
from ioc_scanner.cli import app, decode_input

runner = CliRunner()

SAMPLE = "beacon to hxxp://evil[.]example[.]com/a?b=1 from 8.8.8[.]8, user[at]phish(.)net"


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "extract" in result.output


def test_extract_table() -> None:
    result = runner.invoke(app, ["extract", SAMPLE], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    assert "http://evil.example.com/a?b=1" in result.output
    assert "8.8.8.8" in result.output
    # Brackets in the "as written" column must survive (not eaten as Rich markup).
    assert "user[at]phish(.)net" in result.output


def test_extract_json() -> None:
    result = runner.invoke(app, ["extract", "--json", SAMPLE])
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert [(d["type"], d["value"]) for d in data] == [
        ("url", "http://evil.example.com/a?b=1"),
        ("ipv4", "8.8.8.8"),
        ("email", "user@phish.net"),
        ("domain", "evil.example.com"),
        ("domain", "phish.net"),
    ]
    assert data[1]["original"] == "8.8.8[.]8"
    assert data[3]["derived_from"] == "http://evil.example.com/a?b=1"


def test_extract_json_empty() -> None:
    result = runner.invoke(app, ["extract", "--json", "nothing here"])
    assert result.exit_code == 0
    assert json.loads(result.output) == []


def test_extract_table_empty() -> None:
    result = runner.invoke(app, ["extract", "nothing here"])
    assert result.exit_code == 0
    assert "No indicators found" in result.output


def test_extract_from_file(tmp_path: Path) -> None:
    path = tmp_path / "alert.txt"
    path.write_text(SAMPLE, encoding="utf-8")
    result = runner.invoke(app, ["extract", "-f", str(path), "--json"])
    assert result.exit_code == 0, result.output
    assert len(json.loads(result.output)) == 5


def test_extract_from_utf16_file(tmp_path: Path) -> None:
    # Windows PowerShell's `>` writes UTF-16 LE with a BOM.
    path = tmp_path / "alert.txt"
    path.write_bytes("8.8.8[.]8".encode("utf-16"))
    result = runner.invoke(app, ["extract", "-f", str(path), "--json"])
    assert [d["value"] for d in json.loads(result.output)] == ["8.8.8.8"]


def test_extract_from_stdin() -> None:
    result = runner.invoke(app, ["extract", "--json"], input="1.1.1.1")
    assert result.exit_code == 0, result.output
    assert [d["value"] for d in json.loads(result.output)] == ["1.1.1.1"]


def test_extract_from_stdin_dash() -> None:
    result = runner.invoke(app, ["extract", "-f", "-", "--json"], input="1.1.1.1")
    assert [d["value"] for d in json.loads(result.output)] == ["1.1.1.1"]


def test_extract_text_and_file_conflict(tmp_path: Path) -> None:
    path = tmp_path / "a.txt"
    path.write_text("x", encoding="utf-8")
    result = runner.invoke(app, ["extract", "8.8.8.8", "-f", str(path)])
    assert result.exit_code != 0


def test_extract_missing_file(tmp_path: Path) -> None:
    result = runner.invoke(app, ["extract", "-f", str(tmp_path / "nope.txt")])
    assert result.exit_code != 0


def test_extract_allow_and_no_derived() -> None:
    result = runner.invoke(
        app,
        ["extract", "--json", "--no-derived", "--allow", "phish.net", "-a", "8.8.0.0/16", SAMPLE],
    )
    assert [d["value"] for d in json.loads(result.output)] == ["http://evil.example.com/a?b=1"]


def test_extract_allowlist_file(tmp_path: Path) -> None:
    path = tmp_path / "allow.txt"
    path.write_text("# ours\nexample.com\n", encoding="utf-8")
    result = runner.invoke(app, ["extract", "--json", "--allowlist", str(path), SAMPLE])
    values = [d["value"] for d in json.loads(result.output)]
    assert "http://evil.example.com/a?b=1" not in values
    assert "evil.example.com" not in values
    assert "8.8.8.8" in values


def test_decode_input() -> None:
    assert decode_input("é".encode()) == "é"
    assert decode_input(b"\xef\xbb\xbfabc") == "abc"
    assert decode_input("abc".encode("utf-16-be").join([b"\xfe\xff", b""])) == "abc"
    assert decode_input(b"bad \xff byte") == "bad � byte"


# --- scan (M2) --------------------------------------------------------------------------------

FIXTURES = Path(__file__).parent / "fixtures" / "internetdb"
SCAN_TEXT = "seen 8.8.8[.]8 and 45.33.32.157, domain evil[.]example[.]com"


@pytest.fixture
def scan_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[respx.MockRouter]:
    monkeypatch.setenv("IOC_SCANNER_DB", str(tmp_path / "cache.sqlite3"))
    hit = json.loads((FIXTURES / "8.8.8.8.json").read_text(encoding="utf-8"))
    miss = json.loads((FIXTURES / "not_found.json").read_text(encoding="utf-8"))
    fixtures = FIXTURES.parent
    bootstrap = json.loads((fixtures / "rdap" / "dns_bootstrap.json").read_text(encoding="utf-8"))
    example = json.loads((fixtures / "rdap" / "example.com.json").read_text(encoding="utf-8"))
    gn_miss = json.loads((fixtures / "greynoise" / "not_observed.json").read_text(encoding="utf-8"))
    with respx.mock(assert_all_called=False) as router:
        router.get("https://internetdb.shodan.io/8.8.8.8").respond(200, json=hit)
        router.get("https://internetdb.shodan.io/45.33.32.157").respond(404, json=miss)
        router.get(url__startswith="https://api.greynoise.io/").respond(404, json=gn_miss)
        router.get("https://data.iana.org/rdap/dns.json").respond(200, json=bootstrap)
        router.get("https://rdap.verisign.com/com/v1/domain/example.com").respond(200, json=example)
        yield router


def test_bare_text_routes_to_scan(scan_env: respx.MockRouter) -> None:
    result = runner.invoke(app, [SCAN_TEXT], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    assert "3 indicator(s), 5 lookup(s) via RDAP, GreyNoise, Shodan InternetDB" in result.output
    assert "Skipped (no API key): VirusTotal, AbuseIPDB, URLhaus" in result.output
    assert "(queried as example.com)" in result.output
    assert "ports 53, 443" in result.output
    assert "not seen" in result.output
    assert "5 result(s): 2 found, 3 not seen; 0 from cache" in result.output


def test_second_scan_served_from_cache(scan_env: respx.MockRouter) -> None:
    runner.invoke(app, ["scan", SCAN_TEXT])
    calls = scan_env.calls.call_count
    result = runner.invoke(app, [SCAN_TEXT], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    assert "5 from cache" in result.output
    assert "(cached)" in result.output
    assert scan_env.calls.call_count == calls


def test_refresh_bypasses_cache(scan_env: respx.MockRouter) -> None:
    runner.invoke(app, [SCAN_TEXT])
    calls = scan_env.calls.call_count
    result = runner.invoke(app, ["--refresh", SCAN_TEXT], env={"COLUMNS": "200"})
    assert "0 from cache" in result.output
    assert scan_env.calls.call_count == calls + 5


def test_no_cache_creates_no_db(scan_env: respx.MockRouter, tmp_path: Path) -> None:
    result = runner.invoke(app, ["--no-cache", SCAN_TEXT])
    assert result.exit_code == 0, result.output
    assert not (tmp_path / "cache.sqlite3").exists()


def test_scan_json(scan_env: respx.MockRouter) -> None:
    result = runner.invoke(app, ["scan", "--json", SCAN_TEXT])
    assert result.exit_code == 0, result.output
    run = json.loads(result.output)
    assert set(run) == {"id", "created_at", "indicators", "results", "verdicts"}
    data = {(d["source"], d["indicator"]["value"]): d for d in run["results"]}
    hit = data[("internetdb", "8.8.8.8")]
    assert hit["status"] == "ok"
    assert {"source": "internetdb", "name": "ports", "value": [53, 443]} in hit["signals"]
    assert data[("internetdb", "45.33.32.157")]["status"] == "not_found"
    assert data[("virustotal", "8.8.8.8")]["status"] == "skipped_no_key"


def test_bare_file_option_routes_to_scan(scan_env: respx.MockRouter, tmp_path: Path) -> None:
    path = tmp_path / "alert.txt"
    path.write_text("from 8.8.8.8", encoding="utf-8")
    result = runner.invoke(app, ["-f", str(path)])
    assert result.exit_code == 0, result.output
    assert "2 result(s)" in result.output


def test_scan_no_indicators(scan_env: respx.MockRouter) -> None:
    result = runner.invoke(app, ["nothing to see"])
    assert result.exit_code == 0
    assert "No indicators found" in result.output


def test_scan_no_supported_indicators(scan_env: respx.MockRouter) -> None:
    # Hashes need keyed sources only (VirusTotal, URLhaus, MalwareBazaar).
    result = runner.invoke(app, ["44d88612fea8a8f36de82e1278abb02f"])
    assert result.exit_code == 0, result.output
    assert "0 lookup(s)" in result.output
    assert "Skipped (no API key): VirusTotal, URLhaus, MalwareBazaar" in result.output
    assert scan_env.calls.call_count == 0


def test_extract_still_a_subcommand() -> None:
    result = runner.invoke(app, ["extract", "--json", "8.8.8.8"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)[0]["value"] == "8.8.8.8"


def test_scan_subcommand_can_scan_the_word_extract(scan_env: respx.MockRouter) -> None:
    result = runner.invoke(app, ["scan", "extract"])
    assert result.exit_code == 0, result.output
    assert "No indicators found" in result.output


def test_help_mentions_bare_form() -> None:
    result = runner.invoke(app, ["--help"], env={"COLUMNS": "200"})
    assert result.exit_code == 0
    assert "scan" in result.output and "extract" in result.output


def test_count_line_order_is_fixed(scan_env: respx.MockRouter) -> None:
    # Two warm runs: the second is served from the cache in whatever order tasks finish.
    for _ in range(2):
        result = runner.invoke(app, [SCAN_TEXT], env={"COLUMNS": "200"})
        assert "5 result(s): 2 found, 3 not seen;" in result.output


def test_format_md_to_stdout(scan_env: respx.MockRouter) -> None:
    result = runner.invoke(app, ["--format", "md", SCAN_TEXT])
    assert result.exit_code == 0, result.output
    assert result.output.startswith("**IOC Scanner:")
    assert "`8.8.8[.]8`" in result.output
    # Progress lines and the console table are not mixed into the export.
    assert "result(s):" not in result.output


def test_format_no_defang(scan_env: respx.MockRouter) -> None:
    result = runner.invoke(app, ["--format", "txt", "--no-defang", SCAN_TEXT])
    assert result.exit_code == 0, result.output
    assert "8.8.8.8" in result.output and "[.]" not in result.output


def test_format_is_case_insensitive(scan_env: respx.MockRouter) -> None:
    result = runner.invoke(app, ["--format", "CSV", SCAN_TEXT])
    assert result.exit_code == 0, result.output
    assert result.output.startswith("indicator,type,")


def test_bad_format(scan_env: respx.MockRouter) -> None:
    result = runner.invoke(app, ["--format", "xml", SCAN_TEXT])
    assert result.exit_code != 0
    assert "xml" in result.output


def test_json_and_format_conflict(scan_env: respx.MockRouter) -> None:
    result = runner.invoke(app, ["--json", "--format", "md", SCAN_TEXT])
    assert result.exit_code != 0
    assert "disagree" in result.output


@pytest.mark.parametrize(
    ("name", "check"),
    [
        ("out.md", lambda text: text.startswith("**IOC Scanner:")),
        ("out.txt", lambda text: text.startswith("IOC Scanner:")),
        ("out.csv", lambda text: text.startswith("﻿indicator,type,")),
        ("out.json", lambda text: "verdicts" in json.loads(text.lstrip("﻿"))),
        ("out.ticket", lambda text: text.startswith("**IOC Scanner:")),
    ],
)
def test_output_format_from_suffix(
    scan_env: respx.MockRouter, tmp_path: Path, name: str, check: Any
) -> None:
    path = tmp_path / name
    result = runner.invoke(app, ["-o", str(path), SCAN_TEXT], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    assert "Wrote" in result.output
    # The table still prints when writing to a file.
    assert "Verdict" in result.output or "verdict" in result.output
    assert check(path.read_bytes().decode("utf-8"))


def test_output_format_flag_beats_suffix(scan_env: respx.MockRouter, tmp_path: Path) -> None:
    path = tmp_path / "out.txt"
    result = runner.invoke(app, ["-o", str(path), "--format", "csv", SCAN_TEXT])
    assert result.exit_code == 0, result.output
    assert path.read_text(encoding="utf-8").startswith("indicator,")
