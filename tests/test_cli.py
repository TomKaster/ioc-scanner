from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from ioc_triage import __version__
from ioc_triage.cli import app, decode_input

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
