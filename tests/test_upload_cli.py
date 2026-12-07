"""``ioc-scanner --hash-file`` and the opt-in ``--upload`` flow (decision 4), all over respx."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from pathlib import Path

import pytest
import respx
from typer.testing import CliRunner

from helpers import fx
from ioc_scanner import cli
from ioc_scanner.cli import app

runner = CliRunner(env={"COLUMNS": "300"})
VT = "https://www.virustotal.com/api/v3"
CONTENT = b"a local sample, never seen before"
SHA256 = hashlib.sha256(CONTENT).hexdigest()
# CI forces colour, and Rich styles option names inside error panels.
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def plain(text: str) -> str:
    return ANSI.sub("", text)


@pytest.fixture
def sample(tmp_path: Path) -> Path:
    path = tmp_path / "invoice.exe"
    path.write_bytes(CONTENT)
    return path


@pytest.fixture
def vt_key(monkeypatch: pytest.MonkeyPatch, no_rate_limits: None) -> None:
    monkeypatch.setenv("VT_API_KEY", "vt-test-key-0000")


@pytest.fixture
def vt_unknown(vt_key: None) -> Iterator[respx.MockRouter]:
    """VirusTotal has never seen the sample; uploads are accepted."""
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{VT}/files/{SHA256}").respond(
            404, json=fx("virustotal", "error_not_found.json")
        )
        router.post(f"{VT}/files", name="upload").respond(
            200, json=fx("virustotal", "analysis_queued.json")
        )
        yield router


def test_hash_file_looks_up_only_sha256(sample: Path, vt_unknown: respx.MockRouter) -> None:
    result = runner.invoke(app, ["--hash-file", str(sample)], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    assert f"SHA-256 {SHA256}" in result.output
    assert hashlib.md5(CONTENT).hexdigest() in result.output
    lookups = [c.request.url.path for c in vt_unknown.calls]
    assert lookups == [f"/api/v3/files/{SHA256}"]
    assert not vt_unknown["upload"].called


def test_hash_file_does_not_read_stdin(sample: Path, vt_unknown: respx.MockRouter) -> None:
    result = runner.invoke(app, ["--hash-file", str(sample)], input="8.8.8.8\n")
    assert result.exit_code == 0, result.output
    assert "8.8.8.8" not in result.output


def test_hash_file_with_text(sample: Path, vt_unknown: respx.MockRouter) -> None:
    vt_unknown.get(url__startswith=f"{VT}/files/").respond(
        404, json=fx("virustotal", "error_not_found.json")
    )
    md5 = "44d88612fea8a8f36de82e1278abb02f"
    result = runner.invoke(app, ["scan", "--json", "--hash-file", str(sample), md5])
    assert result.exit_code == 0, result.output
    assert md5 in result.output and SHA256 in result.output


def test_hash_file_dedupes_identical_files(
    sample: Path, tmp_path: Path, vt_unknown: respx.MockRouter
) -> None:
    copy = tmp_path / "copy.exe"
    copy.write_bytes(CONTENT)
    result = runner.invoke(app, ["--hash-file", str(sample), "--hash-file", str(copy)])
    assert result.exit_code == 0, result.output
    assert "1 indicator(s)" in result.output


def test_hash_file_missing(tmp_path: Path) -> None:
    result = runner.invoke(app, ["--hash-file", str(tmp_path / "nope.exe")])
    assert result.exit_code == 2


def test_upload_after_typed_confirmation(sample: Path, vt_unknown: respx.MockRouter) -> None:
    result = runner.invoke(app, ["--hash-file", str(sample), "--upload"], input="upload\n")
    assert result.exit_code == 0, result.output
    assert "paying VirusTotal subscribers can download it" in result.output
    assert vt_unknown["upload"].call_count == 1
    body = vt_unknown["upload"].calls.last.request.content
    assert CONTENT in body and b'filename="invoice.exe"' in body
    assert "Uploaded invoice.exe" in result.output
    assert f"ioc-scanner {SHA256}" in result.output


@pytest.mark.parametrize("answer", ["\n", "y\n", "yes\n", "UPLOAD\n", "uploads\n"])
def test_anything_but_upload_skips(sample: Path, vt_unknown: respx.MockRouter, answer: str) -> None:
    result = runner.invoke(app, ["--hash-file", str(sample), "--upload"], input=answer)
    assert result.exit_code == 0, result.output
    assert "Skipped invoice.exe" in result.output
    assert not vt_unknown["upload"].called


def test_no_answer_uploads_nothing(sample: Path, vt_unknown: respx.MockRouter) -> None:
    result = runner.invoke(app, ["--hash-file", str(sample), "--upload"], input="")
    assert result.exit_code == 0, result.output
    assert not vt_unknown["upload"].called


def test_each_file_needs_its_own_confirmation(
    sample: Path, tmp_path: Path, vt_unknown: respx.MockRouter
) -> None:
    other = tmp_path / "other.dll"
    other.write_bytes(b"something else entirely")
    other_sha = hashlib.sha256(other.read_bytes()).hexdigest()
    vt_unknown.get(f"{VT}/files/{other_sha}").respond(
        404, json=fx("virustotal", "error_not_found.json")
    )
    result = runner.invoke(
        app,
        ["--hash-file", str(sample), "--hash-file", str(other), "--upload"],
        input="upload\n\n",
    )
    assert result.exit_code == 0, result.output
    assert vt_unknown["upload"].call_count == 1
    assert "Skipped other.dll" in result.output


def test_known_file_is_not_offered(sample: Path, vt_key: None) -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{VT}/files/{SHA256}").respond(200, json=fx("virustotal", "file_eicar.json"))
        upload = router.post(f"{VT}/files")
        result = runner.invoke(app, ["--hash-file", str(sample), "--upload"], input="upload\n")
    assert result.exit_code == 0, result.output
    assert "already known to VirusTotal" in result.output
    assert "Type 'upload'" not in result.output
    assert not upload.called


def test_failed_lookup_is_not_offered(sample: Path, vt_key: None) -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{VT}/files/{SHA256}").respond(
            401, json=fx("virustotal", "error_wrong_key.json")
        )
        upload = router.post(f"{VT}/files")
        result = runner.invoke(app, ["--hash-file", str(sample), "--upload"], input="upload\n")
    assert result.exit_code == 0, result.output
    assert "didn't come back 'not found'" in result.output
    assert not upload.called


def test_upload_clears_cached_not_found(sample: Path, vt_unknown: respx.MockRouter) -> None:
    runner.invoke(app, ["--hash-file", str(sample), "--upload"], input="upload\n")
    lookups = vt_unknown.calls.call_count
    result = runner.invoke(app, ["--hash-file", str(sample)])
    assert result.exit_code == 0, result.output
    # The lookup went to VirusTotal again instead of the cached "not found".
    assert vt_unknown.calls.call_count == lookups + 1


def test_upload_failure_is_reported(sample: Path, vt_unknown: respx.MockRouter) -> None:
    vt_unknown["upload"].respond(401, json=fx("virustotal", "error_wrong_key.json"))
    result = runner.invoke(app, ["--hash-file", str(sample), "--upload"], input="upload\n")
    assert result.exit_code == 0, result.output
    assert "Upload of invoice.exe failed" in result.output


def test_upload_retries_once_after_rate_limit(
    sample: Path, vt_unknown: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    waits: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        waits.append(seconds)

    monkeypatch.setattr(cli, "_sleep", fake_sleep)
    vt_unknown["upload"].side_effect = [
        respx.MockResponse(429, json=fx("virustotal", "error_quota.json")),
        respx.MockResponse(200, json=fx("virustotal", "analysis_queued.json")),
    ]
    result = runner.invoke(app, ["--hash-file", str(sample), "--upload"], input="upload\n")
    assert result.exit_code == 0, result.output
    assert waits == [61.0]
    assert "Uploaded invoice.exe" in result.output


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--upload", "8.8.8.8"], "only works with --hash-file"),
        (["--upload", "--format", "md", "--hash-file", "{sample}"], "-o"),
    ],
)
def test_upload_option_errors(sample: Path, vt_key: None, args: list[str], message: str) -> None:
    args = [a.replace("{sample}", str(sample)) for a in args]
    result = runner.invoke(app, ["scan", *args], env={"COLUMNS": "200"})
    assert result.exit_code == 2
    assert message in plain(result.output)


def test_upload_needs_vt_key(sample: Path) -> None:
    result = runner.invoke(app, ["--hash-file", str(sample), "--upload"], env={"COLUMNS": "200"})
    assert result.exit_code == 2
    assert "VirusTotal key" in plain(result.output)
