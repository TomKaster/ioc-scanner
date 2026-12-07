"""Settings layering, key provenance, masking, and the `config`/`setup` commands.

Every test runs in an empty temp dir with an in-memory keyring (see conftest)."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import FakeKeyring
from ioc_scanner import config
from ioc_scanner.cli import app
from ioc_scanner.config import key_origins, key_spec, load_settings, mask

runner = CliRunner()


def write_toml(home: Path, text: str) -> None:
    (home / "config.toml").write_text(text, encoding="utf-8")


# --- layering ---------------------------------------------------------------------------------


def test_no_keys_anywhere() -> None:
    settings = load_settings()
    assert all(v is None for v in settings.keys().values())
    assert all(v is None for v in key_origins().values())
    assert settings.full_urls is False


def test_priority_env_over_dotenv_over_toml_over_keyring(
    hermetic_home: Path, monkeypatch: pytest.MonkeyPatch, fake_keyring: FakeKeyring
) -> None:
    for setting in ("VT_API_KEY", "ABUSEIPDB_API_KEY", "ABUSECH_AUTH_KEY", "GREYNOISE_API_KEY"):
        fake_keyring.set_password("ioc-scanner", setting, f"kr-{setting}")
    write_toml(
        hermetic_home,
        'vt_api_key = "toml-vt"\nabuseipdb_api_key = "toml-abuse"\nabusech_auth_key = "toml-ach"\n',
    )
    (hermetic_home / ".env").write_text(
        "VT_API_KEY=dotenv-vt\nABUSEIPDB_API_KEY=dotenv-abuse\n", encoding="utf-8"
    )
    monkeypatch.setenv("VT_API_KEY", "env-vt")

    assert load_settings().keys() == {
        "VT_API_KEY": "env-vt",
        "ABUSEIPDB_API_KEY": "dotenv-abuse",
        "ABUSECH_AUTH_KEY": "toml-ach",
        "GREYNOISE_API_KEY": "kr-GREYNOISE_API_KEY",
    }
    assert key_origins() == {
        "VT_API_KEY": "env",
        "ABUSEIPDB_API_KEY": ".env",
        "ABUSECH_AUTH_KEY": "config file",
        "GREYNOISE_API_KEY": "keyring",
    }


def test_empty_values_are_ignored(hermetic_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (hermetic_home / ".env").write_text("VT_API_KEY=\n", encoding="utf-8")  # .env.example style
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "")
    assert load_settings().keys()["VT_API_KEY"] is None
    assert load_settings().keys()["ABUSEIPDB_API_KEY"] is None


def test_toml_other_settings(hermetic_home: Path) -> None:
    write_toml(hermetic_home, 'full_urls = true\nrules_file = "my-rules.toml"\n')
    settings = load_settings()
    assert settings.full_urls is True
    assert settings.rules_file == Path("my-rules.toml")


def test_env_names_for_other_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("IOC_SCANNER_FULL_URLS", "1")
    monkeypatch.setenv("IOC_SCANNER_ALLOWLIST", "allow.txt")
    settings = load_settings()
    assert settings.full_urls is True and settings.allowlist_file == Path("allow.txt")


def test_broken_keyring_backend_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    class Broken(FakeKeyring):
        def get_password(self, service: str, user: str) -> str | None:
            raise RuntimeError("locked")

    monkeypatch.setattr(config, "_keyring", lambda: Broken())
    assert load_settings().vt_api_key is None


def test_keyring_not_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing() -> None:
        raise config.KeyringUnavailableError("not installed")

    monkeypatch.setattr(config, "_keyring", missing)
    assert not config.keyring_available()
    assert config.keyring_get("VT_API_KEY") is None
    with pytest.raises(config.KeyringUnavailableError):
        config.keyring_set("VT_API_KEY", "x")


def test_config_path_override(hermetic_home: Path) -> None:
    assert config.config_path() == hermetic_home / "config.toml"


def test_key_spec_aliases() -> None:
    assert key_spec("vt").setting == "VT_API_KEY"
    assert key_spec("VT_API_KEY").setting == "VT_API_KEY"
    assert key_spec("urlhaus").setting == "ABUSECH_AUTH_KEY"
    assert key_spec("MalwareBazaar").setting == "ABUSECH_AUTH_KEY"
    with pytest.raises(KeyError):
        key_spec("shodan")


@pytest.mark.parametrize(
    ("value", "shown"),
    [(None, ""), ("", ""), ("short", "*****"), ("0123456789abcdef", "****cdef")],
)
def test_mask(value: str | None, shown: str) -> None:
    assert mask(value) == shown


# --- commands ---------------------------------------------------------------------------------


def test_config_show_without_keys() -> None:
    result = runner.invoke(app, ["config", "show"], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    assert "VirusTotal" in result.output and "not set: skipped" in result.output
    assert "Shodan InternetDB" in result.output and "no key needed" in result.output
    assert "0/500" in result.output
    assert "(not created)" in result.output


def test_config_show_masks_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VT_API_KEY", "0123456789abcdefSECRETTAIL")
    result = runner.invoke(app, ["config", "show"], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    assert "****TAIL" in result.output
    assert "0123456789" not in result.output
    assert "env" in result.output


def test_set_key_from_stdin(fake_keyring: FakeKeyring) -> None:
    result = runner.invoke(app, ["config", "set-key", "vt"], input="abcdefghijkl1234\n")
    assert result.exit_code == 0, result.output
    assert fake_keyring.get_password("ioc-scanner", "VT_API_KEY") == "abcdefghijkl1234"
    assert "****1234" in result.output
    assert "abcdefghijkl" not in result.output
    assert load_settings().vt_api_key == "abcdefghijkl1234"


def test_set_key_warns_when_shadowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VT_API_KEY", "from-env-123456")
    result = runner.invoke(app, ["config", "set-key", "vt"], input="new-key-1234567\n")
    assert "takes priority" in result.output


def test_set_key_empty_input() -> None:
    result = runner.invoke(app, ["config", "set-key", "vt"], input="\n")
    assert result.exit_code == 1


def test_set_key_unknown_name() -> None:
    result = runner.invoke(app, ["config", "set-key", "shodan"], input="x\n")
    assert result.exit_code != 0
    assert "Unknown key" in result.output


def test_delete_key(fake_keyring: FakeKeyring) -> None:
    fake_keyring.set_password("ioc-scanner", "ABUSECH_AUTH_KEY", "x" * 20)
    result = runner.invoke(app, ["config", "delete-key", "urlhaus"])
    assert "Removed ABUSECH_AUTH_KEY" in result.output
    assert fake_keyring.get_password("ioc-scanner", "ABUSECH_AUTH_KEY") is None
    again = runner.invoke(app, ["config", "delete-key", "urlhaus"])
    assert "No key was stored" in again.output


def test_set_key_without_keyring(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing() -> None:
        raise config.KeyringUnavailableError("The keyring package isn't installed.")

    monkeypatch.setattr(config, "_keyring", missing)
    result = runner.invoke(app, ["config", "set-key", "vt"], input="abc123456789\n")
    assert result.exit_code == 1
    assert "keyring package" in result.output


def test_setup_stores_and_skips(fake_keyring: FakeKeyring, monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []
    monkeypatch.setattr("webbrowser.open", lambda url: opened.append(url))
    # Per source: open the signup page?  then the key (blank = skip).
    answers = "y\nvt-key-0000001111\nn\n\nn\nabusech-key-22223333\nn\n\n"
    result = runner.invoke(app, ["setup"], input=answers)
    assert result.exit_code == 0, result.output
    assert opened == ["https://www.virustotal.com/gui/join-us"]
    assert fake_keyring.store == {
        ("ioc-scanner", "VT_API_KEY"): "vt-key-0000001111",
        ("ioc-scanner", "ABUSECH_AUTH_KEY"): "abusech-key-22223333",
    }
    assert "vt-key-0000" not in result.output
    assert "Skipped." in result.output


def test_setup_keeps_existing_key(fake_keyring: FakeKeyring) -> None:
    fake_keyring.set_password("ioc-scanner", "VT_API_KEY", "existing-key-9999")
    answers = "n\n" + "n\n\n" * 3  # keep VT, skip the rest
    result = runner.invoke(app, ["setup"], input=answers)
    assert result.exit_code == 0, result.output
    assert "****9999" in result.output
    assert fake_keyring.get_password("ioc-scanner", "VT_API_KEY") == "existing-key-9999"


def test_setup_without_keyring(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing() -> None:
        raise config.KeyringUnavailableError("no")

    monkeypatch.setattr(config, "_keyring", missing)
    result = runner.invoke(app, ["setup"])
    assert result.exit_code == 1
    assert "VT_API_KEY" in result.output and "ABUSECH_AUTH_KEY" in result.output


def test_scan_uses_configured_vt_key(monkeypatch: pytest.MonkeyPatch) -> None:
    import respx

    monkeypatch.setenv("VT_API_KEY", "vt-test-key-123456")
    with respx.mock() as router:
        route = router.get(
            "https://www.virustotal.com/api/v3/files/44d88612fea8a8f36de82e1278abb02f"
        ).respond(404, json={"error": {"code": "NotFoundError", "message": "x"}})
        result = runner.invoke(app, ["44d88612fea8a8f36de82e1278abb02f"], env={"COLUMNS": "200"})
    assert result.exit_code == 0, result.output
    assert route.calls.last.request.headers["x-apikey"] == "vt-test-key-123456"
    assert "Not seen by VirusTotal" in result.output
    assert "vt-test-key" not in result.output


# --- save_config_values (GUI settings dialog) ---------------------------------------------


def test_save_config_values_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "config.toml"
    rules = tmp_path / 'we"ird\rules.toml'
    config.save_config_values({"rules_file": str(rules), "full_urls": True}, path)
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    assert data == {"rules_file": str(rules), "full_urls": True}
    # Other top-level values (a key someone put there by hand) are kept; None removes.
    path.write_text(path.read_text(encoding="utf-8") + 'vt_api_key = "abc"\n', encoding="utf-8")
    config.save_config_values({"rules_file": None, "allowlist_file": "a.txt"}, path)
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    assert data == {"full_urls": True, "vt_api_key": "abc", "allowlist_file": "a.txt"}


def test_save_config_values_refuses_what_it_cant_keep(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text("[section]\nx = 1\n", encoding="utf-8")
    with pytest.raises(config.ConfigWriteError, match="edit it by hand"):
        config.save_config_values({"full_urls": True}, path)
    assert path.read_text(encoding="utf-8") == "[section]\nx = 1\n"
    path.write_text("not = = toml", encoding="utf-8")
    with pytest.raises(config.ConfigWriteError, match="can't read"):
        config.save_config_values({"full_urls": True}, path)
    with pytest.raises(config.ConfigWriteError, match="not a writable setting"):
        config.save_config_values({"vt_api_key": "x"}, path)
