"""Settings and API keys.

Sources, highest priority first:
1. environment variables (``VT_API_KEY``, ...),
2. a ``.env`` file in the current directory,
3. ``config.toml`` in the platformdirs user config dir (``IOC_SCANNER_CONFIG`` overrides the path),
4. the OS keyring (optional ``[keyring]`` extra), under the service ``ioc-scanner``.

Every key is optional: the tool works with none. Keys are never printed in full.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import platformdirs
from pydantic import AliasChoices, Field
from pydantic.fields import FieldInfo
from pydantic_settings import (
    BaseSettings,
    DotEnvSettingsSource,
    EnvSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    TomlConfigSettingsSource,
)

APP_NAME = "ioc-scanner"
CONFIG_ENV_VAR = "IOC_SCANNER_CONFIG"
KEYRING_SERVICE = "ioc-scanner"
DOTENV_PATH = Path(".env")


@dataclass(frozen=True)
class KeySpec:
    setting: str  # the env var / keyring username, e.g. "VT_API_KEY"
    field: str  # the Settings field
    label: str
    aliases: tuple[str, ...]  # names accepted by `ioc-scanner config set-key NAME`
    signup_url: str
    note: str


KEYS: tuple[KeySpec, ...] = (
    KeySpec(
        "VT_API_KEY",
        "vt_api_key",
        "VirusTotal",
        ("vt", "virustotal"),
        "https://www.virustotal.com/gui/join-us",
        "Free key: 4 lookups/min, 500/day. Non-commercial use only; every lookup is shared "
        "with VirusTotal's dataset.",
    ),
    KeySpec(
        "ABUSEIPDB_API_KEY",
        "abuseipdb_api_key",
        "AbuseIPDB",
        ("abuseipdb",),
        "https://www.abuseipdb.com/register",
        "Free key: 1,000 IP checks/day.",
    ),
    KeySpec(
        "ABUSECH_AUTH_KEY",
        "abusech_auth_key",
        "abuse.ch (URLhaus and MalwareBazaar)",
        ("abusech", "urlhaus", "malwarebazaar"),
        "https://auth.abuse.ch/",
        "One free Auth-Key covers both. Fair use; heavy use can bring a block of up to 72h.",
    ),
    KeySpec(
        "GREYNOISE_API_KEY",
        "greynoise_api_key",
        "GreyNoise Community",
        ("greynoise",),
        "https://viz.greynoise.io/signup",
        "Optional: works without a key (about 10 lookups/day). Free keys need a business email.",
    ),
)
KEYS_BY_SETTING = {k.setting: k for k in KEYS}


def key_spec(name: str) -> KeySpec:
    """Find a key by alias ("vt"), setting ("VT_API_KEY") or field name."""
    wanted = name.strip().lower()
    for spec in KEYS:
        if wanted in spec.aliases or wanted in (spec.setting.lower(), spec.field):
            return spec
    names = ", ".join(spec.aliases[0] for spec in KEYS)
    raise KeyError(f"Unknown key {name!r}. Known: {names}")


def config_path() -> Path:
    override = os.environ.get(CONFIG_ENV_VAR)
    if override:
        return Path(override).expanduser()
    return Path(platformdirs.user_config_dir(APP_NAME, appauthor=False)) / "config.toml"


# --- keyring ------------------------------------------------------------------------------


class KeyringUnavailableError(RuntimeError):
    pass


def _keyring() -> Any:
    try:
        import keyring
    except ImportError as exc:
        raise KeyringUnavailableError(
            "The keyring package isn't installed. Install ioc-scanner[keyring], or put the key "
            "in an environment variable or a .env file."
        ) from exc
    return keyring


def keyring_available() -> bool:
    try:
        _keyring()
    except KeyringUnavailableError:
        return False
    return True


def keyring_get(setting: str) -> str | None:
    try:
        value = _keyring().get_password(KEYRING_SERVICE, setting)
    except KeyringUnavailableError:
        return None
    except Exception:  # a broken or locked backend must not stop the tool
        return None
    return value or None


def keyring_set(setting: str, value: str) -> None:
    _keyring().set_password(KEYRING_SERVICE, setting, value)


def keyring_delete(setting: str) -> bool:
    kr = _keyring()
    try:
        kr.delete_password(KEYRING_SERVICE, setting)
    except kr.errors.PasswordDeleteError:
        return False
    return True


class KeyringSettingsSource(PydanticBaseSettingsSource):
    """Reads each API key from the OS keyring. Lowest priority."""

    def get_field_value(self, field: FieldInfo, field_name: str) -> tuple[Any, str, bool]:
        spec = next((k for k in KEYS if k.field == field_name), None)
        value = keyring_get(spec.setting) if spec else None
        return value, field_name, False

    def __call__(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for spec in KEYS:
            value = keyring_get(spec.setting)
            if value:
                out[spec.field] = value
        return out


# --- settings -------------------------------------------------------------------------------


def _alias(*names: str) -> Any:
    return Field(default=None, validation_alias=AliasChoices(*names))


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        case_sensitive=False,
        env_ignore_empty=True,
        extra="ignore",
        populate_by_name=True,
    )

    vt_api_key: str | None = _alias("VT_API_KEY", "vt_api_key")
    abuseipdb_api_key: str | None = _alias("ABUSEIPDB_API_KEY", "abuseipdb_api_key")
    abusech_auth_key: str | None = _alias("ABUSECH_AUTH_KEY", "abusech_auth_key")
    greynoise_api_key: str | None = _alias("GREYNOISE_API_KEY", "greynoise_api_key")
    rules_file: Path | None = _alias("IOC_SCANNER_RULES", "rules_file")
    allowlist_file: Path | None = _alias("IOC_SCANNER_ALLOWLIST", "allowlist_file")
    full_urls: bool = Field(
        default=False, validation_alias=AliasChoices("IOC_SCANNER_FULL_URLS", "full_urls")
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (init_settings, *_layered_sources(settings_cls))

    def keys(self) -> dict[str, str | None]:
        """API keys by setting name, the shape ``build_sources`` wants."""
        return {spec.setting: getattr(self, spec.field) for spec in KEYS}


def _layered_sources(settings_cls: type[BaseSettings]) -> list[PydanticBaseSettingsSource]:
    return [
        EnvSettingsSource(settings_cls, case_sensitive=False, env_ignore_empty=True),
        DotEnvSettingsSource(
            settings_cls,
            env_file=DOTENV_PATH,
            env_file_encoding="utf-8",
            case_sensitive=False,
            env_ignore_empty=True,
        ),
        TomlConfigSettingsSource(settings_cls, toml_file=config_path()),
        KeyringSettingsSource(settings_cls),
    ]


SOURCE_NAMES = ("env", ".env", "config file", "keyring")


def load_settings() -> Settings:
    return Settings()


def key_origins() -> dict[str, str | None]:
    """Where each key's effective value comes from ("env", ".env", "config file", "keyring"),
    or ``None`` if it isn't set. Mirrors the priority order of ``Settings``."""
    layers = [source() for source in _layered_sources(Settings)]
    origins: dict[str, str | None] = {}
    for spec in KEYS:
        origins[spec.setting] = None
        for name, values in zip(SOURCE_NAMES, layers, strict=True):
            if _layer_value(values, spec):
                origins[spec.setting] = name
                break
    return origins


def _layer_value(values: dict[str, Any], spec: KeySpec) -> Any:
    lowered = {k.lower(): v for k, v in values.items()}
    for name in (spec.setting.lower(), spec.field):
        if lowered.get(name):
            return lowered[name]
    return None


def mask(value: str | None) -> str:
    """Show only enough of a key to tell keys apart."""
    if not value:
        return ""
    if len(value) <= 8:
        return "*" * len(value)
    return f"****{value[-4:]}"


# --- writing config.toml (GUI settings dialog) ----------------------------------------------

# The settings the GUI may write to config.toml. API keys are never written there: they go to
# the keyring.
WRITABLE_CONFIG = frozenset({"rules_file", "allowlist_file", "full_urls"})


class ConfigWriteError(RuntimeError):
    pass


def _toml_value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return repr(value)
    if isinstance(value, str):
        # JSON string escapes (\" \ \n \uXXXX ...) are all valid TOML basic-string escapes.
        return json.dumps(value)
    raise ConfigWriteError(f"can't write a {type(value).__name__} value to config.toml")


def _toml_key(key: str) -> str:
    return key if re.fullmatch(r"[A-Za-z0-9_-]+", key) else json.dumps(key)


def save_config_values(updates: dict[str, str | bool | None], path: Path | None = None) -> Path:
    """Set (or, with ``None``, remove) top-level settings in config.toml, keeping every other
    top-level value. Files with tables or arrays aren't rewritten (that would lose comments and
    structure we can't reproduce); the error says to edit the file by hand."""
    unknown = set(updates) - WRITABLE_CONFIG
    if unknown:
        raise ConfigWriteError(f"not a writable setting: {', '.join(sorted(unknown))}")
    path = path or config_path()
    current: dict[str, Any] = {}
    if path.exists():
        try:
            current = tomllib.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise ConfigWriteError(f"can't read {path}: {exc}") from exc
    for key, value in updates.items():
        if value is None or value == "":
            current.pop(key, None)
        else:
            current[key] = value
    try:
        lines = [f"{_toml_key(k)} = {_toml_value(v)}" for k, v in current.items()]
    except ConfigWriteError as exc:
        raise ConfigWriteError(
            f"{path} has values this dialog can't keep ({exc}); edit it by hand"
        ) from exc
    path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "# ioc-scanner settings. Written by ioc-scanner-gui; API keys are kept in the keyring.\n"
    )
    path.write_text(header + "".join(f"{line}\n" for line in lines), encoding="utf-8")
    return path
