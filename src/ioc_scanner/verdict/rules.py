"""Verdict rules: structured TOML, validated with pydantic. No ``eval`` anywhere.

The defaults ship in ``default_rules.toml``. A user file (``--rules`` or the ``rules_file``
setting) is merged over them by rule id: same id replaces, ``enabled = false`` switches one
off, new ids are added, and a ``[no_detections]`` table replaces the default one. Set
``replace_defaults = true`` at the top of the file to start from no rules at all.
"""

from __future__ import annotations

import tomllib
from importlib import resources
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from ioc_scanner.models import IndicatorType, ReasonSeverity

Op = Literal["==", "!=", ">", ">=", "<", "<=", "contains", "in"]
NUMERIC_OPS = frozenset({">", ">=", "<", "<="})


class RulesError(ValueError):
    """A rules file can't be read or doesn't validate."""


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1)
    source: tuple[str, ...]
    signal: str = Field(min_length=1)
    op: Op
    value: Any
    verdict: ReasonSeverity
    text: str | None = None
    types: frozenset[IndicatorType] | None = None
    enabled: bool = True

    @field_validator("source", mode="before")
    @classmethod
    def _one_or_more_sources(cls, value: Any) -> Any:
        if isinstance(value, str):
            return (value,)
        if isinstance(value, list) and not value:
            raise ValueError("source needs at least one source name")
        return value

    @model_validator(mode="after")
    def _value_fits_op(self) -> Rule:
        is_number = isinstance(self.value, int | float) and not isinstance(self.value, bool)
        if self.op in NUMERIC_OPS and not is_number:
            raise ValueError(f"op {self.op!r} needs a number, got {self.value!r}")
        if self.op == "in" and not isinstance(self.value, list):
            raise ValueError(f"op 'in' needs a list, got {self.value!r}")
        return self


class NoDetections(BaseModel):
    """When an indicator may be called "no detections" instead of "unknown"."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    require_sources: tuple[str, ...] = ("virustotal",)
    max_flags: int = Field(default=0, ge=0)
    min_engines: int = Field(default=1, ge=0)
    flag_signals: tuple[str, ...] = ("malicious_count", "suspicious_count")
    engine_signal: str = "engine_count"


class RuleSet(BaseModel):
    model_config = ConfigDict(frozen=True)

    rules: tuple[Rule, ...]
    no_detections: NoDetections

    @property
    def active(self) -> tuple[Rule, ...]:
        return tuple(r for r in self.rules if r.enabled)


class _RulesFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    replace_defaults: bool = False
    rule: list[Rule] = Field(default_factory=list)
    no_detections: NoDetections | None = None

    @model_validator(mode="after")
    def _unique_ids(self) -> _RulesFile:
        seen: set[str] = set()
        for rule in self.rule:
            if rule.id in seen:
                raise ValueError(f"rule id {rule.id!r} appears twice")
            seen.add(rule.id)
        return self


def _parse(text: str, origin: str) -> _RulesFile:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise RulesError(f"{origin}: not valid TOML: {exc}") from exc
    try:
        return _RulesFile.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()
        )
        raise RulesError(f"{origin}: {problems}") from exc


def default_rules_text() -> str:
    return (
        resources.files("ioc_scanner.verdict")
        .joinpath("default_rules.toml")
        .read_text(encoding="utf-8")
    )


def load_rules(path: Path | None = None) -> RuleSet:
    """The default rules, with ``path`` merged over them if given."""
    defaults = _parse(default_rules_text(), "default rules")
    rules = {r.id: r for r in defaults.rule}
    no_detections = defaults.no_detections or NoDetections()
    if path is not None:
        try:
            text = Path(path).read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise RulesError(f"{path}: cannot read: {exc.strerror}") from exc
        user = _parse(text, str(path))
        if user.replace_defaults:
            rules = {}
            no_detections = NoDetections()
        for rule in user.rule:
            rules[rule.id] = rule
        if user.no_detections is not None:
            no_detections = user.no_detections
    return RuleSet(rules=tuple(rules.values()), no_detections=no_detections)
