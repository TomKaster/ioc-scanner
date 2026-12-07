"""Turn source results into one verdict per indicator.

Rules only ever see signals, never raw JSON. The level is the highest severity among the
matched rules; with none matched it is ``no_detections`` only when ``[no_detections]`` is met,
otherwise ``unknown``. The tool never says "clean".
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from ioc_scanner.models import (
    Coverage,
    Indicator,
    Reason,
    ReasonSeverity,
    SignalValue,
    SourceResult,
    SourceStatus,
    Verdict,
    VerdictLevel,
)
from ioc_scanner.verdict.rules import NoDetections, Rule, RuleSet

_ANSWERED = frozenset({SourceStatus.OK, SourceStatus.NOT_FOUND})
_PLACEHOLDER = re.compile(r"\{(\w+)\}")
_SEVERITY_RANK = {ReasonSeverity.MALICIOUS: 0, ReasonSeverity.SUSPICIOUS: 1, ReasonSeverity.INFO: 2}


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def compare(actual: SignalValue, op: str, expected: Any) -> bool:
    """Evaluate one rule condition. Mismatched types never match (``True`` is not ``1``)."""
    if op in ("==", "!="):
        same_kind = isinstance(actual, bool) == isinstance(expected, bool)
        if isinstance(actual, str) and isinstance(expected, str):
            equal = actual.casefold() == expected.casefold()
        else:
            equal = same_kind and actual == expected
        return equal if op == "==" else not equal
    if op in (">", ">=", "<", "<="):
        if not (_is_number(actual) and _is_number(expected)):
            return False
        a, b = float(actual), float(expected)  # type: ignore[arg-type]
        return {">": a > b, ">=": a >= b, "<": a < b, "<=": a <= b}[op]
    if op == "contains":
        if isinstance(actual, list):
            if isinstance(expected, str):
                return any(
                    isinstance(x, str) and x.casefold() == expected.casefold() for x in actual
                )
            return expected in actual
        if isinstance(actual, str) and isinstance(expected, str):
            return expected.casefold() in actual.casefold()
        return False
    if op == "in":
        if not isinstance(expected, list):
            return False
        if isinstance(actual, str):
            return any(isinstance(x, str) and x.casefold() == actual.casefold() for x in expected)
        return any(compare(actual, "==", x) for x in expected)
    return False


def _fmt(value: Any) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ", ".join(str(v) for v in value) or "none"
    return str(value)


def render(rule: Rule, result: SourceResult, value: SignalValue, display: str) -> str:
    template = rule.text or f"{display}: {rule.signal} {rule.op} {_fmt(rule.value)}"
    names = {s.name: s.value for s in result.signals}

    def sub(match: re.Match[str]) -> str:
        key = match.group(1)
        if key == "value":
            return _fmt(value)
        if key == "source":
            return display
        return _fmt(names[key]) if key in names else "unknown"

    return _PLACEHOLDER.sub(sub, template)


def _no_detections(policy: NoDetections, ok: dict[str, SourceResult]) -> bool:
    if not policy.require_sources:
        return False
    for name in policy.require_sources:
        result = ok.get(name)
        if result is None:
            return False
        flags = 0
        for signal in policy.flag_signals:
            value = result.signal(signal)
            flags += int(value) if _is_number(value) else 0  # type: ignore[arg-type]
        engines = result.signal(policy.engine_signal)
        engines = int(engines) if _is_number(engines) else 0  # type: ignore[arg-type]
        if flags > policy.max_flags or engines < policy.min_engines:
            return False
    return True


def score(
    indicator: Indicator,
    results: Iterable[SourceResult],
    rules: RuleSet,
    display_names: dict[str, str] | None = None,
) -> Verdict:
    """The verdict for one indicator from its results (other indicators' are ignored)."""
    names = display_names or {}
    mine = [r for r in results if r.indicator.key == indicator.key]
    ok = {r.source: r for r in mine if r.status == SourceStatus.OK}

    matched: list[tuple[Rule, Reason]] = []
    for rule in rules.active:
        if rule.types is not None and indicator.type not in rule.types:
            continue
        for source in rule.source:  # the first source that has the signal decides
            result = ok.get(source)
            value = result.signal(rule.signal) if result else None
            if result is None or value is None:
                continue
            if compare(value, rule.op, rule.value):
                display = names.get(source, source)
                reason = Reason(
                    rule_id=rule.id,
                    text=render(rule, result, value, display),
                    source=source,
                    severity=rule.verdict,
                )
                matched.append((rule, reason))
            break

    # Several rules on the same signal (vt_malicious and vt_some_detections): keep the worst.
    best: dict[tuple[str, str], Reason] = {}
    for rule, reason in matched:
        key = (reason.source, rule.signal)
        if key not in best or _SEVERITY_RANK[reason.severity] < _SEVERITY_RANK[best[key].severity]:
            best[key] = reason
    reasons = sorted(best.values(), key=lambda r: _SEVERITY_RANK[r.severity])

    severities = {r.severity for r in reasons}
    if ReasonSeverity.MALICIOUS in severities:
        level = VerdictLevel.MALICIOUS
    elif ReasonSeverity.SUSPICIOUS in severities:
        level = VerdictLevel.SUSPICIOUS
    elif _no_detections(rules.no_detections, ok):
        level = VerdictLevel.NO_DETECTIONS
    else:
        level = VerdictLevel.UNKNOWN

    applicable = [r for r in mine if r.status != SourceStatus.SKIPPED_NO_KEY]
    coverage = Coverage(
        answered=sum(1 for r in applicable if r.status in _ANSWERED), applicable=len(applicable)
    )
    return Verdict(indicator=indicator, level=level, reasons=reasons, coverage=coverage)


def score_all(
    indicators: Iterable[Indicator],
    results: Iterable[SourceResult],
    rules: RuleSet,
    display_names: dict[str, str] | None = None,
) -> list[Verdict]:
    """One verdict per indicator, in the indicators' order."""
    by_key: dict[Any, list[SourceResult]] = {}
    for result in results:
        by_key.setdefault(result.indicator.key, []).append(result)
    return [score(ind, by_key.get(ind.key, []), rules, display_names) for ind in indicators]
