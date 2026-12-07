"""Small shared helpers for source tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ioc_scanner.models import Indicator, IndicatorType

FIXTURES = Path(__file__).parent / "fixtures"


def fx(source: str, name: str) -> Any:
    return json.loads((FIXTURES / source / name).read_text(encoding="utf-8"))


def ind(kind: IndicatorType | str, value: str, derived_from: str | None = None) -> Indicator:
    return Indicator(
        type=IndicatorType(kind), value=value, original=value, derived_from=derived_from
    )
