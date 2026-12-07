"""Render README screenshots of the GUI with scripted sources (no network, no real keys):

    uv run python packaging/screenshot.py docs/          # light and dark PNGs

Uses a throwaway database and config in a temp folder.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, ClassVar

OUT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
TMP = Path(tempfile.mkdtemp(prefix="ioc-scanner-shot-"))
os.environ["IOC_SCANNER_DB"] = str(TMP / "shot.sqlite3")
os.environ["IOC_SCANNER_CONFIG"] = str(TMP / "config.toml")
os.environ["IOC_SCANNER_CACHE_DIR"] = str(TMP / "cache")
for name in ("VT_API_KEY", "ABUSEIPDB_API_KEY", "ABUSECH_AUTH_KEY", "GREYNOISE_API_KEY"):
    os.environ.pop(name, None)

from PySide6.QtCore import QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from ioc_scanner import config  # noqa: E402
from ioc_scanner.gui import theme  # noqa: E402
from ioc_scanner.gui.main_window import MainWindow  # noqa: E402
from ioc_scanner.models import Indicator, IndicatorType, Signal, SourceResult, SourceStatus  # noqa: E402
from ioc_scanner.sources.base import NotFound, RateLimit, RawResponse, Source  # noqa: E402

config._keyring = lambda: (_ for _ in ()).throw(config.KeyringUnavailableError("demo"))  # type: ignore[assignment]

VT_ANSWERS: dict[str, dict[str, Any]] = {
    "185.220.101.47": {"malicious": 11, "suspicious": 2, "harmless": 55, "undetected": 25},
    "login-portal-secure.com": {"malicious": 6, "suspicious": 1, "harmless": 60, "undetected": 25},
    "8.8.8.8": {"malicious": 0, "suspicious": 0, "harmless": 66, "undetected": 26},
    "github.com": {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 22},
}
ABUSE = {"185.220.101.47": (100, True), "8.8.8.8": (0, False), "45.155.205.233": (41, False)}


class DemoVT(Source):
    name: ClassVar[str] = "virustotal"
    display_name: ClassVar[str] = "VirusTotal"
    supports: ClassVar[frozenset[IndicatorType]] = frozenset(IndicatorType) - {IndicatorType.EMAIL}
    rate: ClassVar[RateLimit] = RateLimit()
    key_setting: ClassVar[str | None] = None

    async def fetch(self, ind: Indicator) -> RawResponse:
        await asyncio.sleep(0.05)
        if ind.value not in VT_ANSWERS:
            raise NotFound()
        return RawResponse(status_code=200, data={"data": {"attributes": VT_ANSWERS[ind.value]}})

    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
        stats = raw.data["data"]["attributes"]
        engines = sum(stats.values())
        return SourceResult(
            source=self.name,
            indicator=ind,
            status=SourceStatus.OK,
            signals=[
                Signal(source=self.name, name="malicious_count", value=stats["malicious"]),
                Signal(source=self.name, name="suspicious_count", value=stats["suspicious"]),
                Signal(source=self.name, name="engine_count", value=engines),
            ],
            summary=f"{stats['malicious']}/{engines} engines flag as malicious",
            link=f"https://www.virustotal.com/gui/search/{ind.value}",
            raw=raw.data,
        )


class DemoAbuse(Source):
    name: ClassVar[str] = "abuseipdb"
    display_name: ClassVar[str] = "AbuseIPDB"
    supports: ClassVar[frozenset[IndicatorType]] = frozenset({IndicatorType.IPV4})
    rate: ClassVar[RateLimit] = RateLimit()
    key_setting: ClassVar[str | None] = None

    async def fetch(self, ind: Indicator) -> RawResponse:
        await asyncio.sleep(0.05)
        score, tor = ABUSE.get(ind.value, (0, False))
        return RawResponse(status_code=200, data={"abuseConfidenceScore": score, "isTor": tor})

    def parse(self, ind: Indicator, raw: RawResponse) -> SourceResult:
        score = raw.data["abuseConfidenceScore"]
        return SourceResult(
            source=self.name,
            indicator=ind,
            status=SourceStatus.OK,
            signals=[
                Signal(source=self.name, name="confidence", value=score),
                Signal(source=self.name, name="total_reports", value=score * 7),
                Signal(source=self.name, name="is_tor", value=raw.data["isTor"]),
            ],
            summary=f"abuse confidence {score}%",
            link=f"https://www.abuseipdb.com/check/{ind.value}",
            raw=raw.data,
        )


ALERT = """\
[ALERT 4711] Suspicious sign-in followed by outbound beacon
user j.doe@contoso-mail.com clicked hxxps://login-portal-secure[.]com/verify?session=8f2a
host WS-0142 -> 185.220.101[.]47:443, 45.155.205.233:8080, dns 8.8.8.8
dropper sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
"""


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    shots = [("light", theme.LIGHT), ("dark", theme.DARK)]

    def shoot(i: int) -> None:
        if i >= len(shots):
            app.quit()
            return
        name, t = shots[i]
        theme.apply(app, t)
        window = MainWindow(
            sources_factory=lambda client: [DemoVT(client, None), DemoAbuse(client, None)],
        )
        window.resize(1280, 860)
        window.show()
        window.paste.setPlainText(ALERT)
        window.start_scan()

        def done() -> None:
            if window.scan_thread is not None:
                QTimer.singleShot(100, done)
                return
            window.table.selectRow(2)
            app.processEvents()
            path = OUT / f"screenshot-{name}.png"
            window.grab().save(str(path))
            print(f"wrote {path}")
            window.close()
            QTimer.singleShot(50, lambda: shoot(i + 1))

        QTimer.singleShot(300, done)

    QTimer.singleShot(0, lambda: shoot(0))
    app.exec()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
