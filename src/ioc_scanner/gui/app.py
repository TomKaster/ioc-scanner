"""Entry point for ``ioc-scanner-gui`` (needs the ``gui`` extra).

``ioc-scanner-gui --smoke-test OUT.json`` builds the window without showing it, writes a few facts
about the install (version, Qt, keyring backend, sources, rules) to OUT.json and exits 0. CI and
the Windows build use it to check an installed or frozen app works; a windowed .exe has no
console, so the result goes to a file.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _parse(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="ioc-scanner-gui", description="IOC Scanner")
    parser.add_argument("--version", action="store_true", help="print the version and exit")
    parser.add_argument("--smoke-test", type=Path, metavar="OUT", help=argparse.SUPPRESS)
    # Qt takes its own options (-style, -platform ...); leave anything unknown to it.
    args, _unknown = parser.parse_known_args(argv)
    return args


def _smoke_test(out: Path) -> int:
    from PySide6 import __version__ as pyside_version
    from PySide6.QtCore import qVersion

    from ioc_scanner import __version__, config
    from ioc_scanner.gui.main_window import MainWindow
    from ioc_scanner.scan import ssl_context
    from ioc_scanner.sources.registry import available_sources
    from ioc_scanner.verdict import load_rules

    window = MainWindow(db_path=None)
    try:
        backend = type(config._keyring().get_keyring()).__name__
    except Exception as exc:
        backend = f"unavailable: {exc}"
    facts = {
        "version": __version__,
        "qt": qVersion(),
        "pyside": pyside_version,
        "keyring": backend,
        "tls": type(ssl_context()).__module__,
        "sources": [cls.name for cls in available_sources()],
        "rules": len(load_rules(None).rules),
        "rows": window.model.rowCount(),
        "icon": not window.windowIcon().isNull(),
    }
    window.close()
    out.write_text(json.dumps(facts, indent=2), encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse(sys.argv[1:] if argv is None else argv)
    if args.version:
        from ioc_scanner import __version__

        print(f"ioc-scanner {__version__}")
        return 0
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError:
        print(
            'The desktop GUI needs the "gui" extra: reinstall as "ioc-scanner[gui]" '
            "(see the README).",
            file=sys.stderr,
        )
        return 1
    from ioc_scanner import __version__
    from ioc_scanner.gui import theme
    from ioc_scanner.storage import SchemaTooNewError

    app = QApplication.instance() or QApplication(sys.argv)
    assert isinstance(app, QApplication)
    app.setApplicationName("IOC Scanner")
    app.setApplicationVersion(__version__)
    app.setOrganizationName("ioc-scanner")
    app.setWindowIcon(theme.app_icon())
    theme.apply(app)
    if args.smoke_test is not None:
        return _smoke_test(args.smoke_test)

    from ioc_scanner.gui.main_window import MainWindow
    from ioc_scanner.migrate import migrate_legacy

    note = migrate_legacy().summary()
    try:
        window = MainWindow()
    except SchemaTooNewError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    def follow_system() -> None:
        theme.apply(app)
        window.refresh_theme()

    app.styleHints().colorSchemeChanged.connect(lambda _scheme: follow_system())
    window.show()
    if note:
        window.statusBar().showMessage(f"IOC Scanner (formerly ioc-triage): {note}", 15000)
    return int(app.exec())


if __name__ == "__main__":
    raise SystemExit(main())
