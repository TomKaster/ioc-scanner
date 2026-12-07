"""Entry point for ``triage-gui`` (needs the ``gui`` extra)."""

from __future__ import annotations

import sys


def main() -> int:
    try:
        from PySide6.QtWidgets import QApplication
    except ImportError:
        print(
            'The desktop GUI needs the "gui" extra: pipx install "ioc-triage[gui]"',
            file=sys.stderr,
        )
        return 1
    from ioc_triage import __version__
    from ioc_triage.gui.main_window import MainWindow
    from ioc_triage.storage import SchemaTooNewError

    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("IOC Triage Workbench")
    app.setApplicationVersion(__version__)
    try:
        window = MainWindow()
    except SchemaTooNewError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    window.show()
    return int(app.exec())


if __name__ == "__main__":
    raise SystemExit(main())
