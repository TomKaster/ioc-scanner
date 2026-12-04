"""Entry point for ``triage-gui``. The window itself arrives in M8."""

from __future__ import annotations

import sys


def main() -> int:
    try:
        import PySide6  # noqa: F401
    except ImportError:
        print(
            'The desktop GUI needs the "gui" extra: pipx install "ioc-triage[gui]"',
            file=sys.stderr,
        )
        return 1
    print("The desktop GUI is not built yet (planned for milestone M8).", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
