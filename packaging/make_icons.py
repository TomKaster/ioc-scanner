"""Render the app icon (src/ioc_scanner/gui/assets/icon.svg) to the PNG the window uses and the
multi-size .ico the Windows build and installer use. Run after editing the SVG:

    uv run python packaging/make_icons.py

The outputs are committed, so builds don't need to run this.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, Qt
from PySide6.QtGui import QGuiApplication, QImage, QPainter
from PySide6.QtSvg import QSvgRenderer

ROOT = Path(__file__).resolve().parent.parent
SVG = ROOT / "src" / "ioc_scanner" / "gui" / "assets" / "icon.svg"
PNG = SVG.with_name("icon.png")
ICO = ROOT / "packaging" / "windows" / "ioc-scanner.ico"
ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)


def render(renderer: QSvgRenderer, size: int) -> QImage:
    image = QImage(size, size, QImage.Format.Format_ARGB32)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(painter)
    painter.end()
    return image


def png_bytes(image: QImage) -> bytes:
    data = QByteArray()
    buffer = QBuffer(data)
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    image.save(buffer, "PNG")
    return bytes(data.data())


def write_ico(path: Path, images: list[bytes], sizes: tuple[int, ...]) -> None:
    """An .ico whose entries are PNG-compressed (supported since Windows Vista)."""
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries = b""
    for size, data in zip(sizes, images, strict=True):
        dim = 0 if size >= 256 else size  # 0 means 256
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(header + entries + b"".join(images))


def main() -> int:
    _app = QGuiApplication(sys.argv)
    renderer = QSvgRenderer(str(SVG))
    if not renderer.isValid():
        print(f"cannot read {SVG}", file=sys.stderr)
        return 1
    render(renderer, 256).save(str(PNG), "PNG")
    write_ico(ICO, [png_bytes(render(renderer, s)) for s in ICO_SIZES], ICO_SIZES)
    print(f"wrote {PNG} and {ICO}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
