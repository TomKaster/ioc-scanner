"""Painted cells: the verdict pill in the results table."""

from __future__ import annotations

from PySide6.QtCore import QModelIndex, QPersistentModelIndex, QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFontMetrics, QPainter, QPen
from PySide6.QtWidgets import QApplication, QStyle, QStyledItemDelegate, QStyleOptionViewItem

from ioc_scanner.gui import theme
from ioc_scanner.gui.results_model import CHECKING_ROLE, LEVEL_ROLE
from ioc_scanner.models import VerdictLevel

PILL_HEIGHT = 22
PILL_PADDING = 12


class VerdictDelegate(QStyledItemDelegate):
    def paint(
        self,
        painter: QPainter,
        option: QStyleOptionViewItem,
        index: QModelIndex | QPersistentModelIndex,
    ) -> None:
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        text = opt.text
        opt.text = ""
        widget = opt.widget
        style = widget.style() if widget is not None else QApplication.style()
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, widget)
        if not text:
            return

        t = theme.active()
        checking = bool(index.data(CHECKING_ROLE))
        level = VerdictLevel(index.data(LEVEL_ROLE) or VerdictLevel.UNKNOWN.value)
        font = opt.font
        font.setBold(True)
        metrics = QFontMetrics(font)
        width = metrics.horizontalAdvance(text) + 2 * PILL_PADDING
        rect = QRectF(opt.rect)
        pill = QRectF(
            rect.center().x() - width / 2,
            rect.center().y() - PILL_HEIGHT / 2,
            width,
            PILL_HEIGHT,
        )
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if checking:
            painter.setPen(QPen(QColor(t.border), 1.2, Qt.PenStyle.DashLine))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            fg = t.muted
        else:
            bg, fg = t.verdict(level)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(bg))
        painter.drawRoundedRect(pill, PILL_HEIGHT / 2, PILL_HEIGHT / 2)
        painter.setFont(font)
        painter.setPen(QColor(fg))
        painter.drawText(pill, int(Qt.AlignmentFlag.AlignCenter), text)
        painter.restore()

    def sizeHint(
        self, option: QStyleOptionViewItem, index: QModelIndex | QPersistentModelIndex
    ) -> QSize:
        size = super().sizeHint(option, index)
        return QSize(size.width() + 2 * PILL_PADDING, max(size.height(), PILL_HEIGHT + 10))
