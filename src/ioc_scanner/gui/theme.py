"""The look: a light and a dark theme (following the system setting), Qt's Fusion style with a
matching palette, one style sheet, the verdict colours and the app icon."""

from __future__ import annotations

from dataclasses import dataclass
from importlib.resources import as_file, files

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QGuiApplication, QIcon, QPalette
from PySide6.QtWidgets import QApplication

from ioc_scanner.models import ReasonSeverity, VerdictLevel


@dataclass(frozen=True)
class Theme:
    name: str
    window: str
    surface: str
    surface_alt: str
    border: str
    text: str
    muted: str
    accent: str
    accent_hover: str
    accent_text: str
    selection: str
    ok: str
    off: str
    danger: str
    # verdict level -> (pill background, pill text)
    verdicts: dict[VerdictLevel, tuple[str, str]]

    def verdict(self, level: VerdictLevel) -> tuple[str, str]:
        return self.verdicts[level]

    def severity_colour(self, severity: ReasonSeverity) -> str:
        if severity == ReasonSeverity.MALICIOUS:
            return self.verdicts[VerdictLevel.MALICIOUS][0]
        if severity == ReasonSeverity.SUSPICIOUS:
            return self.verdicts[VerdictLevel.SUSPICIOUS][0]
        return self.muted


LIGHT = Theme(
    name="light",
    window="#F5F6F8",
    surface="#FFFFFF",
    surface_alt="#F3F4F7",
    border="#E1E4EA",
    text="#1B1F24",
    muted="#69717D",
    accent="#5B5BF0",
    accent_hover="#4A47D9",
    accent_text="#FFFFFF",
    selection="#E6E6FD",
    ok="#2F9E5B",
    off="#9AA1AB",
    danger="#D93F45",
    verdicts={
        VerdictLevel.MALICIOUS: ("#E5484D", "#FFFFFF"),
        VerdictLevel.SUSPICIOUS: ("#F5A524", "#1B1F24"),
        VerdictLevel.NO_DETECTIONS: ("#2F9E5B", "#FFFFFF"),
        VerdictLevel.UNKNOWN: ("#E4E6EB", "#4B525C"),
    },
)

DARK = Theme(
    name="dark",
    window="#111317",
    surface="#191C21",
    surface_alt="#20242A",
    border="#2C3138",
    text="#E7E9EC",
    muted="#98A0AA",
    accent="#6E6EF7",
    accent_hover="#8585FA",
    accent_text="#FFFFFF",
    selection="#2B2D5C",
    ok="#46B979",
    off="#6B7280",
    danger="#F0646A",
    verdicts={
        VerdictLevel.MALICIOUS: ("#E5484D", "#FFFFFF"),
        VerdictLevel.SUSPICIOUS: ("#F5A524", "#14161A"),
        VerdictLevel.NO_DETECTIONS: ("#30A46C", "#FFFFFF"),
        VerdictLevel.UNKNOWN: ("#363B43", "#C9CDD3"),
    },
)

_active: Theme = LIGHT


def active() -> Theme:
    return _active


def system_theme() -> Theme:
    hints = QGuiApplication.styleHints()
    return DARK if hints.colorScheme() == Qt.ColorScheme.Dark else LIGHT


def mono_font() -> QFont:
    return QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)


def app_icon() -> QIcon:
    with as_file(files("ioc_scanner.gui").joinpath("assets/icon.png")) as path:
        return QIcon(str(path))


def _palette(t: Theme) -> QPalette:
    p = QPalette()
    role = QPalette.ColorRole
    group = QPalette.ColorGroup
    for r, colour in (
        (role.Window, t.window),
        (role.WindowText, t.text),
        (role.Base, t.surface),
        (role.AlternateBase, t.surface_alt),
        (role.Text, t.text),
        (role.Button, t.surface),
        (role.ButtonText, t.text),
        (role.ToolTipBase, t.surface),
        (role.ToolTipText, t.text),
        (role.PlaceholderText, t.muted),
        (role.Highlight, t.selection),
        (role.HighlightedText, t.text),
        (role.Link, t.accent),
        (role.Mid, t.border),
        (role.Midlight, t.surface_alt),
    ):
        p.setColor(r, QColor(colour))
    for r in (role.Text, role.WindowText, role.ButtonText):
        p.setColor(group.Disabled, r, QColor(t.off))
    return p


def style_sheet(t: Theme) -> str:
    return f"""
QMainWindow, QDialog {{ background: {t.window}; }}
QWidget {{ color: {t.text}; }}
QToolTip {{ background: {t.surface}; color: {t.text}; border: 1px solid {t.border};
    padding: 6px; border-radius: 6px; }}

QFrame#Card {{ background: {t.surface}; border: 1px solid {t.border}; border-radius: 12px; }}
QFrame#Header {{ background: transparent; }}
QLabel#Title {{ font-size: 15pt; font-weight: 700; }}
QLabel#Subtitle, QLabel#Muted {{ color: {t.muted}; }}
QLabel#Section {{ font-size: 11pt; font-weight: 600; }}
QLabel#EmptyTitle {{ font-size: 13pt; font-weight: 600; }}
QLabel#Indicator {{ font-size: 12pt; font-weight: 600; }}

QPlainTextEdit, QLineEdit, QListWidget, QTreeWidget {{
    background: {t.surface}; border: 1px solid {t.border}; border-radius: 8px;
    selection-background-color: {t.selection}; selection-color: {t.text}; }}
QLineEdit {{ padding: 6px 8px; }}
QPlainTextEdit {{ padding: 6px; }}
QPlainTextEdit#PasteBox {{ border: none; background: transparent; }}
QPlainTextEdit:focus, QLineEdit:focus {{ border: 1px solid {t.accent}; }}
QPlainTextEdit#PasteBox:focus {{ border: none; }}

QPushButton {{ background: {t.surface}; border: 1px solid {t.border}; border-radius: 8px;
    padding: 6px 14px; color: {t.text}; }}
QPushButton:hover {{ background: {t.surface_alt}; }}
QPushButton:pressed {{ background: {t.border}; }}
QPushButton:disabled {{ color: {t.off}; }}
QPushButton#Primary {{ background: {t.accent}; color: {t.accent_text}; border: none;
    font-weight: 600; padding: 7px 24px; }}
QPushButton#Primary:hover {{ background: {t.accent_hover}; }}
QPushButton#Primary:disabled {{ background: {t.border}; color: {t.off}; }}
QPushButton#Danger {{ color: {t.danger}; border-color: {t.danger}; }}
QPushButton#Danger:disabled {{ color: {t.off}; border-color: {t.border}; }}
QPushButton#Flat {{ border: none; background: transparent; color: {t.muted}; padding: 6px 10px; }}
QPushButton#Flat:hover {{ color: {t.text}; background: {t.surface_alt}; }}

QCheckBox {{ spacing: 6px; }}
QCheckBox::indicator {{ width: 15px; height: 15px; border: 1px solid {t.muted};
    border-radius: 4px; background: {t.surface}; }}
QCheckBox::indicator:hover {{ border-color: {t.accent}; }}
QCheckBox::indicator:checked {{ background: {t.accent}; border-color: {t.accent}; }}
QCheckBox::indicator:disabled {{ border-color: {t.border}; background: {t.surface_alt}; }}

QLabel#ChipOk {{ border: 1px solid {t.border}; background: {t.surface}; border-radius: 11px;
    padding: 2px 10px; }}
QLabel#ChipOff {{ border: 1px dashed {t.border}; border-radius: 11px; padding: 2px 10px;
    color: {t.muted}; }}
QLabel#FileChip {{ background: {t.surface_alt}; border-radius: 11px; padding: 2px 10px; }}

QTableView {{ background: {t.surface}; border: none; gridline-color: transparent;
    alternate-background-color: {t.surface_alt}; selection-background-color: {t.selection};
    selection-color: {t.text}; outline: 0; }}
QTableView::item {{ padding: 0 8px; border: none; }}
QHeaderView::section {{ background: {t.surface}; color: {t.muted}; border: none;
    border-bottom: 1px solid {t.border}; padding: 8px; font-weight: 600; }}
QTableCornerButton::section {{ background: {t.surface}; border: none; }}

QTabWidget::pane {{ border: none; background: transparent; }}
QTabBar::tab {{ background: transparent; color: {t.muted}; padding: 8px 14px; border: none;
    border-bottom: 2px solid transparent; }}
QTabBar::tab:selected {{ color: {t.text}; border-bottom: 2px solid {t.accent}; }}
QTabBar::tab:hover {{ color: {t.text}; }}

QListWidget#History {{ border: none; background: transparent; }}
QListWidget#History::item {{ padding: 8px; border-radius: 8px; margin: 2px 0; }}
QListWidget#History::item:selected {{ background: {t.selection}; color: {t.text}; }}
QListWidget#History::item:hover {{ background: {t.surface_alt}; }}

QDockWidget {{ titlebar-close-icon: none; }}
QDockWidget::title {{ padding: 10px 8px 4px 12px; font-weight: 600; }}
QStatusBar {{ background: {t.surface}; border-top: 1px solid {t.border}; color: {t.muted}; }}
QStatusBar QLabel {{ color: {t.muted}; padding: 0 8px; }}
QStatusBar::item {{ border: none; }}
QProgressBar {{ border: none; background: {t.surface_alt}; border-radius: 3px; max-height: 6px; }}
QProgressBar::chunk {{ background: {t.accent}; border-radius: 3px; }}
QSplitter::handle {{ background: transparent; }}
QMenuBar {{ background: {t.window}; }}
QMenuBar::item:selected, QMenu::item:selected {{ background: {t.selection}; color: {t.text}; }}
QMenu {{ background: {t.surface}; border: 1px solid {t.border}; padding: 4px; }}
QMenu::item {{ padding: 6px 18px; border-radius: 6px; }}
QGroupBox {{ border: 1px solid {t.border}; border-radius: 10px; margin-top: 14px;
    padding: 12px 10px 10px 10px; background: {t.surface}; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 12px; padding: 0 4px; font-weight: 600; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {t.border}; border-radius: 4px; min-height: 30px; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {t.border}; border-radius: 4px; min-width: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
"""


def pill_style(background: str, foreground: str) -> str:
    return (
        f"QLabel {{ background: {background}; color: {foreground}; border-radius: 10px;"
        " padding: 2px 10px; font-weight: 600; }"
    )


def apply(app: QApplication, theme: Theme | None = None) -> Theme:
    global _active
    _active = theme or system_theme()
    app.setStyle("Fusion")
    app.setPalette(_palette(_active))
    app.setStyleSheet(style_sheet(_active))
    return _active
