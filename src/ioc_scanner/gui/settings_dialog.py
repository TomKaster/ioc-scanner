"""Settings: API keys (stored in the OS keyring, never in a file) and the rules file, allowlist
file and full-URL option (written to config.toml)."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ioc_scanner import config
from ioc_scanner.config import KEYS, KeySpec


class _KeyRow(QWidget):
    def __init__(self, spec: KeySpec, keyring_ok: bool, origin: str | None, masked: str) -> None:
        super().__init__()
        self.spec = spec
        self.remove = False
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.edit = QLineEdit()
        self.edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.edit.setEnabled(keyring_ok)
        if origin:
            self.edit.setPlaceholderText(f"{masked} (from {origin}); type to replace")
        else:
            self.edit.setPlaceholderText("not set")
        self.edit.setToolTip(spec.note)
        layout.addWidget(self.edit, 1)
        self.remove_button = QPushButton("Remove")
        self.remove_button.setEnabled(keyring_ok and origin == "keyring")
        self.remove_button.setToolTip("Delete this key from the keyring")
        self.remove_button.clicked.connect(self._mark_remove)
        layout.addWidget(self.remove_button)
        signup = QPushButton("Get a key")
        signup.setToolTip(spec.signup_url)
        signup.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(spec.signup_url)))
        layout.addWidget(signup)
        self.origin = origin

    def _mark_remove(self) -> None:
        self.remove = True
        self.edit.clear()
        self.edit.setPlaceholderText("will be removed from the keyring")
        self.remove_button.setEnabled(False)


class _PathRow(QWidget):
    def __init__(self, value: Path | None, caption: str, filters: str) -> None:
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.edit = QLineEdit(str(value) if value else "")
        self.edit.setPlaceholderText("(none)")
        layout.addWidget(self.edit, 1)
        browse = QPushButton("Browse...")
        browse.clicked.connect(lambda: self._browse(caption, filters))
        layout.addWidget(browse)

    def _browse(self, caption: str, filters: str) -> None:
        path, _ = QFileDialog.getOpenFileName(self, caption, self.edit.text(), filters)
        if path:
            self.edit.setText(path)

    def value(self) -> str | None:
        text = self.edit.text().strip()
        return text or None


class SettingsDialog(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Settings")
        self.setMinimumWidth(620)
        settings = config.load_settings()
        origins = config.key_origins()
        keyring_ok = config.keyring_available()

        layout = QVBoxLayout(self)
        keys_box = QGroupBox("API keys (stored in the OS keyring)")
        keys_form = QFormLayout(keys_box)
        self.key_rows: list[_KeyRow] = []
        for spec in KEYS:
            masked = config.mask(getattr(settings, spec.field))
            row = _KeyRow(spec, keyring_ok, origins.get(spec.setting), masked)
            self.key_rows.append(row)
            keys_form.addRow(spec.label, row)
        note = (
            "Every key is optional. A key set in an environment variable or .env file wins "
            "over the keyring."
        )
        if not keyring_ok:
            note = (
                "The keyring package isn't installed, so keys can't be saved here. Install "
                "ioc-scanner[gui,keyring], or set the keys as environment variables "
                f"({', '.join(s.setting for s in KEYS)})."
            )
        keys_form.addRow(QLabel(note))
        layout.addWidget(keys_box)

        files_box = QGroupBox(f"Options (saved in {config.config_path()})")
        files_form = QFormLayout(files_box)
        self.rules_row = _PathRow(settings.rules_file, "Rules file", "TOML files (*.toml)")
        self.allowlist_row = _PathRow(
            settings.allowlist_file, "Allowlist file", "Text files (*.txt);;All files (*)"
        )
        files_form.addRow("Rules file", self.rules_row)
        files_form.addRow("Allowlist file", self.allowlist_row)
        self.full_urls = QCheckBox(
            "Send full URLs (with query string and fragment) to URL sources by default"
        )
        self.full_urls.setChecked(settings.full_urls)
        files_form.addRow(self.full_urls)
        layout.addWidget(files_box)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.save)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self._initial = (
            self.rules_row.value(),
            self.allowlist_row.value(),
            self.full_urls.isChecked(),
        )

    def save(self) -> None:
        # Check the paths first, so nothing is saved when one is wrong.
        errors: list[str] = []
        for path_value, label in (
            (self.rules_row.value(), "Rules file"),
            (self.allowlist_row.value(), "Allowlist file"),
        ):
            if path_value and not Path(path_value).is_file():
                errors.append(f"{label}: {path_value} doesn't exist")
        if errors:
            QMessageBox.warning(self, "Settings", "\n".join(errors))
            return
        for row in self.key_rows:
            value = row.edit.text().strip()
            try:
                if value:
                    config.keyring_set(row.spec.setting, value)
                elif row.remove:
                    config.keyring_delete(row.spec.setting)
            except Exception as exc:  # keyring backends raise their own error types
                errors.append(f"{row.spec.label}: {exc}")
        current = (self.rules_row.value(), self.allowlist_row.value(), self.full_urls.isChecked())
        if current != self._initial:
            try:
                config.save_config_values(
                    {
                        "rules_file": current[0],
                        "allowlist_file": current[1],
                        "full_urls": current[2],
                    }
                )
            except (config.ConfigWriteError, OSError) as exc:
                errors.append(str(exc))
        if errors:
            QMessageBox.warning(self, "Settings", "\n".join(errors))
            return
        self.accept()
