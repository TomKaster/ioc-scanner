"""The confirmation for uploading one file to VirusTotal (decision 4): a warning, and the Upload
button stays disabled until the user types the word ``upload``. There is no batch upload and no
setting that skips this."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QLabel,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)

from ioc_scanner.hashing import FileHashes, human_size
from ioc_scanner.scan import UPLOAD_WORD


class UploadDialog(QDialog):
    def __init__(self, fh: FileHashes, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Upload to VirusTotal")
        layout = QVBoxLayout(self)
        message = QLabel(
            f"{fh.path} ({human_size(fh.size)}) is not known to VirusTotal.\n\n"
            "Uploading shares the file with VirusTotal and its community: paying VirusTotal "
            "subscribers can download it. Don't upload anything that may hold confidential, "
            "personal or customer data.\n\n"
            f"Type '{UPLOAD_WORD}' to upload this file."
        )
        message.setWordWrap(True)
        layout.addWidget(message)
        self.confirm = QLineEdit()
        self.confirm.setPlaceholderText(UPLOAD_WORD)
        layout.addWidget(self.confirm)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.upload_button = self.buttons.addButton(
            "Upload", QDialogButtonBox.ButtonRole.AcceptRole
        )
        self.upload_button.setObjectName("Danger")
        self.upload_button.setEnabled(False)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)
        self.confirm.textChanged.connect(self._check)

    def _check(self, text: str) -> None:
        # Case-sensitive, surrounding spaces ignored: the same rule as the CLI.
        self.upload_button.setEnabled(text.strip() == UPLOAD_WORD)

    def accept(self) -> None:
        if self.confirm.text().strip() == UPLOAD_WORD:
            super().accept()
