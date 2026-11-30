"""LAN File Transfer desktop sender."""
import sys
import threading
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal, Slot
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit,
    QPlainTextEdit, QProgressBar, QPushButton, QSpinBox, QVBoxLayout, QWidget,
)

from raw_transfer import send_raw_file
from transfer import Cancelled, endpoint, send_file

RAW_MODE = "Raw TCP compatibility"
RAW_WARNING = (
    "Raw TCP is unencrypted and unauthenticated. The destination's identity cannot be verified. "
    "Successful transmission does not confirm remote receipt or execution. "
    "Only send trusted files to devices you own or are authorized to use."
)


class Sender(QThread):
    message = Signal(str)
    percentage = Signal(int)
    outcome = Signal(str)

    def __init__(self, path, ip, port, timeout, identity, parent, *, raw=False):
        super().__init__(parent)
        self.args = path, ip, port, timeout
        self.identity = identity
        self.raw = raw
        self.cancel = threading.Event()

    def run(self):
        try:
            args = (*self.args, self.cancel, self.message.emit, self.percentage.emit)
            if self.raw:
                send_raw_file(*args)
                result = "Submitted to the local TCP stack. Peer EOF observed. Remote receipt and execution are unverified."
            else:
                send_file(*args, identity=self.identity)
                result = "Complete. Receiver confirmed the checksum."
        except Cancelled as exc:
            self.outcome.emit(str(exc))
        except Exception as exc:
            if self.raw and isinstance(exc, ConnectionRefusedError):
                self.outcome.emit(f"Raw TCP connection refused. {exc}")
            elif self.raw and isinstance(exc, TimeoutError):
                self.outcome.emit(f"Raw TCP transfer timed out. {exc}")
            elif self.raw and isinstance(exc, OSError):
                self.outcome.emit(f"Raw TCP transfer interrupted. {exc}")
            else:
                self.outcome.emit(f"Transfer failed ({type(exc).__name__}): {exc}")
        else:
            self.outcome.emit(result)


class Window(QWidget):
    state_changed = Signal()

    def __init__(self):
        super().__init__()
        self.worker = None
        self.closing = False
        self.setWindowTitle("LAN File Transfer")
        self.resize(620, 540)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 24)
        layout.setSpacing(12)
        title = QLabel("Send a file")
        title.setObjectName("title")
        layout.addWidget(title)
        form = QFormLayout()
        form.setSpacing(10)
        self.mode = QComboBox()
        self.mode.addItems(["Secure LANFILE/2", RAW_MODE])
        form.addRow("Transfer mode", self.mode)
        self.ip = QLineEdit()
        self.ip.setPlaceholderText("e.g. 192.168.1.20")
        self.port = QLineEdit()
        self.port.setPlaceholderText("1–65535")
        self.timeout = QSpinBox()
        self.timeout.setRange(1, 120)
        self.timeout.setValue(10)
        self.timeout.setSuffix(" s")
        form.addRow("Receiver IPv4", self.ip)
        form.addRow("TCP port", self.port)
        self.identity = QLineEdit()
        self.identity.setPlaceholderText("Folder with cert.pem, key.pem and peer.pem")
        self.identity_button = QPushButton("Browse\u2026")
        self.identity_button.setAccessibleName("Choose TLS identity folder")
        self.identity_button.clicked.connect(self.choose_identity)
        credentials = QHBoxLayout()
        credentials.addWidget(self.identity)
        credentials.addWidget(self.identity_button)
        form.addRow("TLS identity", credentials)
        form.addRow("Network timeout", self.timeout)
        layout.addLayout(form)
        self.raw_notice = QLabel(RAW_WARNING)
        self.raw_notice.setObjectName("rawWarning")
        self.raw_notice.setWordWrap(True)
        self.raw_notice.hide()
        layout.addWidget(self.raw_notice)
        self.raw_ack = QCheckBox("I understand these limitations and am authorized to send to this destination.")
        self.raw_ack.hide()
        layout.addWidget(self.raw_ack)
        row = QHBoxLayout()
        self.path = QLineEdit()
        self.path.setReadOnly(True)
        self.path.setPlaceholderText("Choose a local file")
        self.browse = QPushButton("Browse…")
        self.browse.clicked.connect(self.choose)
        row.addWidget(self.path)
        row.addWidget(self.browse)
        layout.addLayout(row)
        self.bar = QProgressBar()
        self.bar.setValue(0)
        layout.addWidget(self.bar)
        actions = QHBoxLayout()
        self.send = QPushButton("Send file")
        self.send.setObjectName("primary")
        self.send.clicked.connect(self.start)
        self.stop = QPushButton("Cancel")
        self.stop.clicked.connect(self.cancel)
        self.stop.setEnabled(False)
        actions.addWidget(self.send)
        actions.addWidget(self.stop)
        layout.addLayout(actions)
        self.status = QLabel("Ready")
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        layout.addWidget(QLabel("Connection log"))
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(400)
        layout.addWidget(self.log)
        self.mode.currentTextChanged.connect(self.mode_changed)
        self.raw_ack.toggled.connect(self.update_send_enabled)
        for field in (self.ip, self.port, self.path):
            field.textChanged.connect(self.clear_ack)

    @Slot()
    def clear_ack(self):
        self.raw_ack.setChecked(False)

    @Slot()
    def update_send_enabled(self):
        authorized = self.mode.currentText() != RAW_MODE or self.raw_ack.isChecked()
        self.send.setEnabled(self.worker is None and authorized)

    @Slot(str)
    def mode_changed(self, mode):
        raw = mode == RAW_MODE
        self.raw_notice.setVisible(raw)
        self.raw_ack.setVisible(raw)
        self.clear_ack()
        self.path.setPlaceholderText("Choose a local ELF file" if raw else "Choose a local file")
        self.bar.setValue(0)
        self.status.setText("Ready")
        self.set_busy(self.worker is not None)

    @Slot()
    def choose_identity(self):
        folder = QFileDialog.getExistingDirectory(self, "Select TLS identity folder")
        if folder:
            self.identity.setText(folder)

    @Slot()
    def choose(self):
        if self.mode.currentText() == RAW_MODE:
            name, _ = QFileDialog.getOpenFileName(self, "Select a local ELF file", "",
                                                   "ELF files (*.elf);;All files (*)")
        else:
            name, _ = QFileDialog.getOpenFileName(self, "Select a local file")
        if name:
            self.path.setText(name)

    @Slot(str)
    def record(self, message):
        stamp = datetime.now().strftime("%H:%M:%S")
        self.log.appendPlainText(f"{stamp}  {message}")

    @Slot(str)
    def report(self, message):
        self.status.setText(message)
        self.record(message)
        self.state_changed.emit()

    @Slot()
    def start(self):
        if self.worker:
            return
        raw = self.mode.currentText() == RAW_MODE
        try:
            if not self.port.text().strip().isascii() or not self.port.text().strip().isdigit():
                raise ValueError("Enter a numeric TCP port from 1 to 65535.")
            host, port = endpoint(self.ip.text(), int(self.port.text()))
            if not self.path.text():
                raise ValueError("Choose a local file first.")
            if raw and not self.raw_ack.isChecked():
                raise ValueError("Acknowledge the raw TCP warning and authorize this destination before sending.")
            if not raw and not self.identity.text().strip():
                raise ValueError("Choose your TLS identity folder.")
        except ValueError as exc:
            self.report(str(exc))
            return
        self.worker = Sender(Path(self.path.text()), host, port, self.timeout.value(),
                             self.identity.text(), self, raw=raw)
        self.worker.message.connect(self.report)
        self.worker.percentage.connect(self.bar.setValue)
        self.worker.outcome.connect(self.report)
        self.worker.finished.connect(self.finished)
        self.bar.setValue(0)
        self.set_busy(True)
        self.worker.start()

    def set_busy(self, busy):
        for widget in (self.mode, self.ip, self.port, self.timeout, self.browse, self.raw_ack):
            widget.setEnabled(not busy)
        self.update_send_enabled()
        use_identity = not busy and self.mode.currentText() != RAW_MODE
        self.identity.setEnabled(use_identity)
        self.identity_button.setEnabled(use_identity)
        self.stop.setEnabled(busy)

    @Slot()
    def finished(self):
        self.worker.wait()
        self.worker.deleteLater()
        self.worker = None
        self.clear_ack()
        self.set_busy(False)
        if self.closing:
            self.close()
        self.state_changed.emit()

    @Slot()
    def cancel(self):
        if self.worker:
            self.worker.cancel.set()
            self.stop.setEnabled(False)
            self.report("Cancellation requested.")

    def closeEvent(self, event):
        if self.worker:
            self.closing = True
            self.cancel()
            event.ignore()
        else:
            event.accept()


STYLE = """
QWidget { background: #141923; color: #e8edf4; font: 10pt 'Segoe UI'; }
QLabel#title { font-size: 22pt; font-weight: bold; }
QLabel#rawWarning { color: #ffdc9a; border-left: 3px solid #ffbc55; padding: 6px; }
QComboBox, QLineEdit, QSpinBox, QPlainTextEdit, QProgressBar {
    background: #202837; border: 1px solid #53617a; padding: 6px; border-radius: 5px;
}
QLineEdit:focus, QPlainTextEdit:focus { border-color: #87c6ff; }
QProgressBar { text-align: center; padding: 0; }
QProgressBar::chunk { background: #327083; }
QPushButton { background: #303c50; border-radius: 5px; padding: 8px 16px; }
QPushButton#primary { background: #95dccc; color: #102520; font-weight: bold; }
QPushButton:hover { border: 1px solid #a9c3d6; }
QPushButton:disabled, QPushButton#primary:disabled { background: #272d37; color: #a0a9b7; }
"""


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)
    window = Window()
    window.show()
    sys.exit(app.exec())
