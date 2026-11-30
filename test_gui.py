import hashlib
import os
import socket
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


from PySide6.QtWidgets import QApplication

from app import Window
from audit.fixtures import CLIENT, receive, wait_gui
from test_transfer import peer


class SenderWindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setQuitOnLastWindowClosed(False)

    def setUp(self):
        self.window = Window()
        self.window.identity.setText(str(CLIENT))
        self.window.show()
        self.addCleanup(self.window.close)
        self.window.ip.setText("127.0.0.1")

    def test_send_button_to_receipt(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "input")
            output = Path(folder, "output")
            path.write_bytes(b"GUI transfer")
            self.window.path.setText(str(path))
            with peer(lambda conn: receive(conn, output, 100)) as port:
                self.window.port.setText(str(port))
                self.window.send.click()
                self.assertTrue(self.window.stop.isEnabled())
                wait_gui(lambda: self.window.worker is None, self.window.state_changed)
            self.assertEqual(output.read_bytes(), path.read_bytes())
            self.assertEqual(self.window.bar.value(), 100)
            self.assertIn("Receiver confirmed", self.window.status.text())
            self.assertIn("SHA-256", self.window.log.toPlainText())

    def test_close_cancels_and_releases_worker(self):
        self.window.path.setText(__file__)
        with peer(lambda conn: self.assertEqual(conn.recv(1), b"")) as port:
            self.window.port.setText(str(port))
            self.window.send.click()
            wait_gui(lambda: "Waiting for receiver greeting" in self.window.status.text(), self.window.state_changed)
            self.window.close()
            wait_gui(lambda: not self.window.isVisible(), self.window.state_changed)
            self.assertIsNone(self.window.worker)

    def test_raw_send_submits_only_file_bytes_without_identity_or_reply(self):
        window = self.window
        self.assertEqual(window.mode.currentText(), "Secure LANFILE/2")
        window.mode.setCurrentText("Raw TCP compatibility")
        self.assertTrue(window.raw_notice.isVisible())
        self.assertFalse(window.identity.isEnabled())
        window.identity.clear()
        data = b"\x7fELF\x00\xff\n" * 250
        with tempfile.TemporaryDirectory() as folder, socket.socket() as listener:
            source = Path(folder, "sample.elf")
            source.write_bytes(data)
            window.path.setText(str(source))
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(2)
            window.port.setText(str(listener.getsockname()[1]))
            window.raw_ack.click()
            window.send.click()
            self.assertFalse(window.mode.isEnabled())
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(2)
                with conn.makefile("rb") as stream:
                    self.assertEqual(stream.read(), data)
            wait_gui(lambda: window.worker is None, window.state_changed)
            listener.setblocking(False)
            with self.assertRaises(BlockingIOError):
                listener.accept()
        self.assertEqual(window.bar.value(), 100)
        self.assertIn("local TCP stack", window.status.text())
        self.assertIn("unverified", window.status.text())
        self.assertIn(hashlib.sha256(data).hexdigest(), window.log.toPlainText())
        self.assertFalse(window.identity_button.isEnabled())
        window.mode.setCurrentText("Secure LANFILE/2")
        self.assertTrue(window.identity_button.isEnabled())
        window.send.click()
        self.assertIn("TLS identity", window.status.text())

    def test_secure_auth_failure_never_dispatches_raw_transfer(self):
        self.window.port.setText("1234")
        self.window.path.setText(__file__)
        with patch("app.send_file", side_effect=ssl.SSLCertVerificationError("bad pin")), \
                patch("app.send_raw_file") as raw:
            self.window.send.click()
            wait_gui(lambda: self.window.worker is None, self.window.state_changed)
            self.assertIn("SSLCertVerificationError", self.window.status.text())
            raw.assert_not_called()

    def test_raw_shutdown_timeout_does_not_show_completion(self):
        window = self.window
        window.mode.setCurrentText("Raw TCP compatibility")
        window.timeout.setValue(1)
        with tempfile.TemporaryDirectory() as folder, socket.socket() as listener:
            source = Path(folder, "sample.bin")
            source.write_bytes(b"synthetic")
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(3)
            window.path.setText(str(source))
            window.port.setText(str(listener.getsockname()[1]))
            window.raw_ack.click()
            window.send.click()
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(3)
                with conn.makefile("rb") as stream:
                    self.assertEqual(stream.read(), b"synthetic")
                wait_gui(lambda: window.worker is None, window.state_changed)
        self.assertIn("timed out", window.status.text())
        self.assertIn("Remote receipt is unverified", window.status.text())
        self.assertLess(window.bar.value(), 100)
        self.assertNotIn("Receiver confirmed", window.log.toPlainText())

    def test_raw_authorization_is_required_for_the_current_file_and_destination(self):
        window = self.window
        with patch("socket.socket") as sock, patch("app.Sender") as worker:
            window.port.setText("1234")
            window.path.setText(__file__)
            window.mode.setCurrentText("Raw TCP compatibility")
            self.assertTrue(window.raw_ack.isVisible())
            self.assertFalse(window.send.isEnabled())
            window.send.click()
            window.start()
            self.assertIn("authorize", window.status.text())
            for field, value in ((window.ip, "127.0.0.2"), (window.port, "1235"),
                                 (window.path, str(Path(__file__).with_name("test_transfer.py")))):
                window.raw_ack.click()
                self.assertTrue(window.send.isEnabled())
                field.setText(value)
                self.assertFalse(window.raw_ack.isChecked())
                self.assertFalse(window.send.isEnabled())
            window.raw_ack.click()
            window.mode.setCurrentText("Secure LANFILE/2")
            self.assertFalse(window.raw_ack.isVisible())
            self.assertTrue(window.send.isEnabled())
            window.mode.setCurrentText("Raw TCP compatibility")
            self.assertFalse(window.send.isEnabled())
            worker.assert_not_called()
            sock.assert_not_called()

    def test_raw_network_errors_have_distinct_outcomes(self):
        self.window.mode.setCurrentText("Raw TCP compatibility")
        self.window.port.setText("1234")
        self.window.path.setText(__file__)
        for error, message in [(ConnectionRefusedError(), "connection refused"),
                               (TimeoutError(), "timed out"), (ConnectionResetError(), "interrupted")]:
            with self.subTest(message=message), patch("app.send_raw_file", side_effect=error):
                self.window.raw_ack.click()
                self.window.send.click()
                wait_gui(lambda: self.window.worker is None, self.window.state_changed)
                self.assertIn(message, self.window.status.text())
