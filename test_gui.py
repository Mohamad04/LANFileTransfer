import os
import tempfile
import unittest
from pathlib import Path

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
