import os
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from app import Window
from receive import receive
from test_transfer import peer


class SenderWindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = Window()
        self.window.show()
        self.addCleanup(self.window.close)
        self.window.ip.setText("127.0.0.1")

    def wait_until(self, condition):
        deadline = time.monotonic() + 5
        while not condition():
            if time.monotonic() >= deadline:
                self.fail("Timed out waiting for window state")
            QTest.qWait(10)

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
                self.wait_until(lambda: self.window.worker is None)
            self.assertEqual(output.read_bytes(), path.read_bytes())
            self.assertEqual(self.window.bar.value(), 100)
            self.assertIn("Receiver confirmed", self.window.status.text())
            self.assertIn("SHA-256", self.window.log.toPlainText())

    def test_close_cancels_and_releases_worker(self):
        self.window.path.setText(__file__)
        with peer(lambda conn: self.assertEqual(conn.recv(1), b"")) as port:
            self.window.port.setText(str(port))
            self.window.send.click()
            self.wait_until(lambda: "Connected." in self.window.log.toPlainText())
            self.window.close()
            self.wait_until(lambda: not self.window.isVisible())
            self.assertIsNone(self.window.worker)
