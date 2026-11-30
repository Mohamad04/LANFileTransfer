import hashlib
import os
import socket
import struct
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from raw_transfer import send_raw_file
from transfer import CHUNK
from transport import Cancelled


class RawTransferTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.file = Path(folder.name, "sample.elf")
        self.data = bytes(range(256)) * 768
        self.file.write_bytes(self.data)
        self.cancel = threading.Event()
        self.logs = []
        self.progress = []

    def send(self, *, host="127.0.0.1", port=1234, timeout=2, total_timeout=300, log=None):
        return send_raw_file(self.file, host, port, timeout, self.cancel,
                             log or self.logs.append, self.progress.append, total_timeout=total_timeout)

    def mock_socket(self):
        factory = self.enterContext(patch("raw_transfer.socket.socket"))
        sock = factory.return_value.__enter__.return_value
        sock.connect_ex.return_value = 0
        sock.recv_into.return_value = 0
        return sock

    @contextmanager
    def connected_sender(self, **options):
        with ThreadPoolExecutor(max_workers=1) as pool, socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(3)
            result = pool.submit(self.send, port=listener.getsockname()[1], **options)
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(3)
                yield conn, result

    def test_short_writes_submit_exact_bytes_in_bounded_blocks(self):
        wire = bytearray()
        sock = self.mock_socket()

        def short_write(view):
            self.assertLessEqual(len(view), CHUNK)
            part = view[:4031]
            wire.extend(part)
            return len(part)

        sock.send.side_effect = short_write
        self.assertEqual(self.send(), hashlib.sha256(self.data).hexdigest())
        self.assertEqual(wire, self.data)
        self.assertEqual(self.progress, sorted(set(self.progress)))
        self.assertEqual((self.progress[0], self.progress[-1]), (0, 100))
        sock.connect_ex.assert_called_once_with(("127.0.0.1", 1234))
        sock.recv.assert_not_called()
        sock.shutdown.assert_called_once_with(socket.SHUT_WR)
        sock.recv_into.assert_called_once()

    def test_empty_file_closes_connection_without_writing(self):
        self.file.write_bytes(b"")
        with self.connected_sender() as (conn, result):
            self.assertEqual(conn.recv(1), b"")
            conn.shutdown(socket.SHUT_WR)
            checksum = result.result(timeout=2)
        self.assertEqual(checksum, hashlib.sha256(b"").hexdigest())
        self.assertEqual(self.progress, [0, 100])

    def test_banner_delayed_reader_and_unsolicited_trailer(self):
        # Start reading only once the sender has submitted the entire small file.
        self.data = bytes(range(251)) * 1200
        self.file.write_bytes(self.data)
        draining = threading.Event()
        banner_sent = threading.Event()

        def record(message):
            if message == "Raw TCP connection established.":
                self.assertTrue(banner_sent.wait(2))
            if "Waiting for peer EOF" in message:
                draining.set()

        with self.connected_sender(log=record) as (conn, result):
            conn.sendall(b"READY\n")
            banner_sent.set()
            self.assertTrue(draining.wait(2))
            with conn.makefile("rb") as stream:
                self.assertEqual(stream.read(), self.data)
            conn.sendall(b"OK" + b"untrusted response" * 8192)
            self.assertFalse(result.done())
            self.assertNotIn(100, self.progress)
            conn.shutdown(socket.SHUT_WR)
            self.assertEqual(result.result(timeout=2), hashlib.sha256(self.data).hexdigest())
        self.assertEqual(self.progress[-1], 100)

    def test_peer_keeps_write_side_open_after_reading_entire_file(self):
        with self.connected_sender(timeout=0.5) as (conn, result):
            with conn.makefile("rb") as stream:
                self.assertEqual(stream.read(), self.data)
            with self.assertRaisesRegex(TimeoutError, "shutdown incomplete"):
                result.result(timeout=3)
        self.assertIn("Remote receipt is unverified", self.logs[-1])
        self.assertNotIn(100, self.progress)

    def test_cancel_after_peer_reads_eof(self):
        with self.connected_sender(timeout=8) as (conn, result):
            with conn.makefile("rb") as stream:
                self.assertEqual(stream.read(), self.data)
            self.cancel.set()
            with self.assertRaises(Cancelled):
                result.result(timeout=2)
        self.assertIn("Remote receipt is unverified", self.logs[-1])
        self.assertNotIn(100, self.progress)

    def test_reset_after_all_bytes_submitted(self):
        with self.connected_sender() as (conn, result):
            with conn.makefile("rb") as stream:
                self.assertEqual(stream.read(), self.data)
            fmt = "HH" if os.name == "nt" else "ii"
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(fmt, 1, 0))
            conn.close()
            with self.assertRaises(ConnectionResetError):
                result.result(timeout=2)
        self.assertIn("Remote receipt is unverified", self.logs[-1])
        self.assertNotIn(100, self.progress)

    def test_continuous_inbound_data_cannot_extend_overall_deadline(self):
        sock = self.mock_socket()
        sock.send.side_effect = len
        with patch("transport.time.monotonic", return_value=100.0) as clock:
            def supply_data(buffer):
                clock.return_value += 0.125
                return len(buffer)

            sock.recv_into.side_effect = supply_data
            with self.assertRaisesRegex(TimeoutError, "Overall.*shutdown incomplete"):
                self.send(total_timeout=0.5)
        self.assertEqual(sock.recv_into.call_count, 4)
        self.assertNotIn(100, self.progress)

    def test_invalid_inputs_and_precancel_have_no_network_side_effects(self):
        with patch("raw_transfer.socket.socket") as factory:
            for kwargs in ({"host": "localhost"}, {"host": "::1"}, {"host": "8.8.8.8"},
                           {"port": 0}, {"port": 65536}, {"port": 9.5}, {"timeout": 0},
                           {"total_timeout": float("nan")}):
                with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                    self.send(**kwargs)
            self.file = self.file.parent
            with self.assertRaisesRegex(ValueError, "regular file"):
                self.send()
            self.cancel.set()
            with self.assertRaises(Cancelled):
                self.send()
            factory.assert_not_called()

    def test_stalled_write_times_out(self):
        sock = self.mock_socket()
        sock.send.side_effect = BlockingIOError
        with patch("transport.select.select", return_value=([], [], [])), self.assertRaisesRegex(
                TimeoutError, "waiting for the peer"):
            self.send(timeout=0.05)
        self.assertIn("Submitted 0 of", self.logs[-1])

    def test_overall_deadline_expires_despite_partial_writes(self):
        sock = self.mock_socket()
        with patch("transport.time.monotonic", return_value=100.0) as clock:
            def slow_write(view):
                clock.return_value += 0.25
                return 7

            sock.send.side_effect = slow_write
            with self.assertRaisesRegex(TimeoutError, "Overall"):
                self.send(total_timeout=0.5)
        self.assertIn("Submitted 14 of", self.logs[-1])

    def test_cancel_and_reset_preserve_partial_byte_count_and_close_socket(self):
        for reason in (Cancelled, ConnectionResetError, ConnectionError):
            with self.subTest(reason=reason), patch("raw_transfer.socket.socket") as factory:
                self.cancel.clear()
                sock = factory.return_value.__enter__.return_value
                sock.connect_ex.return_value = 0

                def first_write(view):
                    if reason is Cancelled:
                        self.cancel.set()
                    sock.send.side_effect = [ConnectionResetError()] if reason is ConnectionResetError else [0]
                    return 211

                sock.send.side_effect = first_write
                with self.assertRaises(reason):
                    self.send()
                self.assertIn("Submitted 211 of", self.logs[-1])
                self.assertNotIn(100, self.progress)
                factory.return_value.__exit__.assert_called_once()

    def test_source_shrink_growth_and_rewrite_are_detected(self):
        sock = self.mock_socket()
        for change in ("shrink", "grow", "rewrite"):
            with self.subTest(change=change):
                self.file.write_bytes(self.data)
                self.progress.clear()

                def change_after_read(view):
                    if change == "shrink":
                        self.file.write_bytes(b"")
                    elif change == "grow":
                        with self.file.open("ab") as out:
                            out.write(b"x")
                    else:
                        self.file.write_bytes(b"x" * len(self.data))
                        os.utime(self.file, (1234567890, 1234567890))
                    sock.send.side_effect = len
                    return len(view)

                sock.send.side_effect = change_after_read
                with self.assertRaisesRegex(OSError, "Source file"):
                    self.send()
                self.assertNotIn(100, self.progress)
