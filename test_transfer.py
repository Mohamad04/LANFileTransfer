import hashlib
import socket
import struct
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path

from audit.fixtures import connect, receive, send_file, tls_server
from transfer import Cancelled, HELLO, endpoint


@contextmanager
def peer(handler):
    errors = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(4)

        def serve():
            try:
                conn, _ = server.accept()
                with conn:
                    conn.settimeout(4)
                    with tls_server(conn) as secured:
                        handler(secured)
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            yield server.getsockname()[1]
        finally:
            thread.join(5)
            if thread.is_alive():
                raise AssertionError("Mock server did not exit")
            if errors:
                raise errors[0]


class Transfers(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.file = Path(temp.name, "input")
        self.data = bytes(range(256)) * 1200
        self.file.write_bytes(self.data)
        self.output = self.file.with_name("result")
        self.cancel = threading.Event()
        self.progress = []
        self.logs = []

    def send(self, port, timeout=2):
        return send_file(self.file, "127.0.0.1", port, timeout, self.cancel,
                         self.logs.append, self.progress.append)

    def test_mock_peer_checks_entire_wire_format(self):
        checksum = hashlib.sha256(self.data).digest()

        def handler(conn):
            conn.sendall(b"LANFILE/2\n")
            with conn.makefile("rb") as reader:
                self.assertEqual(reader.read(8), struct.pack("!Q", len(self.data)))
                self.assertEqual(reader.read(len(self.data)), self.data)
                self.assertEqual(reader.read(32), checksum)
                conn.sendall(b"OK" + checksum)

        with peer(handler) as port:
            self.assertEqual(self.send(port), checksum.hex())
        self.assertEqual(self.progress, sorted(self.progress))
        self.assertEqual((self.progress[0], self.progress[-1]), (0, 100))
        self.assertGreater(len(set(self.progress)), 2)

    def test_reference_receiver(self):
        with peer(lambda conn: receive(conn, self.output, len(self.data))) as port:
            self.send(port)
        self.assertEqual(self.output.read_bytes(), self.data)

    def test_empty_file(self):
        self.file.write_bytes(b"")
        with peer(lambda conn: receive(conn, self.output, 10)) as port:
            self.assertEqual(self.send(port), hashlib.sha256(b"").hexdigest())
        self.assertEqual(self.output.read_bytes(), b"")

    def test_timeout_waiting_for_peer(self):
        with peer(lambda conn: self.assertEqual(conn.recv(1), b"")) as port:
            with self.assertRaises(TimeoutError):
                self.send(port, timeout=0.1)

    def test_cancel_wait(self):
        def handler(conn):
            self.cancel.set()
            self.assertEqual(conn.recv(1), b"")
        with peer(handler) as port, self.assertRaises(Cancelled):
            self.send(port)

    def test_cancel_during_stream(self):
        def stop_after_chunk(percent):
            if percent:
                self.cancel.set()

        def handler(conn):
            conn.sendall(HELLO)
            with conn.makefile("rb") as stream:
                self.assertLess(len(stream.read()), len(self.data))

        with peer(handler) as port, self.assertRaises(Cancelled):
            send_file(self.file, "127.0.0.1", port, 2, self.cancel,
                      self.logs.append, stop_after_chunk)

    def test_bad_greeting(self):
        with peer(lambda c: c.sendall(b"x" * len(HELLO))) as port:
            with self.assertRaisesRegex(ValueError, "greeting"):
                self.send(port)

    def test_missing_receipt(self):
        with peer(lambda c: None) as port, self.assertRaises(ConnectionError):
            self.send(port)

    def test_bad_receipt(self):
        def handler(conn):
            conn.sendall(HELLO)
            with conn.makefile("rb") as stream:
                stream.read(8 + len(self.data) + 32)
            conn.sendall(b"OK" + bytes(32))
        with peer(handler) as port, self.assertRaisesRegex(ValueError, "receipt"):
            self.send(port)

    def test_refusal(self):
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            with self.assertRaisesRegex(ConnectionRefusedError, "refused"):
                self.send(unused.getsockname()[1], timeout=6)

    def test_invalid_input(self):
        for host, port in [("localhost", 1), ("8.8.8.8", 2), ("224.1.2.3", 3),
                           ("::1", 1), ("127.0.0.1", 0), ("10.0.0.1", 65536)]:
            with self.subTest(host=host, port=port), self.assertRaises(ValueError):
                endpoint(host, port)
        self.assertEqual(endpoint(" 172.16.0.2 ", 65535), ("172.16.0.2", 65535))
        with self.assertRaises(ValueError):
            self.send(1, timeout=-1)
        self.file.unlink()
        with self.assertRaisesRegex(ValueError, "regular file"):
            self.send(1)

    def test_receiver_rejects_damage_truncation_and_oversize(self):
        for body, error in [(b"abc" + bytes(32), ValueError), (b"a", ConnectionError),
                            (b"", ValueError)]:
            size = 3 if body else 1000
            with self.subTest(size=size, error=error):
                def handler(conn):
                    with self.assertRaises(error):
                        receive(conn, self.output, 10)
                with peer(handler) as port, connect(port) as conn:
                    with conn.makefile("rb") as stream:
                        self.assertEqual(stream.read(len(HELLO)), HELLO)
                    conn.sendall(struct.pack("!Q", size) + body)
                self.assertEqual(list(self.file.parent.iterdir()), [self.file])

    def test_preserves_existing_output(self):
        self.output.write_bytes(b"existing")
        with socket.socket() as conn, self.assertRaises(FileExistsError):
            receive(conn, self.output, 100)
        self.assertEqual(self.output.read_bytes(), b"existing")
