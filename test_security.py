import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

from audit.fixtures import CLIENT, SERVER, connect, receive
from receive import Candidate, ZONE, make_room, preflight
from test_transfer import peer
from transfer import HELLO, send_file
from transport import Channel, Identity, socket_error


class SecurityRegressions(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.src = Path(folder.name, "input.bin")
        self.src.write_bytes(b"example")
        self.out = self.src.with_name("output.bin")

    def test_mark_survives_publication(self):
        preflight(self.out)
        with peer(lambda sock: receive(sock, self.out, 100)) as port:
            send_file(self.src, "127.0.0.1", port, 2, threading.Event(), print,
                      lambda value: None, identity=CLIENT)
        self.assertEqual(Path(str(self.out) + ":Zone.Identifier").read_bytes(), ZONE)

    def test_preflight_failures_leave_folder_clean(self):
        for target in ("receive.os.link", "receive.mark_download"):
            with self.subTest(target=target), patch(target, side_effect=PermissionError):
                with self.assertRaises(PermissionError):
                    preflight(self.out)
                self.assertEqual(list(self.out.parent.iterdir()), [self.src])

    def test_total_deadline_despite_peer_progress(self):
        def trickle(sock):
            try:
                for byte in HELLO:
                    sock.sendall(bytes([byte]))
                    time.sleep(0.08)
            except OSError:
                pass
        with peer(trickle) as port, self.assertRaisesRegex(TimeoutError, "Overall"):
            send_file(self.src, "127.0.0.1", port, 2, threading.Event(), print,
                      lambda value: None, identity=CLIENT, total_timeout=0.35)

    def test_receiver_deadline_discards_partial_file(self):
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        args = [sys.executable, str(Path(__file__).with_name("receive.py")),
                "--bind", "127.0.0.1", "--port", str(port), "--identity", str(SERVER),
                "--output", str(self.out), "--deadline", "1"]
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            self.assertIn("Waiting", proc.stdout.readline())
            with connect(port) as sock, sock.makefile("rb") as reader:
                self.assertEqual(reader.read(len(HELLO)), HELLO)
                sock.sendall(struct.pack("!Q", 200) + b"partial")
                self.assertEqual(sock.recv(1), b"")
            _, error = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Overall transfer deadline", error)
        self.assertEqual(list(self.out.parent.iterdir()), [self.src])

    def test_would_block_retries_without_extending_timeout(self):
        for operation in ("read", "send"):
            with self.subTest(operation=operation):
                sock = Mock()
                channel = Channel(sock, 0.1, time.monotonic()+2)
                sock.recv.side_effect = sock.send.side_effect = BlockingIOError()
                with patch("transport.select.select", return_value=([sock], [sock], [])) as select:
                    with self.assertRaisesRegex(TimeoutError, "waiting for the peer"):
                        getattr(channel, operation)(1 if operation == "read" else b"x")
                    self.assertEqual(select.call_args.args[2], [])

    def test_handshake_caps_protect_candidates_already_negotiating(self):
        first, second = Mock(), Mock()
        candidates = {first: Candidate("127.0.0.1", 3, 300, started=True),
                      second: Candidate("127.0.0.2", 3, 300, started=True)}
        with patch("receive.MAX_PENDING", 2), patch("receive.MAX_PER_ADDRESS", 1):
            self.assertFalse(make_room(candidates, "127.0.0.1"))
            self.assertFalse(make_room(candidates, "127.0.0.3"))
            candidates[second].started = False
            self.assertFalse(make_room(candidates, "127.0.0.1"))
            self.assertTrue(make_room(candidates, "127.0.0.3"))
        self.assertEqual(list(candidates), [first])
        second.close.assert_called_once()
        first.close.assert_not_called()

    def test_winsock_errors(self):
        self.assertIsInstance(socket_error(10061), ConnectionRefusedError)
        self.assertNotIn("Unknown error", str(socket_error(10054)))

    def test_receiver_name_must_match_address(self):
        def handler(sock):
            with self.assertRaises((ssl.SSLError, ConnectionResetError)):
                Identity(SERVER, server=True).context.wrap_socket(sock, server_side=True)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            def serve():
                with listener.accept()[0] as conn:
                    handler(conn)
            with ThreadPoolExecutor(max_workers=1) as executor:
                result = executor.submit(serve)
                with socket.create_connection(listener.getsockname(), 3) as raw:
                    with self.assertRaises(ssl.SSLCertVerificationError):
                        Identity(CLIENT, server=False).context.wrap_socket(raw, server_hostname="127.0.0.2")
                result.result(timeout=5)
