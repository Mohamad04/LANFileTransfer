"""Second batch of independent tests: integrity, protocol conformance, interruption, GUI hygiene.

python -I audit_tests2.py <project_dir> [-v]
"""
import contextlib
import hashlib
import io
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_tests as A  # noqa: E402  consumes argv[1] (project dir)
from audit_tests import HELLO, PY, PROJECT, Base, Cancelled, Server, drain, handle_count, read_exact, receive, send_file

import receive as receive_mod  # noqa: E402
from transfer import CHUNK  # noqa: E402


class Proxy:
    """Transparent relay sender<->receiver; optional byte transforms; records both directions."""

    def __init__(self, target_port, c2s=None, s2c=None):
        self.target, self.c2s, self.s2c = target_port, c2s, s2c
        self.sent, self.recvd = bytearray(), bytearray()
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.sock.settimeout(10)
        self.port = self.sock.getsockname()[1]
        self.threads = []
        self.t = threading.Thread(target=self._run, daemon=True)

    def _pipe(self, src, dst, transform, record):
        offset = 0
        try:
            while True:
                data = src.recv(1 << 16)
                if not data:
                    break
                if transform:
                    data = transform(offset, data)
                offset += len(data)
                record.extend(data)
                dst.sendall(data)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                dst.shutdown(socket.SHUT_WR)

    def _run(self):
        client, _ = self.sock.accept()
        upstream = socket.create_connection(("127.0.0.1", self.target), 5)
        a = threading.Thread(target=self._pipe, args=(client, upstream, self.c2s, self.sent))
        b = threading.Thread(target=self._pipe, args=(upstream, client, self.s2c, self.recvd))
        a.start(); b.start(); a.join(20); b.join(20)
        client.close(); upstream.close()

    def __enter__(self):
        self.t.start()
        return self

    def __exit__(self, *e):
        self.sock.close()
        self.t.join(25)


def flip_at(position):
    def transform(offset, data):
        if offset <= position < offset + len(data):
            data = bytearray(data)
            data[position - offset] ^= 0x01
            return bytes(data)
        return data
    return transform


class Integrity(Base):
    def test_sha256_matches_hashlib_at_chunk_boundaries(self):
        for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 7]:
            with self.subTest(size=size):
                data = os.urandom(size)
                self.src.write_bytes(data)
                out = self.dir / f"b{size}"
                with Server(lambda c: receive(c, out, 10**8)) as s:
                    digest = self.send(s.port)
                self.assertEqual(digest, hashlib.sha256(data).hexdigest())
                self.assertEqual(out.read_bytes(), data)

    def test_bitflip_in_content_or_digest_is_rejected(self):
        size = self.src.stat().st_size
        for name, pos in [("content-first", 8), ("content-mid", 8 + size // 2),
                          ("content-last", 8 + size - 1), ("digest", 8 + size + 5)]:
            with self.subTest(name):
                out = self.dir / f"{name}.out"
                result = {}

                def h(conn):
                    try:
                        receive(conn, out, 10**8)
                    except ValueError as exc:
                        result["error"] = str(exc)
                with Server(h) as s, Proxy(s.port, c2s=flip_at(pos)) as p:
                    with self.assertRaises(ConnectionError):
                        self.send(p.port)
                self.assertIn("Checksum mismatch", result.get("error", ""))
                self.assertFalse(out.exists())
                self.assertEqual([x.name for x in self.dir.iterdir() if x.name.startswith(".lanfile-")], [])

    def test_tampered_receipt_is_rejected(self):
        with Server(lambda c: receive(c, self.dir / "r.out", 10**8)) as s, \
                Proxy(s.port, s2c=flip_at(len(HELLO) + 20)) as p:
            with self.assertRaisesRegex(ValueError, "receipt"):
                self.send(p.port)
        self.assertTrue((self.dir / "r.out").exists(), "receiver published even though sender saw failure")

    def test_LIMITATION_active_mitm_replaces_file_undetected(self):
        """Unkeyed SHA-256: an on-path attacker swaps content+digest and forges the receipt."""
        out = self.dir / "victim.out"
        evil = b"attacker-controlled bytes"

        def mitm(sender):
            with socket.create_connection(("127.0.0.1", rx.port), 5) as up:
                sender.sendall(read_exact(up, len(HELLO)))
                size = struct.unpack("!Q", read_exact(sender, 8))[0]
                read_exact(sender, size)
                original = read_exact(sender, 32)
                up.sendall(struct.pack("!Q", len(evil)) + evil + hashlib.sha256(evil).digest())
                read_exact(up, 34)
                sender.sendall(b"OK" + original)
        with Server(lambda c: receive(c, out, 10**8)) as rx, Server(mitm) as m:
            digest = self.send(m.port)
        self.assertEqual(digest, hashlib.sha256(self.src.read_bytes()).hexdigest())  # sender: "confirmed"
        self.assertEqual(out.read_bytes(), evil)  # receiver: saved attacker content

    def test_LIMITATION_rogue_sender_wins_first_connection(self):
        rp = A.ReceiverProcess("test_end_to_end_process")
        rp.setUp()
        try:
            p, port, out = rp.start()
            evil = b"planted"
            with socket.create_connection(("127.0.0.1", port), 5) as c:
                read_exact(c, len(HELLO))
                c.sendall(struct.pack("!Q", len(evil)) + evil + hashlib.sha256(evil).digest())
                self.assertEqual(read_exact(c, 34), b"OK" + hashlib.sha256(evil).digest())
            code, stdout, _ = rp.finish(p)
            self.assertEqual(code, 0)
            self.assertEqual(out.read_bytes(), evil)
            with self.assertRaises(OSError):
                self.send(port, timeout=1)  # legitimate sender now refused
        finally:
            rp.doCleanups()


class Protocol(Base):
    def test_wire_bytes_match_documented_protocol(self):
        data = self.src.read_bytes()
        digest = hashlib.sha256(data).digest()
        with Server(lambda c: receive(c, self.dir / "w.out", 10**8)) as s, Proxy(s.port) as p:
            self.send(p.port)
        self.assertEqual(bytes(p.recvd), b"LANFILE/1\n" + b"OK" + digest)  # receiver->sender, exactly
        self.assertEqual(bytes(p.sent), struct.pack(">Q", len(data)) + data + digest)  # sender->receiver, exactly
        self.assertEqual(HELLO, b"LANFILE/1\n")

    def test_sender_sends_nothing_before_greeting(self):
        got = {}

        def h(conn):
            conn.settimeout(1.0)
            try:
                got["bytes"] = conn.recv(1)
            except TimeoutError:
                got["bytes"] = b""
        with Server(h) as s, self.assertRaises(ConnectionError):
            self.send(s.port, timeout=3)
        self.assertEqual(got["bytes"], b"")

    def test_greeting_with_trailing_bytes_is_not_mistaken_for_receipt(self):
        def h(conn):
            conn.sendall(HELLO + b"OK" + bytes(32))
            drain(conn)
        with Server(h) as s, self.assertRaisesRegex(ValueError, "receipt"):
            self.send(s.port)

    def test_receiver_size_limit_boundary(self):
        for size, ok in [(10, True), (11, False)]:
            with self.subTest(size=size):
                self.src.write_bytes(b"x" * size)
                out = self.dir / f"lim{size}"
                with Server(lambda c: receive(c, out, 10)) as s:
                    if ok:
                        self.send(s.port)
                    else:
                        with self.assertRaises(OSError):
                            self.send(s.port)
                self.assertEqual(out.exists(), ok)


class CancelTimeout(Base):
    def receipt_staller(self, conn):
        conn.sendall(HELLO)
        read_exact(conn, 8 + self.src.stat().st_size + 32)
        drain(conn)

    def test_cancel_while_waiting_for_receipt(self):
        def log(msg):
            if "Waiting for checksum receipt" in msg:
                self.cancel.set()
        with Server(self.receipt_staller) as s, self.assertRaises(Cancelled):
            send_file(self.src, "127.0.0.1", s.port, 5, self.cancel, log, lambda p: None)

    def test_timeout_while_waiting_for_receipt(self):
        with Server(self.receipt_staller) as s:
            t = time.monotonic()
            with self.assertRaises(TimeoutError):
                self.send(s.port, timeout=0.5)
            self.assertLess(time.monotonic() - t, 4)

    def test_cancel_before_connect_opens_no_socket(self):
        self.cancel.set()
        with mock.patch("socket.socket.connect_ex") as connect, self.assertRaises(Cancelled):
            self.send(1)
        connect.assert_not_called()

    def test_timeout_bounds(self):
        for bad in [0.0, 0.049, 120.01, float("nan")]:
            with self.subTest(bad), self.assertRaises((ValueError, TypeError)):
                self.send(9, timeout=bad)


class Interruption(Base):
    def test_sender_process_killed_mid_transfer_leaves_no_files(self):
        big = self.dir / "big.bin"
        with open(big, "wb") as f:
            for _ in range(400):
                f.write(os.urandom(1 << 20))
        outdir = self.dir / "rx"
        outdir.mkdir()
        rp = A.ReceiverProcess("test_end_to_end_process")
        rp.setUp()
        try:
            p, port, out = rp.start("--max-mib", "512", output=outdir / "o.bin")
            tx = subprocess.Popen([PY, "-E", "-s", "-c",
                                   f"import sys,threading;sys.path.insert(0,{str(PROJECT)!r});"
                                   f"from transfer import send_file;send_file({str(big)!r},'127.0.0.1',{port},30,"
                                   "threading.Event(),print,lambda p:None)"], stdout=subprocess.DEVNULL)
            end = time.monotonic() + 30
            while time.monotonic() < end:
                temps = list(outdir.glob(".lanfile-*"))
                if temps and temps[0].stat().st_size > (8 << 20):
                    break
                time.sleep(0.01)
            tx.kill(); tx.wait()
            code, _, err = rp.finish(p)
            self.assertEqual(code, 1, err)
            print(f"\n    [interrupt] receiver after sender kill: {err.strip()}")
            self.assertEqual(list(outdir.iterdir()), [])
        finally:
            rp.doCleanups()

    def test_receiver_process_killed_mid_transfer(self):
        self.src.write_bytes(os.urandom(300 << 20))
        outdir = self.dir / "rx"
        outdir.mkdir()
        rp = A.ReceiverProcess("test_end_to_end_process")
        rp.setUp()
        try:
            p, port, out = rp.start("--max-mib", "512", output=outdir / "o.bin")
            errors = []
            t = threading.Thread(target=lambda: errors.append(self._send_catch(port)))
            t.start()
            end = time.monotonic() + 30
            while time.monotonic() < end and not any(x.stat().st_size > (8 << 20) for x in outdir.glob(".lanfile-*")):
                time.sleep(0.01)
            p.kill(); p.wait()
            t.join(15)
            self.assertFalse(t.is_alive(), "sender hung after receiver died")
            self.assertIsInstance(errors[0], OSError)
            leftovers = [x.name for x in outdir.iterdir()]
            print(f"\n    [interrupt] sender saw {type(errors[0]).__name__}; receiver dir after crash: {leftovers}")
            self.assertTrue(all(n.startswith(".lanfile-") for n in leftovers))
        finally:
            rp.doCleanups()

    def _send_catch(self, port):
        try:
            self.send(port, timeout=5)
        except BaseException as exc:
            return exc


class Messages(Base):
    def test_refused_connection_message_is_meaningful(self):
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            with self.assertRaises(OSError) as ctx:
                self.send(unused.getsockname()[1])
        print(f"\n    [msg] refused -> {type(ctx.exception).__name__}: {ctx.exception}")
        self.assertNotIn("Unknown error", str(ctx.exception))

    def run_main(self, side_effect):
        out = self.dir / "never"
        argv = ["receive.py", "--bind", "127.0.0.1", "--port", str(A.free_port()), "--output", str(out)]
        err = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(socket.socket, "accept", side_effect=side_effect), \
                contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as ctx:
            receive_mod.main()
        return ctx.exception.code, err.getvalue().strip()

    def test_receiver_ctrl_c_message(self):
        code, msg = self.run_main(KeyboardInterrupt)
        print(f"\n    [msg] Ctrl+C -> {msg!r}")
        self.assertEqual(code, 1)
        self.assertIn("interrupted", msg)

    def test_receiver_accept_timeout_message(self):
        code, msg = self.run_main(TimeoutError("timed out"))
        print(f"\n    [msg] accept timeout -> {msg!r}")
        self.assertEqual(code, 1)


class GuiHygiene(Base):
    """Runs the GUI loop in a child process so Qt's own stderr warnings can be captured.
    (A Python qInstallMessageHandler deadlocks against the GIL; the app installs none.)"""

    CHILD = r'''
import os, sys, time, threading, socket
os.environ["QT_QPA_PLATFORM"] = "offscreen"
project, tools, folder = sys.argv[1:4]
sys.path[:0] = [project, tools]
from pathlib import Path
from PySide6.QtCore import QEvent, QThread
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication
import app
from receive import receive
from audit_tests import Server, handle_count
qapp = QApplication([])
w = app.Window(); w.show()
src = Path(folder, "src.bin")
w.ip.setText("127.0.0.1"); w.path.setText(str(src))
def one(i):
    with Server(lambda c: receive(c, Path(folder, f"g{i}"), 10**8)) as s:
        w.port.setText(str(s.port)); w.send.click()
        end = time.monotonic() + 10
        while w.worker is not None and time.monotonic() < end:
            QTest.qWait(5)
    qapp.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    assert "confirmed" in w.status.text(), w.status.text()
for i in range(5): one(i)
h0 = handle_count(); t0 = threading.active_count()
for i in range(5, 45): one(i)
QTest.qWait(200); qapp.sendPostedEvents(None, QEvent.Type.DeferredDelete)
print("RESULT", h0, handle_count(), t0, threading.active_count(), len(w.findChildren(QThread)), w.log.blockCount(), flush=True)
w.close()
'''

    def test_many_gui_transfers_no_leaks_or_qt_warnings(self):
        r = subprocess.run([PY, "-I", "-c", self.CHILD, str(PROJECT), str(Path(__file__).resolve().parent),
                            str(self.dir), str(PROJECT)], capture_output=True, text=True, timeout=180)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        h0, h1, t0, t1, qthreads, lines = map(int, r.stdout.split("RESULT")[1].split())
        benign = ("propagateSizeHints",)
        warnings = [l for l in r.stderr.splitlines() if l.strip() and not any(b in l for b in benign)]
        print(f"\n    [gui] 40 GUI transfers: handles {h0}->{h1}, py threads {t0}->{t1}, live QThread children={qthreads}, "
              f"log lines={lines}, qt warnings={warnings}")
        self.assertEqual(qthreads, 0)
        self.assertEqual(t1, t0)
        self.assertLess(h1 - h0, 25)
        self.assertEqual(warnings, [])


if __name__ == "__main__":
    unittest.main()
