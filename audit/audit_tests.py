"""Independent adversarial tests for LAN File Transfer (run from outside the project).

python -I audit_tests.py <project_dir> [-v]
"""
import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

PROJECT = Path(sys.argv.pop(1)).resolve()
sys.path.insert(0, str(PROJECT))
os.environ["QT_QPA_PLATFORM"] = "offscreen"
PY = sys.executable
TOOLS = Path(__file__).resolve().parent

from transfer import HELLO, Cancelled, endpoint  # noqa: E402
from audit.fixtures import CLIENT, SERVER, receive, send_file, tls_server, tls_client, wait_gui
from receive import receive_content

HAS_ALLOW = "--allow-from" in (PROJECT / "receive.py").read_text(encoding="utf-8-sig")
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.GetCurrentProcess.restype = wt.HANDLE
kernel32.GetProcessHandleCount.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]


def handle_count():
    n = wt.DWORD()
    kernel32.GetProcessHandleCount(kernel32.GetCurrentProcess(), ctypes.byref(n))
    return n.value


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    """Controlled local TCP server. handler(conn) runs per connection; errors are captured."""

    def __init__(self, handler, connections=1, host="127.0.0.1", urgent=False):
        self.urgent = urgent
        self.handler, self.errors, self.accepted = handler, [], []
        self.sock = socket.socket()
        self.sock.bind((host, 0))
        self.sock.listen(8)
        self.sock.settimeout(10)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, args=(connections,), daemon=True)

    def _run(self, connections):
        for _ in range(connections):
            try:
                conn, peer = self.sock.accept()
            except OSError as exc:
                if not self.stop.is_set():
                    self.errors.append(exc)
                return
            self.accepted.append(peer)
            with conn:
                conn.settimeout(10)
                try:
                    if self.urgent:
                        conn.send(b"!", socket.MSG_OOB)
                        time.sleep(0.1)
                    with tls_server(conn) as secured:
                        self.handler(secured)
                except BaseException as exc:  # recorded, not raised
                    self.errors.append(exc)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.sock.close()
        self.thread.join(15)
        assert not self.thread.is_alive(), "controlled server hung"


def rewrite_head(f):
    with open(f, "r+b") as h:
        h.write(b"Q" * 10)


def read_exact(conn, n):
    data = b""
    while len(data) < n:
        part = conn.recv(n - len(data))
        if not part:
            break
        data += part
    return data


def drain(conn):
    while conn.recv(1 << 16):
        pass


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.src = self.dir / "src.bin"
        self.src.write_bytes(os.urandom(2 * 1024 * 1024))
        self.cancel = threading.Event()

    def send(self, port, timeout=2.0, progress=lambda p: None, path=None):
        return send_file(path or self.src, "127.0.0.1", port, timeout, self.cancel, lambda m: None, progress)


# ---------------------------------------------------------------- egress / hidden behaviour
class Egress(unittest.TestCase):
    def test_audit_hook_no_unrequested_activity(self):
        out = Path(self.tmp(), "egress.json")
        r = subprocess.run([PY, "-I", str(TOOLS / "egress_probe.py"), str(PROJECT), str(out)],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        data = json.loads(out.read_text())
        self.assertTrue(data["identical"], data["send_status"])
        app_events = [e for e in data["events"] if e[1] != "controlled-server"]
        pyside_env = [e for e in app_events if e[0] == "import" and e[2] == "os.putenv"]
        self.assertTrue(all("PYSIDE6_OPTION_PYTHON_ENUM" in e[3] or "PySide6" in e[3] for e in pyside_env), pyside_env)
        before = [e for e in app_events if e[0] in ("import", "construct+idle", "invalid-click", "idle-after")
                  and e not in pyside_env]
        self.assertEqual(before, [], "activity without a Send click")
        send = [e for e in app_events if e[0] == "send" and "src" not in e[3] and "in.bin" not in e[3]]
        connects = [e for e in send if e[2] == "socket.connect"]
        self.assertEqual(len(connects), 1, send)
        self.assertIn(f"('127.0.0.1', {data['port']})", connects[0][3])
        kinds = {e[2] for e in send}
        self.assertTrue(kinds <= {"socket.__new__", "socket.connect"}, kinds)
        forbidden = {"subprocess", "ctypes", "winreg", "urllib", "http", "ssl", "webbrowser", "ftplib",
                     "smtplib", "pickle", "marshal", "_winapi", "multiprocessing", "asyncio"}
        for ph in ("construct+idle", "invalid-click", "send", "idle-after"):
            self.assertFalse(forbidden & set(data["imports"].get(ph, [])), (ph, data["imports"].get(ph)))
        print(f"\n    [egress] events during Send: {sorted(kinds)}; invalid-click status: {data['invalid_status']!r}")

    def test_os_level_idle_process_opens_no_sockets(self):
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
        proc = subprocess.Popen([PY, "-E", "-s", str(PROJECT / "app.py")], cwd=str(self.tmp()), env=env)
        try:
            seen = []
            for _ in range(8):
                time.sleep(1)
                ns = subprocess.run(["netstat", "-ano"], capture_output=True, text=True).stdout
                seen += [l for l in ns.splitlines() if l.split() and l.split()[-1] == str(proc.pid)]
            self.assertIsNone(proc.poll(), "app exited unexpectedly")
            self.assertEqual(seen, [], "idle app owns TCP/UDP endpoints")
        finally:
            proc.kill()
            proc.wait()

    def tmp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        return d


# ---------------------------------------------------------------- hostile receiver vs sender
class HostileReceiver(Base):
    def test_flood_instead_of_greeting_is_bounded(self):
        def h(conn):
            try:
                conn.sendall(b"Z" * (8 * 1024 * 1024))
            except OSError:
                pass
        with Server(h) as s, self.assertRaisesRegex(ValueError, "greeting"):
            self.send(s.port)

    def test_partial_greeting_stall_times_out(self):
        def h(conn):
            conn.sendall(HELLO[:4])
            drain(conn)
        with Server(h) as s:
            t = time.monotonic()
            with self.assertRaises(TimeoutError):
                self.send(s.port, timeout=0.5)
            self.assertLess(time.monotonic() - t, 3)

    def test_zero_window_receiver_times_out(self):
        self.src.write_bytes(os.urandom(64 * 1024 * 1024))
        stop = threading.Event()

        def h(conn):
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            conn.sendall(HELLO)
            stop.wait(20)  # never read
        with Server(h) as s:
            t = time.monotonic()
            with self.assertRaises(TimeoutError):
                self.send(s.port, timeout=1)
            stop.set()
            self.assertLess(time.monotonic() - t, 6)

    def test_reset_mid_stream(self):
        def h(conn):
            conn.sendall(HELLO)
            conn.recv(100_000)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))
        with Server(h) as s, self.assertRaises(OSError):
            self.send(s.port)

    def test_oob_byte_does_not_break_valid_transfer(self):
        """A conforming receiver that also emits one TCP urgent byte must not crash the sender."""
        def h(conn):
            receive(conn, self.dir / "oob.out", 10**8)
        with Server(h, urgent=True) as s:
            digest = self.send(s.port)
        self.assertEqual(digest, hashlib.sha256(self.src.read_bytes()).hexdigest())

    def test_trickling_greeting_is_accepted_and_cancellable(self):
        def h(conn):
            for b in HELLO[:5]:
                conn.send(bytes([b]))
                time.sleep(0.2)
            drain(conn)
        with Server(h) as s:
            threading.Timer(0.7, self.cancel.set).start()
            with self.assertRaises(Cancelled):
                self.send(s.port, timeout=5)

    def test_source_truncated_grown_or_rewritten_is_detected(self):
        for name, mutate in [
            ("truncate", lambda f: os.truncate(f, 1000)),
            ("append", lambda f: Path(f).write_bytes(Path(f).read_bytes() + b"x" * 10)),
            ("rewrite", lambda f: (time.sleep(0.02), rewrite_head(f))),
        ]:
            with self.subTest(name):
                self.src.write_bytes(os.urandom(8 * 1024 * 1024))
                done = []

                def progress(p):
                    if p >= 30 and not done:
                        done.append(1)
                        mutate(self.src)
                with Server(lambda c: receive(c, self.dir / f"{name}.out", 10**9)) as s:
                    with self.assertRaisesRegex(OSError, "shrank|changed"):
                        self.send(s.port, progress=progress)
                self.assertFalse((self.dir / f"{name}.out").exists())


# ---------------------------------------------------------------- hostile sender vs real receive.py
class ReceiverProcess(Base):
    def start(self, *extra, output=None, bind="127.0.0.1", port=None):
        port = port or free_port()
        output = output or self.dir / "out.bin"
        p = subprocess.Popen([PY, "-E", "-s", str(PROJECT / "receive.py"), "--bind", bind, "--port", str(port),
                              "--output", str(output), "--identity", str(SERVER), *extra],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (p.kill(), p.wait(), p.stdout.close(), p.stderr.close()))
        line = p.stdout.readline()
        self.assertIn("Waiting on", line, p.stderr.read() if p.poll() is not None else line)
        return p, port, output

    def finish(self, p):
        out, err = p.communicate(timeout=20)
        return p.returncode, out, err

    def raw(self, port, payload, source="127.0.0.1"):
        with socket.socket() as c:
            c.bind((source, 0))
            c.settimeout(5)
            c.connect(("127.0.0.1", port))
            with tls_client(c) as secured:
                self.raw_content(secured, payload)

    def raw_content(self, conn, payload):
        self.assertEqual(read_exact(conn, len(HELLO)), HELLO)
        conn.sendall(payload)
        # close_notify terminates even a short frame. OpenSSL raises
        # APPLICATION_DATA_AFTER_CLOSE_NOTIFY if a receipt arrives during unwrap.
        try:
            conn.unwrap().close()
        except (ssl.SSLEOFError, ConnectionResetError):
            pass  # peer rejected the frame and disconnected without an application reply

    def leftovers(self, keep=("src.bin",)):
        return sorted(p.name for p in self.dir.iterdir() if p.name not in keep)

    def test_end_to_end_process(self):
        p, port, out = self.start()
        digest = self.send(port)
        code, stdout, _ = self.finish(p)
        self.assertEqual(code, 0)
        self.assertIn(digest, stdout)
        self.assertEqual(out.read_bytes(), self.src.read_bytes())
        self.assertEqual(self.leftovers(), ["out.bin"])

    def test_rejects_unsafe_bind_addresses(self):
        for bind in ["0.0.0.0", "8.8.8.8", "localhost", "::", "224.0.0.1", "127.0.0.1 ; calc"]:
            with self.subTest(bind):
                r = subprocess.run([PY, "-E", "-s", str(PROJECT / "receive.py"), "--bind", bind, "--port", "48120",
                                    "--identity", str(SERVER), "--output", str(self.dir / "x")], capture_output=True, text=True, timeout=20)
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn("Waiting on", r.stdout)

    def test_hostile_size_and_bodies(self):
        cases = {
            "max_u64": struct.pack("!Q", 2**64 - 1),
            "over_limit": struct.pack("!Q", 2 * 1024 * 1024 + 1) + b"a" * 1000,
            "truncated": struct.pack("!Q", 100) + b"a" * 50,
            "bad_digest": struct.pack("!Q", 3) + b"abc" + bytes(32),
            "short_header": b"\x00\x00",
        }
        for name, payload in cases.items():
            with self.subTest(name):
                p, port, out = self.start("--max-mib", "2", output=self.dir / f"{name}.out")
                self.raw(port, payload)
                code, _, err = self.finish(p)
                self.assertEqual(code, 1, err)
                self.assertEqual(self.leftovers(), [], err)

    def test_only_one_connection_then_exit(self):
        p, port, out = self.start()
        self.send(port)
        self.assertEqual(self.finish(p)[0], 0)
        with socket.socket() as late, self.assertRaises(OSError):
            late.settimeout(2)
            late.connect(("127.0.0.1", port))

    def test_idle_unauthenticated_peer_releases_slot(self):
        p, port, out = self.start()
        with socket.create_connection(("127.0.0.1", port), 5) as idle:
            idle.settimeout(6)
            self.assertEqual(idle.recv(1), b"")
        self.send(port)
        self.assertEqual(self.finish(p)[0], 0)
        self.assertEqual(out.read_bytes(), self.src.read_bytes())

    def test_output_claimed_during_transfer_is_not_clobbered(self):
        def h(conn):
            out = self.dir / "race.out"
            orig = receive_content.__globals__["os"].link

            def link(a, b):
                out.write_bytes(b"pre-existing")
                return orig(a, b)
            receive_content.__globals__["os"].link = link
            try:
                with self.assertRaises(FileExistsError):
                    receive(conn, out, 10**8)
            finally:
                receive_content.__globals__["os"].link = orig
        with Server(h) as s, self.assertRaises(OSError):
            self.send(s.port)
        self.assertFalse(s.errors, s.errors)
        self.assertEqual((self.dir / "race.out").read_bytes(), b"pre-existing")
        self.assertEqual(self.leftovers(), ["race.out"])

    def test_listening_port_cannot_be_hijacked(self):
        """CWE-605: on Windows a same-user process can co-bind with SO_REUSEADDR unless
        the listener uses SO_EXCLUSIVEADDRUSE."""
        p, port, _ = self.start()
        with socket.socket() as thief:
            thief.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                thief.bind(("127.0.0.1", port))
            except OSError as exc:
                print(f"\n    [hijack] co-bind refused: {exc}")
                return  # protected
            self.fail("Exclusive listener permitted a second bind")

    @unittest.skipUnless(HAS_ALLOW, "receiver has no --allow-from option")
    def test_allow_from_rejects_other_peers_and_keeps_waiting(self):
        p, port, out = self.start("--allow-from", "127.0.0.1")
        with socket.socket() as intruder:
            intruder.bind(("127.0.0.2", 0))
            intruder.settimeout(5)
            intruder.connect(("127.0.0.1", port))
            self.assertEqual(intruder.recv(16), b"")  # closed without greeting
        self.send(port)
        code, stdout, _ = self.finish(p)
        self.assertEqual(code, 0)
        self.assertIn("Rejected 127.0.0.2", stdout)
        self.assertEqual(out.read_bytes(), self.src.read_bytes())

    @unittest.skipUnless(HAS_ALLOW, "receiver has no --allow-from option")
    def test_allow_from_validates_address(self):
        for bad in ["8.8.8.8", "localhost", "0.0.0.0"]:
            r = subprocess.run([PY, "-E", "-s", str(PROJECT / "receive.py"), "--bind", "127.0.0.1", "--port", "48121",
                                "--identity", str(SERVER), "--output", str(self.dir / "x"), "--allow-from", bad],
                               capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 1, bad)


# ---------------------------------------------------------------- resources
class Resources(Base):
    def test_no_handle_or_thread_leak_over_many_transfers(self):
        self.src.write_bytes(os.urandom(50_000))
        for i in range(10):  # warm-up
            with Server(lambda c: receive(c, self.dir / f"w{i}", 10**6)) as s:
                self.send(s.port)
        h0, t0 = handle_count(), threading.active_count()
        for i in range(150):
            mode = i % 3
            if mode == 0:
                with Server(lambda c: receive(c, self.dir / f"o{i}", 10**6)) as s:
                    self.send(s.port)
            elif mode == 1:
                with Server(lambda c: c.sendall(b"BAD-HELLO!")) as s, self.assertRaises(ValueError):
                    self.send(s.port)
            else:
                ev = threading.Event()
                ev.set()
                with Server(lambda c: drain(c)) as s, self.assertRaises(Cancelled):
                    send_file(self.src, "127.0.0.1", s.port, 2, ev, lambda m: None, lambda p: None)
        time.sleep(0.5)
        h1, t1 = handle_count(), threading.active_count()
        print(f"\n    [leak] handles {h0}->{h1}, threads {t0}->{t1} over 150 transfers")
        self.assertLess(h1 - h0, 25)
        self.assertEqual(t1, t0)

    def test_large_file_memory_is_bounded(self):
        size = 200 * 1024 * 1024
        big = self.dir / "big.bin"
        with open(big, "wb") as f:
            block = os.urandom(1 << 20)
            for _ in range(size >> 20):
                f.write(block)
        port = free_port()
        peak = ("import ctypes,ctypes.wintypes as w\n"
                "class P(ctypes.Structure):_fields_=[('cb',w.DWORD),('pf',w.DWORD)]+[(n,ctypes.c_size_t) for n in "
                "('peak','ws','a','b','c','d','e','f')]\n"
                "def peak():\n p=P();p.cb=ctypes.sizeof(P);k=ctypes.windll.kernel32;k.GetCurrentProcess.restype=w.HANDLE\n"
                " g=ctypes.windll.psapi.GetProcessMemoryInfo;g.argtypes=[w.HANDLE,ctypes.c_void_p,w.DWORD]\n"
                " assert g(k.GetCurrentProcess(),ctypes.byref(p),p.cb);return p.peak>>20\n")
        rx = subprocess.Popen([PY, "-I", "-c", peak +
                               f"import runpy,sys;sys.path.insert(0,{str(PROJECT)!r});"
                               f"sys.argv=['receive.py','--bind','127.0.0.1','--port','{port}','--output',"
                               f"{str(self.dir / 'big.out')!r},'--identity',{str(SERVER)!r},'--max-mib','256']\n"
                               f"try: runpy.run_path({str(PROJECT / 'receive.py')!r},run_name='__main__')\n"
                               "except SystemExit: pass\nprint('PEAK',peak(),flush=True)"],
                              stdout=subprocess.PIPE, text=True)
        self.assertIn("Waiting", rx.stdout.readline())
        tx = subprocess.run([PY, "-I", "-c", peak +
                             f"import sys,threading;sys.path.insert(0,{str(PROJECT)!r});from audit.fixtures import send_file\n"
                             f"send_file({str(big)!r},'127.0.0.1',{port},30,threading.Event(),lambda m:None,lambda p:None)\n"
                             "print('PEAK',peak())"], capture_output=True, text=True, timeout=300)
        rx_out = rx.communicate(timeout=60)[0]
        self.assertEqual(tx.returncode, 0, tx.stderr)
        tx_peak = int(re.search(r"PEAK (\d+)", tx.stdout).group(1))
        rx_peak = int(re.search(r"PEAK (\d+)", rx_out).group(1))
        print(f"\n    [memory] 200 MiB transfer: sender peak {tx_peak} MiB, receiver peak {rx_peak} MiB")
        self.assertLess(tx_peak, 64)
        self.assertLess(rx_peak, 64)
        self.assertEqual((self.dir / "big.out").stat().st_size, size)


# ---------------------------------------------------------------- GUI
class Gui(Base):
    @classmethod
    def setUpClass(cls):
        from PySide6.QtWidgets import QApplication
        cls.qapp = QApplication.instance() or QApplication([])

    def setUp(self):
        super().setUp()
        from PySide6.QtTest import QTest
        import app
        self.QTest, self.app = QTest, app
        self.w = app.Window()
        self.w.identity.setText(str(CLIENT))
        self.qapp.setQuitOnLastWindowClosed(False)
        self.w.show()
        self.addCleanup(self.w.close)

    def wait(self, cond, limit=10):
        wait_gui(cond, self.w.state_changed, limit)

    def test_input_validation_fuzz(self):
        self.w.path.setText(str(self.src))
        ports = ["", "0", "65536", "-1", "+80", "8 0", "٣٣", "１２", "9" * 5000, "abc", "1e3", "0x50"]
        ips = ["", "localhost", "8.8.8.8", "0.0.0.0", "224.0.0.1", "127.1", "0x7f000001", "010.0.0.1",
               "192.168.1.1%1", "::1", "::ffff:192.168.1.1", "192.168.1.1/24", "192.168.1.300", "100.64.0.1",
               "<b>192.168.1.1</b>", "‮1.1.861.291"]
        for ip, port in [("127.0.0.1", p) for p in ports] + [(i, "9") for i in ips]:
            with self.subTest(ip=ip, port=port[:12]):
                self.w.ip.setText(ip)
                self.w.port.setText(port)
                self.w.send.click()
                self.assertIsNone(self.w.worker)
                self.assertTrue(self.w.send.isEnabled())
        self.w.ip.setText("127.0.0.1")
        self.w.port.setText("9")
        self.w.path.setText("")
        self.w.send.click()
        self.assertIn("Choose a local file", self.w.status.text())

    def test_status_and_log_render_plain_text(self):
        self.w.report("<img src=x><a href='http://evil'>x</a>")
        self.assertEqual(self.w.status.textFormat(), self.app.Qt.TextFormat.PlainText)
        self.assertIn("<img", self.w.log.toPlainText())

    def test_signals_delivered_on_gui_thread_and_single_connection(self):
        from PySide6.QtCore import QThread
        threads = []
        orig = self.w.report

        def spy(msg):
            threads.append(QThread.currentThread() is self.qapp.thread())
            orig(msg)
        self.w.report = spy
        with Server(lambda c: receive(c, self.dir / "gui.out", 10**8), connections=2) as s:
            self.w.ip.setText("127.0.0.1")
            self.w.port.setText(str(s.port))
            self.w.path.setText(str(self.src))
            self.w.send.click()
            self.w.send.click()  # double click must not start a second transfer
            self.w.start()
            self.wait(lambda: self.w.worker is None)
        self.assertEqual(len(s.accepted), 1)
        self.assertTrue(threads and all(threads), threads)
        self.assertEqual(self.w.bar.value(), 100)

    def test_rapid_start_cancel_cycles(self):
        stop = threading.Event()

        def h(conn):
            conn.sendall(HELLO)
            stop.wait(0.3)
        cycles = 25
        with Server(h, connections=cycles) as s:
            self.w.ip.setText("127.0.0.1")
            self.w.port.setText(str(s.port))
            self.w.path.setText(str(self.src))
            for _ in range(cycles):
                self.w.send.click()
                self.w.stop.click()
                self.wait(lambda: self.w.worker is None)
                self.assertTrue(self.w.send.isEnabled())
            stop.set()
            s.stop.set()
        self.assertIn("Cancelled", self.w.log.toPlainText())

    def test_close_during_transfer_waits_for_worker(self):
        def h(conn):
            conn.sendall(HELLO)
            time.sleep(1)
        with Server(h) as s:
            self.w.ip.setText("127.0.0.1")
            self.w.port.setText(str(s.port))
            self.w.path.setText(str(self.src))
            self.w.send.click()
            self.QTest.qWait(100)
            self.w.close()
            self.assertTrue(self.w.isVisible() or self.w.worker is None)
            self.wait(lambda: not self.w.isVisible())
            self.assertIsNone(self.w.worker)


if __name__ == "__main__":
    unittest.main()
