"""Round-2 independent adversarial tests for LANFILE/2 (mutual TLS). Self-contained.

Active regression edition. Historical assertions are archived in audit/v2/tests/.
python -I audit/audit_r2.py <project_dir> [-v] [Class.test]
Uses only production modules (transfer, transport, receive) plus its own OpenSSL-generated identities.
"""
import contextlib
import ctypes
import hashlib
import io
import os
import shutil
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
from unittest import mock

PROJECT = Path(sys.argv.pop(1)).resolve()
sys.path.insert(0, str(PROJECT))
PY = sys.executable

import receive as R  # noqa: E402
import transport as T  # noqa: E402
from transfer import HELLO, send_file  # noqa: E402

OPENSSL = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
ROOT = Path(tempfile.mkdtemp(prefix="lanfile-r2-"))
CNF = ROOT / "openssl.cnf"
CNF.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")
CERTS = ROOT / "certs"
CERTS.mkdir()


def gen(name, eku, cn, san="IP:127.0.0.1", key=None, window=None, serial=None):
    crt = CERTS / f"{name}.crt"
    args = [OPENSSL, "req", "-config", str(CNF), "-x509", "-sha256", "-subj", f"/CN={cn}",
            "-addext", "basicConstraints=critical,CA:FALSE", "-out", str(crt)]
    if eku:
        args += ["-addext", f"extendedKeyUsage={eku}"]
    if san:
        args += ["-addext", f"subjectAltName={san}"]
    if key:
        args += ["-key", str(key)]
        keyfile = key
    else:
        keyfile = CERTS / f"{name}.key"
        args += ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(keyfile)]
    args += ["-not_before", window[0], "-not_after", window[1]] if window else ["-days", "2"]
    if serial:
        args += ["-set_serial", str(serial)]
    subprocess.run(args, check=True, capture_output=True)
    return crt, keyfile


C = {}
C["recv"] = gen("recv", "serverAuth", "LAN receiver")
C["send"] = gen("send", "clientAuth", "LAN sender")
C["recv_reissue"] = gen("recv_reissue", "serverAuth", "LAN receiver", key=C["recv"][1], serial=4242)
C["send_reissue"] = gen("send_reissue", "clientAuth", "LAN sender", key=C["send"][1], serial=4243)
C["evil_recv"] = gen("evil_recv", "serverAuth", "LAN receiver")
C["evil_send"] = gen("evil_send", "clientAuth", "LAN sender")
C["recv_expired"] = gen("recv_expired", "serverAuth", "LAN receiver X", window=("20200101000000Z", "20200201000000Z"))
C["send_expired"] = gen("send_expired", "clientAuth", "LAN sender X", window=("20200101000000Z", "20200201000000Z"))
C["recv_future"] = gen("recv_future", "serverAuth", "LAN receiver F", window=("20990101000000Z", "20991231000000Z"))
C["recv_clienteku"] = gen("recv_clienteku", "clientAuth", "LAN receiver C")
C["send_servereku"] = gen("send_servereku", "serverAuth", "LAN sender S", san=None)
C["recv_wrongip"] = gen("recv_wrongip", "serverAuth", "LAN receiver W", san="IP:127.0.0.2")
C["recv_nosan"] = gen("recv_nosan", "serverAuth", "127.0.0.1", san=None)
C["recv_noeku"] = gen("recv_noeku", None, "LAN receiver N")


def identity(name, mine, peer):
    folder = ROOT / "id" / name
    folder.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(C[mine][0], folder / "cert.pem")
    shutil.copyfile(C[mine][1], folder / "key.pem")
    shutil.copyfile(C[peer][0], folder / "peer.pem")
    return folder


SENDER = identity("sender", "send", "recv")
RECEIVER = identity("receiver", "recv", "send")


def free_port(host="127.0.0.1"):
    with socket.socket() as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def read_exact(conn, n):
    data = b""
    while len(data) < n:
        part = conn.recv(n - len(data))
        if not part:
            break
        data += part
    return data


def ctx(server, cert=None, maxv=None, minv=ssl.TLSVersion.TLSv1_2, verify=False, trust=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version = minv
    if maxv:
        c.maximum_version = maxv
    if not server:
        c.check_hostname = False
    c.verify_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE
    if trust:
        c.load_verify_locations(cafile=str(trust))
    if cert:
        c.load_cert_chain(str(C[cert][0]), str(C[cert][1]))
    return c


class FakeReceiver:
    """Attacker-controlled TLS (or plaintext) endpoint. Records any decrypted application bytes."""

    def __init__(self, cert=None, maxv=None, plaintext=None):
        self.cert, self.maxv, self.plaintext = cert, maxv, plaintext
        self.app_data, self.raw, self.errors = b"", b"", []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.sock.settimeout(10)
        self.port = self.sock.getsockname()[1]
        self.t = threading.Thread(target=self.run, daemon=True)

    def run(self):
        try:
            conn, _ = self.sock.accept()
        except OSError as e:
            self.errors.append(e)
            return
        with conn:
            conn.settimeout(4)
            try:
                if self.plaintext is not None:
                    self.raw += conn.recv(65536)  # capture ClientHello before replying
                    conn.sendall(self.plaintext)
                    end = time.monotonic() + 2
                    while time.monotonic() < end:
                        part = conn.recv(65536)
                        if not part:
                            break
                        self.raw += part
                    return
                with ctx(True, self.cert, self.maxv, verify=False).wrap_socket(conn, server_side=True) as tls:
                    tls.sendall(HELLO)  # pretend to be the receiver
                    end = time.monotonic() + 3
                    while time.monotonic() < end:
                        part = tls.recv(65536)
                        if not part:
                            break
                        self.app_data += part
            except (OSError, ssl.SSLError) as e:
                self.errors.append(e)

    def __enter__(self):
        self.t.start()
        return self

    def __exit__(self, *e):
        self.sock.close()
        self.t.join(10)


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.src = self.dir / "src.bin"
        self.data = os.urandom(300_000)
        self.src.write_bytes(self.data)
        self.out_dir = self.dir / "rx"
        self.out_dir.mkdir()

    def send(self, port, ident=SENDER, timeout=5, total=300, cancel=None, host="127.0.0.1"):
        return send_file(self.src, host, port, timeout, cancel or threading.Event(), lambda m: None,
                         lambda p: None, identity=ident, total_timeout=total)

    def receiver(self, ident=RECEIVER, *extra, output=None, bind="127.0.0.1", port=None, cwd=None):
        port = port or free_port(bind)
        output = output or self.out_dir / "out.bin"
        p = subprocess.Popen([PY, "-E", "-s", str(PROJECT / "receive.py"), "--bind", bind, "--port", str(port),
                              "--identity", str(ident), "--output", str(output), *extra],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=cwd)
        self.addCleanup(lambda: (p.kill(), p.wait(), p.stdout.close(), p.stderr.close()))
        line = p.stdout.readline()
        if "Waiting on" not in line:
            self.fail(f"receiver did not start: {line!r} {p.stderr.read() if p.poll() is not None else ''}")
        return p, port, output

    def finish(self, p, timeout=30):
        out, err = p.communicate(timeout=timeout)
        return p.returncode, out, err


# ===================================================================== sender-side authentication
class SenderAuthentication(Base):
    def assert_no_leak(self, fake):
        self.assertEqual(fake.app_data, b"", "sender sent application data to an unauthenticated receiver")
        self.assertNotIn(self.data[:64], fake.raw)

    def test_mitm_with_attacker_certificate_same_subject(self):
        with FakeReceiver("evil_recv") as fake, self.assertRaises(ssl.SSLCertVerificationError):
            self.send(fake.port)
        self.assert_no_leak(fake)

    def test_exact_pin_rejects_same_key_reissued_certificate(self):
        """Chain validation alone accepts this (same subject+key as the pinned anchor); only the DER pin rejects."""
        with FakeReceiver("recv_reissue") as fake, self.assertRaises(ssl.SSLError) as cm:
            self.send(fake.port)
        self.assert_no_leak(fake)
        print(f"\n    [pin] same-key reissued cert rejected by: {cm.exception}")

    def test_der_pin_line_rejects_valid_chain_when_pin_differs(self):
        """Exercise transport.py's DER comparison directly: chain verifies, stored pin differs."""
        p, port, out = self.receiver()
        real = T.Identity.__init__

        def init(self_, folder, *, server):
            real(self_, folder, server=server)
            if not server:
                self_.peer = C["evil_recv"][0].read_bytes()  # any other DER
        with mock.patch.object(T.Identity, "__init__", init),                 self.assertRaisesRegex(ssl.SSLError, "Unexpected peer certificate"):
            self.send(port)
        p.kill()
        self.assertFalse(out.exists())

    def test_tls12_downgrade_refused(self):
        with FakeReceiver("recv", maxv=ssl.TLSVersion.TLSv1_2) as fake, self.assertRaises(ssl.SSLError):
            self.send(fake.port)
        self.assert_no_leak(fake)

    def test_plaintext_v1_receiver_gets_only_client_hello(self):
        with FakeReceiver(plaintext=b"LANFILE/1\n") as fake, self.assertRaises(OSError):
            self.send(fake.port)
        self.assertTrue(fake.raw.startswith(b"\x16\x03"), fake.raw[:8])  # TLS handshake record only
        self.assert_no_leak(fake)

    def run_against_receiver(self, recv_cert, peer_name, expect):
        ident = identity(f"s-{recv_cert}", "send", recv_cert)
        rx_ident = identity(f"r-{recv_cert}", recv_cert, "send")
        p, port, out = self.receiver(rx_ident)
        with self.assertRaisesRegex(ssl.SSLError, expect):
            self.send(port, ident)
        p.kill()
        self.assertFalse(out.exists())

    def test_expired_pinned_receiver_certificate(self):
        self.run_against_receiver("recv_expired", "send", "expired")

    def test_not_yet_valid_pinned_receiver_certificate(self):
        self.run_against_receiver("recv_future", "send", "not yet valid")

    def test_receiver_with_client_only_eku_rejected(self):
        self.run_against_receiver("recv_clienteku", "send", "purpose|certificate verify failed")

    def test_pinned_receiver_with_wrong_ip_san(self):
        self.run_against_receiver("recv_wrongip", "send", "IP address mismatch|certificate verify failed")

    def test_pinned_receiver_without_san(self):
        self.run_against_receiver("recv_nosan", "send", "mismatch|certificate verify failed")

    def test_receiver_without_explicit_eku_is_rejected(self):
        ident = identity("s-noeku", "send", "recv_noeku")
        p, port, out = self.receiver(identity("r-noeku", "recv_noeku", "send"))
        with self.assertRaisesRegex(ssl.SSLCertVerificationError, "explicit server_auth EKU"):
            self.send(port, ident)
        self.assertFalse(out.exists())


# ===================================================================== receiver-side authentication
class ReceiverAuthentication(Base):
    def hostile(self, port, client_cert=None, maxv=None, plaintext=None, bind_ip="127.0.0.1"):
        """Returns everything the hostile client could read; must never contain the greeting."""
        got = b""
        with socket.socket() as raw:
            raw.bind((bind_ip, 0))
            raw.settimeout(5)
            raw.connect(("127.0.0.1", port))
            try:
                if plaintext is not None:
                    raw.sendall(plaintext)
                    got = raw.recv(64)
                else:
                    with ctx(False, client_cert, maxv).wrap_socket(raw) as tls:
                        got = tls.recv(64)
                        if got:
                            tls.sendall(struct.pack("!Q", 5) + b"EVIL!" + hashlib.sha256(b"EVIL!").digest())
                            got += tls.recv(64)
            except (OSError, ssl.SSLError):
                pass
        return got

    def test_all_unauthenticated_clients_rejected_then_legit_succeeds(self):
        p, port, out = self.receiver()
        variants = {
            "no client certificate": dict(),
            "attacker cert, same subject": dict(client_cert="evil_send"),
            "same-key reissued cert (exact pin)": dict(client_cert="send_reissue"),
            "expired cert, same key": dict(client_cert="send_expired"),
            "receiver's own cert reflected": dict(client_cert="recv"),
            "TLS 1.2 with legit cert": dict(client_cert="send", maxv=ssl.TLSVersion.TLSv1_2),
            "plaintext LANFILE/1 frames": dict(plaintext=struct.pack("!Q", 5) + b"EVIL!" + bytes(32)),
            "garbage": dict(plaintext=os.urandom(512)),
        }
        results = {name: self.hostile(port, **kw) for name, kw in variants.items()}
        for name, got in results.items():
            self.assertNotIn(b"LANFILE", got, name)
            self.assertNotIn(b"OK", got, name)
        self.assertFalse(out.exists())
        self.send(port)
        code, stdout, err = self.finish(p)
        self.assertEqual(code, 0, err)
        self.assertEqual(out.read_bytes(), self.data)
        self.assertEqual(stdout.count("Rejected"), len(variants), stdout)
        print(f"\n    [auth] receiver rejected {stdout.count('Rejected')}/{len(variants)} hostile clients, then accepted the pinned sender")

    def test_sender_with_server_only_eku_rejected_by_role(self):
        p, port, out = self.receiver(identity("r-servereku", "recv", "send_servereku"))
        ident = identity("s-servereku", "send_servereku", "recv")
        with self.assertRaises(OSError):
            self.send(port, ident)
        self.assertFalse(out.exists())
        p.kill()
        _, stdout, _ = self.finish(p)
        self.assertIn("Rejected", stdout)

    def test_sender_without_explicit_client_eku_is_rejected(self):
        p, port, out = self.receiver(identity("r-client-noeku", "recv", "recv_noeku"))
        got = self.hostile(port, client_cert="recv_noeku")
        self.assertEqual(got, b"", "unauthorized peer received application data")
        self.assertFalse(out.exists())

    def test_expired_pinned_sender_certificate_rejected(self):
        p, port, out = self.receiver(identity("r-sexp", "recv", "send_expired"))
        with self.assertRaises(OSError):
            self.send(port, identity("s-sexp", "send_expired", "recv"))
        self.assertFalse(out.exists())

    def test_allow_from_filters_before_tls(self):
        p, port, out = self.receiver(RECEIVER, "--allow-from", "127.0.0.1")
        got = self.hostile(port, client_cert="send", bind_ip="127.0.0.2")  # right cert, wrong address
        self.assertEqual(got, b"")
        self.send(port)
        code, stdout, _ = self.finish(p)
        self.assertEqual(code, 0)
        self.assertIn("Rejected 127.0.0.2 (address filter)", stdout)


# ===================================================================== DoS / deadlines
class DenialOfService(Base):
    def test_slow_handshake_cut_at_three_seconds(self):
        p, port, out = self.receiver()
        with socket.create_connection(("127.0.0.1", port), 5) as c:
            c.settimeout(10)
            t = time.monotonic()
            c.sendall(b"\x16\x03\x01")  # start of a ClientHello, then stall
            with contextlib.suppress(OSError):
                c.recv(1)
            elapsed = time.monotonic() - t
        self.assertLess(elapsed, 4.5)
        self.assertGreater(elapsed, 2.5)

    def test_authenticated_trickle_bounded_by_deadline(self):
        p, port, out = self.receiver(RECEIVER, "--deadline", "3")
        t = time.monotonic()
        with socket.create_connection(("127.0.0.1", port), 5) as raw, \
                ctx(False, "send").wrap_socket(raw) as tls:
            self.assertEqual(read_exact(tls, len(HELLO)), HELLO)
            tls.sendall(struct.pack("!Q", 100))
            with contextlib.suppress(OSError):
                for _ in range(20):
                    tls.sendall(b"x")
                    time.sleep(0.5)
        code, _, err = self.finish(p)
        self.assertEqual(code, 1)
        self.assertIn("deadline", err)
        self.assertLess(time.monotonic() - t, 6)
        self.assertEqual(list(self.out_dir.iterdir()), [])

    def test_authenticated_sender_completes_during_audited_flood(self):
        """An unauthenticated LAN host keeping idle TCP connections queued blocks a sender using the GUI's
        default 10 s network timeout. Measures how many of 3 legitimate attempts succeed under attack."""
        p, port, out = self.receiver()
        stop = threading.Event()
        opened = [0]

        def attacker():
            conns = []
            while not stop.is_set():
                conns = [c for c in conns if c.fileno() != -1]
                while len(conns) < 6 and not stop.is_set():
                    try:
                        c = socket.create_connection(("127.0.0.1", port), 2)
                        conns.append(c)
                        opened[0] += 1
                    except OSError:
                        break
                for c in list(conns):
                    c.setblocking(False)
                    try:
                        if c.recv(1) == b"":
                            c.close()
                    except BlockingIOError:
                        pass
                    except OSError:
                        c.close()
                time.sleep(0.05)
            for c in conns:
                c.close()
        a = threading.Thread(target=attacker, daemon=True)
        a.start()
        time.sleep(1)
        outcomes = []
        for _ in range(3):
            try:
                self.send(port, timeout=10)
                outcomes.append("ok")
                break
            except Exception as e:
                outcomes.append(type(e).__name__)
        stop.set()
        a.join(5)
        print(f"\n    [dos] under an idle-connection flood ({opened[0]} attacker connections): sender attempts -> {outcomes}")
        self.assertGreaterEqual(opened[0], 6, "flood did not reach audited concurrency")
        self.assertEqual(outcomes, ["ok"], "first legitimate transfer must succeed")
        self.assertEqual(self.finish(p)[0], 0)
        self.assertEqual(out.read_bytes(), self.data)


# ===================================================================== MOTW / temp / races / paths
class FileSystem(Base):
    def test_end_to_end_motw_and_no_staging_leftovers(self):
        p, port, out = self.receiver()
        digest = self.send(port)
        code, stdout, _ = self.finish(p)
        self.assertEqual(code, 0)
        self.assertIn(digest, stdout)
        self.assertEqual(Path(str(out) + ":Zone.Identifier").read_bytes(), b"[ZoneTransfer]\r\nZoneId=3\r\n")
        self.assertEqual(sorted(x.name for x in self.out_dir.iterdir()), ["out.bin"])

    def test_cleanup_after_mismatch_oversize_and_disconnect(self):
        cases = {"mismatch": struct.pack("!Q", 3) + b"abc" + bytes(32),
                 "oversize": struct.pack("!Q", 3 * 1024 * 1024),
                 "disconnect": struct.pack("!Q", 1000) + b"partial"}
        for name, frame in cases.items():
            with self.subTest(name):
                p, port, out = self.receiver(RECEIVER, "--max-mib", "2", output=self.out_dir / f"{name}.bin")
                with socket.create_connection(("127.0.0.1", port), 5) as raw, \
                        ctx(False, "send").wrap_socket(raw) as tls:
                    self.assertEqual(read_exact(tls, len(HELLO)), HELLO)
                    tls.sendall(frame)
                    got = b""
                    with contextlib.suppress(OSError):
                        tls.settimeout(5) if name != "disconnect" else None
                        got = tls.recv(64) if name != "disconnect" else b""
                    self.assertNotIn(b"OK", got)
                code, _, err = self.finish(p)
                self.assertEqual(code, 1, err)
                self.assertEqual(list(self.out_dir.iterdir()), [], err)

    def test_output_name_validation(self):
        bad = ["CON", "nul.txt", "COM1.log", "ads.bin:evil", "out.bin::$DATA", str(self.src), str(self.out_dir),
               str(self.dir / "missing" / "x.bin")]
        for name in bad:
            with self.subTest(name):
                target = name if ("\\" in name or "/" in name) else str(self.out_dir / name)
                r = subprocess.run([PY, "-E", "-s", str(PROJECT / "receive.py"), "--bind", "127.0.0.1", "--port",
                                    str(free_port()), "--identity", str(RECEIVER), "--output", target],
                                   capture_output=True, text=True, timeout=20)
                self.assertEqual(r.returncode, 1, (name, r.stdout))
                self.assertNotIn("Waiting on", r.stdout)
        self.assertEqual(list(self.out_dir.iterdir()), [])
        self.assertEqual(self.src.read_bytes(), self.data)

    def test_relative_output_path(self):
        p, port, out = self.receiver(RECEIVER, output=Path("relative.bin"), cwd=str(self.out_dir))
        self.send(port)
        self.assertEqual(self.finish(p)[0], 0)
        self.assertEqual((self.out_dir / "relative.bin").read_bytes(), self.data)

    def test_staging_handle_denies_concurrent_writer(self):
        """The helper must observe a sharing violation on the live staging file."""
        self.data = os.urandom(96 * 1024 * 1024)
        self.src.write_bytes(self.data)
        helper = self.dir / "tamper.py"
        helper.write_text(r'''
import ctypes, sys, time
from ctypes import wintypes
from pathlib import Path
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = wintypes.HANDLE
k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
k.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
k.SetFilePointerEx.argtypes = [wintypes.HANDLE, ctypes.c_longlong, ctypes.c_void_p, wintypes.DWORD]
folder = Path(sys.argv[1]); end = time.monotonic() + 60; h = None
print("READY", flush=True)
while time.monotonic() < end and h is None:
    for f in folder.glob(".lanfile-*"):
        x = k.CreateFileW(str(f), 0xC0000000, 7, None, 3, 0x80, None)   # read/write, share all, OPEN_EXISTING
        if x not in (None, wintypes.HANDLE(-1).value):
            h = x; break
        if ctypes.get_last_error() == 32:  # ERROR_SHARING_VIOLATION on an observed live file
            print("DENIED", flush=True)
            sys.exit(0)
print("OPENED" if h else "NOPE", flush=True)
n = wintypes.DWORD()
while h and time.monotonic() < end:
    k.SetFilePointerEx(h, 0, None, 0)
    if not k.WriteFile(h, b"TAMPERED-BY-LOCAL-PROCESS", 25, ctypes.byref(n), None): break
    time.sleep(0.001)
    if not any(folder.glob(".lanfile-*")) and (folder / "out.bin").exists():
        time.sleep(0.5); k.SetFilePointerEx(h, 0, None, 0); k.WriteFile(h, b"TAMPERED-BY-LOCAL-PROCESS", 25, ctypes.byref(n), None); break
''', encoding="utf-8")
        p, port, out = self.receiver(RECEIVER, "--max-mib", "128")
        tamper = subprocess.Popen([PY, "-I", str(helper), str(self.out_dir)], stdout=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (tamper.kill(), tamper.wait(), tamper.stdout.close()))
        # Post-report fix: start the transfer only once the helper is scanning (removes a start-up race).
        self.assertEqual(tamper.stdout.readline().strip(), "READY")
        digest = self.send(port, timeout=30)
        code, stdout, _ = self.finish(p)
        opened = tamper.stdout.readline().strip()
        time.sleep(1)
        tamper.kill()
        tamper.wait()
        published = out.read_bytes()
        print(f"\n    [race] helper {opened}; receiver exit={code}, reported digest matches sender="
              f"{digest in stdout}; published file intact={published == self.data}; "
              f"starts with {published[:25]!r}")
        # Post-report fix: precondition, so a missed race cannot make this test pass vacuously.
        self.assertEqual(opened, "DENIED", "helper must observe an actual sharing violation")
        self.assertEqual(code, 0)
        self.assertIn(digest, stdout)
        self.assertEqual(hashlib.sha256(published).hexdigest(), digest)
        self.assertEqual(published, self.data, "published file differs from the verified, receipted digest")


# ===================================================================== transport edge cases
class TransportEdges(Base):
    def production_server(self, handler):
        """Real production receive path: Identity.open (pinning) + receive_content, in-process."""
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10)
        errors = []
        ident = T.Identity(RECEIVER, server=True)

        def run():
            try:
                conn, _ = listener.accept()
                with conn, ident.open(conn, 5, time.monotonic() + 60) as channel:
                    handler(channel)
            except BaseException as e:
                errors.append(e)
            finally:
                listener.close()
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return listener.getsockname()[1], t, errors

    def test_oob_mid_stream_and_before_receipt(self):
        """Urgent bytes on the raw TCP socket *after* the TLS handshake (data phase)."""
        out = self.out_dir / "oob.bin"

        def handler(channel):
            raw = socket.fromfd(channel.sock.fileno(), socket.AF_INET, socket.SOCK_STREAM)
            orig = channel.read
            count = [0]

            def read(n):
                count[0] += 1
                if count[0] in (3, 6):
                    raw.send(b"!", socket.MSG_OOB)
                    time.sleep(0.05)
                return orig(n)
            channel.read = read
            R.receive_content(channel, out, 10**8)
            raw.send(b"!", socket.MSG_OOB)
            raw.close()
        port, t, errors = self.production_server(handler)
        digest = self.send(port)
        t.join(10)
        self.assertEqual(errors, [])
        self.assertEqual(digest, hashlib.sha256(self.data).hexdigest())
        self.assertEqual(out.read_bytes(), self.data)

    def test_sender_total_deadline_with_progressing_authenticated_peer(self):
        def handler(channel):
            for b in HELLO:
                channel.send(bytes([b]))
                time.sleep(0.15)
        port, t, errors = self.production_server(handler)
        start = time.monotonic()
        with self.assertRaisesRegex(TimeoutError, "Overall"):
            self.send(port, timeout=5, total=0.6)
        self.assertLess(time.monotonic() - start, 1.5)
        t.join(5)

    def test_cancel_during_handshake(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        cancel = threading.Event()
        threading.Timer(0.4, cancel.set).start()
        start = time.monotonic()
        with self.assertRaises(T.Cancelled):
            self.send(listener.getsockname()[1], timeout=10, cancel=cancel)  # accepted by backlog, never handshakes
        self.assertLess(time.monotonic() - start, 1.5)
        listener.close()

    def test_identity_file_validation(self):
        bad = ROOT / "id" / "bad"
        bad.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(C["send"][0], bad / "cert.pem")
        shutil.copyfile(C["send"][1], bad / "key.pem")
        two = C["recv"][0].read_text() + C["evil_recv"][0].read_text()
        for name, peer in {"two certs": two, "trailing junk": C["recv"][0].read_text() + "junk\n",
                           "key not cert": C["recv"][1].read_text(), "empty": ""}.items():
            with self.subTest(name):
                (bad / "peer.pem").write_text(peer)
                with self.assertRaises((ValueError, ssl.SSLError)):
                    T.Identity(bad, server=False)
        shutil.copyfile(C["recv"][0], bad / "peer.pem")
        shutil.copyfile(C["evil_send"][1], bad / "key.pem")  # key does not match cert
        with self.assertRaises(ssl.SSLError):
            T.Identity(bad, server=False)


# ===================================================================== receive.py branch coverage (in-process)
class ReceiveBranches(Base):
    def run_main(self, *argv):
        err, out = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv", ["receive.py", *argv]), contextlib.redirect_stderr(err), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as cm:
            R.main()
        return cm.exception.code, out.getvalue() + err.getvalue()

    def base_args(self, **over):
        a = {"--bind": "127.0.0.1", "--port": str(free_port()), "--identity": str(RECEIVER),
             "--output": str(self.out_dir / "m.bin")}
        a.update(over)
        return [x for kv in a.items() for x in kv if kv[1] is not None]

    def test_main_validation_branches(self):
        cases = {
            "deadline 0": self.base_args(**{"--deadline": "0"}),
            "deadline huge": self.base_args(**{"--deadline": "86401"}),
            "max-mib 0": self.base_args(**{"--max-mib": "0"}),
            "allow-from public": self.base_args(**{"--allow-from": "8.8.8.8"}),
            "allow-from hostname": self.base_args(**{"--allow-from": "localhost"}),
            "missing identity": self.base_args(**{"--identity": str(self.dir / "none")}),
            "reserved": self.base_args(**{"--output": str(self.out_dir / "AUX")}),
            "stream": self.base_args(**{"--output": str(self.out_dir / "x:y")}),
        }
        for name, argv in cases.items():
            with self.subTest(name):
                code, text = self.run_main(*argv)
                self.assertEqual(code, 1, text)
                self.assertIn("Receive stopped:", text)
        self.assertEqual(list(self.out_dir.iterdir()), [])

    def test_non_windows_branch(self):
        with mock.patch.object(R.os, "name", "posix"), self.assertRaisesRegex(ValueError, "requires Windows"):
            R.preflight(self.out_dir / "x")

    def test_preflight_marker_not_preserved(self):
        real = Path.read_bytes
        with mock.patch.object(Path, "read_bytes", lambda self: b"" if "Zone.Identifier" in str(self) else real(self)):
            with self.assertRaisesRegex(ValueError, "Mark-of-the-Web"):
                R.preflight(self.out_dir / "x")
        self.assertEqual(list(self.out_dir.iterdir()), [])

    def test_mark_download_failure_paths(self):
        with self.assertRaises(OSError):
            R.mark_download(self.dir / "missing-dir" / "file")
        target = self.dir / "f.bin"
        target.write_bytes(b"x")
        import msvcrt
        with mock.patch.object(msvcrt, "open_osfhandle", side_effect=OSError("boom")), self.assertRaises(OSError):
            R.mark_download(target)
        R.mark_download(target)  # handle from the failed attempt was closed; stream is writable again
        self.assertEqual(Path(str(target) + ":Zone.Identifier").read_bytes(), R.ZONE)

    def listen_thread(self, allowed=None, seconds=30):
        port = free_port()
        out = self.out_dir / "l.bin"
        result = {}

        def run():
            try:
                result["value"] = R.listen(("127.0.0.1", port), out, 10**8, T.Identity(RECEIVER, server=True),
                                           allowed, seconds)
            except BaseException as e:
                result["error"] = e
        t = threading.Thread(target=run, daemon=True)
        t.start()
        time.sleep(0.3)
        return port, out, t, result

    def test_listen_rejections_then_success_in_process(self):
        with mock.patch.object(R, "ACCEPT_SECONDS", 20):
            port, out, t, result = self.listen_thread(allowed="127.0.0.1")
            with socket.socket() as c:  # address filter branch
                c.bind(("127.0.0.2", 0))
                c.connect(("127.0.0.1", port))
                c.settimeout(3)
                self.assertEqual(c.recv(1), b"")
            with self.assertRaises(OSError):  # TLS-failure branch (TLS 1.3: surfaces on first read)
                self.send(port, identity("s-evil", "evil_send", "recv"))
            digest = self.send(port)
            t.join(10)
        self.assertEqual(result.get("value"), digest)

    def test_sender_can_replace_idle_socket_at_per_address_limit(self):
        with mock.patch.object(R, "MAX_PER_ADDRESS", 1):
            port, out, worker, result = self.listen_thread()
            with socket.create_connection(("127.0.0.1", port), 5) as idle:
                time.sleep(0.15)
                digest = self.send(port)
                self.assertEqual(idle.recv(1), b"")
            worker.join(5)
        self.assertEqual(result.get("value"), digest)
        self.assertEqual(out.read_bytes(), self.data)

    def test_listen_authenticated_error_is_fatal(self):
        with mock.patch.object(R, "ACCEPT_SECONDS", 20):
            port, out, t, result = self.listen_thread()
            with socket.create_connection(("127.0.0.1", port), 5) as raw, ctx(False, "send").wrap_socket(raw) as tls:
                self.assertEqual(read_exact(tls, len(HELLO)), HELLO)
                tls.sendall(b"\x00")  # truncated size frame, then close
            t.join(10)
        self.assertIsInstance(result.get("error"), ConnectionError)
        self.assertFalse(out.exists())

    def test_listen_window_expires(self):
        with mock.patch.object(R, "ACCEPT_SECONDS", 1.2):
            port, out, t, result = self.listen_thread()
            t.join(5)
        self.assertIsInstance(result.get("error"), TimeoutError)

    def test_deadline_checked_before_publication(self):
        out = self.out_dir / "late.bin"

        def handler(channel):
            channel.deadline = time.monotonic() + 0.5
            orig = R.mark_download

            def slow(path):
                time.sleep(0.8)
                orig(path)
            with mock.patch.object(R, "mark_download", slow), self.assertRaisesRegex(TimeoutError, "Overall"):
                R.receive_content(channel, out, 10**8)
        port, t, errors = TransportEdges.production_server(self, handler)
        with self.assertRaises(OSError):
            self.send(port)
        t.join(10)
        self.assertEqual(errors, [])
        self.assertEqual(list(self.out_dir.iterdir()), [])


if __name__ == "__main__":
    try:
        unittest.main()
    finally:
        shutil.rmtree(ROOT, ignore_errors=True)
