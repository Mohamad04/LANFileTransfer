"""GUI probes: idle egress, secure-mode failure against a plaintext listener, raw dispatch only after authorization."""
import hashlib
import os
import socket
import sys
import tempfile
import threading
from pathlib import Path

os.environ["QT_QPA_PLATFORM"] = "offscreen"
REPO = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(REPO))
os.chdir(REPO)

EVENTS = []
sys.addaudithook(lambda e, a: EVENTS.append((e, repr(a)[:100])) if e in (
    "socket.connect", "socket.bind", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto",
    "subprocess.Popen", "os.system") else None)

from PySide6.QtWidgets import QApplication  # noqa: E402
from app import RAW_MODE, Window  # noqa: E402
from audit.fixtures import CLIENT, wait_gui  # noqa: E402

app = QApplication([])
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}", flush=True)


secret = b"SYNTHETIC-PLAINTEXT-MARKER-" + os.urandom(16).hex().encode()
folder = tempfile.mkdtemp()
src = Path(folder, "sample.elf")
src.write_bytes(b"\x7fELF" + secret * 2000)

# 1. Startup, mode toggles, field edits and acknowledgement open nothing.
EVENTS.clear()  # discard test-fixture identity generation (openssl) performed at import
w = Window()
w.show()
check("starts in secure mode", w.mode.currentText() == "Secure LANFILE/2")
for _ in range(3):
    w.mode.setCurrentText(RAW_MODE)
    w.raw_ack.click()
    w.mode.setCurrentText("Secure LANFILE/2")
w.ip.setText("127.0.0.1")
w.path.setText(str(src))
app.processEvents()
check("idle GUI network/subprocess activity", not EVENTS, str(EVENTS))


# 2. Secure mode against a plaintext listener: only a TLS ClientHello leaves; no file bytes; mode stays secure.
def plaintext_listener():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got = {}

    def run():
        conn, _ = srv.accept()
        with conn:
            conn.settimeout(3)
            data = b""
            try:
                conn.sendall(b"HELLO FROM RAW LOADER\n")
                while len(data) < 1 << 20:
                    part = conn.recv(65536)
                    if not part:
                        break
                    data += part
            except OSError:
                pass
            got["data"] = data
        srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return srv.getsockname()[1], t, got


port, t, got = plaintext_listener()
w.identity.setText(str(CLIENT))
w.port.setText(str(port))
EVENTS.clear()
w.send.click()
wait_gui(lambda: w.worker is None, w.state_changed, 15)
t.join(5)
data = got.get("data", b"")
connects = [e for e in EVENTS if e[0] == "socket.connect"]
check("secure failure reported", "Transfer failed" in w.status.text(), repr(w.status.text()[:90]))
check("only TLS record sent to plaintext listener", data[:1] == b"\x16" and secret not in data,
      f"first_bytes={data[:3].hex()} len={len(data)} marker_leaked={secret in data}")
check("single connect, no retry/fallback", len(connects) == 1, str(connects))
check("mode still secure after failure", w.mode.currentText() == "Secure LANFILE/2")

# 3. Raw mode: authorization required, then exact bytes, one connect.
w.mode.setCurrentText(RAW_MODE)
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(1)
srv.settimeout(5)
w.port.setText(str(srv.getsockname()[1]))
EVENTS.clear()
w.start()  # without acknowledgement
check("raw blocked without ack", w.worker is None and not EVENTS and "authorize" in w.status.text())
w.raw_ack.click()
w.send.click()
conn, _ = srv.accept()
with conn:
    conn.settimeout(5)
    received = b""
    while (part := conn.recv(65536)):
        received += part
wait_gui(lambda: w.worker is None, w.state_changed, 15)
srv.close()
connects = [e for e in EVENTS if e[0] == "socket.connect"]
check("raw GUI exact bytes", received == src.read_bytes(), f"{len(received)} bytes")
check("raw GUI one connect", len(connects) == 1, str(connects))
check("ack cleared after transfer", not w.raw_ack.isChecked() and not w.send.isEnabled())
check("raw log has local sha", hashlib.sha256(received).hexdigest() in w.log.toPlainText())
w.close()
print("SUMMARY", sum(results), "/", len(results))
