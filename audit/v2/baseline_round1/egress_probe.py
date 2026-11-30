"""Audit-hook probe: records every security-relevant runtime event of the sender app.

Run: python -I egress_probe.py <project_dir> <out.json>
Phases: import -> construct+idle -> invalid click -> explicit send -> idle after.
"""
import json
import os
import socket
import sys
import tempfile
import threading
import time

PROJECT, OUT = sys.argv[1], sys.argv[2]
os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, PROJECT)

# Controlled local server created BEFORE the hook so its own bind is not attributed to the app.
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(("127.0.0.1", 0))
server.listen(4)
PORT = server.getsockname()[1]
folder = tempfile.mkdtemp()
src = os.path.join(folder, "in.bin")
with open(src, "wb") as fh:
    fh.write(os.urandom(300_000))
out = os.path.join(folder, "out.bin")

WATCH = ("socket.", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn",
         "os.startfile", "ctypes.", "winreg.", "urllib.", "http.", "webbrowser.", "os.remove",
         "os.rename", "os.link", "os.symlink", "os.mkdir", "os.rmdir", "os.chmod", "shutil.",
         "os.truncate", "_winapi.", "msvcrt.", "sys.addaudithook", "code.__new__", "exec",
         "compile", "marshal.loads", "pickle.find_class", "os.putenv", "os.unsetenv", "glob.glob")
phase = ["import"]
events = []
imports = {}
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC


def hook(event, args):
    who = threading.current_thread().name
    if event == "import":
        imports.setdefault(phase[0], set()).add(args[0].split(".")[0])
        return
    if event == "open":
        path, mode, flags = (list(args) + [None, None])[:3]
        writing = (isinstance(mode, str) and any(c in mode for c in "wax+")) or \
                  (isinstance(flags, int) and flags & WRITE_FLAGS)
        if writing:
            events.append((phase[0], who, "open-write", repr(path)))
        return
    if event in ("exec", "compile", "marshal.loads") and phase[0] == "import":
        return  # normal module loading (.pyc unmarshalling)
    if phase[0] == "done":
        return
    if event == "compile":
        return  # stdlib/regex/Qt internals compile code objects routinely; exec is tracked
    if event.startswith(WATCH):
        events.append((phase[0], who, event, repr(args)[:200]))


sys.addaudithook(hook)

from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

import app  # noqa: E402  (the code under audit)
from receive import receive  # noqa: E402

phase[0] = "construct+idle"
qapp = QApplication([])
window = app.Window()
window.show()
QTest.qWait(3000)

phase[0] = "invalid-click"
window.send.click()  # nothing filled in
window.ip.setText("8.8.8.8")
window.port.setText("53")
window.send.click()  # public address must be refused before any socket exists
QTest.qWait(300)
invalid_status = window.status.text()

phase[0] = "send"


def serve():
    conn, _ = server.accept()
    with conn:
        conn.settimeout(5)
        receive(conn, out, 10**7)


t = threading.Thread(target=serve, name="controlled-server")
t.start()
window.ip.setText("127.0.0.1")
window.port.setText(str(PORT))
window.path.setText(src)
window.send.click()
deadline = time.monotonic() + 10
while window.worker is not None and time.monotonic() < deadline:
    QTest.qWait(20)
t.join(5)
send_status = window.status.text()

phase[0] = "idle-after"
QTest.qWait(2000)
window.close()
server.close()

phase[0] = "done"
json.dump({"port": PORT, "invalid_status": invalid_status, "send_status": send_status,
           "events": events, "imports": {k: sorted(v) for k, v in imports.items()},
           "identical": open(src, "rb").read() == open(out, "rb").read()},
          open(OUT, "w"), indent=1)
