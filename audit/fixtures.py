"""Test-only TLS identities. Test child processes inherit the temporary folder."""
import os
import shutil
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from functools import partial
from pathlib import Path

from receive import receive_content
from transfer import send_file as send_with_identity
from transport import Channel, Identity

if "LANFILE_TEST_DIR" in os.environ:
    root = Path(os.environ["LANFILE_TEST_DIR"])
else:
    _temp = tempfile.TemporaryDirectory()
    root = Path(_temp.name)
    openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
    config = root / "openssl.cnf"
    config.write_text("[req]\ndistinguished_name=dn\n[dn]\n", encoding="ascii")
    for name, role in [("client", "clientAuth"), ("server", "serverAuth"), ("other", "clientAuth")]:
        folder = root / name
        folder.mkdir()
        subprocess.run([openssl, "req", "-config", str(config), "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
                        "-subj", "/CN=Loopback test", "-addext", "basicConstraints=critical,CA:FALSE",
                        "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "extendedKeyUsage="+role,
                        "-keyout", str(folder / "key.pem"), "-out", str(folder / "cert.pem")],
                       check=True, capture_output=True)
    for name, peer in [("client", "server"), ("server", "client"), ("other", "server")]:
        shutil.copyfile(root / peer / "cert.pem", root / name / "peer.pem")
    os.environ["LANFILE_TEST_DIR"] = str(root)

CLIENT, SERVER = root / "client", root / "server"
send_file = partial(send_with_identity, identity=CLIENT)


def receive(sock, output, limit):
    return receive_content(Channel(sock, 5, time.monotonic() + 60), output, limit)


def tls_server(sock):
    return Identity(SERVER, server=True).context.wrap_socket(sock, server_side=True)


def tls_client(sock):
    return Identity(CLIENT, server=False).context.wrap_socket(sock, server_hostname="127.0.0.1")


@contextmanager
def connect(port):
    with socket.create_connection(("127.0.0.1", port), 5) as raw, tls_client(raw) as sock:
        yield sock


def wait_gui(condition, signal, seconds=8):
    from PySide6.QtCore import QEventLoop, QTimer, Qt
    loop = QEventLoop()
    timer = QTimer()
    timer.setSingleShot(True)
    timer.timeout.connect(loop.quit)
    signal.connect(loop.quit)
    timer.start(int(seconds * 1000))
    try:
        while not condition() and timer.isActive():
            loop.exec()
        if not condition():
            raise AssertionError("Timeout waiting for Qt signal")
    finally:
        signal.disconnect(loop.quit)
