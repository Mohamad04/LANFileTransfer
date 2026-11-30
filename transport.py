"""Mutual TLS and cancellable, deadline-bound socket I/O."""
import errno
import os
import select
import socket
import ssl
import time
from contextlib import contextmanager
from pathlib import Path


from asn1crypto import x509


class Cancelled(Exception):
    pass


def check_cancel(event):
    if event is not None and event.is_set():
        raise Cancelled("Cancelled locally. Check the receiver before retrying.")


def socket_error(code):
    if code in (errno.ECONNREFUSED, 10061):
        return ConnectionRefusedError(code, "Connection refused by the destination.")
    if os.name == "nt":
        return OSError(None, socket.errorTab.get(code, f"Winsock error {code}"), None, code)
    return OSError(code, os.strerror(code))


class Identity:
    def __init__(self, folder, *, server):
        folder = Path(folder)
        peer = (folder / "peer.pem").read_text(encoding="ascii").strip()
        if peer.count("-----BEGIN CERTIFICATE-----") != 1:
            raise ValueError("peer.pem must contain exactly one peer certificate.")
        self.peer = ssl.PEM_cert_to_DER_cert(peer)
        purpose = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
        self.context = ssl.SSLContext(purpose)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.verify_mode = ssl.CERT_REQUIRED
        self.context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        self.context.load_verify_locations(cadata=peer)
        # Explicit callback prevents OpenSSL from prompting on an encrypted key.
        self.context.load_cert_chain(folder / "cert.pem", folder / "key.pem", password=lambda: "")
        self.server = server
        if server:
            self.context.num_tickets = 0

    def verify_peer(self, sock):
        der = sock.getpeercert(binary_form=True)
        if der != self.peer:
            raise ssl.SSLError("Unexpected peer certificate.")
        usage = x509.Certificate.load(der).extended_key_usage_value
        role = "client_auth" if self.server else "server_auth"
        if usage is None or role not in usage.native:
            raise ssl.SSLCertVerificationError(f"Peer certificate requires explicit {role} EKU.")

    @contextmanager
    def open(self, raw, timeout, deadline, *, host=None, cancel=None):
        raw.setblocking(False)
        with self.context.wrap_socket(raw, server_side=self.server, server_hostname=host,
                                      do_handshake_on_connect=False) as sock:
            channel = Channel(sock, timeout, deadline, cancel)
            channel.perform(sock.do_handshake)
            self.verify_peer(sock)
            yield channel


class Channel:
    def __init__(self, sock, timeout, deadline, cancel=None):
        self.sock = sock
        self.timeout = timeout
        self.deadline = deadline
        self.cancel = cancel

    def remaining(self, until):
        check_cancel(self.cancel)
        now = time.monotonic()
        if now >= self.deadline:
            raise TimeoutError("Overall transfer deadline expired.")
        if now >= until:
            raise TimeoutError("Timed out waiting for the peer.")
        return min(self.deadline, until) - now

    def wait(self, writing, until, *, connecting=False):
        while True:
            delay = min(0.1, self.remaining(until))
            r, w, x = select.select([] if writing else [self.sock],
                                    [self.sock] if writing else [],
                                    [self.sock] if connecting else [], delay)
            if r or w or x:
                return

    def connect(self, address):
        self.sock.setblocking(False)
        code = self.sock.connect_ex(address)
        if code in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, 10035):
            self.wait(True, time.monotonic() + self.timeout, connecting=True)
            code = self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if code:
            raise socket_error(code)

    def perform(self, operation, *args, writing=False):
        until = time.monotonic() + self.timeout
        while True:
            self.remaining(until)
            try:
                return operation(*args)
            except ssl.SSLWantReadError:
                self.wait(False, until)
            except ssl.SSLWantWriteError:
                self.wait(True, until)
            except BlockingIOError:
                self.wait(writing, until)

    def send_some(self, view):
        count = self.perform(self.sock.send, view, writing=True)
        if not count:
            raise ConnectionError("Peer closed during send.")
        return count

    def send(self, data):
        view = memoryview(data)
        while view:
            count = self.send_some(view)
            view = view[count:]

    def read(self, size):
        data = bytearray()
        while len(data) < size:
            part = self.perform(self.sock.recv, size - len(data))
            if not part:
                raise ConnectionError("Peer closed before completing the protocol.")
            data.extend(part)
        return bytes(data)
