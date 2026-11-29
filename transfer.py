"""File transfer client. Only an explicitly requested transfer opens a socket."""
import errno
import hashlib
import ipaddress
import os
import select
import socket
import stat
import struct
import time
from pathlib import Path

HELLO = b"LANFILE/1\n"
CHUNK = 65536
NETWORKS = tuple(map(ipaddress.IPv4Network, (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
)))


class Cancelled(Exception):
    pass


def endpoint(host, port):
    ip = ipaddress.IPv4Address(host.strip())
    if not any(ip in network for network in NETWORKS):
        raise ValueError("Enter a private, link-local or loopback IPv4 address.")
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    return str(ip), port


def check_cancel(event):
    if event.is_set():
        raise Cancelled("Cancelled locally. Check the receiver before retrying.")


class Channel:
    """Nonblocking socket waits keep cancellation responsive during peer stalls."""
    def __init__(self, sock, timeout, event):
        self.sock = sock
        self.timeout = timeout
        self.event = event

    def wait(self, writing):
        deadline = time.monotonic() + self.timeout
        while True:
            check_cancel(self.event)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out waiting for the peer.")
            reads = [] if writing else [self.sock]
            writes = [self.sock] if writing else []
            r, w, x = select.select(reads, writes, [self.sock], min(0.1, remaining))
            if r or w or x:
                error = self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if error:
                    raise OSError(error, os.strerror(error))
                return

    def send(self, data):
        view = memoryview(data)
        while view:
            self.wait(True)
            count = self.sock.send(view)
            if not count:
                raise ConnectionError("Peer closed during send.")
            view = view[count:]

    def read(self, size):
        data = bytearray()
        while len(data) < size:
            self.wait(False)
            part = self.sock.recv(size - len(data))
            if not part:
                raise ConnectionError("Peer closed before completing the protocol.")
            data.extend(part)
        return bytes(data)


def send_file(path, host, port, timeout, cancel, log, progress):
    address = endpoint(host, port)
    if not 0.05 <= timeout <= 120:
        raise ValueError("Timeout must be between 0.05 and 120 seconds.")
    path = Path(path)
    check_cancel(cancel)
    if not path.is_file():
        raise ValueError("Select an existing regular file.")
    with path.open("rb") as source, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Select a regular file.")
        size = info.st_size
        log(f"Connecting to {address[0]}:{port}")
        sock.setblocking(False)
        channel = Channel(sock, timeout, cancel)
        code = sock.connect_ex(address)
        if code:
            if code not in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, 10035):
                raise OSError(code, os.strerror(code))
            channel.wait(True)
        log("Connected. Waiting for receiver greeting.")
        if channel.read(len(HELLO)) != HELLO:
            raise ValueError("Unrecognized receiver greeting.")
        channel.send(struct.pack("!Q", size))
        digest = hashlib.sha256()
        sent = 0
        progress(0)
        last = 0
        while sent < size:
            check_cancel(cancel)
            block = source.read(min(CHUNK, size - sent))
            if not block:
                raise OSError("Source file shrank during transfer.")
            channel.send(block)
            digest.update(block)
            sent += len(block)
            percent = 100 * sent // size
            if percent != last:
                progress(percent)
                last = percent
        if source.read(1) or os.fstat(source.fileno()).st_mtime_ns != info.st_mtime_ns:
            raise OSError("Source file changed during transfer.")
        log(f"Sent {sent:,} bytes. SHA-256 {digest.hexdigest()}")
        channel.send(digest.digest())
        log("Waiting for checksum receipt.")
        if channel.read(34) != b"OK" + digest.digest():
            raise ValueError("Invalid checksum receipt.")
        progress(100)
        return digest.hexdigest()
