"""File transfer client. Only an explicitly requested transfer opens a socket."""
import hashlib
import ipaddress
import os
import socket
import stat
import struct
import time
from pathlib import Path

from transport import Cancelled, Channel, Identity, check_cancel

HELLO = b"LANFILE/2\n"
CHUNK = 65536
NETWORKS = tuple(map(ipaddress.IPv4Network, (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
)))


def endpoint(host, port):
    ip = ipaddress.IPv4Address(host.strip())
    if not any(ip in network for network in NETWORKS):
        raise ValueError("Enter a private, link-local or loopback IPv4 address.")
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    return str(ip), port


def transfer_deadline(timeout, total_timeout):
    if not 0.05 <= timeout <= 120:
        raise ValueError("Timeout must be between 0.05 and 120 seconds.")
    if not 0.05 <= total_timeout <= 86400:
        raise ValueError("Overall timeout must be between 0.05 and 86400 seconds.")
    return time.monotonic() + total_timeout


def send_file(path, host, port, timeout, cancel, log, progress, *, identity, total_timeout=300):
    address = endpoint(host, port)
    deadline = transfer_deadline(timeout, total_timeout)
    path = Path(path)
    check_cancel(cancel)
    if not path.is_file():
        raise ValueError("Select an existing regular file.")
    credentials = Identity(identity, server=False)
    with path.open("rb") as source, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Select a regular file.")
        size = info.st_size
        log(f"Connecting to {address[0]}:{port}")
        Channel(sock, timeout, deadline, cancel).connect(address)
        log("Connected. Authenticating receiver.")
        with credentials.open(sock, timeout, deadline, host=address[0], cancel=cancel) as channel:
            log("Authenticated. Waiting for receiver greeting.")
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
