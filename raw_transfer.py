"""Explicit, one-connection file submission to a plaintext IPv4 TCP listener."""
import hashlib
import os
import socket
import stat
from pathlib import Path

from transfer import CHUNK, endpoint, transfer_deadline
from transport import Cancelled, Channel, check_cancel


def send_raw_file(path, host, port, timeout, cancel, log, progress, *, total_timeout=300):
    """Return the local SHA-256 after orderly TCP shutdown. Peer EOF is not a receipt."""
    if type(port) is not int:
        raise ValueError("Enter an integer TCP port from 1 to 65535.")
    address = endpoint(host, port)
    deadline = transfer_deadline(timeout, total_timeout)
    check_cancel(cancel)
    path = Path(path)
    if not path.is_file():
        raise ValueError("Select an existing regular file.")

    digest = hashlib.sha256()
    sent = 0
    with path.open("rb") as source:
        initial = os.fstat(source.fileno())
        if not stat.S_ISREG(initial.st_mode):
            raise ValueError("Select a regular file.")
        size = initial.st_size
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            channel = Channel(sock, timeout, deadline, cancel)
            log(f"Connecting via raw TCP to {address[0]}:{port}")
            channel.remaining(deadline)
            channel.connect(address)
            log("Raw TCP connection established.")
            progress(0)
            last_percent = 0
            try:
                while sent < size:
                    channel.remaining(deadline)
                    block = source.read(min(CHUNK, size - sent))
                    if not block:
                        raise OSError("Source file shrank during transfer.")
                    view = memoryview(block)
                    while view:
                        count = channel.send_some(view)
                        sent += count
                        view = view[count:]
                        percent = sent * 100 // size
                        if last_percent < percent < 100:
                            progress(percent)
                            last_percent = percent
                    digest.update(block)
                final = os.fstat(source.fileno())
                if (final.st_size != size or final.st_mtime_ns != initial.st_mtime_ns
                        or not os.path.samestat(initial, path.stat())):
                    raise OSError("Source file changed during transfer.")
                channel.remaining(deadline)
                checksum = digest.hexdigest()
                log(f"Submitted {sent:,} bytes to the local TCP stack. Local SHA-256 {checksum}")
                sock.shutdown(socket.SHUT_WR)
                log("Waiting for peer EOF. Remote receipt is unverified.")
                # Closing with unread input can reset TCP and discard queued file bytes.
                discard = bytearray(CHUNK)
                try:
                    while channel.perform(sock.recv_into, discard):
                        pass
                    channel.remaining(deadline)
                except TimeoutError as exc:
                    raise TimeoutError(f"{exc} Raw TCP shutdown incomplete. Remote receipt is unverified.") from exc
            except (Cancelled, OSError):
                log(f"Submitted {sent:,} of {size:,} bytes to the local TCP stack before stopping. "
                    "Remote receipt is unverified.")
                raise
    log("Peer EOF observed. Remote receipt and execution are unverified.")
    progress(100)
    return checksum
