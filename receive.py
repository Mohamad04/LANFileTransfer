"""Explicit, foreground, single-file receiver for Windows."""
import argparse
import hashlib
import os
import socket
import struct
import tempfile
import time
from pathlib import Path

from transfer import CHUNK, HELLO, endpoint
from transport import Identity

ACCEPT_SECONDS = 120
ZONE = b"[ZoneTransfer]\r\nZoneId=3\r\n"


def mark_download(path):
    # Open the NTFS stream while NamedTemporaryFile owns a delete-on-close handle.
    # The CRT open() denies delete sharing. CreateFileW lets us permit it explicitly.
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.restype = wintypes.HANDLE
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    handle = create(str(path) + ":Zone.Identifier", 0x40000000, 7, None, 2, 0x80, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    except BaseException:
        kernel.CloseHandle(wintypes.HANDLE(handle))
        raise
    with os.fdopen(fd, "wb") as stream:
        stream.write(ZONE)


def preflight(output):
    if os.name != "nt":
        raise ValueError("This receiver requires Windows and an NTFS-compatible output folder.")
    if output.is_reserved() or ":" in str(output.relative_to(output.anchor)) or os.path.lexists(output):
        raise ValueError("Choose a new, ordinary output filename.")
    # Probe both publication and the marker through the published name.
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        link = Path(folder, "published")
        with tempfile.NamedTemporaryFile(dir=folder) as probe:
            mark_download(probe.name)
            os.link(probe.name, link)
        if Path(str(link) + ":Zone.Identifier").read_bytes() != ZONE:
            raise ValueError("Output filesystem does not preserve Mark-of-the-Web.")


def receive_content(channel, output, limit):
    output = Path(output)
    if os.path.lexists(output):
        raise FileExistsError(f"Output already exists: {output}")
    channel.send(HELLO)
    size, = struct.unpack("!Q", channel.read(8))
    if size > limit:
        raise ValueError(f"File exceeds the {limit:,}-byte receiver limit.")
    digest = hashlib.sha256()
    # Windows removes this random name when the last handle closes, even on process death.
    with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".lanfile-") as temp:
        remaining = size
        while remaining:
            block = channel.read(min(CHUNK, remaining))
            temp.write(block)
            digest.update(block)
            remaining -= len(block)
        if channel.read(32) != digest.digest():
            raise ValueError("Checksum mismatch. Transfer discarded.")
        temp.flush()
        mark_download(temp.name)
        channel.remaining(channel.deadline)
        os.link(temp.name, output)
    channel.send(b"OK" + digest.digest())
    return digest.hexdigest()


def listen(address, output, limit, identity, allowed, seconds):
    accept_end = time.monotonic() + ACCEPT_SECONDS
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        server.bind(address)
        server.listen(4)
        print(f"Waiting on {address[0]}:{address[1]} for an authenticated sender.", flush=True)
        while time.monotonic() < accept_end:
            server.settimeout(min(0.5, max(0.001, accept_end - time.monotonic())))
            try:
                conn, peer = server.accept()
            except TimeoutError:
                continue
            with conn:
                if allowed and peer[0] != allowed:
                    print(f"Rejected {peer[0]} (address filter).", flush=True)
                    continue
                now = time.monotonic()
                end = now + seconds
                authenticated = False
                try:
                    with identity.open(conn, 3, min(accept_end, end, now + 3)) as channel:
                        authenticated = True
                        channel.timeout = 30
                        channel.deadline = end
                        print(f"Authenticated {peer[0]}:{peer[1]}", flush=True)
                        return receive_content(channel, output, limit)
                except OSError:
                    if authenticated:
                        raise
                    print(f"Rejected {peer[0]} (TLS handshake failed).", flush=True)
    raise TimeoutError("Timed out waiting for an authenticated sender.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--allow-from", help="Only accept connections from this local IPv4 address")
    parser.add_argument("--deadline", type=int, default=300, help="Overall transfer seconds (1–86400)")
    parser.add_argument("--max-mib", type=int, default=256)
    args = parser.parse_args()
    try:
        address = endpoint(args.bind, args.port)
        allowed = endpoint(args.allow_from, 1)[0] if args.allow_from is not None else None
        if args.max_mib <= 0 or not 1 <= args.deadline <= 86400:
            raise ValueError("Choose a positive file limit and a deadline from 1 to 86400 seconds.")
        preflight(args.output)
        identity = Identity(args.identity, server=True)
        checksum = listen(address, args.output, args.max_mib * 1024**2, identity, allowed, args.deadline)
        print(f"Saved {args.output}\nSHA-256 {checksum}")
    except (OSError, ValueError, KeyboardInterrupt) as exc:
        parser.exit(1, f"Receive stopped: {str(exc) or 'interrupted'}\n")


if __name__ == "__main__":
    main()
