"""Explicit, foreground, single-file receiver for Windows."""
import argparse
import hashlib
import os
import select
import socket
import ssl
import struct
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from transfer import CHUNK, HELLO, endpoint
from transport import Channel, Identity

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
    from staging import staging_file
    # Probe both publication and the marker through the published name.
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        link = Path(folder, "published")
        with staging_file(folder) as (path, probe):
            mark_download(path)
            os.link(path, link)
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
    from staging import staging_file
    with staging_file(output.parent) as (path, temp):
        remaining = size
        while remaining:
            block = channel.read(min(CHUNK, remaining))
            temp.write(block)
            digest.update(block)
            remaining -= len(block)
        if channel.read(32) != digest.digest():
            raise ValueError("Checksum mismatch. Transfer discarded.")
        temp.flush()
        mark_download(path)
        channel.remaining(channel.deadline)
        os.link(path, output)
    channel.send(b"OK" + digest.digest())
    return digest.hexdigest()


# Bounds apply before certificate authentication, including idle TCP connections.
MAX_PENDING = 16
MAX_PER_ADDRESS = 8
MAX_ACCEPTS_PER_SECOND = 64


@dataclass
class Candidate:
    ip: str
    auth_end: float
    end: float
    started: bool = False


def make_room(pending, ip):
    same_address = [s for s, candidate in pending.items() if candidate.ip == ip]
    if len(same_address) >= MAX_PER_ADDRESS:
        pool = same_address
    elif len(pending) >= MAX_PENDING:
        pool = pending
    else:
        return True
    # Prefer a fresh candidate to the oldest socket that has sent no TLS data.
    idle = next((s for s in pool if not pending[s].started), None)
    if idle is None:
        return False
    del pending[idle]
    idle.close()
    return True


def admit(server, identity, allowed, seconds):
    accept_end = time.monotonic() + ACCEPT_SECONDS
    pending = {}
    next_accept = 0.0
    logged = 0

    def reject(ip, reason):
        nonlocal logged
        if logged < 12:
            print(f"Rejected {ip} ({reason}).", flush=True)
            logged += 1

    try:
        while time.monotonic() < accept_end:
            # One nonblocking TLS step per candidate per round. Slow peers
            # cannot block the listener or allocate worker threads.
            for sock, candidate in list(pending.items()):
                try:
                    if time.monotonic() >= candidate.auth_end:
                        raise TimeoutError("Handshake deadline")
                    if not candidate.started:
                        if not select.select([sock], [], [], 0)[0]:
                            continue
                        candidate.started = True
                    sock.do_handshake()
                    identity.verify_peer(sock)
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    continue
                except OSError:
                    sock.close()
                    del pending[sock]
                    reject(candidate.ip, "TLS handshake failed")
                else:
                    del pending[sock]
                    return sock, candidate.ip, candidate.end

            now = time.monotonic()
            if now < next_accept:
                time.sleep(max(0, min(next_accept, accept_end) - now))
                continue
            server.settimeout(min(0.02 if pending else 0.25, max(0.001, accept_end - now)))
            try:
                raw, (ip, _) = server.accept()
            except TimeoutError:
                continue
            next_accept = time.monotonic() + 1 / MAX_ACCEPTS_PER_SECOND
            with raw:
                if allowed and ip != allowed:
                    reject(ip, "address filter")
                    continue
                if not make_room(pending, ip):
                    reject(ip, "authentication capacity")
                    continue
                raw.setblocking(False)
                try:
                    sock = identity.context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
                except OSError:
                    reject(ip, "TLS setup failed")
                    continue
                now = time.monotonic()
                end = now + seconds
                pending[sock] = Candidate(ip, min(accept_end, end, now + 3), end)
    finally:
        for sock in pending:
            sock.close()
    raise TimeoutError("Timed out waiting for an authenticated sender.")


def listen(address, output, limit, identity, allowed, seconds):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        server.bind(address)
        server.listen(MAX_PENDING)
        print(f"Waiting on {address[0]}:{address[1]} for an authenticated sender.", flush=True)
        sock, ip, end = admit(server, identity, allowed, seconds)
    with sock:
        print(f"Authenticated {ip}", flush=True)
        return receive_content(Channel(sock, 30, end), output, limit)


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
