"""Explicit, foreground, single-use receiver for LAN File Transfer."""
import argparse
import hashlib
import os
import socket
import struct
import tempfile
from pathlib import Path

from transfer import CHUNK, HELLO, endpoint


def read_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        block = sock.recv(count - len(data))
        if not block:
            raise ConnectionError("Sender disconnected early.")
        data.extend(block)
    return bytes(data)


def receive(sock, output, limit):
    output = Path(output)
    if output.exists():
        raise FileExistsError(f"Output already exists: {output}")
    sock.sendall(HELLO)
    size, = struct.unpack("!Q", read_exact(sock, 8))
    if size > limit:
        raise ValueError(f"File exceeds the {limit:,}-byte receiver limit.")
    digest = hashlib.sha256()
    temp = tempfile.NamedTemporaryFile(dir=output.parent, prefix=".lanfile-", delete=False)
    try:
        with temp:
            remaining = size
            while remaining:
                block = read_exact(sock, min(CHUNK, remaining))
                temp.write(block)
                digest.update(block)
                remaining -= len(block)
            if read_exact(sock, 32) != digest.digest():
                raise ValueError("Checksum mismatch. Transfer discarded.")
        # Hard-link publication fails atomically if another file claimed the name.
        os.link(temp.name, output)
    finally:
        Path(temp.name).unlink(missing_ok=True)
    sock.sendall(b"OK" + digest.digest())
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True, help="Local LAN or loopback IPv4 address")
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-mib", type=int, default=256)
    args = parser.parse_args()
    try:
        address = endpoint(args.bind, args.port)
        if args.max_mib <= 0 or args.output.exists() or not args.output.parent.is_dir():
            raise ValueError("Choose a new file in an existing folder and a positive size limit.")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(address)
            server.listen(1)
            server.settimeout(120)
            print(f"Waiting on {address[0]}:{address[1]} for one sender.", flush=True)
            conn, peer = server.accept()
        with conn:
            print(f"Connected to {peer[0]}:{peer[1]}", flush=True)
            conn.settimeout(30)
            checksum = receive(conn, args.output, args.max_mib * 1024**2)
        print(f"Saved {args.output}\nSHA-256 {checksum}")
    except (OSError, ValueError, KeyboardInterrupt) as exc:
        parser.exit(1, f"Receive stopped: {exc or 'interrupted'}\n")


if __name__ == "__main__":
    main()
