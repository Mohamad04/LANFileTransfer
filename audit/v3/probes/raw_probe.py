"""Independent raw-mode probes against controlled loopback listeners. Synthetic data only."""
import hashlib
import os
import socket
import sys
import tempfile
import threading
import time
import tracemalloc
from pathlib import Path

REPO = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(REPO))
from raw_transfer import send_raw_file  # noqa: E402
from transport import Cancelled  # noqa: E402

RESULTS = []
EVENTS = []


def hook(event, args):
    if event.startswith("socket.") or event in ("subprocess.Popen", "os.system", "os.startfile"):
        EVENTS.append((event, repr(args)[:120]))


def record(name, ok, detail):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)


def listener(rcvbuf=None):
    s = socket.socket()
    if rcvbuf:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    s.settimeout(10)
    return s


def run_peer(server, behaviour):
    out = {}

    def target():
        try:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(15)
                behaviour(conn, out)
        except Exception as exc:  # recorded for the assertion
            out["peer_error"] = repr(exc)

    t = threading.Thread(target=target, daemon=True)
    t.start()
    return t, out


def read_all(conn, out, *, delay=0.0, chunk=65536):
    if delay:
        time.sleep(delay)
    h = hashlib.sha256()
    n = 0
    try:
        while True:
            b = conn.recv(chunk)
            if not b:
                out["eof"] = True
                break
            h.update(b)
            n += len(b)
    except Exception as exc:
        out["read_error"] = repr(exc)
    out["n"] = n
    out["sha"] = h.hexdigest()


def send(path, port, *, timeout=5, cancel=None, total=300, logs=None):
    logs = [] if logs is None else logs
    return send_raw_file(path, "127.0.0.1", port, timeout, cancel or threading.Event(),
                         logs.append, lambda p: None, total_timeout=total)


def main():
    work = Path(tempfile.mkdtemp(prefix="rawprobe-"))
    big = work / "big.elf"
    data = os.urandom(1 << 20) * 32  # 32 MiB synthetic
    big.write_bytes(b"\x7fELF" + data[4:])
    want = hashlib.sha256(big.read_bytes()).hexdigest()
    size = big.stat().st_size

    # A. Exact bytes + socket-event audit (one connect, no DNS, no listen/bind, no subprocess).
    sys.addaudithook(hook)
    srv = listener()
    port = srv.getsockname()[1]
    t, out = run_peer(srv, read_all)
    EVENTS.clear()
    got = send(big, port)
    t.join(20)
    mine = [e for e in EVENTS if e[0] != "socket.__new__" or "AF_INET" in e[1] or True]
    connects = [e for e in EVENTS if e[0] == "socket.connect"]
    others = sorted({e[0] for e in EVENTS} - {"socket.__new__", "socket.connect"})
    record("A exact 32 MiB bytes", out.get("sha") == want == got and out.get("n") == size,
           f"recv={out.get('n')} sha_match={out.get('sha') == want} eof={out.get('eof')}")
    record("A socket audit", len(connects) == 1 and f"'127.0.0.1', {port}" in connects[0][1] and not others,
           f"connects={connects} other_events={others}")
    srv.close()

    # B. Backpressure with a slow reader: Python heap stays bounded.
    srv = listener(rcvbuf=8192)
    port = srv.getsockname()[1]
    t, out = run_peer(srv, lambda c, o: read_all(c, o, delay=1.0, chunk=4096))
    tracemalloc.start()
    send(big, port, timeout=10)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    t.join(60)
    record("B slow reader exact + bounded heap", out.get("sha") == want and peak < 1_000_000,
           f"recv={out.get('n')} peak_python_heap={peak:,} bytes")
    srv.close()

    # C. Listener that sends a banner (unread by the sender) and then drains slowly.
    for trial in range(3):
        srv = listener(rcvbuf=8192)
        port = srv.getsockname()[1]

        def banner(conn, o):
            conn.sendall(b"READY\n")
            read_all(conn, o, delay=0.5, chunk=4096)

        t, out = run_peer(srv, banner)
        logs = []
        err = None
        try:
            send(big, port, timeout=10, logs=logs)
        except Exception as exc:
            err = repr(exc)
        t.join(60)
        ok = out.get("n") == size and out.get("sha") == want
        record(f"C banner peer trial {trial}", ok,
               f"sender_error={err} sender_last_log={logs[-1][:70] if logs else None!r} "
               f"peer_received={out.get('n'):,}/{size:,} peer_read_error={out.get('read_error')}")
        srv.close()

    # C2. Control: same slow drain, no banner.
    srv = listener(rcvbuf=8192)
    port = srv.getsockname()[1]
    t, out = run_peer(srv, lambda c, o: read_all(c, o, delay=0.5, chunk=4096))
    send(big, port, timeout=10)
    t.join(60)
    record("C2 control slow drain no banner", out.get("n") == size and out.get("sha") == want,
           f"peer_received={out.get('n'):,}/{size:,} error={out.get('read_error')}")
    srv.close()

    # D. Peer resets after 256 KiB.
    srv = listener()
    port = srv.getsockname()[1]

    def reset(conn, o):
        n = 0
        while n < 262144:
            n += len(conn.recv(65536))
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00")  # l_onoff=1, l_linger=0
        o["n"] = n

    t, out = run_peer(srv, reset)
    logs = []
    try:
        send(big, port, logs=logs)
        err = None
    except OSError as exc:
        err = exc
    t.join(10)
    record("D peer reset surfaces OSError", isinstance(err, OSError) and "before stopping" in logs[-1],
           f"error={type(err).__name__ if err else None} log={logs[-1][:80]!r}")
    srv.close()

    # E. Cancel while the peer never reads.
    srv = listener(rcvbuf=8192)
    port = srv.getsockname()[1]
    hold = threading.Event()
    t, out = run_peer(srv, lambda c, o: hold.wait(15))
    cancel = threading.Event()
    threading.Timer(0.5, cancel.set).start()
    start = time.monotonic()
    try:
        send(big, port, timeout=30, cancel=cancel)
        err = None
    except Cancelled as exc:
        err = exc
    took = time.monotonic() - start
    hold.set()
    t.join(5)
    record("E cancel during stalled write", isinstance(err, Cancelled) and took < 1.5, f"took={took:.2f}s")
    srv.close()

    # F. Stall timeout while the peer never reads.
    srv = listener(rcvbuf=8192)
    port = srv.getsockname()[1]
    hold = threading.Event()
    t, out = run_peer(srv, lambda c, o: hold.wait(15))
    start = time.monotonic()
    try:
        send(big, port, timeout=1)
        err = None
    except TimeoutError as exc:
        err = exc
    took = time.monotonic() - start
    hold.set()
    t.join(5)
    record("F stall timeout", isinstance(err, TimeoutError) and took < 4, f"took={took:.2f}s err={err}")
    srv.close()

    # G. Refused connection.
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    start = time.monotonic()
    try:
        send(big, port, timeout=6)
        err = None
    except ConnectionRefusedError as exc:
        err = exc
    record("G refused", isinstance(err, ConnectionRefusedError), f"took={time.monotonic() - start:.2f}s")

    # H. Overall deadline bounds a trickle reader.
    srv = listener(rcvbuf=4096)
    port = srv.getsockname()[1]

    def trickle(conn, o):
        try:
            while conn.recv(512):
                time.sleep(0.05)
        except Exception:
            pass

    t, out = run_peer(srv, trickle)
    start = time.monotonic()
    try:
        send(big, port, timeout=5, total=2)
        err = None
    except TimeoutError as exc:
        err = exc
    took = time.monotonic() - start
    t.join(5)
    record("H overall deadline vs trickle", isinstance(err, TimeoutError) and "Overall" in str(err) and took < 3,
           f"took={took:.2f}s err={err}")
    srv.close()

    print("SUMMARY", sum(ok for _, ok, _ in RESULTS), "/", len(RESULTS))


main()
