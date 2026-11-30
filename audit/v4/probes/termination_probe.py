"""Targeted probes for the raw TCP half-close + drain remediation. Real loopback sockets, synthetic data."""
import hashlib
import os
import socket
import sys
import tempfile
import threading
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
from raw_transfer import send_raw_file  # noqa: E402
from transport import Cancelled  # noqa: E402

RESULTS = []


def record(name, ok, detail):
    RESULTS.append(ok)
    print(f"{'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)


def make(size):
    f = Path(tempfile.mkdtemp(), "p.elf")
    data = b"\x7fELF" + os.urandom(size - 4)
    f.write_bytes(data)
    return f, data


def serve(behaviour, rcvbuf=None):
    srv = socket.socket()
    if rcvbuf:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(10)
    out = {"stop": threading.Event()}

    def run():
        try:
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(30)
                behaviour(conn, out)
        except Exception as exc:
            out["peer_error"] = type(exc).__name__
        finally:
            srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return srv.getsockname()[1], t, out


def read_to_eof(conn, out, chunk=65536, pause=0.0):
    h, n = hashlib.sha256(), 0
    while True:
        b = conn.recv(chunk)
        if not b:
            break
        h.update(b)
        n += len(b)
        if pause:
            time.sleep(pause)
    out["n"], out["sha"] = n, h.hexdigest()


def go(f, port, *, timeout=5, total=300, cancel=None):
    logs, prog = [], []
    start = time.monotonic()
    try:
        res = send_raw_file(f, "127.0.0.1", port, timeout, cancel or threading.Event(), logs.append, prog.append,
                            total_timeout=total)
        err = None
    except BaseException as exc:  # recorded
        res, err = None, exc
    return res, err, time.monotonic() - start, logs, prog


f, data = make(2_000_000)
want = hashlib.sha256(data).hexdigest()

# 1. Receiver reads everything, never closes, sends nothing.
def silent_open(conn, out):
    h, n = hashlib.sha256(), 0
    while n < len(data):
        b = conn.recv(65536)
        h.update(b)
        n += len(b)
    out["n"], out["sha"] = n, h.hexdigest()
    out["stop"].wait(15)

port, t, out = serve(silent_open)
res, err, took, logs, prog = go(f, port, timeout=1)
out["stop"].set(); t.join(5)
record("1 never-closing receiver: exact bytes delivered", out.get("sha") == want, f"peer got {out.get('n'):,}")
record("1 never-closing receiver: timeout reported, no 100%",
       isinstance(err, TimeoutError) and "shutdown incomplete" in str(err) and 100 not in prog and 0.9 < took < 2.5,
       f"err={type(err).__name__}: {err} took={took:.2f}s max_progress={max(prog)}")

# 2. Continuous inbound flood after reading everything; never closes. Bounded by overall deadline; heap bounded.
def flood(conn, out):
    read_n = 0
    while read_n < len(data):
        read_n += len(conn.recv(65536))
    out["n"] = read_n
    blob = os.urandom(65536)
    sent = 0
    try:
        while not out["stop"].is_set():
            sent += conn.send(blob)
    except OSError as exc:
        out["flood_end"] = type(exc).__name__
    out["flood_sent"] = sent

port, t, out = serve(flood)
tracemalloc.start()
res, err, took, logs, prog = go(f, port, timeout=1, total=3)
peak = tracemalloc.get_traced_memory()[1]
tracemalloc.stop()
out["stop"].set(); t.join(5)
record("2 continuous flood bounded by overall deadline",
       isinstance(err, TimeoutError) and "Overall" in str(err) and "shutdown incomplete" in str(err) and took < 3.6
       and 100 not in prog,
       f"took={took:.2f}s flood_sent={out.get('flood_sent', 0):,} peak_heap={peak:,} err={err}")
record("2 flood: python heap bounded", peak < 1_000_000, f"{peak:,} bytes")

# 3. Cancel while draining a continuous flood.
port, t, out = serve(flood)
cancel = threading.Event()
def cancel_when_draining():
    while not cancel.is_set():
        time.sleep(0.01)
cancel_timer = threading.Timer(1.0, cancel.set); cancel_timer.start()
res, err, took, logs, prog = go(f, port, timeout=30, total=60, cancel=cancel)
out["stop"].set(); t.join(5)
record("3 cancel during drain flood", isinstance(err, Cancelled) and took < 1.6 and 100 not in prog
       and "Waiting for peer EOF" in " ".join(logs), f"took={took:.2f}s err={type(err).__name__}")

# 4. Cancel while draining a silent, never-closing receiver.
port, t, out = serve(silent_open)
cancel = threading.Event(); threading.Timer(1.0, cancel.set).start()
res, err, took, logs, prog = go(f, port, timeout=30, total=60, cancel=cancel)
out["stop"].set(); t.join(5)
record("4 cancel during silent drain", isinstance(err, Cancelled) and took < 1.6 and 100 not in prog,
       f"took={took:.2f}s")

# 5. Bidirectional peer: one thread floods 8 MiB from accept, another reads; then closes cleanly.
def duplex(conn, out):
    def writer():
        blob = os.urandom(65536)
        for _ in range(128):
            conn.sendall(blob)
        conn.shutdown(socket.SHUT_WR)
    w = threading.Thread(target=writer); w.start()
    read_to_eof(conn, out)
    w.join(30)

big, bigdata = make(16 << 20)
bigwant = hashlib.sha256(bigdata).hexdigest()
port, t, out = serve(duplex)
res, err, took, logs, prog = go(big, port, timeout=5)
t.join(30)
record("5 duplex chatty peer (8 MiB inbound while receiving 16 MiB)",
       err is None and out.get("sha") == bigwant and res == bigwant and prog[-1] == 100,
       f"err={err!r} peer_got={out.get('n', 0):,} took={took:.2f}s")

# 6. Single-threaded peer that writes a large greeting before reading (no reader thread).
for greeting in (256 << 10, 4 << 20):
    def big_greeting(conn, out, g=greeting):
        conn.settimeout(8)
        try:
            conn.sendall(os.urandom(g))
            out["greeting_sent"] = True
        except OSError as exc:
            out["greeting_sent"] = type(exc).__name__
        read_to_eof(conn, out)

    port, t, out = serve(big_greeting)
    res, err, took, logs, prog = go(big, port, timeout=2)
    t.join(30)
    ok = (err is None and out.get("sha") == bigwant) or (err is not None and 100 not in prog)
    record(f"6 single-threaded {greeting >> 10} KiB greeting then read", ok,
           f"outcome={'exact' if err is None and out.get('sha') == bigwant else type(err).__name__} "
           f"peer_got={out.get('n', 0):,} greeting_sent={out.get('greeting_sent')} took={took:.2f}s")

# 7. Slow consumer: is a still-reading peer misreported as a shutdown timeout? (status accuracy)
def slow(conn, out):
    read_to_eof(conn, out, chunk=16384, pause=0.02)  # ~800 KiB/s

port, t, out = serve(slow, rcvbuf=16384)
res, err, took, logs, prog = go(f, port, timeout=1)
t.join(30)
record("7 slow consumer (~800 KiB/s, 1 s timeout)", out.get("sha") == want,
       f"sender={'success' if err is None else type(err).__name__ + ': ' + str(err)} "
       f"peer_got={out.get('n', 0):,}/{len(data):,} max_progress={max(prog)}")

# 8. Progress semantics on success with banner: monotonic, <100 until EOF, final 100 after EOF log.
def banner_eof(conn, out):
    conn.sendall(b"READY\n")
    time.sleep(0.2)
    read_to_eof(conn, out)

port, t, out = serve(banner_eof)
res, err, took, logs, prog = go(f, port)
t.join(10)
record("8 banner peer exact + progress/log order",
       err is None and out.get("sha") == want and prog == sorted(prog) and prog[-1] == 100 and prog.count(100) == 1
       and logs[-1].startswith("Peer EOF observed") and "Waiting for peer EOF" in logs[-2],
       f"progress_len={len(prog)} last_logs={[l[:40] for l in logs[-3:]]}")

# 9. Peer resets right after reading everything (abortive close).
def reset_after(conn, out):
    n = 0
    while n < len(data):
        n += len(conn.recv(65536))
    out["n"] = n
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00")

port, t, out = serve(reset_after)
res, err, took, logs, prog = go(f, port)
t.join(5)
record("9 reset after full read: reported, not complete", isinstance(err, ConnectionResetError) and 100 not in prog
       and out.get("n") == len(data), f"err={type(err).__name__} peer_got={out.get('n'):,} log={logs[-1][:70]!r}")

print("SUMMARY", sum(RESULTS), "/", len(RESULTS))
