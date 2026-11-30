import hashlib, os, socket, sys, tempfile, threading, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from raw_transfer import send_raw_file
def trial(size, delay, rcvbuf):
    f = Path(tempfile.mkdtemp(), "p.elf"); data = os.urandom(size); f.write_bytes(data)
    srv = socket.socket()
    if rcvbuf: srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    srv.bind(("127.0.0.1", 0)); srv.listen(1); out = {}
    def peer():
        c, _ = srv.accept()
        with c:
            c.sendall(b"READY\n"); time.sleep(delay); n = 0
            try:
                while (b := c.recv(65536)): n += len(b)
            except OSError as e: out["err"] = type(e).__name__
            out["n"] = n
    t = threading.Thread(target=peer); t.start()
    send_raw_file(f, "127.0.0.1", srv.getsockname()[1], 10, threading.Event(), lambda m: None, lambda p: None)
    t.join(30); srv.close()
    return out["n"] == size, out
for size, delay, rcvbuf in [(300_000, 0.0, None), (300_000, 0.05, None), (300_000, 0.2, None), (4_000_000, 0.0, None), (4_000_000, 0.2, 8192)]:
    res = [trial(size, delay, rcvbuf) for _ in range(5)]
    bad = [o for ok, o in res if not ok]
    print(f"size={size:>9,} peer_delay={delay}s rcvbuf={rcvbuf}: exact {5-len(bad)}/5  losses={[(size-o['n'], o.get('err')) for o in bad]}")
