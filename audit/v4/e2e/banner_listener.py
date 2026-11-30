import hashlib, json, socket, sys
port, out = int(sys.argv[1]), sys.argv[2]
srv = socket.socket(); srv.bind(("127.0.0.1", port)); srv.listen(4); srv.settimeout(60)
print("ready", flush=True)
conn, addr = srv.accept(); conn.settimeout(30); conn.sendall(b"READY\n"); __import__("time").sleep(0.2); h = hashlib.sha256(); n = 0
with conn:
    err = None
    try:
        while (b := conn.recv(65536)): h.update(b); n += len(b)
    except OSError as e: err = type(e).__name__
srv.settimeout(2)
try: srv.accept(); extra = True
except OSError: extra = False
json.dump({"n": n, "sha": h.hexdigest(), "peer": addr[0], "extra_connection": extra, "error": err}, open(out, "w"))


