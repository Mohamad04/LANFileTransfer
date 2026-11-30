import hashlib, json, socket, sys
port, out = int(sys.argv[1]), sys.argv[2]
srv = socket.socket(); srv.bind(("127.0.0.1", port)); srv.listen(4); srv.settimeout(60)
print("ready", flush=True)
conn, addr = srv.accept(); conn.settimeout(30); h = hashlib.sha256(); n = 0
with conn:
    while (b := conn.recv(65536)): h.update(b); n += len(b)
srv.settimeout(2)
try: srv.accept(); extra = True
except OSError: extra = False
json.dump({"n": n, "sha": h.hexdigest(), "peer": addr[0], "extra_connection": extra}, open(out, "w"))
