import hashlib, json, socket, sys, time
port, out, size = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
srv = socket.socket(); srv.bind(("127.0.0.1", port)); srv.listen(4); srv.settimeout(60)
conn, addr = srv.accept(); conn.settimeout(30); h = hashlib.sha256(); n = 0
while n < size:
    b = conn.recv(65536); h.update(b); n += len(b)
json.dump({"n": n, "sha": h.hexdigest()}, open(out, "w"))
time.sleep(25)  # keep write side open; never send
