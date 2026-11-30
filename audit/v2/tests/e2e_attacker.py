"""Hostile endpoint for the packaged-sender E2E: presents an attacker certificate (same IP SAN) and
records any decrypted application bytes the sender transmits. python -I e2e_attacker.py <port> <cert> <key>"""
import socket
import ssl
import sys
import time

port, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
ctx.verify_mode = ssl.CERT_NONE
with socket.socket() as s:
    s.bind(("127.0.0.1", port))
    s.listen(1)
    s.settimeout(60)
    print("READY", flush=True)
    conn, _ = s.accept()
    got, err = b"", None
    with conn:
        conn.settimeout(5)
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                tls.sendall(b"LANFILE/2\n")
                end = time.monotonic() + 4
                while time.monotonic() < end:
                    part = tls.recv(65536)
                    if not part:
                        break
                    got += part
        except (OSError, ssl.SSLError) as e:
            err = f"{type(e).__name__}: {e}"
    print(f"APP_BYTES {len(got)}", flush=True)
    print(f"ERROR {err}", flush=True)
