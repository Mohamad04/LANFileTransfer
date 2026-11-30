import hashlib, os, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path
REPO = Path(sys.argv[1]).resolve(); sys.path.insert(0, str(REPO)); os.chdir(REPO)
from audit.fixtures import SERVER, send_file
from raw_transfer import send_raw_file
work = Path(tempfile.mkdtemp()); out = work / "received.bin"; src = work / "payload.elf"
data = b"\x7fELF" + os.urandom(3 << 20); src.write_bytes(data)
s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
p = subprocess.Popen([sys.executable, "-B", "receive.py", "--bind", "127.0.0.1", "--port", str(port),
                      "--output", str(out), "--identity", str(SERVER)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
line = p.stdout.readline(); print("receiver:", line.strip())
for i in range(3):
    try:
        send_raw_file(src, "127.0.0.1", port, 5, threading.Event(), lambda m: None, lambda q: None)
        print(f"raw attempt {i}: sender reported submission")
    except OSError as e:
        print(f"raw attempt {i}: {type(e).__name__}")
print("output exists after raw attempts:", out.exists(), "| staging leftovers:", [x.name for x in work.iterdir() if x.name.startswith(".lanfile-")])
digest = send_file(src, "127.0.0.1", port, 5, threading.Event(), lambda m: None, lambda q: None)
rest, _ = p.communicate(timeout=30)
print("receiver exit:", p.returncode, "|", " / ".join(rest.strip().splitlines()))
ok = p.returncode == 0 and out.read_bytes() == data and digest == hashlib.sha256(data).hexdigest()
print("secure transfer after raw noise exact:", ok)
ads = Path(str(out) + ":Zone.Identifier").read_bytes()
print("MOTW:", ads)
