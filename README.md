# LAN File Transfer

A small PySide6 desktop sender and a one-shot Python receiver for transferring a chosen file over a trusted IPv4 LAN. A homebrew application can implement the documented receiver protocol. Existing raw TCP payload loaders are incompatible.

## Run on Windows

Use a normal user account with 64-bit CPython 3.12. From this folder, run the following commands in Command Prompt. Installation is an explicit developer/user action that obtains pinned wheels. The application itself never installs or updates anything.

```bat
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
.venv\Scripts\python.exe app.py
```

1. On the receiving machine, place `receive.py` and `transfer.py` together. They use only the Python standard library. Open a terminal in that folder. For a same-machine test, run the command below. For two machines, substitute the receiver's actual LAN interface address.
2. In the sender, enter the same IPv4 address and port, choose a local file, and click **Send file**. Both endpoints accept RFC 1918 private addresses, IPv4 link-local addresses and loopback. The app never resolves hostnames or chooses a destination automatically.
3. The progress bar tracks bytes sent. Wait for **Receiver confirmed the checksum**. The session log includes the SHA-256 of the transmitted bytes. The receiver prints its own digest and exits. Start it again with a fresh output path for another file.

```bat
py -3.12 receive.py --bind 127.0.0.1 --port 48120 --output received.dat
```

Use an existing, trusted output directory on a filesystem supporting hard links (e.g. NTFS). The receiver creates a temporary file there and publishes it under the chosen name only after verifying the digest. Publication fails if the destination already exists. The peer supplies neither a filename nor a command. The default receive limit is 256 MiB. The operator can change it with `--max-mib`.

The receiver waits up to 120 seconds for one connection, then permits 30 seconds of inactivity per socket operation. The sender's timeout applies to connecting and waiting for network progress. A peer that keeps making progress can extend total elapsed time. **Cancel** also works while waiting for a greeting or receipt. Closing the window requests cancellation and waits for its in-process worker. Local filesystem calls can delay cancellation. If a receipt is lost or cancellation occurs near completion, check the destination before retrying.

## Test and build

From this folder, after the source setup above:

```bat
.venv\Scripts\python.exe -m unittest discover -v
```

Tests use ephemeral loopback ports, temporary files, a mock TCP peer, the supplied receiver, and offscreen Qt widgets. For just the transport and receiver tests, run `py -3.12 -m unittest -v test_transfer` without installing Qt.

Running the source requires no executable build. To produce an optional Windows onedir sender, run on Windows in a fresh build environment:

```bat
py -3.12 -m venv .buildenv
.buildenv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements-build.txt
.buildenv\Scripts\python.exe -m pip check
.buildenv\Scripts\python.exe -m PyInstaller --onedir --windowed --noupx --name LANFileTransfer app.py
```

Distribute the whole `dist\LANFileTransfer\` folder with its libraries. Launch `LANFileTransfer.exe` inside it. The receiver is distributed as source. The build uses Qt Widgets from PySide6-Essentials. Runtime and build dependencies have exact version pins. Pins do not authenticate artifacts or guarantee bit-for-bit reproducible builds. For controlled offline builds, obtain and verify wheels in advance and install with `--no-index --find-links PATH_TO_WHEELS`.

## Protocol and source map

Each connection carries one file. Integers use network byte order. Digest fields are 32 raw bytes.

| Step | Direction | Bytes |
| --- | --- | --- |
| Greeting | Receiver to sender | ASCII `LANFILE/1` followed by LF |
| Size | Sender to receiver | Unsigned 64-bit file size |
| Contents | Sender to receiver | Exactly that many bytes |
| Checksum | Sender to receiver | SHA-256 of the contents |
| Receipt | Receiver to sender | ASCII `OK` plus the verified digest after publication |

`app.py` owns the window and one transfer thread. `transfer.py` validates the endpoint, streams 64 KiB blocks, computes the digest and checks the receipt. `receive.py` owns the explicit foreground listener and all output writes. `test_transfer.py` and `test_gui.py` exercise these paths. Errors close the connection. There are no automatic retries or resume operations.

## Security review and limits

The original checkout includes four console debug binaries in `data/payloads`. Its GUI schedules discovery at startup, checks firewall rules, can elevate to change them and contains a forced process-termination path. Its transfer routine reads the entire input into memory. Its build script uses onefile packaging and includes the data directory. This review covered source behavior. The distributed v1.1 binary was unavailable for binary-to-source comparison, and the reported VirusTotal count does not establish which behavior triggered detection.

The replacement starts with an empty destination and file selection. The sender opens a single outbound connection only after **Send file**. Its logs live in the window's memory. The optional receiver listens only when explicitly launched, accepts one connection and exits. Neither program requests elevation, changes the firewall, invokes commands, scans networks, kills processes, installs persistence, configures antivirus, downloads content, sends telemetry, or executes received data.

- **Peer identity and privacy.** The protocol uses plaintext TCP and an unkeyed digest. A party observing the network can read the file. An active intermediary can replace data and digest or forge a receipt. A reachable client can claim the receiver's single connection. Use endpoints and networks you control. An allowed numeric address can still be routed through a VPN.
- **Integrity and availability.** A success receipt means the receiver reported matching bytes and published the name. It makes no claim about durable storage after power loss or the file being safe to open. A crash can leave a temporary file. Leave the source stable during transfer. Reads do not take a filesystem snapshot. Slow peers can occupy the receiver and use disk space up to its configured limit.
- **Host policy and local environment.** Existing network policy must already allow the connection. File selection and output use the user's filesystem permissions. Mapped drives, cloud placeholders, and redirected folders can involve OS-managed network access. Choose ordinary files on local disks for a local-only workflow.
- **Distribution.** Python, Qt, the packager and the build machine are trust dependencies. A source review or successful build cannot predict antivirus or SmartScreen verdicts. This project makes no antivirus-clean certification.
