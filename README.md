# LAN File Transfer

A Windows desktop sender with two transfer modes. **Secure LANFILE/2** is selected at every startup. It uses mutual TLS 1.3, certificate pinning and a checksum receipt from the included one-shot receiver. **Raw TCP compatibility** streams a selected file to an existing plaintext listener. Neither program in this repository runs the transferred content.

## Prepare the two identities for secure mode

Use an ordinary user account on each endpoint. Create a new local identity folder that only that user and trusted administrators can access. Keep it outside the source tree. Each folder needs the local certificate (`cert.pem`), its private key (`key.pem`), and the other endpoint's public certificate (`peer.pem`).

The following commands are for **manual, one-time provisioning** using OpenSSL 3 in Command Prompt. Run the appropriate command **inside a new, empty identity folder on each machine**. These commands create an unencrypted private key, so protect the directory before generating it. Choose the receiver's real LAN address in the IP subject alternative name. For loopback testing use two separate directories on one machine and set the receiver IP to 127.0.0.1.

On the **receiver**:

```bat
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 365 -subj "/CN=LAN receiver" -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth" -addext "subjectAltName=IP:192.168.1.20" -keyout key.pem -out cert.pem
```

On the **sender**:

```bat
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 365 -subj "/CN=LAN sender" -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=clientAuth" -keyout key.pem -out cert.pem
```

Exchange only the public certificates, placing each in the other machine's identity folder as `peer.pem`. On each machine compare its `cert.pem` SHA-256 fingerprint with the peer's copy over an authenticated channel such as an in-person comparison. Replacing a compromised or expired key requires distributing and checking its new public certificate again.

```bat
openssl x509 -in cert.pem -noout -sha256 -fingerprint
openssl x509 -in peer.pem -noout -sha256 -fingerprint
```

## Send a file with Secure LANFILE/2

Use Windows x64, CPython 3.12 and a local NTFS output folder. The receiver uses the hash-locked ASN.1 certificate parser and the four source modules `receive.py`, `transfer.py`, `transport.py` and `staging.py`. From the project directory on the receiver:

```bat
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install --require-hashes -r requirements-receiver.txt
.venv\Scripts\python receive.py --bind 192.168.1.20 --port 48120 --identity C:\identities\receiver --allow-from 192.168.1.10 --output C:\Transfers\received.dat
```

Set the addresses to your own endpoints. Use a new output filename in an existing trusted directory. The optional `--allow-from` restricts connections to one literal local IPv4 address. The pinned sender certificate is mandatory with or without the address filter.

From the project folder on the sender:

```bat
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install --require-hashes -r requirements.txt
.venv\Scripts\python app.py
```

Enter the receiver's IP and port, choose the sender identity folder and file, then click **Send file**. Both endpoints accept loopback, RFC 1918 and IPv4 link-local addresses. Private addresses can also be reachable over VPNs. The log shows connection stages, errors and the SHA-256 of the transmitted bytes. A full progress bar means the bytes were sent. **Receiver confirmed** means the authenticated receiver returned the matching receipt after publication.

The sender checks cancellation during network waits and has a five-minute overall deadline. Its network timeout controls individual stalls. Windows can take about two seconds to report connection refusal, so a shorter timeout may expire first. The receiver waits up to 120 seconds for authentication, spends up to three seconds on one candidate handshake, and limits authenticated transfers to 256 MiB, 30 seconds of inactivity and five minutes overall by default. Change the byte limit with `--max-mib` and the overall seconds with `--deadline`. Existing host network policy must allow the connection.

## Send a file with Raw TCP compatibility

The GUI requires acknowledgment of the raw TCP warning and authorization for the selected destination before it enables **Send file**. Changing the address, port, file, or mode clears the acknowledgment, as does finishing a transfer. The destination must be a literal loopback, RFC 1918 or IPv4 link-local address. The included `receive.py` speaks LANFILE/2.

On Send, the application opens one TCP connection, writes only the file bytes, and closes its write side to signal end-of-stream. It discards any inbound data until the peer closes its write side. A listener can read through EOF and close without sending a reply. This sequence prevents an unread banner from causing the sender to reset the connection on close.

Raw TCP exposes file contents to the network and does not authenticate the destination. The log records the number of bytes submitted to the local TCP stack and their local SHA-256. Progress reaches 100% only after the sender observes peer EOF and closes the socket. Even then, remote receipt, storage, integrity and execution are unverified.

If the listener keeps its write side open, the sender reports an incomplete shutdown when the network timeout or overall deadline expires. The timeout field controls individual stalls. The five-minute overall deadline and Cancel button also apply while waiting for EOF. A timed-out, reset or cancelled transfer may have delivered some, all or none of the file. Check the destination before retrying. Secure-mode errors never switch the sender to raw TCP.

## Stored files and recovery in secure mode

The receiver probes its destination for hard-link and Windows alternate-stream support before listening. After validating the digest, it writes the Internet zone marker to the staged file and publishes it atomically under the operator-selected name. An existing destination wins a publication race. The receiver fails closed if it cannot mark or publish the file.

The staging file is created with a protected owner-only DACL, which the published hard link also carries. Its original handle denies new write and delete opens through publication. Choose an output folder whose directory entries only trusted users can change. Windows releases the staging name on handle close, including after a process crash. Startup never sweeps a directory by filename pattern. For leftovers from **older versions**, stop any receiver using the folder and inspect the particular file before removing it manually. A failure while returning the receipt can leave a valid destination. Compare the destination's SHA-256 with the sender log before retrying with a new name.

## Test and package on Windows

The requirements files lock SHA-256 for the Windows x64 wheels, including transitive and test dependencies. For offline installation add `--no-index --find-links PATH_TO_VERIFIED_WHEELS`. Runtime application code performs no downloads. The tests use OpenSSL from PATH or Git for Windows to create ephemeral loopback-only credentials. Process interruption tests terminate only their own test children. Run from the project folder:

```bat
.venv\Scripts\python -m pip install --require-hashes -r requirements-build.txt -r requirements-test.txt
.venv\Scripts\python -m pip check
.venv\Scripts\python -m coverage erase
.venv\Scripts\python -B -m coverage run -m unittest discover -v
.venv\Scripts\python -B -m coverage run audit/audit_tests.py . -v
.venv\Scripts\python -B -m coverage run audit/audit_tests2.py . -v
.venv\Scripts\python -I -B -m coverage run audit/audit_r2.py . -v
.venv\Scripts\python -m coverage combine
.venv\Scripts\python -m coverage report
.venv\Scripts\python -m PyInstaller LANFileTransfer.spec
```

Distribute the complete `dist\LANFileTransfer\` sender folder. The spec uses onedir packaging, disables UPX and excludes unused Qt networking components. Python's SSL and OpenSSL libraries are required. Keep private identities out of the build and distribution. The Windows GitHub Actions workflow runs all four active suites and inspects the packaged files on pushes and pull requests.

## Security boundaries

The sender opens one connection per explicit transfer. It keeps its logs in memory. The receiver opens one explicitly requested listener and publishes at most one file. Application code never invokes a shell, launches helpers, requests elevation, changes firewall or antivirus settings, scans the LAN, terminates processes, sends telemetry or installs updates.

Pairing protects the connection between the two key holders. A compromised endpoint, stolen key or incorrectly verified certificate defeats that trust. A permitted sender can supply harmful content. Mark-of-the-Web informs Windows consumers and may be lost when a file is copied elsewhere. Local filesystem operations can delay timeouts or cancellation. Use local disks to avoid OS-managed network traffic from mapped drives or cloud files. The receiver services up to 16 concurrent TLS handshakes, at most eight per source IPv4 address, and accepts up to 64 candidates per second for 120 seconds. Only the first authenticated peer starts a transfer. A host sharing your address can fill its allowance, and multiple sources can exhaust the global slots, TCP backlog or network bandwidth. The optional address filter runs before TLS allocation. It cannot guarantee availability. The program offers no transfer resume or power-loss durability guarantee. Build inputs, the Windows host and the endpoints remain trusted. The onedir build is unsigned.

The audit findings and verification results are in [REMEDIATION.md](REMEDIATION.md). The wire format is in [PROTOCOL.md](PROTOCOL.md).

The original second audit is archived in [audit/v2](audit/v2/README.md). Its historical assertions explicitly require three pre-fix behaviors. The active round-two suite preserves the scenarios and checks the remediated outcomes, including a witnessed Windows sharing violation. CI verifies the pinned CPython 3.12.16 archive and pip 26.2.2 wheel before testing.
