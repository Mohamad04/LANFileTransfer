# LANFileTransfer — Fourth Independent Verification (raw TCP termination remediation)

**Date:** 2026-11-30
**Branch:** `feature/raw-tcp-compatibility`. Base commit `1879421` plus uncommitted working-tree changes (`raw_transfer.py`, `test_raw_transfer.py` and edits to `app.py`, `test_gui.py`, `transfer.py`, `transport.py`, docs, `.coveragerc`).
**Scope:** a targeted check of the fix for the raw-TCP data loss on close reported in `audit/v3/REPORT.md`. Unrelated security areas were not re-audited.
**Environment:** Windows 11 Home x64 (10.0.26200), CPython 3.12.16, hash-locked `requirements-build.txt` and `requirements-test.txt`, `pip check` clean.

## Verdict

**GO for the source implementation.** The TCP termination fix works, and no release-blocking defects were found. All of the developer's claims checked below reproduced exactly. Production code was not modified.

## Developer claims

| Claim | Result |
|---|---|
| 121/121 active tests | ✅ 40 project + 25 + 19 + 37 audit tests; no failures, no skips (`logs/1_project.txt` … `logs/4_r2.txt`) |
| 91.2% combined coverage | ✅ 91.2% (`logs/coverage.txt`) |
| 97.7% raw transport coverage | ✅ 97.7% (`raw_transfer.py`) |
| 25/25 delayed-reader reproductions | ✅ 25/25 exact (`logs/5_banner_matrix.txt`). The same matrix lost the whole file in 10 of 25 runs before the fix |
| 3/3 32 MiB transfers with matching receiver SHA-256 | ✅ 3/3, within `audit/v3/probes/raw_probe.py`, which passed 12/12 (`logs/6_raw_probe.txt`) |
| Six new regression tests | ✅ Six new tests, all meaningful. Older tests changed only where the listener now has to close its side; none were weakened |
| Secure LANFILE/2 unchanged | ✅ `transfer.py` and `transport.py` are identical to the tree audited in v3. `receive.py`, `staging.py`, the requirements, the spec and CI are unchanged from `1879421` |

`audit/v3/` matches the third audit's report and probes byte for byte. Its `REPORT.md` describes the pre-fix state and is not a sign-off on this fix.

## Termination behaviour (`probes/termination_probe.py`, real loopback sockets, 12/12 passed)

See `logs/7_termination_probe.txt`.

- **Original defect:** fixed. A listener that sends a greeting now gets every byte and the right SHA-256.
- **Receiver that never closes:** it gets all the bytes. The sender stops after the network timeout (1.02 s at a 1-second setting) with "Raw TCP shutdown incomplete. Remote receipt is unverified.", and progress stops at 98%.
- **Continuous incoming traffic:** a 3.5 GB flood couldn't extend the overall deadline. The transfer ended at exactly 3.00 s with a 3-second limit, and Python memory peaked at 210 KB.
- **Cancel:** works within about 0.1 s while waiting for the listener to close, whether the listener is silent or flooding.
- **Peers that send while receiving:** 8 MiB sent back during a 16 MiB transfer, and single-threaded greetings of 256 KiB and 4 MiB sent before reading. All three delivered exactly.
- **Slow consumer** (about 800 KiB/s, 1-second timeout): exact delivery, no false timeout.
- **Progress and status:** progress only increases and reaches 100% once, only after the listener closes. A reset after a full read is reported as interrupted, not complete.
- **Security guarantees:** still hold (`logs/8_gui_probe.txt`, `logs/9_receiver_probe.txt`). Secure mode against a plaintext listener sent only a TLS ClientHello, made one connection and didn't fall back to raw. The idle GUI opens no sockets. Raw mode is blocked until the authorization checkbox is ticked. `receive.py` rejected raw traffic, then completed an authenticated transfer byte-exact with `ZoneId=3`.

## What each level of verification covers

### Source — verified
Everything above ran on Windows 11 with CPython 3.12.16, against controlled loopback receivers and synthetic data.

### Executable — verified
Rebuilt from the current source with the unchanged `LANFileTransfer.spec` (PyInstaller 6.19.0, onedir).

| Property | Value |
|---|---|
| `LANFileTransfer.exe` SHA-256 | `9c1b80e0cd62e7086639c6ed78964967969737ea28a0d79fcae753257d523bb0` |
| `LANFileTransfer.exe` size | 1,865,969 bytes |
| Bundle | 186 files, 96,730,459 bytes; per-file hashes in `logs/executable_bundle.sha256` |
| Bundle contents | includes `raw_transfer`, `transfer`, `transport`, `asn1crypto.x509`; no Qt6Network, QtNetwork, TUIO, `tls` or `networkinformation` plugins |

The build output is a temporary local artifact. It is not committed and is not a release build. It is unsigned.

The packaged GUI was driven through Windows UI Automation (`e2e/raw_drive.ps1`) against controlled loopback listeners:

| Scenario | Listener result | GUI result |
|---|---|---|
| Normal listener (`e2e/listener.py`) | 5,242,887 / 5,242,887 bytes, SHA-256 match, one connection | 100%, "Submitted to the local TCP stack. Peer EOF observed. Remote receipt and execution are unverified.", exit 0 |
| Greeting listener (`e2e/banner_listener.py`) | 300,007 / 300,007 bytes, SHA-256 match (0 bytes before the fix) | 100%, same status, exit 0 |
| Listener that never closes (`e2e/open_listener.py`) | 300,007 / 300,007 bytes, SHA-256 match | 87%, "Raw TCP transfer timed out. … Raw TCP shutdown incomplete. Remote receipt is unverified.", exit 0 |

In all three, Send stayed disabled until the checkbox was ticked. Listener results are in `logs/e2e/`.

### Physical hardware — not verified
Nothing ran over a real LAN or against the actual target devices. Real network buffering, and how those listeners close, have not been observed.

## Not blocking

- **Timeouts after a full transfer:** if the listener never closes or resets after reading everything, the GUI says "timed out" or "interrupted" even though every byte may have arrived. The README says to check the destination before retrying, because a retry would send the file twice.
- **Carried over from earlier audits:** hosted CI has never run on this branch, and the executable is unsigned.
