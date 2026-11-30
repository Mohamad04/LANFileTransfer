# LAN File Transfer — Independent Security & Functional Audit

**Target:** `<REPO>` (commit `47ee89b`, 8 source/doc files)
**Date:** 2026-11-30 · **Platform:** Windows 11, CPython 3.12.16 (uv-managed), PySide6-Essentials 6.10.2
**Mode:** Audit only — no implementation file was modified. All new tests live outside the project.
**Not done:** The original flagged injector binary was never executed (it is not in either folder). Antivirus was not touched.

---

## 1. Executive summary

No malicious, hidden, or unauthorized behaviour was found. The replacement performs exactly one user-initiated outbound TCP connection per **Send** click, never elevates, never touches the firewall, registry, or processes, sends no telemetry, and installs no persistence. This was verified statically, with Python audit hooks, OS-level socket inspection, and on a freshly built executable.

The wire protocol matches the README byte-for-byte, SHA-256 verification works, memory is bounded for large files, and there are no handle/thread leaks.

The main risk is by design: the protocol is **unauthenticated and unencrypted** (Medium). An attacker on the LAN can plant a file in the receiver, or, if on-path, silently replace it while both sides report success. Both were demonstrated. There are **no Critical or High findings**. There are **4 functional bugs**, one of them (an out-of-band byte crashing the sender) peer-triggerable.

> **Fitness for purpose:** this is *not* a drop-in replacement for PS Payload Injector. The sender waits for a `LANFILE/1` greeting that PS4/PS5 payload loaders never send, so it cannot inject payloads into a console (the README says so).

---

## 2. Test results

| Suite | Run | Passed | Failed | Skipped |
|---|---:|---:|---:|---:|
| Project suite (`unittest discover`: `test_transfer.py`, `test_gui.py`) | 15 | **15** | 0 | 0 |
| Audit harness 1 (egress, hostile peers, receiver process, resources, GUI) | 25 | **22** | 1 | 2 |
| Audit harness 2 (integrity, protocol, cancel/timeout, interruption, messages, GUI hygiene) | 19 | **18** | 1 | 0 |
| **Total** | **59** | **55** | **2** | **2** |

- **Failed (both are real defects):** `test_oob_byte_does_not_break_valid_transfer` (bug F1) and `test_receiver_ctrl_c_message` (bug F3).
- **Skipped:** 2 tests for a `--allow-from` option that does not exist. They were written for the recommended fix and are not applicable to the current code.
- **Manual probes:** the refused-connection error text (bug F2), GUI throughput under a real event loop, and the built-executable checks (§6).
- All runs used `python -X dev`. No `ResourceWarning` (unclosed socket or file) came from application code.

### What the additional tests covered

- **Controlled local TCP servers (hostile receiver):**
  - 8 MiB flood instead of a greeting
  - partial greeting then stall
  - zero-window receiver (64 MiB file)
  - RST mid-stream
  - trickled greeting with cancel
  - urgent (OOB) byte
  - greeting followed by trailing bytes
  - stall before the receipt
- **Hostile senders against the real `receive.py` process:**
  - size `2^64-1`
  - over the limit by 1 byte (and exactly at the limit)
  - truncated body
  - bad digest
  - short header
  - idle squatter
  - rogue first connection
  - unsafe `--bind` values (`0.0.0.0`, `8.8.8.8`, `localhost`, `::`, multicast, shell metacharacters)
- **Integrity:**
  - SHA-256 at sizes 0, 1, 64 KiB-1, 64 KiB, 64 KiB+1 and 3×64 KiB+7, compared with `hashlib`
  - single-bit flips (via proxy) in the first, middle and last content byte and in the digest
  - tampered receipt
  - full active MITM rewrite
- **Protocol conformance:** a recording proxy compared both directions byte-for-byte against the README table. It also confirmed the sender transmits **nothing** before a valid greeting.
- **Interruption:**
  - sender process killed mid-transfer (400 MiB)
  - receiver process killed mid-transfer (300 MiB)
  - source file truncated, appended or rewritten mid-transfer
  - output path claimed by another writer during publication
- **Cancellation and timeouts:**
  - cancel before connect (no socket opened)
  - cancel while waiting for the greeting
  - cancel during the stream
  - cancel while waiting for the receipt
  - timeout during greeting, stream and receipt
  - timeout bounds (0, 0.049, 120.01, NaN)
- **GUI:**
  - 28 malformed port/IP inputs, including Unicode digits, RTL override, `127.1`, `0x7f000001` and CIDR notation
  - rich-text injection into the status and log widgets
  - signal delivery on the GUI thread
  - double-click producing only one connection
  - 25 rapid start/cancel cycles
  - close during transfer
  - 40 consecutive GUI transfers checked for leaks and Qt warnings

---

## 3. Coverage (branch + line, coverage.py 7.10.7)

| File | Project suite only | Project + audit tests |
|---|---:|---:|
| `app.py` | 82.3% | 87.8% |
| `receive.py` | 67.1% | **97.6%** |
| `transfer.py` | 90.9% | **94.2%** |
| **Total** | **82.5%** | **92.2%** |

**Still uncovered:**
- `app.py`:
  - `Sender.run` (27–34). It runs, but inside a native QThread that coverage.py cannot trace; its behaviour is verified by the GUI tests.
  - `choose()` (98–100): a modal file dialog.
  - the `__main__` block (180–185): the idle-launch test kills the process, so its coverage data is never written.
- `receive.py:61`: the CLI pre-validation error path.
- `transfer.py` 58/67/92/100: rare socket and OS error branches (`SO_ERROR`, `send()` returning 0, a non-regular file after open, an immediate `connect_ex` failure).

The project's own suite does not exercise `receive.main()` at all, nor OOB data, active tampering, process crashes, the exact wire bytes, or the receipt-stage cancel and timeout.

---

## 4. Security findings

### Critical — none
### High — none

### M1 · Medium — Unauthenticated, unencrypted protocol (CWE-306, CWE-319, CWE-345)
`receive.py` accepts the first TCP connection from anyone, and the SHA-256 is unkeyed.
- **Demonstrated (rogue sender):** another host connects first and sends `planted`. The receiver publishes it under the operator's chosen name and exits with code 0. The legitimate sender is then refused.
- **Demonstrated (active MITM):** a proxy reads the real file, sends attacker bytes plus their SHA-256 upstream, and forges `OK`+original digest back to the sender. The sender reports *"Receiver confirmed the checksum"*, while the receiver saved attacker content.
- Anyone who can observe the network can read the file in cleartext.

The Codex README discloses this. It is still the highest risk in the design.
**Fix:**
- Have the receiver print a random one-time code. Use it as an HMAC-SHA256 key over size‖content, plus a keyed receipt, or use TLS-PSK.
- At minimum, add an optional `--allow-from <IPv4>` peer filter (tests already written).

### L1 · Low — Receiver denial of service (CWE-400)
- **Demonstrated:** an idle squatter that takes the single slot makes the legitimate sender time out.
- A trickling peer can hold the receiver indefinitely, because the 30 s limit applies per `recv`.
- Any peer can consume disk up to `--max-mib`.

**Fix:** an overall transfer deadline, a peer allowlist, and authentication before any data is accepted.

### L2 · Low — Peer-triggerable sender abort via TCP urgent data (CWE-755)
- **Demonstrated:** one OOB byte from the peer causes `BlockingIOError [WinError 10035]`, and an otherwise valid transfer fails.
- **Cause:** `Channel.wait()` keeps the socket in select's *exception* set after connecting, and on Windows that set fires for OOB data. Security impact is limited, since a peer could simply close the connection, but any on-path party can trigger it. This is also bug F1.

**Fix:** watch the exception set only during `connect`, and treat `BlockingIOError` as a spurious wake-up, with the stall still bounded by a progress-based deadline.

### L3 · Low — Build dependency with a known advisory
`setuptools==80.10.2` (in `requirements-build.txt`) is affected by:
- **GHSA-xmj3-9gf7-h52w:** Windows path escape via `namespace_packages.txt` during legacy wheel installation. Fixed in 84.1.0.
- **CVE-2026-59890:** a macOS sdist exclusion bypass, not applicable here.

It is build-time only: setuptools is **not** in the built bundle (verified).
**Fix:** pin `setuptools==84.2.1`.

### L4 · Low — Version pins without hashes (supply chain)
All nine pins are legitimate, current PyPI projects: no typosquats, nothing yanked, no OSV advisories except L3. They form a closed set, and `pip check` passes. However, without `--hash` / `--require-hashes`, a compromised index, mirror or proxy, or a newly added wheel for an existing version, would install silently.
**Fix:** a hash-locked requirements file (e.g. `pip-compile --generate-hashes`) or `uv pip compile --generate-hashes`.

### L5 · Low — Received files carry no Mark-of-the-Web
Content from an unauthenticated network peer is saved without a `Zone.Identifier` stream. SmartScreen and Office Protected View therefore do not trigger when the file is opened.
**Fix:** write `Zone.Identifier` (ZoneId=3) on the temporary file before `os.link` publication, or document the risk prominently.

### Informational
- **I1 — No malicious or hidden behaviour (verified):**
  - Static review: imports are only the standard library and PySide6. There is no subprocess, ctypes, winreg, eval/exec, pickle, HTTP or DNS use, no environment or registry writes, no hidden Unicode, and no NTFS alternate data streams.
  - Audit hooks: zero socket, process, ctypes, registry or file-write events at import, during 3 s idle, on invalid clicks (including `8.8.8.8:53`, which is refused before any socket is created) and after sending. A Send produced exactly one `socket.__new__` and one `socket.connect` to the entered address, from the worker thread. The only import-time events were PySide6's own `os.putenv` calls (its DLL `PATH` prefix and `PYSIDE6_OPTION_PYTHON_ENUM`).
  - OS level: the idle app (from source and as the built exe) owned no TCP or UDP endpoints.
- **I2 — Port hijack not possible:** a same-user `SO_REUSEADDR` co-bind on the receiver's port was refused by Windows (`WSAEACCES`).
- **I3 — Unused network libraries in the bundle:** PyInstaller's PySide6 hook packs `Qt6Network.dll` and the `tls` and `networkinformation` plugins. They are **never loaded** at runtime (verified), but they add attack surface and may draw AV heuristics. Exclude them in a `.spec` file. The stdlib `subprocess` module is also present in the frozen archive as a transitive stdlib dependency; it is never called.
- **I4 — Executable unsigned;** builds are not reproducible (documented by Codex).
- **I5 — UNC paths or mapped drives** chosen in the file dialog make Windows issue SMB traffic. This is user-initiated and documented.
- **I6 — Input handling is robust:** all 28 malformed inputs were rejected before any socket existed. Status and log widgets render plain text, so the rich-text payload was displayed literally.
- **I7 — Repository hygiene:** commit `47ee89b` contains `__pycache__/*.pyc` (bytecode created by the audit's test run) and has no `.gitignore`.

---

## 5. Functional bugs

| # | Severity | Bug | Evidence | Recommended fix |
|---|---|---|---|---|
| F1 | Medium (functional) | One TCP urgent byte aborts the sender with `BlockingIOError` | harness 1 failure | Same as L2 |
| F2 | Low | Winsock errors show as `"[Errno 10061] Unknown error"`, because `os.strerror()` does not know WSA codes. With the default 10 s timeout the GUI shows *"Transfer failed (ConnectionRefusedError): [Errno 10061] Unknown error"* | manual probe | Raise `OSError(None, ctypes.FormatError(code), None, code)` on Windows, or map common codes to plain messages |
| F2b | Low | Windows retries a refused SYN for about 2 s, so with a timeout of 2 s or less a refused port is reported as **"Timed out waiting for the peer"**. The project's `test_refusal` passes only because `TimeoutError` is a subclass of `OSError` | harness 2 | Document it, or set a minimum connect timeout; tighten the test to `ConnectionRefusedError` with a 5 s timeout |
| F3 | Low | Ctrl+C on the receiver prints `"Receive stopped:"` with no reason. `exc or 'interrupted'` is always truthy for an exception object | harness 2 failure | `str(exc) or "interrupted"` |
| F4 | Low | The hard-link requirement (NTFS) is checked only **after** the whole file is received. On FAT32/exFAT the full transfer completes and is then discarded | code review; no FAT volume available to execute | Probe `os.link` in the output folder before listening |
| F5 | Info | A receipt corrupted or lost after publication leaves the receiver with the file saved while the sender reports failure. A killed receiver leaves a `.lanfile-*` temp file | demonstrated; both documented by Codex | Document how to recover; clean up stale `.lanfile-*` at startup |
| F6 | Info (tests) | The project's GUI tests poll with `QTest.qWait`, which holds the GIL and starves the worker. In the app's real event loop, 50 MiB takes 0.19 s (0.13 s direct), versus 61 s under `qWait` polling | perf probe | Wait on `QEventLoop` plus the `finished` signal in tests |

---

## 6. Dependencies and build

- **Install:** README commands followed exactly in a fresh venv (`pip install --only-binary=:all:`). It installed exactly the 9 pinned packages, `pip check` was clean, and the UTF-8 BOMs in the requirements files are handled.
- **Build:** the README PyInstaller command (`--onedir --windowed --noupx`) was run in a scratch copy. It produced 192 files, 94 MB, with no payloads, icons, `.bat`, `.ps1`, `.json` or data folders. There is no build script; the README commands are the whole build process, with no hidden steps.
- **Built exe check:** run while idle, it loaded only Qt6Core, Qt6Gui, Qt6Widgets and the offscreen plugin. It opened 0 TCP and 0 UDP endpoints. It is unsigned.
- **Compared with the original injector (source only, not executed):** the README's description of the original is accurate. The original uses `runas` elevation with `netsh advfirewall` to add and delete rules for ports 744/755, uses `taskkill /F`, builds with `--onefile` bundling `data/`, and reads the whole payload into memory. None of these patterns exist in the replacement.

## 7. Performance and resources

| Check | Result |
|---|---|
| 200 MiB transfer, peak working set | sender 17 MiB, receiver 20 MiB (25/26 MiB under coverage) |
| 150 mixed transfers (success, bad greeting, cancel) | handles 282→283, Python threads 1→1 |
| 40 GUI transfers | handles 277→276, 0 live QThread objects, 0 Qt warnings, log capped (≤400 lines) |
| Thread safety | all worker→GUI signals were delivered on the GUI thread. Cancellation uses `threading.Event`. Close is deferred until the worker finishes. No widget is touched from the worker |

## 8. Protocol conformance — matches the README

The recording proxy captured, receiver→sender, exactly `LANFILE/1\n` followed by `OK`‖SHA-256. Sender→receiver, it captured exactly a u64 big-endian size, the content, then the SHA-256 (32 raw bytes). There were no extra bytes, and nothing was sent before the greeting. The documented timeouts (120 s accept, 30 s per operation), address ranges, no-clobber publication and size limit all match the code.

## 9. Remaining limitations (after the recommended fixes)

- Without M1's authentication, trust depends entirely on the LAN. Even `--allow-from` does not stop an on-path attacker.
- There is no durability guarantee (`fsync`) and no resume or retry.
- Responsiveness of Ctrl+C during `accept()` on Windows was not tested.
- Connect-timeout and cancel-during-connect against a non-responsive host were not tested, to avoid sending packets off-host.
- FAT/exFAT behaviour (F4) was verified by code review only.
- Coverage cannot trace code running in native Qt threads, and the modal file dialog was not automated.
- A source review cannot predict antivirus or SmartScreen verdicts on a rebuilt executable.

## 10. Reproduce

The scratch directory is `<SCRATCH>`:
- `tools\audit_tests.py`, `tools\audit_tests2.py`, `tools\egress_probe.py`, `tools\perf_probe.py`, `tools\depcheck.py`
- run with `venv\Scripts\python.exe -I -X dev tools\audit_tests.py <REPO> -v`
- logs: `tools\run_project.txt`, `tools\run_h1.txt`, `tools\run_h2.txt`, `tools\cov_*.txt`
