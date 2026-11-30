# LAN File Transfer v2 (LANFILE/2) — Second Independent Audit

**Target:** this repository (LANFileTransfer) at commit `f453b02` (working tree identical to HEAD)
**Baseline:** first audit of `47ee89b` (`LANFileTransfer_Security_Audit.md`)
**Date:** 2026-11-30 · **Platform:** Windows 11 x64, CPython 3.12.16, OpenSSL 3.5.9 (Python) / 3.5.7 (CLI)

**Scope and rules followed:**
- No production code was modified.
- All new tests were written and run outside the project. They were copied afterwards, unchanged, into `audit/v2/tests/`.
- Caches created by the project's own test children were removed afterwards.
- No elevation was requested, antivirus was not touched, and the original injector was never executed.

---

## 1. Verdict

The remediation is **substantive and mostly correct**:
- Mutual TLS 1.3 with a one-certificate trust store resists every man-in-the-middle (MITM), downgrade, rogue-sender and certificate-misuse attack I tried, on both sides, both from source and from the packaged executable.
- The OOB crash, error messages, Mark-of-the-Web, dependency locks, build excludes and temp-file cleanup are all fixed, and each fix was verified independently.

**Not fully resolved:**
- **L1 (DoS):** any host on the LAN can still block transfers with a handful of idle TCP connections.
- **New Low finding (N1):** a local process with access to the output folder can rewrite the staging file after the network digest has been verified. The receiver then publishes the altered file and confirms the sender's digest.

There are no Critical or High findings.

---

## 2. Test results

| Suite | Run | Passed | Failed | Skipped |
|---|---:|---:|---:|---:|
| Project `unittest discover` (15 original + 7 `test_security.py`) | 22 | 22 | 0 | 0 |
| Project `audit/audit_tests.py` (adapted copy of my harness 1) | 25 | 25 | 0 | 0 |
| Project `audit/audit_tests2.py` (adapted copy of my harness 2) | 19 | 19 | 0 | 0 |
| **My new round-2 harness** (`r2\audit_r2.py`, self-contained, own PKI) | 35 | 34 | **1** | 0 |
| **Packaged-exe E2E** (UI Automation on the frozen exe) | 3 | 3 | 0 | 0 |
| **Total** | **104** | **103** | **1** | **0** |

- The claim of **66 passing tests is reproduced**. However, §6 shows the adapted suites are weaker than the originals in several places.
- **The one failure is new finding N1** (reproduced in 2 of 2 runs).
- **The DoS test passes because it asserts the attack succeeds.** It confirms the L1 residual.
- My round-1 originals target LANFILE/1 (no TLS), so they cannot run against v2. My round-2 harness replaces them, along with the diff review in §6.

### Coverage (branch + line, coverage.py 7.10.7, subprocesses traced)

| Module | Project suites (= REMEDIATION claim) | Project suites + round-2 harness |
|---|---:|---:|
| `app.py` | 86% | 86% (Qt worker thread and modal dialogs not traceable) |
| `receive.py` | **74%** | **100%** |
| `transfer.py` | 96% | 96% |
| `transport.py` | 93% | 96% |
| **Total** | **86%** | **94%** |

The project suites never execute two security-critical parts of the code:
- **`transport.py:56`:** the exact-pin rejection line.
- **`receive.py:97–114`:** the whole receiver `listen()` loop (address filter, TLS rejection, authenticated-error handling).

My harness now covers every line and branch of `receive.py`, plus the pin line.

---

## 3. Status of the original findings

| ID | Original finding | Status | Evidence |
|---|---|---|---|
| **M1** | Unauthenticated, plaintext protocol; rogue sender; MITM | **Resolved** | See below |
| **L1** | Receiver DoS (squatter, trickle, disk) | **Partially resolved** | See below |
| **L2 / F1** | OOB byte aborts sender | **Resolved** | OOB passes during the handshake (project test) **and** mid-stream plus before the receipt (my test, using the production `Identity.open` + `receive_content`) |
| **L3** | setuptools 80.10.2 advisory | **Resolved** | 84.2.1 locked; OSV shows no advisories; not in bundle |
| **L4** | No hash pinning | **Resolved** | See below |
| **L5** | No Mark-of-the-Web | **Resolved** | See below |
| F2 / F2b | "Unknown error" text; refusal shown as timeout | **Resolved** (short-timeout caveat documented) | GUI shows `ConnectionRefusedError … Connection refused by the destination.` |
| F3 | Empty Ctrl+C reason | **Resolved** | `Receive stopped: interrupted` |
| F4 | Hard-link support discovered only after transfer | **Resolved** (FAT/exFAT verified only by mocks) | Preflight probes link + ADS before binding; failure paths leave the folder clean |
| F5 | Staging leftovers after a crash | **Resolved** | Delete-on-close: receiver killed mid-transfer leaves an empty folder; mismatch, oversize, disconnect and deadline all leave no files |
| F6 | GUI tests starve the worker | **Resolved** | Event-loop waits; 40 GUI transfers, 0 Qt warnings, 0 leaked QThreads |
| I1 | No malicious behaviour | **Still holds** | See below |
| I3 | Unused Qt network libraries bundled | **Resolved** | Rebuilt bundle has no Qt6Network, `tls`/`networkinformation` plugins or TUIO plugin |
| I4 | Unsigned executable | **Unresolved** (documented) | Build is unsigned |
| I7 | Bytecode tracked, no `.gitignore` | **Resolved** | No `.pyc` or keys tracked; `.gitignore` covers `*.pem`, `*.key` and identities |

**M1 evidence.** Every attack failed, and in every sender-side case the attacker received **0 application bytes**.
- **Sender side** rejected:
  - an attacker certificate with the same subject and correct IP SAN (MITM)
  - a same-key re-issued certificate
  - a TLS 1.2-only server
  - a plaintext `LANFILE/1` server, which received only a TLS ClientHello
  - expired, not-yet-valid, client-only-EKU, wrong-IP-SAN and no-SAN receiver certificates
- **Receiver side** rejected 8 of 8 hostile clients, then accepted the pinned sender:
  - no certificate
  - an attacker certificate
  - a same-key re-issued certificate
  - an expired certificate
  - the receiver's own certificate reflected back
  - TLS 1.2 with a legitimate certificate
  - plaintext `LANFILE/1` frames
  - garbage bytes

  It also rejected a sender with a server-only EKU and an expired pinned sender certificate.
- **Packaged exe** refused an attacker receiver.

**L1 evidence.**
- **Fixed:**
  - An authenticated trickle is cut off by `--deadline`.
  - A stalled handshake is cut off at about 3 s.
  - An idle unauthenticated peer releases the slot.
- **Not fixed:** with **7–9 idle unauthenticated TCP connections** kept open, **3 of 3 legitimate attempts failed** (`ConnectionRefusedError` ×2, `TimeoutError` with the GUI's default 10 s timeout). That covers the whole 120 s window, with no credentials needed. README and REMEDIATION list it as a residual risk, but it remains trivially exploitable by anyone on the LAN.

**L4 evidence.** I checked all 10 locked hashes against PyPI's metadata for the exact filenames named in the comments; all match. A fresh `pip install --require-hashes` and `pip check` succeed. Locks cover Windows x64 / CPython 3.12 only.

**L5 evidence.** `ZoneId=3` is written to the staging file before the hard link, and preflight fails closed if the marker isn't preserved. Verified on files published by `receive.py`, both in-process and end-to-end from the packaged exe: the `Zone.Identifier` content is `[ZoneTransfer] ZoneId=3`.

**I1 evidence.**
- The source audit hook still records exactly 1 connect, on Send.
- The **packaged exe** owned **0 TCP endpoints before Send and exactly 1 during a 400 MiB transfer** (`49960 → 127.0.0.1:<receiver>`).
- `receive.py` now uses `ctypes` and `msvcrt`, solely for `CreateFileW` on the `:Zone.Identifier` stream.

---

## 4. New findings

### N1 · Low — Staging file can be modified after digest verification (local TOCTOU, CWE-367)
**Mechanism:**
- `receive_content()` hashes the bytes as they arrive from the network, writes them to a `NamedTemporaryFile`, and later hard-links it into place. The file on disk is never re-checked.
- The staging file is opened with shared write access and inherits the output folder's ACL. Any local principal who can open files in that folder can open it with `FILE_SHARE_READ|WRITE|DELETE` and rewrite it.
- Such a handle keeps working on the published file even after the staging name is gone.

**Reproduced (2 of 2):** a helper process opened `.lanfile-*` during a 96 MiB transfer and rewrote its first bytes. Results:
- the receiver exited 0
- it printed the sender's SHA-256
- it sent the authenticated `OK` receipt
- the published file began with `TAMPERED-BY-LOCAL-PROCESS`

**Impact:** the receipt and the printed digest are no longer proof of what is on disk. Staged plaintext is also readable by the same principals during the transfer.

**Precondition:** another account or process with access to the output folder (for example a shared or `Public` folder, or same-user malware, which is out of scope). The README requires a "trusted directory", which is why this is rated Low.

**Fix (recommended, not applied):**
- Create the staging file with `CreateFileW` using `FILE_SHARE_READ | FILE_SHARE_DELETE` (no `FILE_SHARE_WRITE`), `FILE_FLAG_DELETE_ON_CLOSE` and an owner-only DACL.
- Optionally re-hash the staged file through that exclusive handle before linking.
- Document that the output folder must not be writable by other accounts.

### N2 · Informational — Exact DER pinning is defence in depth and was previously untested
- OpenSSL rejects a same-key re-issued certificate as "self-signed certificate" before the DER comparison runs. So `transport.py:56` is reachable only by someone holding the pinned private key, or by a misconfigured trust store.
- The behaviour is correct, and a trust store holding one certificate is already a pin. But REMEDIATION's verification never exercised the pin line.
- My test forces a mismatch and confirms it fails closed with "Unexpected peer certificate".

### N3 · Informational — Certificates without EKU are accepted in either role
- Role checking only applies when an EKU is present. A receiver certificate with no EKU is accepted by the sender (verified).
- The README provisioning commands do set EKUs, so this is safe as documented.
- Consider rejecting certificates that lack the expected EKU, to match PROTOCOL.md's "role is checked" claim.

### N4 · Informational — Private keys must be unencrypted
`password=lambda: ""` makes encrypted `key.pem` files fail to load. Key protection therefore rests entirely on folder ACLs, which the code doesn't check. Consider DPAPI or a passphrase prompt, and at least a warning when `key.pem` is readable by other accounts.

### N5 · Informational (functional) — Identity button label is "Browse?"
`app.py:67` contains a literal ASCII `"Browse?"`; the `…` was lost to an encoding error. The accessible name is also wrong.

### N6 · Informational — CI and toolchain
- **Good:** Actions are SHA-pinned to the official `checkout v4.2.2` and `setup-python v5.6.0` (verified with `git ls-remote`). Permissions are read-only, `persist-credentials: false`, and there are no `pull_request_target` triggers, secrets or artifact uploads.
- **Gaps:** the Python patch version and pip are not pinned, and there is no coverage threshold.
- **Not verified:** whether the workflow has ever run on GitHub; I did not query the remote.

---

## 5. Packaging and end-to-end tests of the executable

**Build:** a hash-locked build env (`pip install --require-hashes -r requirements-build.txt`) and the committed `LANFileTransfer.spec`, built in a scratch copy:
- 186 files, 93 MB
- Qt: Core, Gui, Svg, Widgets only
- plugins: `iconengines`, `imageformats`, `platforms`, `styles`
- `_ssl.pyd`, `libssl-3-x64.dll` and `libcrypto-3-x64.dll` present
- no `.pem`, test or audit files
- receiver not bundled
- unsigned

**E2E:** I drove the windowed `LANFileTransfer.exe` through Windows UI Automation: typed the IP, port and identity, picked the file in the **native file dialog**, clicked **Send file**, then read the status and log back.

| Scenario | Result |
|---|---|
| 5 MB to real `receive.py` (`--allow-from 127.0.0.1`) | "Complete. Receiver confirmed the checksum.", progress 100. SHA-256 identical. `ZoneId=3` present. No leftovers. Exe exited 0 on window close |
| Attacker receiver (own certificate, correct IP SAN) | "Transfer failed (SSLCertVerificationError)", progress 0. **Attacker received 0 application bytes** (`TLSV1_ALERT_UNKNOWN_CA`) |
| 400 MiB to real receiver, sockets sampled every 100 ms | 0 TCP connections before Send, exactly 1 during (to the receiver). Byte-identical |

---

## 6. Changes to my original tests (effectiveness review)

I compared `audit/*.py` with my untouched originals.

| Change | Effect |
|---|---|
| `test_hostile_size_and_bodies` no longer asserts the hostile client receives no `OK` | **Weakened.** It checks only the exit code and leftovers. My round-2 cleanup test re-adds the assertion, and it passes |
| OOB byte moved to *before* the TLS handshake | **Weakened.** The data phase, where the original bug lived, wasn't covered. My mid-stream OOB test passes |
| Active-MITM test deleted; replaced by "flip a byte inside a TLS record" | **Weakened.** That proves TLS integrity, not authentication. No test presented an attacker's own certificate. My MITM tests pass |
| Wire-format test changed to "ciphertext doesn't contain plaintext" | **Acceptable.** Framing is still checked on the decrypted stream by `test_mock_peer_checks_entire_wire_format` |
| Concurrent squatter test replaced by a sequential idle-peer test | **Weakened, and hides L1.** My concurrent flood test shows the DoS persists |
| Mock servers use `context.wrap_socket`, not `Identity.open` | **Coverage gap.** The pin line was never run |
| Egress probe allows three standard-library codec files (`idna`, `ascii`, `stringprep`) | **Acceptable.** Narrow, path-exact allowance; the connect assertions are unchanged |
| Receiver-crash test now requires an empty folder; refusal test requires `ConnectionRefusedError` | **Strengthened** |

REMEDIATION.md acknowledges these are "adapted tests … not a second independent sign-off", which is accurate.

## 7. Recommended fixes (priority order)

1. **N1:** exclusive-write staging handle plus owner-only DACL, optionally with a re-hash before linking.
2. **L1:** mitigate unauthenticated connection floods.
   - Accept and handshake candidates concurrently, with a small cap per source address.
   - Or shorten the per-candidate budget and keep the backlog draining.
   - Raise the default sender connect and handshake timeout above the backlog delay.
   - Recommend `--allow-from` plus a host firewall scope as the primary control.
3. **N3:** require the expected EKU.
4. **N4:** encrypted-key or DPAPI support; check `key.pem` ACLs.
5. **Tests:** restore the stronger assertions in §6 and add my MITM, mid-stream OOB, flood and pin tests.
6. **N5, N6:** fix the label; pin the Python patch version; add `coverage report --fail-under`.

## 8. Remaining limitations of this audit

- Physical FAT/exFAT volumes were not tested.
- The GitHub-hosted CI run was not observed.
- No antivirus or SmartScreen submission was made.
- Pairing (the fingerprint exchange) is a manual procedure, so it's outside what tests can verify.
- TLS hides content but not addresses, timing or approximate size.
- There is no power-loss durability (`fsync`).
- Coverage cannot trace native Qt worker threads or modal dialogs.

## 9. Reproduce

All artefacts are in `audit/v2/` of this repository. Step-by-step commands are in [`audit/v2/README.md`](README.md).

- **Harness:** `tests/audit_r2.py` (run as `python -I -B audit\v2\tests\audit_r2.py . -v` from the repository root)
- **Packaged-exe E2E:** `tests/run_e2e.ps1`, which uses `tests/e2e_drive.ps1` and `tests/e2e_attacker.py`
- **Dependency and Actions checks:** `tests/verify_locks.py`, `tests/verify_actions.sh`
- **Logs:** `logs/suite_*.txt`, `logs/run_r2.txt`, `logs/e2e_results.json`, `logs/verify_*.txt`
- **Coverage:** `coverage/cov_*.txt`
- **Harness diffs:** `logs/diff_h1.txt`, `logs/diff_h2.txt` (against `baseline_round1/`)

In the logs, local paths are replaced by placeholders: `<REPO>` (this repository), `<SCRATCH>` (the auditor's temporary working folder), `<PYTHON>` (the interpreter install), `<TEMP>` (`%TEMP%`) and `<TMP>` (a per-run temporary folder).

---

## Addendum — post-report reproduction (after copying into `audit/v2/`)

- **Project suites:** the 66 project tests passed again, and combined coverage matched §2 (94%; `receive.py` 100%). Logs are in `logs/reproduction/`.
- **Race test fix:**
  - In the first reproduction run, the N1 test passed **vacuously**: its tamper helper started too late to open the staging file. That is a flaw in the test, not evidence that N1 is fixed.
  - The test now waits for the helper's `READY` signal and asserts that the helper opened the file. The original assertion is unchanged (`logs/audit_r2_post_report_fix.diff`).
  - Since the fix it has failed in 4 of 4 runs, each time with the published file starting `TAMPERED-BY-LOCAL-PROCESS`. **N1 has now reproduced in 6 of 6 valid attempts**: 2 during the audit, plus 4 after the fix.
- **E2E runner:** packaged-exe E2E re-run with the scripted runner (`tests/run_e2e.ps1`): 3 of 3 scenarios passed (`logs/e2e_results.json`).
- **Supply chain:** the lock and Actions-SHA checks were re-run with identical results (`logs/verify_*.txt`).
