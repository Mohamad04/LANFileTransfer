# Security audit remediation

## Third independent audit — raw TCP data loss on close

On Windows, closing the raw socket with an unread greeting could reset the connection and discard file bytes already queued locally. Before the fix, the independent banner matrix reproduced total loss in all ten 300,000-byte transfers with a 50 ms or 200 ms reader delay. The raw sender now half-closes for writing and drains unsolicited bytes until peer EOF, with the existing cancellation, stall timeout and overall deadline. A shutdown failure leaves the progress bar below 100% even if all bytes were submitted locally.

After the fix the same matrix observed full byte counts in all 25 trials. The separate raw probe verified the receiver's SHA-256 in all three 32 MiB banner trials. These checks use a controlled receiver to establish the bytes received. Raw-mode users have only the local digest and TCP shutdown status. The original [audit report](audit/v3/REPORT.md) and [probe scripts](audit/v3/probes) are preserved. To repeat the two integrity checks from the project directory on Windows:

```bat
.venv\Scripts\python -I -B audit/v3/probes/banner_matrix.py .
.venv\Scripts\python -I -B audit/v3/probes/raw_probe.py .
```

Local Windows verification on CPython 3.12.16 passed all 115 existing tests and six new regressions (40 project, 25 and 19 first-audit, 37 second-audit). There were zero failures or skips. Combined statement and branch coverage was 91.2% across production code and 97.7% for `raw_transfer.py`. The new cases cover a delayed reader with unsolicited data, a peer that keeps writing open, cancellation during shutdown, a reset after submission, the overall deadline during continuous inbound data, and GUI status on shutdown timeout. This verification covers the Python application and controlled loopback peers. The packaged executable results in the archived report predate the fix.

## Raw TCP GUI authorization

The sender starts in secure mode. In raw mode the GUI displays the plaintext and peer-identity warning and requires explicit authorization before creating a worker. Editing the address, port or file, switching modes, or finishing a transfer clears authorization. The checkbox records the operator's decision. It cannot authenticate the device or confirm delivery. The independent audit results below cover LANFILE/2.

## Second independent audit

The second audit reviewed commit `f453b02`. This remediation was applied over `90ee356`. LANFILE/2 framing, the mutual TLS requirement, exact certificate pins, IP SAN checks, SHA-256 receipts and atomic no-overwrite publication are preserved.

| Finding | Change and verification |
| --- | --- |
| L1 | The receiver advances handshakes concurrently in a single bounded loop. It permits 16 candidates overall, eight per IP and 64 accepts per second. Idle sockets can be displaced at capacity. The audited six-connection flood allowed the legitimate sender through on its first attempt. Limits and cleanup also passed with a one-slot per-IP cap. Multiple active sources, a shared source address, backlog exhaustion and network saturation can still prevent service. |
| N1 | Windows creates the staging file with a protected owner-only DACL, no write/delete sharing and delete-on-close. The handle stays open through marking and hard-link publication. The separate audit process observed a sharing violation on the live file. Published bytes and the authenticated digest matched. Windows reported the protected DACL `D:P(A;;FA;;;OW)` on the published link. Use an output directory writable only by trusted users. |
| EKU | Both roles check the pinned peer's certificate for explicit clientAuth or serverAuth as appropriate before application data. Missing EKU was rejected in both directions. |
| GUI and CI | Corrected the identity Browse label and assigned it a distinct accessible name. CI verifies a fixed Windows CPython 3.12.16 archive, hash-locks pip 26.2.2, runs the second-audit regressions and enforces an 85% combined coverage threshold. Hosted CI execution is unverified. |

On Windows 11 x64 the four active suites passed **104/104** with no skips (23 project, 25 and 19 first-audit, 37 second-audit). Combined line and branch coverage was **91.8%**. The packaged executable passed Claude's three UI-driven end-to-end scenarios. These included an authenticated transfer retaining Mark-of-the-Web, rejection of an impostor receiver with zero application bytes disclosed, and a 400 MiB byte-identical transfer.

Claude's historical audit files remain intact. The unmodified second-audit harness was also run separately. **32/35 passed**. Two assertions failed because they require successful denial of service and a successful hostile write-open. One case raised a certificate verification error because it requires acceptance without EKU. The active suite exercises the same scenarios with post-fix assertions, including positive evidence of a denied open. The malformed-frame tests again inspect TLS closure for unexpected application data, and the active suite includes the independent mid-stream OOB, certificate impersonation, exact-pin and concurrent admission cases.

## First independent audit


The independent audit targeted commit `47ee89b`. Implementation used `cd69735`, whose only differences from the audited tree were deletion of five tracked bytecode files. Verification ran on Windows 11 x64 with CPython 3.12.16, PySide6-Essentials 6.10.2 and coverage.py 7.10.7.

| Finding | Remediation | Verification |
| --- | --- | --- |
| M1 | TLS 1.3 minimum, mutual certificate authentication, exact peer leaf pins, IP SAN validation at the sender. All framing, contents and receipts travel inside TLS. | Unauthorized client and mismatched receiver IP rejected. Recorded wire traffic excluded the plaintext sample and digest. Altering a TLS record prevented publication. |
| L1 | A monotonic overall budget spans connect, handshake, data and receipt. The receiver also bounds each handshake, limits total admission time, checks an optional exact source address, and authenticates before staging data. | Trickle and partial-file deadlines, idle peer recovery, address filtering and later successful authorized acceptance. |
| L2 / F1 | Only connect completion watches TCP exceptional readiness. Nonblocking/TLS retries keep their existing deadline. TLS buffered data is attempted before selecting. | An urgent byte on a real loopback connection preserved a valid transfer. Repeated simulated would-block reads and writes expired on schedule. |
| L3 | Upgraded build-only setuptools from 80.10.2 to 84.2.1. The Windows advisory lists 84.1.0 as the first fixed version. | Fresh locked install and pip check succeeded. [Upstream Windows advisory](https://github.com/pypa/setuptools/security/advisories/GHSA-xmj3-9gf7-h52w) · [Upstream macOS advisory](https://github.com/pypa/setuptools/security/advisories/GHSA-h35f-9h28-mq5c) |
| L4 | Runtime, build and coverage requirements require binary wheels and SHA-256 hashes throughout. Locks select Windows x64 wheels for Python 3.12. | Generated hashes from official PyPI release metadata and installed the full set with pip hash verification in a fresh environment. |
| L5 | Write ZoneId 3 on the staging file before publication. The filesystem probe reads the marker through the published link. | Verified the final file's Zone.Identifier bytes on Windows. Injected marker and hard-link failures aborted preflight. |
| F2 / F2b | Map refused connections to ConnectionRefusedError and use Winsock error descriptions for other Windows errors. | Both refusal tests require the specific exception with a six-second connect budget. A shorter user timeout can still expire before Windows reports refusal. |
| F3 | Empty KeyboardInterrupt messages produce an explicit interruption reason. | The CLI test captured “Receive stopped: interrupted” and exit status 1. |
| F4 | Probe actual filesystem operations in the chosen output directory before binding. Publication retains its atomic no-clobber check. | NTFS probe and forced unsupported-operation tests passed. A competing writer retained its destination file. Physical FAT/exFAT volumes were not tested. |
| F5 | Windows delete-on-close handles clean up new staging names even on process death. The verified destination uses a separate hard link. Recovery instructions cover lost receipts and pre-upgrade leftovers without bulk deletion. | Both process-interruption cases passed. Terminating the receiver mid-stream left its test destination directory empty. |
| F6 | GUI transfer tests run a bounded Qt event loop woken by window state signals for progress, completion and close. | Offscreen tests passed, including rapid cancels and 40 GUI transfers with zero remaining worker objects or Qt warnings. |

## Automated verification

| Suite | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: |
| Original project cases, updated for mutual TLS | 15 | 0 | 0 |
| Imported Claude harness 1 | 25 | 0 | 0 |
| Imported Claude harness 2 | 19 | 0 | 0 |
| Additional remediation regressions | 7 | 0 | 0 |
| **Total** | **66** | **0** | **0** |

The imported tests retain the independent harnesses' structure and assertions applicable to v2. Fixtures now generate transient identities. Positive expectations about plaintext interception and rogue publication became rejection tests. The wire capture checks encrypted traffic, and the mock endpoint checks the application framing after TLS. The egress audit permits specific standard-library codec imports used by TLS and still asserts one explicit outbound connect and zero unsolicited network activity. These are adapted tests run locally, not a second independent sign-off.

| Production module | Statements covered | Branches covered | Combined |
| --- | ---: | ---: | ---: |
| app.py | 146/166 | 15/22 | 85.6% |
| receive.py | 93/121 | 16/26 | 74.1% |
| transfer.py | 67/69 | 22/24 | 95.7% |
| transport.py | 96/100 | 25/30 | 93.1% |
| **Total** | **402/456 (88.2%)** | **78/102 (76.5%)** | **86.0%** |

Coverage measures the three test-runner processes. Child CLI processes and native Qt worker execution are exercised but not fully reflected in these numbers. The audit's baseline percentage used different production code and instrumentation.

## Build and repository

The onedir spec excludes QtNetwork, Qt6Network.dll, the Qt TLS/network-information plugins, and the unused network-dependent TUIO input plugin. Inspection of the rebuilt directory found none of them. The packaged sender created its window, accepted a normal close, and exited with status zero. Transfer verification used the source GUI and loopback endpoints. The 200 MiB process test measured peak working sets of 24 MiB for the sender and 25 MiB for the receiver.

The ignore file covers bytecode, environments, private identities, test output and build artifacts. No bytecode is tracked at the implementation base. A read-only, commit-pinned GitHub Actions workflow runs the Windows tests, reports coverage and inspects an onedir build. Hosted CI execution requires the workflow to be pushed.

## Residual risk

Pairing requires an authenticated exchange of public certificate fingerprints. Anyone who controls a trusted endpoint or its private key can act as that peer. TLS does not hide addresses, timing or approximate transfer size. An allowed sender can send unsafe files. ZoneId 3 handling depends on the program opening the file; copying to another filesystem may discard the mark.

The receiver targets Windows filesystems that support both hard links and alternate data streams. Repeated connection attempts can consume the acceptance window. Deadlines bound network operations, while blocking local I/O and OS scheduling may delay cancellation. Receipt loss can leave a published file, and there is no power-loss durability guarantee. Dependency locks authenticate the selected bytes relative to the reviewed metadata. They do not guarantee upstream package safety or a particular antivirus verdict. No external antivirus submission or independent re-audit was performed.
