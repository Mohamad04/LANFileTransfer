# Security audit remediation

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
