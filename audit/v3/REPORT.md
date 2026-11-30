The branch is **not ready for release.** Secure LANFILE/2 and the remediations between `f453b02` and `1879421` hold up, but the new raw TCP mode can silently lose the file while the app reports success. That's a release blocker. I didn't modify production code, weaken tests, commit, push or merge.

## Codex's claims, independently checked

I used a fresh, hash-locked environment (CPython 3.12.16, `pip check` clean) and ran the exact CI sequence.

| Claim                                       | Result                                                                                                                                                                                                            |
| ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 115/115 active tests                        | ✅ 34 project + 25 + 19 + 37 audit tests; no failures, no skips                                                                                                                                                   |
| 91.1% combined coverage                     | ✅ 91.1%                                                                                                                                                                                                          |
| 97.3% raw transport coverage                | ✅ 97.3% (`raw_transfer.py`)                                                                                                                                                                                      |
| 81.5% GUI coverage                          | ✅ 81.5%. The worker-thread code (`app.py:37-57`) is run by the tests but never measured                                                                                                                          |
| Exact-byte raw TCP transfer through the GUI | ✅ source GUI (118 KB) and the packaged `.exe` driven by UI Automation (5 MiB, matching SHA-256, one connection)                                                                                                  |
| L1 and N1 regression tests                  | ✅ L1: the sender got through a 6-connection flood on its first attempt. N1: a second process trying to open the staging file was denied                                                                          |
| No automatic downgrade from secure mode     | ✅ Against a real plaintext listener that greets first, secure mode sent only a TLS ClientHello: no file bytes, one connection, no retry, mode stayed secure. The app starts in secure mode and saves no settings |

## Release-blocking defect

**Raw mode loses data when the listener sends anything before reading it all.** Severity: medium. This is a data-integrity bug, not a security vulnerability.
- **Where:** `raw_transfer.py:30-61`. The socket is closed right after the last write, and the sender never reads what the listener sent.
- **What happens:** On Windows, closing with unread incoming data sends a TCP reset instead of a normal close. The reset throws away whatever the listener hasn't yet read. The GUI still shows **100%** and "Submitted…".
- **Evidence:**
  - A 300 KB file to a listener that sends a 6-byte greeting and starts reading 50–200 ms later lost the **entire file** in 10 out of 10 trials.
  - With 32 MiB, the listener lost the last 70–123 KB in 3 out of 3 trials.
  - The packaged `.exe` reproduced it: the listener got 0 of 300,007 bytes.
  - With no greeting, every delivery was exact.
- **Why the tests pass anyway:** none of them uses a listener that writes back.
- **Fix, verified on a scratch copy:** after the last byte, half-close the socket, then read and discard incoming data until the listener closes, within the existing timeout and deadline. That gave 25/25 exact deliveries. It needs two follow-ups:
  - The docs' "never reads a reply" wording must change.
  - You'll need to decide how to report a listener that never closes.
  - Also add a regression test with a listener that greets first.

I haven't confirmed whether your real target listeners send anything. If none ever do, the bug won't show up in practice, but the README's promise that "The listener sees the exact contents followed by end-of-stream" is still false in general.

## Other checks (all pass)
- **Unexpected network activity:** none. The idle GUI, mode switches and the checkbox open no sockets and launch no processes. Each transfer makes exactly one connection to the chosen address, with no DNS lookups. Addresses outside loopback, private and link-local ranges are rejected.
- **Resource handling:** with a slow reader, Python memory peaked at 153 KB. Cancel took 0.56 s, the stall timeout fired at 1.00 s, the overall deadline at 2.02 s, and a refused connection was reported at 2.05 s. A reset part-way through raises an error and logs the partial byte count.
- **LANFILE/2 preserved:** three raw attempts against `receive.py` were rejected and wrote nothing. The next authenticated transfer was byte-exact and kept `ZoneId=3`. The `transfer.py` and `transport.py` refactors don't change behaviour.
- **Packaging:** the existing spec still works. The build includes `raw_transfer`, `transfer`, `transport` and `asn1crypto`, and contains no Qt networking components.

## Optional improvements (not blockers)
- Hosted CI has never run on this branch because it isn't pushed, so that part is unverified.
- The executable is unsigned (known from the earlier audits).
- Some child processes spawned by the tests ignore `-B`. Running the suite refreshed the git-ignored `__pycache__/app.cpython-312.pyc`; tracked files and the working tree are unchanged.

My probe scripts and logs are in `C:\Users\moham\AppData\Local\Temp\claude\d7bd627beadaac53\86fac7f7-7403-4387-a13b-b8eb8c5b738f\scratchpad\probes` and `C:\Users\moham\AppData\Local\Temp\claude\d7bd627beadaac53\86fac7f7-7403-4387-a13b-b8eb8c5b738f\scratchpad\run`.