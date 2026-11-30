# audit/v4 — raw TCP termination verification

Fourth independent verification of LANFileTransfer, focused on the raw TCP half-close and drain remediation. Read `REPORT.md` first.

| Path | Contents |
|---|---|
| `REPORT.md` | Findings, GO verdict, and source, executable and hardware scope |
| `probes/termination_probe.py` | 12 real-socket probes: never-closing receiver, continuous inbound flood, cancel during drain, duplex and large-greeting peers, slow consumer, progress and log order, reset after full read |
| `e2e/raw_drive.ps1` | Windows UI Automation driver for the packaged sender in raw mode. Adapted from `audit/v2/tests/e2e_drive.ps1` |
| `e2e/listener.py` | Loopback listener that reads to EOF and records the byte count and SHA-256 |
| `e2e/banner_listener.py` | Same, but sends `READY\n` and waits 200 ms before reading |
| `e2e/open_listener.py` | Reads the expected byte count, then keeps the connection open without sending |
| `logs/1_project.txt` … `logs/4_r2.txt` | The four CI suites (40 + 25 + 19 + 37 tests) |
| `logs/coverage.txt` | Combined coverage report |
| `logs/5_banner_matrix.txt`, `logs/6_raw_probe.txt`, `logs/8_gui_probe.txt`, `logs/9_receiver_probe.txt` | Reruns of the unchanged `audit/v3/probes/` scripts |
| `logs/7_termination_probe.txt` | Output of `probes/termination_probe.py` |
| `logs/e2e/*.json` | Listener-side results for the three packaged-executable scenarios |
| `logs/executable_bundle.sha256` | SHA-256 of every file in the tested onedir bundle (relative paths) |

## Reproduce (Windows, from the project directory)

Create a virtual environment from `requirements-toolchain.txt`, `requirements-build.txt` and `requirements-test.txt` as the CI workflow does, then:

```bat
.venv\Scripts\python -I -B audit/v4/probes/termination_probe.py .
.venv\Scripts\python -I -B audit/v3/probes/banner_matrix.py .
.venv\Scripts\python -I -B audit/v3/probes/raw_probe.py .
```

For the executable checks, build with `python -m PyInstaller LANFileTransfer.spec`. Then start one of the `e2e` listeners with a port and a result-file path (`open_listener.py` also needs the expected byte count), and run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File audit\v4\e2e\raw_drive.ps1 -Exe dist\LANFileTransfer\LANFileTransfer.exe -Ip 127.0.0.1 -Port <port> -File <synthetic .elf>
```

The driver needs an interactive desktop session. It focuses the mode selector and sends a Down-arrow keystroke.

## Excluded

No private keys, certificates or credentials (the test suites generate throwaway identities in a temp folder and delete them). Also excluded: virtual environments, coverage data files, PyInstaller build output and the executable, and the synthetic `.elf` payloads. One local temp path in `logs/9_receiver_probe.txt` is replaced with `<TEMP>\tmpdir`.
