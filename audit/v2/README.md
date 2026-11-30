# Second independent audit (v2) — artefacts

This folder contains the second independent security and functional audit of LANFILE/2 at commit `f453b02`.

| Path | Contents |
|---|---|
| [`REPORT.md`](REPORT.md) | Final audit report: status of each original finding, new findings, packaging and E2E results |
| `tests/audit_r2.py` | 35 adversarial tests. Self-contained: it generates its own throwaway PKI and imports only production modules |
| `tests/run_e2e.ps1` | End-to-end tests of the **packaged** sender, driven through Windows UI Automation (3 scenarios) |
| `tests/e2e_drive.ps1`, `tests/e2e_attacker.py` | UI Automation driver and hostile TLS endpoint used by `run_e2e.ps1` |
| `tests/uia_dump.ps1`, `tests/uia_dialog_dump.ps1` | Diagnostic dumps of the sender's accessibility tree and file dialog |
| `tests/verify_locks.py` | Checks every locked hash against PyPI metadata for the exact file, plus yanked status and OSV advisories |
| `tests/verify_actions.sh` | Resolves each commit-pinned GitHub Action to its upstream tag |
| `tests/coveragerc` | Coverage settings for the harness (subprocess-aware) |
| `logs/` | Raw output of every run used in the report, plus `e2e_results.json` and `verify_*.txt` |
| `logs/reproduction/` | Re-run of every suite from this folder's location after the copy (see "Test integrity" below) |
| `logs/audit_r2_post_report_fix.diff` | The only change made to a test after the report was written |
| `coverage/` | Coverage reports: project suites only, harness only, combined, and the reproduction re-run |
| `baseline_round1/` | First-round report and harnesses, unmodified, as the reference for `logs/diff_h*.txt` |

**Test integrity:**
- The test files are the versions run for the report, with one exception. `tests/audit_r2.py` received a single post-report fix, shown in full in `logs/audit_r2_post_report_fix.diff`.
- During the reproduction run, `test_LOCAL_RACE_staging_file_writable_by_other_process` once **passed vacuously**: its tamper helper started too late to open the staging file (`logs/reproduction/4_audit_r2_BEFORE_FIX_vacuous_pass.txt`).
- The fix makes the helper signal `READY` before the transfer starts, and adds a precondition assertion that the helper actually opened the file.
- **The original assertion is unchanged, and no assertion was removed or weakened.** Since the fix, the test has failed in 4 of 4 runs (`logs/reproduction/5_*.txt`, `6_*.txt`), as it should while N1 is open.
- `MANIFEST.sha256` lists the hash of every file in this folder. Logs and reports had only local filesystem paths replaced with placeholders (`<REPO>`, `<SCRATCH>`, `<PYTHON>`, `<TEMP>`, `<TMP>`). No private keys, certificates, credentials, virtual environments or coverage databases are included. All identities are generated at run time in `%TEMP%` and deleted afterwards.

## Expected results

| Suite | Expected | Why |
|---|---|---|
| `tests/audit_r2.py` | **34 pass, 1 fail** | `test_LOCAL_RACE_staging_file_writable_by_other_process` **fails by design** while finding N1 is unresolved. It asserts that the published file equals the verified bytes |
| — | `test_unauthenticated_flood_starves_legitimate_sender` **passes** | It asserts that the residual L1 attack still succeeds. It will start failing once L1 is fixed; then invert it into a regression test |
| — | `test_INFO_receiver_without_eku_is_accepted` passes | Documents informational finding N3 |
| `tests/run_e2e.ps1` | `3/3 scenarios passed` | Positive 5 MB transfer; attacker certificate refused with 0 bytes leaked; 400 MiB transfer with exactly one TCP connection |
| `tests/verify_locks.py` | 10 × `MATCH`, `osv=[]` | Advisory results can change as new advisories are published |

## Prerequisites

- Windows 10/11 x64 on an NTFS volume, CPython 3.12 x64.
- OpenSSL 3.4 or later on `PATH`. Git for Windows' copy is used automatically if it isn't. The harness needs `-not_before`/`-not_after` to make expired and not-yet-valid certificates.
- Loopback only. The tests bind `127.0.0.1` and `127.0.0.2` and contact nothing else. The exception is `verify_locks.py` and `verify_actions.sh`, which query PyPI, OSV and GitHub.
- No elevation, firewall change or antivirus change is required.

## Reproduce (Command Prompt, from the repository root)

```bat
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install --require-hashes -r requirements-build.txt -r requirements-test.txt

rem 1. Adversarial harness, plain:
.venv\Scripts\python -I -B audit\v2\tests\audit_r2.py . -v

rem 2. The same harness with coverage (subprocesses included), combined with the project's own suites:
set COVERAGE_RCFILE=audit\v2\tests\coveragerc
.venv\Scripts\python -m coverage erase
.venv\Scripts\python -B -m coverage run -m unittest discover -v
.venv\Scripts\python -B -m coverage run audit\audit_tests.py . -v
.venv\Scripts\python -B -m coverage run audit\audit_tests2.py . -v
.venv\Scripts\python -I -B -m coverage run audit\v2\tests\audit_r2.py . -v
.venv\Scripts\python -m coverage combine
.venv\Scripts\python -m coverage report
set COVERAGE_RCFILE=

rem 3. Packaged sender, end to end (its window appears on screen during each scenario):
.venv\Scripts\python -m PyInstaller LANFileTransfer.spec
powershell -NoProfile -ExecutionPolicy Bypass -File audit\v2\tests\run_e2e.ps1 -Exe dist\LANFileTransfer\LANFileTransfer.exe -Python .venv\Scripts\python.exe

rem 4. Supply-chain checks (network access to PyPI, OSV and GitHub):
.venv\Scripts\python -I audit\v2\tests\verify_locks.py .
"C:\Program Files\Git\bin\sh.exe" audit/v2/tests/verify_actions.sh

rem 5. Harness diffs (shows how the imported copies differ from the first-round originals):
git diff --no-index audit\v2\baseline_round1\audit_tests.py audit\audit_tests.py
git diff --no-index audit\v2\baseline_round1\audit_tests2.py audit\audit_tests2.py
```

Notes:
- `run_e2e.ps1` overwrites `logs/e2e_results.json`. Pass `-Out` to write somewhere else.
- The receiver child processes do not use `-B`, so `__pycache__/` may appear; it is git-ignored.
- `audit_r2.py` takes the project directory as its first argument, so it does not match `unittest` discovery (`test*.py`) and does not change the project's own suite.
- Timing-based tests (the DoS flood, the 3 s handshake cut-off, deadlines) have generous margins, but can be affected by a heavily loaded machine.
