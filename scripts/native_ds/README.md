# SC-C4-01 Stage A native harness (`scripts/native_ds/`)

This directory holds the native harness for **Stage A** of security condition SC-C4-01. It follows the issued
directory-security specification **SA-1** (2026-12-16) and the issued amendment **SC-C4-01 R1**. It checks C2 and
the operating system **as they are**: no `recover()` or `inspect_locked()` exists, and this harness must never
contain either.

## It is not a pytest suite

- **Isolation rules I-1 … I-6:**
  - No file here is named `test_*.py` or `*_test.py`, there is no `conftest.py`, and there are no
    sub-directories. The repository-wide `python -m pytest` run therefore never collects or loads these files.
  - `ds_isolation_check.py` enforces this. It is the first step of every Stage A job.
- **How it runs:** the scripts are plain Python (standard library only). They are run by explicit path, and only
  from `.github/workflows/ci-sc-c4-01-stage-a.yml` and `.github/workflows/ci-sc-c4-01-stage-a-macos-arm64.yml`.

## Only on disposable CI runners

The orchestrating scripts run as **root** (`sudo -n`). They create two accounts with no password and no
administrator rights:
- `rsds_svc`, the service UID;
- `rsds_other`, the second UID.

They also create, change and remove directories under `/opt/rig_ds` (Linux) or `/private/var/rig_ds` (macOS), and
on macOS they attach a disk image. **Do not run them on a workstation.** Evidence is accepted only from native
Linux and macOS runs (N-6). Windows, mocks and simulated filesystems never count.

## Staged copy (R2)

The test accounts never run code from the runner workspace. Setup and the probe copy `ds_common.py` to
`<base>/harness/` (root-owned, mode 0755 / 0644) and every `act` runs from there, with `/` as working directory.

## Files

| File | Role |
|---|---|
| `ds_common.py` | shared helpers; the `act` entry point that runs one filesystem operation as a given account |
| `ds_isolation_check.py` | I-6 (and I-4 with `--git-base`) |
| `ds_probe.py` | capability probe; runs no case; a missing capability is STOP 1 |
| `ds_setup.py` | setup (base, accounts, `src` copy, V-1/V-3/V-4 records for every ancestor) and teardown |
| `ds1_cases.py` | DS-1: control, baseline, 1-a … 1-g, VO-1 … VO-4 (by platform) |
| `ds2_cases.py` | DS-2: 2-a … 2-d (by platform) |
| `ds6_cases.py` | DS-6: C2 refusals with the exact code and cause, zero writes |
| `ds_report.py` | case table, scope, STOP status, SHA-256 manifest |

## Results

- **"GAP SHOWN"** rows (1-b, 2-b, VO-2) show a documented limitation, not a working control.
- **A result here passes nothing by itself.** Stage A needs the independent review RV-A1 and a founder decision.
