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

They also create, change and remove directories under `/rig_sentinel_ds/rig_ds` (Linux) or `/private/var/rig_ds`
(macOS), and on macOS they attach a disk image. **Do not run them on a workstation.** Evidence is accepted only from native
Linux and macOS runs (N-6). Windows, mocks and simulated filesystems never count.

## Staged copy (R2)

The test accounts never run code from the runner workspace. Setup and the probe copy `ds_common.py` to
`<base>/harness/` (root-owned, mode 0755 / 0644) and every `act` runs from there, with `/` as working directory.

## Base directory (R3)

Nothing is created, removed or changed until every ancestor has been checked with `lstat` (a real directory, owned
by root, not group- or world-writable; no link followed). The Linux runner images ship `/opt` as mode 0777, so the
Linux base is `/rig_sentinel_ds/rig_ds`; its parent is created by the harness and removed again at the end.
A failed check is STOP 4 and leaves the filesystem as it was.

## Shared groups (R4, N-3 phase 2)

Linux: any group shared by the two accounts is STOP 1 (unchanged). macOS: a shared group is tolerated only if it
is on the closed list `TOLERATED_GROUPS` (gid, name, machine and exact `dscl` definition, with the nested GUIDs
checked against the `GeneratedUID` read on the runner) and `verify_identities()` finds no route to a right: no
`sudo`, no `admin`/`_lpadmin`/`wheel` membership, no group-write bit and no ACL entry for the group on any checked
path (any `allow` entry for `everyone` is STOP), and, for group 701 (arm64 only), no share point exporting `/`, an
ancestor of the base or anything under it (R4.2: the whole share-point record is read, the path is accepted under
`directory_path` or `dsAttrTypeNative:directory_path` only if exactly one absolute value exists, compared after
realpath and case-folding; the evidence keeps key names and masked paths only). It runs at account creation, after the source copy in setup, right after
every `build_case_tree()` (and DS-6's extra `anc/audit` nodes), and before teardown. Any read failure (`dscl`,
`ls -le`, `getfacl`, `id`) is STOP 1. In `cases` mode the report counts a run only if every identity check says `OK`,
`setup.json` holds the `accounts` and `setup` checks, and the check before teardown says `OK` (RV-SA6).

## Teardown account check (A5L-O1)

After the accounts are deleted, teardown shows they are gone (Linux: NSS lookups fail; macOS: `dscl` reports
eDSRecordNotFound for both users and groups). Anything else makes the teardown INCOMPLETE, which the report treats
as STOP.

## Rename semantics (R4.3, A5M-S1)

The probe records a diagnostic matrix (`rename_semantics`): as the second UID, rename service-owned directories of
modes 0700/0711/0722/0733/0777 and a 0600 file, remove an empty directory and create one, in a 0777 parent and in a 0755
parent with an allow entry for the second UID. It never decides a capability, a case or a STOP. The DS-1 positive
control opens both the parent and the moved directory, so it shows the harness can detect a directory rename.

## ALT-4 cases and RealName masking (R4.4, proposed)

1-b records three named attempts (rename the chain directory, remove the empty chain directory, create a substitute
chain directory); the gap is shown if one succeeds. 2-b records the rename of the audit root and the planting of a
directory beside it; on macOS 15 the planting must succeed (a non-empty 0700 audit root cannot be renamed there through
the parent entry alone), elsewhere the rename must succeed. Either case raises STOP 3 when no access is shown or the
entry is not reported. Group RealName values are never written: only a 16-hex digest.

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
