"""Shared helpers for the SC-C4-01 Stage A native harness (CC-SA, W-2).

The harness is NOT a pytest suite. It is run only by explicit path from the two Stage A workflows, and no file in
this directory may be named ``test_*.py``, ``*_test.py`` or ``conftest.py`` (isolation rules I-1 ... I-6).

Roles:
* the orchestrating scripts run as root (``sudo -n``) on a disposable CI runner, for setup only;
* every attempt that measures access runs as one of two dedicated, non-administrator accounts, through
  ``sudo -n -u <account>`` and the ``act`` entry point of this module;
* the service UID is ``rsds_svc``; the second UID is ``rsds_other``. On Linux they share no group (any shared group
  is STOP 1). On macOS they may share only the system groups of the closed list ``TOLERATED_GROUPS``, each re-checked
  by ``verify_identities()`` (R4, N-3 phase 2); any other shared group is STOP 1.

Nothing here is evidence unless it ran natively on Linux or macOS (SC-C4-01 R1, N-6). Standard library only.
"""

from __future__ import annotations

import datetime
import errno as errno_mod
import hashlib
import json
import os
import platform
import posixpath
import re
import shutil
import stat
import subprocess
import sys

SVC = "rsds_svc"
OTHER = "rsds_other"
CHAIN = "chain-" + "0" * 31 + "1"
CHAIN_EMPTY = "chain-" + "0" * 31 + "2"
MEMBER = "seg-000001.jsonl"
HARNESS_DIR = os.path.dirname(os.path.abspath(__file__))
# R2 (P-1): the "act" entry point is run by the test accounts from a root-owned, world-readable copy staged under the
# validated base, never from the runner workspace, whose home directory other accounts may not traverse.
_ACT_SCRIPT: str | None = None
EXPECTED_FILES = (
    "README.md",
    "ds_common.py",
    "ds_isolation_check.py",
    "ds_probe.py",
    "ds_setup.py",
    "ds1_cases.py",
    "ds2_cases.py",
    "ds6_cases.py",
    "ds_report.py",
)
# Rights that, granted to another identity, allow substitution or change (issued 40_... section 3).
MACOS_DANGEROUS_RIGHTS = (
    "add_file", "add_subdirectory", "delete_child", "delete", "write", "append",
    "writeattr", "writeextattr", "writesecurity", "chown",
)
# R4 (CC-SA-R4, N-3 phase 2, RV-SA5): the closed list of macOS system groups that every local account gets.
# gid: (name, machines, nested groups as (gid, name)). A shared group is tolerated only if gid, name, machine and
# its exact definition match AND verify_identities() finds no route to a right. Linux tolerates no shared group.
WELL_KNOWN_GUID_PREFIX = "ABCDEFAB-CDEF-ABCD-EFAB-CDEF"
TOLERATED_GROUPS = {
    12: ("everyone", ("x86_64", "arm64"), ()),
    61: ("localaccounts", ("x86_64", "arm64"), ()),
    100: ("_lpoperator", ("x86_64", "arm64"), ((61, "localaccounts"), (98, "_lpadmin"))),
    701: ("com.apple.sharepoint.group.1", ("arm64",), ((12, "everyone"),)),
}
# F-RVSA5-03: GeneratedUIDs read and checked on every macOS verification, whatever groups are shared.
GUID_CHECKED_GROUPS = ((12, "everyone"), (61, "localaccounts"), (98, "_lpadmin"))
FORBIDDEN_GROUPS = ("admin", "_lpadmin", "wheel")
# R4.2 (A4R4-M1): the attribute key forms accepted for a share point's exported path (dscl may print a native
# attribute with or without its "dsAttrTypeNative:" prefix; no form is assumed to be present).
SHARE_PATH_KEYS = ("directory_path", "dsAttrTypeNative:directory_path")
IDENTITY_CHECKS: list[dict] = []  # every verification of this process; each script writes it to its evidence
ACTIVE_BASE: str | None = None  # set by validate_base(); used by the share-point check (F-RVSA5-04)


class Stop(Exception):
    """A STOP condition of SA-1 section 10 / SC-C4-01 R1 section 8. The run must not continue."""

    def __init__(self, number: int, reason: str) -> None:
        super().__init__(f"STOP {number}: {reason}")
        self.number = number
        self.reason = reason


def system() -> str:
    """'linux', 'macos' or the raw name. Windows is never evidence (N-6)."""
    name = platform.system()
    return {"Linux": "linux", "Darwin": "macos"}.get(name, name.lower())


BASE_NAME = "rig_ds"
# R3 (A4R2-L1): the Linux runner images ship /opt as mode 0777, so /opt/rig_ds can never be a valid base. On Linux
# the base lives in a parent directory owned by the harness, directly below '/'. Its only ancestor is '/', and
# that is checked at run time like every other ancestor; nothing is assumed safe because of its name.
LINUX_PARENT = "/rig_sentinel_ds"


def default_base() -> str:
    """The base path; preflight_base() decides at run time whether it may be used."""
    return "/private/var/rig_ds" if system() == "macos" else LINUX_PARENT + "/" + BASE_NAME


def validate_base(base: str) -> str:
    """F-RVSA2-13: refuse any base the harness could delete by mistake. The base must be absolute, normalized,
    at least two levels below '/', and its last component must be exactly 'rig_ds'."""
    if not isinstance(base, str) or not base.startswith("/") or "\x00" in base:
        raise Stop(4, "--base must be an absolute POSIX path")
    if posixpath.normpath(base) != base or base.endswith("/"):
        raise Stop(4, "--base must be normalized (no '.', '..', duplicate or trailing slashes)")
    parts = [p for p in base.split("/") if p]
    if len(parts) < 2 or parts[-1] != BASE_NAME:
        raise Stop(4, f"--base must be at least two levels deep and end in '/{BASE_NAME}'")
    global ACTIVE_BASE
    ACTIVE_BASE = base  # R4: the base whose ancestors and subtree no share point may export
    return base


class BaseUnsafe(Stop):
    """STOP 4 raised by preflight_base()/prepare_base(); carries the lstat records that were taken."""

    def __init__(self, reason: str, records: list[dict]) -> None:
        super().__init__(4, reason)
        self.records = records


def _lstat_record(path: str) -> dict:
    """lstat only (a link is never followed). 'absent' when nothing exists at ``path``; 'error' (always unsafe)
    when it cannot be checked, e.g. a component above it is not a directory (R3.1, F-RVSA4-03)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return {"path": path, "state": "absent"}
    except OSError as error:
        return {"path": path, "state": "error", "error": errno_mod.errorcode.get(error.errno, str(error.errno))}
    kind = "dir" if stat.S_ISDIR(st.st_mode) else "link" if stat.S_ISLNK(st.st_mode) else "other"
    return {"path": path, "state": "present", "type": kind, "uid": st.st_uid, "gid": st.st_gid,
            "mode": oct(stat.S_IMODE(st.st_mode)), "st_dev": st.st_dev, "st_ino": st.st_ino}


def _unsafe_reason(record: dict) -> str | None:
    if record["state"] == "absent":
        return None
    if record["state"] == "error":
        return record["path"] + " cannot be checked (" + record["error"] + ")"
    if record["type"] != "dir":
        return record["path"] + " is a " + record["type"] + ", not a real directory"
    if record["uid"] != 0:
        return record["path"] + " is not owned by root (uid " + str(record["uid"]) + ")"
    if int(record["mode"], 8) & 0o022:
        return record["path"] + " is group- or world-writable (" + record["mode"] + ")"
    return None


def preflight_base(base: str) -> dict:
    """R3 (F-RVSA3-01): decide whether ``base`` may be used BEFORE anything is created, removed or changed.

    Reads only (lstat; no link is followed). Every path from '/' down to the base's grandparent must exist and be
    a real, root-owned directory that is not group- or world-writable, and the grandparent must be canonical. The
    parent may be absent (it is then created by prepare_base()); if present it must pass the same rule. The base
    may be absent; if present it must pass the same rule (a link or an unsafe directory is refused, never
    removed). Raises BaseUnsafe (STOP 4) on the first failure; returns the records otherwise."""
    try:
        validate_base(base)
    except Stop as stop:
        raise BaseUnsafe(stop.reason, [])
    parent = posixpath.dirname(base)
    grandparent = posixpath.dirname(parent)
    records: list[dict] = []
    for path in ancestors(grandparent):  # R3.1 (F-RVSA4-03): top-down; stop at the first bad ancestor
        record = _lstat_record(path)
        records.append(record)
        if record["state"] == "absent":
            raise BaseUnsafe("ancestor " + record["path"] + " does not exist", records)
        reason = _unsafe_reason(record)
        if reason:
            raise BaseUnsafe("unsafe ancestor: " + reason, records)
    if os.path.realpath(grandparent) != grandparent:
        raise BaseUnsafe(grandparent + " is not canonical", records)
    parent_record = _lstat_record(parent)
    records.append(parent_record)
    reason = _unsafe_reason(parent_record)
    if reason:
        raise BaseUnsafe("unsafe parent: " + reason, records)
    base_record = _lstat_record(base)
    if parent_record["state"] == "absent" and base_record["state"] != "absent":
        raise BaseUnsafe("base present while its parent is absent", records + [base_record])
    records.append(base_record)
    reason = _unsafe_reason(base_record)
    if reason:
        raise BaseUnsafe("unsafe existing base: " + reason, records)
    return {"records": records, "parent_absent": parent_record["state"] == "absent",
            "base_absent": base_record["state"] == "absent"}


_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _same_dir(fd: int, record: dict) -> bool:
    st = os.fstat(fd)
    return stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) == (record["st_dev"], record["st_ino"])


def prepare_base(base: str, *, fresh: bool) -> dict:
    """R3: create (or, with ``fresh``, re-create) the base only after preflight_base() has passed.

    Directories are created with mkdir relative to a directory descriptor opened with O_NOFOLLOW, and owner and
    mode are set through that descriptor (fchown/fchmod), so no path is resolved again between the check and the
    change. An existing base is removed only after it passed the checks, with shutil.rmtree (which must resist
    link attacks on this platform). On any failure, what this call created is removed again (rollback) and
    BaseUnsafe (STOP 4) is raised. The checks run once more at the end."""
    pre = preflight_base(base)
    if not shutil.rmtree.avoids_symlink_attacks:
        raise BaseUnsafe("shutil.rmtree does not resist link attacks on this platform", pre["records"])
    parent = posixpath.dirname(base)
    created = {"parent": False, "base": False, "removed_existing_base": False}
    by_path = {r["path"]: r for r in pre["records"]}
    gp_fd = None
    try:
        gp_fd = os.open(posixpath.dirname(parent), _DIR_FLAGS)  # R3.1 (F-RVSA4-02): a failure here is STOP 4
        if not _same_dir(gp_fd, by_path[posixpath.dirname(parent)]):
            raise BaseUnsafe("grandparent changed after the check", pre["records"])
        if pre["parent_absent"]:
            os.mkdir(posixpath.basename(parent), 0o700, dir_fd=gp_fd)  # EEXIST if it appeared meanwhile
            created["parent"] = True
        p_fd = os.open(posixpath.basename(parent), _DIR_FLAGS, dir_fd=gp_fd)
        try:
            if created["parent"]:
                os.fchown(p_fd, 0, 0)
                os.fchmod(p_fd, 0o755)
            elif not _same_dir(p_fd, by_path[parent]):
                raise BaseUnsafe("parent changed after the check", pre["records"])
            if not pre["base_absent"] and fresh:
                shutil.rmtree(BASE_NAME, dir_fd=p_fd)
                created["removed_existing_base"] = True
            if pre["base_absent"] or fresh:
                os.mkdir(BASE_NAME, 0o700, dir_fd=p_fd)
                created["base"] = True
            b_fd = os.open(BASE_NAME, _DIR_FLAGS, dir_fd=p_fd)
            try:
                if created["base"]:
                    os.fchown(b_fd, 0, 0)
                    os.fchmod(b_fd, 0o755)
                elif not _same_dir(b_fd, by_path[base]):
                    raise BaseUnsafe("base changed after the check", pre["records"])
            finally:
                os.close(b_fd)
        finally:
            os.close(p_fd)
    except (OSError, Stop) as error:
        rollback = _rollback_base(base, created)
        if isinstance(error, BaseUnsafe):
            error.records = error.records + [{"rollback": rollback}]
            raise
        raise BaseUnsafe("could not prepare the base: " + type(error).__name__ + ": " + str(error),
                         pre["records"] + [{"rollback": rollback}])
    finally:
        if gp_fd is not None:
            os.close(gp_fd)
    try:
        post = preflight_base(base)  # R3.1 (F-RVSA4-02): a failure of the final check also rolls back
    except BaseUnsafe as error:
        error.records = error.records + [{"rollback": _rollback_base(base, created)}]
        raise
    if post["parent_absent"] or post["base_absent"] or os.path.realpath(base) != base:
        rollback = _rollback_base(base, created)
        raise BaseUnsafe("base not in place after preparation", post["records"] + [{"rollback": rollback}])
    return {"pre": pre["records"], "post": post["records"], "created": created}


def _rollback_base(base: str, created: dict) -> dict:
    """Remove only what prepare_base() created; a failure stays visible."""
    done = {}
    parent = posixpath.dirname(base)
    if created.get("base") and os.path.lexists(base) and not os.path.islink(base):
        shutil.rmtree(base, ignore_errors=True)
        done["base_removed"] = not os.path.lexists(base)
    if created.get("parent") and os.path.lexists(parent) and not os.path.islink(parent):
        try:
            os.rmdir(parent)
        except OSError as error:
            done["parent_error"] = str(error)
        done["parent_removed"] = not os.path.lexists(parent)
    return done


def remove_base(base: str) -> dict:
    """Teardown (R3): remove the base only if it is a real, root-owned directory (lstat), then remove the Linux
    harness parent if it is empty. Never follows a link; anything left stays visible."""
    validate_base(base)
    record = _lstat_record(base)
    out = {"base": record}
    if record["state"] == "present":
        reason = _unsafe_reason(record)
        if reason:
            out["refused"] = reason
            return out
        shutil.rmtree(base, ignore_errors=True)
    parent = posixpath.dirname(base)
    if parent == LINUX_PARENT:
        parent_record = _lstat_record(parent)
        if parent_record["state"] == "present" and not _unsafe_reason(parent_record):
            try:
                os.rmdir(parent)
            except OSError as error:
                out["parent_error"] = str(error)
        out["parent_left"] = os.path.lexists(parent)
    out["base_left"] = os.path.lexists(base)
    return out


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def require_root() -> None:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise Stop(1, "the orchestrator must run as root through sudo -n on the runner")


# --- commands ----------------------------------------------------------------------------------------------------

def run(argv: list[str], *, check: bool = False, timeout: int = 120, env: dict | None = None,
        cwd: str | None = None) -> dict:
    """Run a command without a shell; return a record with argv, return code and output."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env, cwd=cwd)
        record = {"argv": argv, "rc": proc.returncode, "stdout": proc.stdout[-20000:], "stderr": proc.stderr[-20000:]}
    except FileNotFoundError:
        record = {"argv": argv, "rc": 127, "stdout": "", "stderr": "command not found"}
    except subprocess.TimeoutExpired:
        record = {"argv": argv, "rc": 124, "stdout": "", "stderr": "timeout"}
    if check and record["rc"] != 0:
        raise Stop(1, f"command failed: {' '.join(argv)}: {record['stderr'].strip()[:500]}")
    return record


_REDACT = re.compile(
    r"(gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|AKIA[0-9A-Z]{16}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----|"
    r"(?i:(password|passwd|secret|token|api[_-]?key)\s*[=:]\s*\S+))", re.DOTALL)


def redact(text: str, limit: int = 2000) -> str:
    """G-1: bounded output with credential-like strings masked before anything is recorded."""
    return _REDACT.sub("[REDACTED]", text or "")[-limit:]


def as_account(account: str, op: str, *args: str, pythonpath: str = "") -> dict:
    """Run one ``act`` operation as ``account`` and return its JSON result (never raises for a refusal)."""
    argv = ["sudo", "-n", "-u", account, "env", "-i", "PYTHONDONTWRITEBYTECODE=1"]
    if pythonpath:
        argv.append("PYTHONPATH=" + pythonpath)
    if _ACT_SCRIPT is None:
        return {"op": op, "ok": False, "harness_error": True, "account": account,
                "detail": "harness not staged (stage_harness / use_staged_harness not called)"}
    argv += [sys.executable, _ACT_SCRIPT, "act", op, *args]
    record = run(argv, cwd="/")  # R2: a neutral working directory every account can reach
    try:
        result = json.loads(record["stdout"].strip().splitlines()[-1])
    except (IndexError, ValueError):
        # R2 (G-1): keep everything needed to tell the causes apart. No secret is involved: the argv holds only
        # paths and the operation; output is truncated.
        result = {"op": op, "ok": False, "harness_error": True, "rc": record["rc"], "argv": record["argv"],
                  "interpreter": sys.executable, "stdout": redact(record["stdout"]),
                  "stderr": redact(record["stderr"])}
    result["account"] = account
    return result


def stage_harness(base: str) -> str:
    """R2 (P-1): copy ds_common.py to <base>/harness/ (root-owned 0755 / 0644) and use it for every account."""
    global _ACT_SCRIPT
    validate_base(base)
    target_dir = os.path.join(base, "harness")
    if os.path.lexists(target_dir):
        shutil.rmtree(target_dir)
    make_dir(target_dir, None, 0o755)
    source = os.path.join(HARNESS_DIR, "ds_common.py")
    target = os.path.join(target_dir, "ds_common.py")
    shutil.copyfile(source, target, follow_symlinks=False)
    os.chown(target, 0, 0)
    os.chmod(target, 0o644)
    if _sha256(source) != _sha256(target):
        raise Stop(1, "staged harness copy differs from the checked-out file")
    _ACT_SCRIPT = target
    return target


def use_staged_harness(base: str) -> str:
    """R2: the case scripts use the copy staged by setup; refuse if it is missing, not root-owned or different."""
    global _ACT_SCRIPT
    target = os.path.join(validate_base(base), "harness", "ds_common.py")
    try:
        st = os.lstat(target)
    except OSError:
        raise Stop(1, "staged harness copy missing; run setup first")
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) & 0o022:
        raise Stop(4, "staged harness copy is not a root-owned, non-writable regular file")
    if _sha256(target) != _sha256(os.path.join(HARNESS_DIR, "ds_common.py")):
        raise Stop(7, "staged harness copy differs from the checked-out file")
    _ACT_SCRIPT = target
    return target


def _sha256(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def access_diagnosis(account: str) -> dict:
    """R2 (G-1): why can ``account`` not run the act entry point? Each check runs AS the account; the result is a
    fixed category plus the raw records. It only reads; it changes no permission."""
    interpreter = sys.executable
    script = _ACT_SCRIPT or ""
    checks = {"interpreter": interpreter, "script": script, "paths": []}
    for path in sorted(set(ancestors(os.path.dirname(interpreter)) + (ancestors(os.path.dirname(script)) if script else []))):
        try:
            st = os.stat(path)
            mode, uid, gid = oct(stat.S_IMODE(st.st_mode)), st.st_uid, st.st_gid
        except OSError as error:
            mode, uid, gid = "stat-failed:" + str(error.errno), None, None
        traverse = run(["sudo", "-n", "-u", account, "test", "-x", path], cwd="/")["rc"] == 0
        checks["paths"].append({"path": path, "mode": mode, "uid": uid, "gid": gid, "traversable_by_account": traverse})
    sudo_probe = run(["sudo", "-n", "-u", account, "true"], cwd="/")
    exec_ok = run(["sudo", "-n", "-u", account, "test", "-x", interpreter], cwd="/")["rc"] == 0
    start = run(["sudo", "-n", "-u", account, "env", "-i", interpreter, "-I", "-c", "import os, sys, json"], cwd="/")
    read_ok = bool(script) and run(["sudo", "-n", "-u", account, "test", "-r", script], cwd="/")["rc"] == 0
    blocked = [p["path"] for p in checks["paths"] if not p["traversable_by_account"]]
    if sudo_probe["rc"] != 0:
        category = "SUDO_REFUSED"
    elif blocked:
        category = "PATH_NOT_TRAVERSABLE"
    elif not exec_ok:
        category = "INTERPRETER_NOT_EXECUTABLE"
    elif start["rc"] != 0:
        category = "INTERPRETER_START_FAILED"
    elif not read_ok:
        category = "SCRIPT_NOT_READABLE"
    else:
        category = "UNEXPLAINED"
    for rec in (sudo_probe, start):
        rec["stdout"], rec["stderr"] = redact(rec["stdout"]), redact(rec["stderr"])
    checks.update({"category": category, "blocked_paths": blocked, "sudo_probe": sudo_probe,
                   "interpreter_start": start, "interpreter_executable": exec_ok, "script_readable": read_ok})
    return checks


def macos_major() -> int | None:
    """R4.4 (ALT-4): the macOS major version (15, 26, ...); None elsewhere or when unknown. Callers apply the strict
    (issued) rule whenever this is not exactly a version with a natively documented difference."""
    if system() != "macos":
        return None
    try:
        return int(platform.mac_ver()[0].split(".")[0])
    except (ValueError, IndexError):
        return None


def mask_realname(text: str) -> str:
    """R4.4 (A4R43-O1, F-RVSA9-03): a group's RealName can carry an account name. Its value is replaced by a 16-hex
    SHA-256 on the RealName line itself and on EVERY following continuation line that starts with a space or a tab,
    whether or not the header line already had a value. Every other line (PrimaryGroupID, GroupMembership,
    NestedGroups, GeneratedUID, ...) is kept, so the identity checks stay verifiable."""
    out, in_realname = [], False
    for line in text.splitlines():
        if line.startswith("RealName:"):
            in_realname = True
            value = line[len("RealName:"):].strip()
            out.append("RealName: <masked " + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16] + ">"
                       if value else "RealName:")
        elif in_realname and line.startswith((" ", "\t")):
            out.append(" <masked " + hashlib.sha256(line.strip().encode("utf-8")).hexdigest()[:16] + ">")
        else:
            in_realname = False
            out.append(line)
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


def shared_group_assessment(gids: list[int], paths: list[str]) -> list[dict]:
    """N-3 phase 1: evidence about each shared group. It classifies NOTHING as safe: it records the group's
    definition, whether any harness path is owned by the group with a group-write bit, and any ACL entry naming it.
    'review_candidate' only means "no dangerous fact found here"; a founder decision is still required."""
    out = []
    named = group_record(gids)
    acl = operator_acl_check(paths) if paths else []
    for group in named:
        gid, name = group["gid"], group["name"]
        definition = {}
        if system() == "macos" and name:
            definition = run(["dscl", ".", "-read", "/Groups/" + name, "PrimaryGroupID", "GroupMembership",
                              "NestedGroups", "RealName"])
            # R4.4.1 (F-RVSA10-01): mask BEFORE redact(). redact() keeps only the tail of the text, so a RealName
            # continuation line could otherwise be separated from its header and survive unmasked.
            definition["stdout"] = redact(mask_realname(definition["stdout"]))
            definition["stderr"] = redact(mask_realname(definition["stderr"]))
        elif system() == "linux":
            definition = run(["getent", "group", str(gid)])
        writable = []
        for path in paths:
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if st.st_gid == gid and st.st_mode & 0o020:
                writable.append(path)
        acl_hits = [a for a in acl if a.get("identity") in (name, str(gid))]
        privileged_name = (name or "") in ("admin", "wheel", "root", "sudo", "staff", "_developer", "everyone")
        out.append({"gid": gid, "name": name, "definition": definition,
                    "group_writable_harness_paths": writable, "acl_entries": acl_hits,
                    "name_on_attention_list": privileged_name,
                    "review_candidate": not writable and not acl_hits,
                    "note": "evidence only; no group is excluded or classified safe in phase 1"})
    return out


def group_record(gids: list[int]) -> list[dict]:
    """R2 (G-2): numeric and named groups, so implicit system groups can be told apart from real sharing."""
    import grp  # POSIX only

    out = []
    for gid in sorted(set(gids)):
        try:
            name = grp.getgrgid(gid).gr_name
        except KeyError:
            name = None
        out.append({"gid": gid, "name": name})
    return out


# --- the 'act' entry point (runs as the target account) -----------------------------------------------------------

def _errno_result(op: str, error: OSError) -> dict:
    code = error.errno or 0
    return {"op": op, "ok": False, "errno": code, "errname": errno_mod.errorcode.get(code, str(code))}


def _act(op: str, args: list[str]) -> dict:
    ident = {"uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid(), "groups": sorted(os.getgroups())}
    try:
        if op == "id":
            return {"op": op, "ok": True, **ident}
        if op == "rename":
            os.rename(args[0], args[1])
        elif op == "mkdir":
            os.mkdir(args[0], 0o700)
        elif op == "rmdir":
            os.rmdir(args[0])
        elif op == "unlink":
            os.unlink(args[0])
        elif op == "create":
            fd = os.open(args[0], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            os.write(fd, b"planted\n")
            os.close(fd)
        elif op == "stat":
            st = os.lstat(args[0])
            return {"op": op, "ok": True, "st_uid": st.st_uid, "st_gid": st.st_gid,
                    "mode": oct(stat.S_IMODE(st.st_mode)), **ident}
        elif op == "c2open":
            return _c2open(args[0], args[1] if len(args) > 1 else "-", ident)
        else:
            return {"op": op, "ok": False, "harness_error": True, "detail": "unknown operation"}
    except OSError as error:
        return {**_errno_result(op, error), **ident}
    return {"op": op, "ok": True, **ident}


def _c2open(audit_root: str, chain: str, ident: dict) -> dict:
    """Open the audit root (and a chain directory) with the real C2 code; report the exact refusal if any."""
    from rig_sentinel.audit.safepath import AuditDirectory  # imported only inside the target account
    from rig_sentinel.audit.storage_errors import StorageError

    try:
        root = AuditDirectory.open(audit_root)
        try:
            if chain != "-":
                root.open_chain(chain).close()
        finally:
            root.close()
    except StorageError as error:
        return {"op": "c2open", "ok": False, "code": error.code.value, "label": error.path, **ident}
    except OSError as error:
        return {**_errno_result("c2open", error), **ident}
    return {"op": "c2open", "ok": True, **ident}


# --- accounts ----------------------------------------------------------------------------------------------------

def _free_id(used: set[int], start: int = 4300) -> int:
    value = start
    while value in used:
        value += 1
    return value


def create_accounts(log: list, assess_paths: list[str] | None = None) -> dict:
    """Create the two accounts and their own groups; no password, no home, no shell, no admin rights."""
    require_root()
    ids = {}
    if system() == "linux":
        for name in (SVC, OTHER):
            log.append(run(["groupadd", "--system", name], check=True))
            log.append(run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin",
                            "--gid", name, name], check=True))
    elif system() == "macos":
        listed = run(["dscl", ".", "-list", "/Users", "UniqueID"], check=True)["stdout"].split()
        used = {int(x) for x in listed if x.isdigit()}
        glisted = run(["dscl", ".", "-list", "/Groups", "PrimaryGroupID"], check=True)["stdout"].split()
        gused = {int(x) for x in glisted if x.isdigit()}
        for name in (SVC, OTHER):
            gid = _free_id(gused)
            gused.add(gid)
            uid = _free_id(used)
            used.add(uid)
            for argv in (
                ["dscl", ".", "-create", "/Groups/" + name],
                ["dscl", ".", "-create", "/Groups/" + name, "PrimaryGroupID", str(gid)],
                ["dscl", ".", "-create", "/Users/" + name],
                ["dscl", ".", "-create", "/Users/" + name, "UniqueID", str(uid)],
                ["dscl", ".", "-create", "/Users/" + name, "PrimaryGroupID", str(gid)],
                ["dscl", ".", "-create", "/Users/" + name, "UserShell", "/usr/bin/false"],
                ["dscl", ".", "-create", "/Users/" + name, "NFSHomeDirectory", "/var/empty"],
                ["dscl", ".", "-create", "/Users/" + name, "Password", "*"],
            ):
                log.append(run(argv, check=True))
    else:
        raise Stop(2, "accounts can only be created on Linux or macOS; other platforms are never evidence")
    for name in (SVC, OTHER):
        ids[name] = account_record(name, log)
    shared = sorted(set(ids[SVC]["groups"]) & set(ids[OTHER]["groups"]))
    service_gid = ids[SVC].get("gid")
    other_gid = ids[OTHER].get("gid")
    membership = {
        "other_in_service_group": service_gid in ids[OTHER]["groups"],
        "service_in_other_group": other_gid in ids[SVC]["groups"],
        "service_primary_gid": service_gid, "other_primary_gid": other_gid,
    }
    # R2 (G-2): record both identities, service-group membership and the exact shared groups BEFORE any STOP.
    # R4: Linux keeps the strict rule (any shared group is STOP 1); macOS tolerates only the closed list
    # TOLERATED_GROUPS, and only while every verify_identities() condition holds.
    log.append({"accounts": ids, "service_group_membership": membership, "shared_groups": group_record(shared),
                "shared_group_assessment": shared_group_assessment(shared, list(assess_paths or []))})
    if membership["other_in_service_group"] or membership["service_in_other_group"]:
        raise Stop(1, "an account is in the other's primary group (issued rule: the second UID has the service group)")
    if shared and system() != "macos":
        # Linux: N-1 unchanged, any shared group is STOP 1
        raise Stop(1, "the two accounts share a group: " + ", ".join(
            f"{g['gid']}({g['name']})" for g in group_record(shared)))
    # R4 (N-3 phase 2): on macOS a shared group passes only through the closed list and every R-3 condition; on
    # Linux the same call re-checks the strict rule. Run on every system so the evidence always has this record.
    verify_identities(list(assess_paths or []), "accounts")
    return ids


def well_known_guid(gid: int) -> str:
    return f"{WELL_KNOWN_GUID_PREFIX}{gid:08X}"


def dscl_read(record: str, keys: list[str]) -> dict:
    """R4 (F-RVSA5-03): read a Directory Services record. A failure to read is STOP 1, never 'absent'.
    'values' maps each key present to its tokens; 'raw' keeps each value as one string."""
    result = run(["dscl", ".", "-read", record, *keys])
    if result["rc"] != 0:
        raise Stop(1, f"dscl could not read {record}: rc {result['rc']}")
    raw: dict[str, list[str]] = {}
    key = None
    for line in result["stdout"].splitlines():
        if line.startswith(" ") and key is not None:
            raw[key].append(line.strip())
        elif ":" in line:
            key, _, rest = line.partition(":")
            raw[key] = [rest.strip()] if rest.strip() else []
    return {"argv": result["argv"], "raw": {k: " ".join(v) for k, v in raw.items()},
            "values": {k: " ".join(v).split() for k, v in raw.items()}, "stderr": redact(result["stderr"])}


def check_group_definitions(shared: list[int], machine: str) -> list[dict]:
    """R-2 and R-3.4 (F-RVSA5-03): every shared group other than the accounts' own is on the closed list for this
    machine; its name, PrimaryGroupID, absence of explicit members and exact NestedGroups are re-read; every nested
    GUID must equal the GeneratedUID read on the runner for the expected group. Any difference is STOP 1."""
    out = []
    guids = {}
    for gid, name in GUID_CHECKED_GROUPS:
        read = dscl_read("/Groups/" + name, ["PrimaryGroupID", "GeneratedUID"])
        if read["values"].get("PrimaryGroupID") != [str(gid)] or \
                read["values"].get("GeneratedUID") != [well_known_guid(gid)]:
            raise Stop(1, f"group {name}: PrimaryGroupID/GeneratedUID {read['raw']} differ from {gid}/"
                          f"{well_known_guid(gid)}")
        guids[gid] = read
    out.append({"generated_uids": guids})
    names = {g["gid"]: g["name"] for g in group_record(shared)}
    for gid in shared:
        entry = TOLERATED_GROUPS.get(gid)
        if entry is None or machine not in entry[1] or names.get(gid) != entry[0]:
            raise Stop(1, f"shared group {gid}({names.get(gid)}) is not on the closed list for {machine}")
        name, _, nested = entry
        # R4.4 (A4R43-O1): RealName is not read; it was never used in any decision
        read = dscl_read("/Groups/" + name, ["PrimaryGroupID", "GroupMembership", "NestedGroups"])
        values = read["values"]
        if values.get("PrimaryGroupID") != [str(gid)]:
            raise Stop(1, f"group {name}: PrimaryGroupID {values.get('PrimaryGroupID')} is not {gid}")
        if "GroupMembership" in values:
            raise Stop(1, f"group {name}: has explicit members {values['GroupMembership']}")
        expected = sorted(well_known_guid(n) for n, _ in nested)
        if sorted(values.get("NestedGroups", [])) != expected:
            raise Stop(1, f"group {name}: NestedGroups {values.get('NestedGroups', [])} differ from {expected}")
        out.append({"gid": gid, "name": name, "definition": read, "nested_expected": expected})
    return out


def mask_path(path: str) -> str:
    """R4.2/R4.3 (F-RVSA7-03): a path as written to distributed evidence. The component after /Users, /var/root,
    /Volumes and /var/folders (with or without /private) is masked; nothing else of the path is changed."""
    return re.sub(r"^(/private)?/(Users|var/root|Volumes|var/folders)/[^/]+",
                  lambda m: (m.group(1) or "") + "/" + m.group(2) + "/<masked>", path)


def text_digest(text: str) -> dict:
    """R4.3 (F-RVSA7-03): a command's free text is not written to distributed evidence; only its length, a 16-hex
    SHA-256 and whether it reports a missing key, which is what the share-point diagnosis needs."""
    return {"length": len(text), "sha256_16": hashlib.sha256(text.encode("utf-8")).hexdigest()[:16],
            "no_such_key": "No such key" in text}


def read_share_point(name: str, index: int) -> tuple[dict, dict]:
    """R4.2 (A4R4-M1): read ONE share point's whole record (no key filter, so the real attribute form is seen).
    The returned record holds only: rc, the attribute key NAMES present, for each accepted path key its masked
    value(s), the count of unparsed lines and a digest of stderr (R4.3: never its text). Never the share point name
    or a home path."""
    result = run(["dscl", ".", "-read", "/SharePoints/" + name])
    record: dict = {"index": index, "name_sha256_16": hashlib.sha256(name.encode("utf-8")).hexdigest()[:16],
                    "rc": result["rc"], "stderr": text_digest(result["stderr"]), "unparsed_lines": 0}
    keys: list[str] = []
    values: dict[str, list[str]] = {}
    key = None
    for line in result["stdout"].splitlines():
        if line.startswith(" ") and key is not None:
            if key in SHARE_PATH_KEYS and line.strip():
                values[key].append(line.strip())
            continue
        match = re.match(r"^((?:dsAttrType[A-Za-z]+:)?[A-Za-z0-9_.-]+):(?: (.*))?$", line)
        if not match:
            key = None
            record["unparsed_lines"] += 1
            continue
        key = match.group(1)
        keys.append(key)
        if key in SHARE_PATH_KEYS:
            values.setdefault(key, [])
            if match.group(2) and match.group(2).strip():
                values[key].append(match.group(2).strip())
    record["keys"] = sorted(set(keys))
    record["path_values"] = {k: [mask_path(v) for v in vs] for k, vs in sorted(values.items())}
    return record, values


def check_share_points(sink: list) -> list:
    """R4 (F-RVSA5-04), R4.2 (A4R4-M1): tolerating group 701 needs every share point to export neither '/', nor an
    ancestor of the base, nor the base or anything under it, compared after realpath and case-folding (APFS is
    case-insensitive by default). Exactly one distinct, non-empty, absolute value is accepted per share point;
    absent, empty, multi-valued, conflicting or unreadable values are STOP 1. Each record is appended to ``sink``
    BEFORE it is judged, so the evidence shows what was read even after a STOP."""
    if ACTIVE_BASE is None:
        raise Stop(1, "share-point check without a validated base")
    real_base = os.path.realpath(ACTIVE_BASE)
    protected = {os.path.realpath(p).casefold() for p in ancestors(real_base)}
    listed = run(["dscl", ".", "-list", "/SharePoints"])
    if listed["rc"] != 0:
        raise Stop(1, f"dscl could not list /SharePoints: rc {listed['rc']}")
    names = [line.strip() for line in listed["stdout"].splitlines() if line.strip()]
    sink.append({"listed": len(names)})
    for index, name in enumerate(names, 1):
        record, values = read_share_point(name, index)
        sink.append(record)
        label = f"share point #{index} ({record['name_sha256_16']})"
        if record["rc"] != 0:
            raise Stop(1, f"{label}: dscl could not read it: rc {record['rc']}")
        if record["unparsed_lines"]:  # R4.3 (F-RVSA7-02): an unrecognized line could hide a second value
            raise Stop(1, f"{label}: {record['unparsed_lines']} dscl line(s) not recognized; the record is not trusted")
        found = [v for k in SHARE_PATH_KEYS for v in values.get(k, [])]
        if not found:
            raise Stop(1, f"{label}: no exported path under any of {list(SHARE_PATH_KEYS)}; keys seen {record['keys']}")
        if len(set(found)) != 1 or any(len(values.get(k, [])) > 1 for k in SHARE_PATH_KEYS):
            raise Stop(1, f"{label}: exported path is ambiguous ({len(found)} values)")
        exported = found[0]
        if not exported.startswith("/") or "\x00" in exported:
            raise Stop(1, f"{label}: exported path {mask_path(exported)!r} is not an absolute path")
        target = os.path.realpath(exported)
        record["realpath"] = mask_path(target)
        folded = target.casefold()
        record["realpath_class"] = ("protected" if folded in protected else
                                    "base-or-under" if folded.startswith(real_base.casefold() + "/") else "other")
        if folded in protected or folded.startswith(real_base.casefold() + "/"):
            raise Stop(1, f"{label} exports {mask_path(target)}: '/', an ancestor of the base, the base or under it")
        record["result"] = "OK"
    return sink


def check_paths_for_groups(paths: list[str], gids: list[int], names: list[str]) -> list[dict]:
    """R-3.2 and R-3.3 (F-RVSA5-01): no path is owned by a tolerated group with the group-write bit, and no ACL
    entry names a tolerated group (by name or gid) with ANY allow right; `everyone` is always included. A path
    that cannot be read, or whose ACL cannot be read, is STOP 1."""
    idents = set(names) | {str(g) for g in gids} | {"everyone", "12"}
    findings, records = [], []
    for path in paths:
        try:
            st = os.lstat(path)
        except OSError as error:
            raise Stop(1, f"cannot lstat {path}: {errno_mod.errorcode.get(error.errno, error.errno)}")
        acl = acl_text(path)
        if acl["rc"] != 0:
            raise Stop(1, f"ACL of {path} could not be read: rc {acl['rc']}")
        if st.st_gid in gids and st.st_mode & 0o020:
            findings.append({"path": path, "kind": "group-write bit", "gid": st.st_gid})
        for line in acl["text"].splitlines():
            match = re.match(r"\s*\d+:\s+(\S+)\s+(inherited\s+)?(allow|deny)\s+(\S+)", line)
            if match and match.group(3) == "allow" and match.group(1).split(":")[-1] in idents:
                findings.append({"path": path, "kind": "acl", "entry": line.strip()})
        records.append({"path": path, "gid": st.st_gid, "mode": oct(stat.S_IMODE(st.st_mode))})
    if findings:
        raise Stop(1, "a tolerated group has a route to a right: " + json.dumps(findings, sort_keys=True))
    return records


def verify_identities(paths: list[str], where: str) -> dict:
    """R4 (N-3 phase 2; F-RVSA5-02): re-derive both accounts' groups and re-check every condition at `where`
    (accounts, setup, each case tree right after build_case_tree(), before teardown). Any failure or change is
    STOP 1. The record is kept in IDENTITY_CHECKS before any STOP, so the evidence shows what failed."""
    record: dict = {"where": where, "utc": now(), "paths": list(paths)}
    IDENTITY_CHECKS.append(record)
    try:
        groups = {}
        for name in (SVC, OTHER):
            listed = run(["id", "-G", name])
            if listed["rc"] != 0:
                raise Stop(1, f"cannot list the groups of {name}: rc {listed['rc']}")
            groups[name] = sorted(int(x) for x in listed["stdout"].split())
        record["groups"] = groups
        primary = {SVC: gid_of(SVC), OTHER: gid_of(OTHER)}
        if primary[SVC] in groups[OTHER] or primary[OTHER] in groups[SVC]:
            raise Stop(1, "an account is in the other's primary group (issued rule: the second UID has the service group)")
        shared = sorted(set(groups[SVC]) & set(groups[OTHER]))
        record["shared"] = shared
        if system() != "macos":
            if shared:
                raise Stop(1, "the two accounts share a group: " + ", ".join(map(str, shared)))
            record["result"] = "OK"
            return record
        machine = platform.machine()
        expected = sorted(g for g, entry in TOLERATED_GROUPS.items() if machine in entry[1])
        record["machine"], record["expected_shared"] = machine, expected
        for name in (SVC, OTHER):
            if sorted(set(groups[name]) - {primary[name]}) != expected:
                raise Stop(1, f"{name}: groups {groups[name]} are not exactly its own group plus {expected}")
            sudo = run(["sudo", "-n", "-l", "-U", name])
            if "not allowed" not in sudo["stdout"] + sudo["stderr"]:
                raise Stop(1, f"{name}: sudo -l does not show 'not allowed'")
            for group in FORBIDDEN_GROUPS:
                member = run(["dsmemberutil", "checkmembership", "-U", name, "-G", group])
                if member["rc"] != 0 or "is not a member" not in member["stdout"]:
                    raise Stop(1, f"{name}: membership of {group} not shown absent: {member['stdout'].strip()}")
        record["definitions"] = check_group_definitions(shared, machine)
        if 701 in shared:
            check_share_points(record.setdefault("share_points", []))
        names = [TOLERATED_GROUPS[g][0] for g in shared]
        record["paths_checked"] = check_paths_for_groups(list(paths), shared, names)
        record["result"] = "OK"
        return record
    except Stop as stop:
        record["result"], record["stop"] = "STOP", str(stop)
        raise


def account_record(name: str, log: list) -> dict:
    """UID, groups and the proof that the account has no administrator rights."""
    result = as_account(name, "id")
    sudo = run(["sudo", "-n", "-l", "-U", name])
    log.append(sudo)
    no_sudo = "not allowed" in (sudo["stdout"] + sudo["stderr"]) or sudo["rc"] != 0 and "may run" not in sudo["stdout"]
    admin = None
    if system() == "macos":
        member = run(["dsmemberutil", "checkmembership", "-U", name, "-G", "admin"])
        log.append(member)
        admin = "is a member" in member["stdout"] and "not a member" not in member["stdout"]
    elif system() == "linux":
        groups = run(["id", "-nG", name])
        log.append(groups)
        admin = bool({"sudo", "wheel", "admin", "root"} & set(groups["stdout"].split()))
    record = {"name": name, "uid": result.get("uid"), "gid": result.get("gid"), "groups": result.get("groups", []),
              "group_names": group_record(result.get("groups", [])) if result.get("ok") else [],
              "no_sudo": bool(no_sudo), "admin_group": admin, "interpreter_usable": result.get("ok") is True}
    if not record["interpreter_usable"]:
        # R2 (G-1): record the raw failure and a classified diagnosis before the STOP
        diagnosis = access_diagnosis(name)
        log.append({"account_record": record, "act_result": result, "diagnosis": diagnosis})
        raise Stop(1, f"the interpreter cannot be run as {name}: {diagnosis['category']}")
    log.append({"account_record": record})
    if not record["no_sudo"] or admin:
        raise Stop(1, f"{name} has sudo or administrator rights; results would be meaningless")
    return record


def delete_accounts(log: list) -> None:
    for name in (SVC, OTHER):
        if system() == "linux":
            log.append(run(["userdel", name]))
            log.append(run(["groupdel", name]))
        elif system() == "macos":
            log.append(run(["dscl", ".", "-delete", "/Users/" + name]))
            log.append(run(["dscl", ".", "-delete", "/Groups/" + name]))


def rename_semantics(root: str) -> dict:
    """R4.3 (A5M-S1) DIAGNOSTIC ONLY: what the second UID can do in a directory, by the parent's mode or ACL and by the
    mode of the entry it acts on. Each row records ok and errno. It never decides CAPABLE, a case or a STOP; its
    only purpose is to show natively which rights macOS and Linux require for a directory rename."""
    rows = []
    make_dir(root, None, 0o755)
    layouts = []
    open_parent = os.path.join(root, "parent-0777")
    make_dir(open_parent, None, 0o777)
    layouts.append(("parent 0777, no ACL", open_parent))
    acl_parent = os.path.join(root, "parent-0755-acl")
    make_dir(acl_parent, None, 0o755)
    if system() == "macos":
        acl = run(["chmod", "+a", OTHER + " allow search,delete_child,add_subdirectory", acl_parent])
    else:
        acl = run(["setfacl", "-m", "u:" + OTHER + ":rwx", acl_parent])
    layouts.append(("parent 0755 + allow entry for the second UID (as 1-b)", acl_parent))
    for label, parent in layouts:
        for mode in (0o700, 0o711, 0o722, 0o733, 0o777):  # 0722: write without search (RV-SA8, F-RVSA8-02)
            moved = os.path.join(parent, f"dir-{mode:o}")
            make_dir(moved, SVC, mode)
            result = as_account(OTHER, "rename", moved, moved + ".renamed")
            rows.append({"parent": label, "op": "rename directory (service-owned)", "entry_mode": oct(mode),
                         "ok": result.get("ok"), "errname": result.get("errname")})
        member = os.path.join(parent, "file-600")
        make_file(member, SVC, 0o600)
        result = as_account(OTHER, "rename", member, member + ".renamed")
        rows.append({"parent": label, "op": "rename file (service-owned)", "entry_mode": "0o600",
                     "ok": result.get("ok"), "errname": result.get("errname")})
        empty = os.path.join(parent, "empty-700")
        make_dir(empty, SVC, 0o700)
        result = as_account(OTHER, "rmdir", empty)
        rows.append({"parent": label, "op": "rmdir empty directory (service-owned)", "entry_mode": "0o700",
                     "ok": result.get("ok"), "errname": result.get("errname")})
        result = as_account(OTHER, "mkdir", os.path.join(parent, "planted"))
        rows.append({"parent": label, "op": "mkdir", "entry_mode": None,
                     "ok": result.get("ok"), "errname": result.get("errname")})
    return {"acl_set_rc": acl["rc"], "rows": rows,
            "note": "diagnostic only; never a pass, a fail or a STOP; see CC-SA-R4.3 A5M-S1"}


def accounts_absent() -> dict:
    """A5L-O1: after delete_accounts(), show that neither test account nor its group still exists.
    Linux: the NSS lookups pwd.getpwnam / grp.getgrnam must raise KeyError. macOS: the local directory node is the
    authority: `dscl . -read /Users/<n>` and `/Groups/<n>` must fail with eDSRecordNotFound. Any other answer,
    including a lookup error, is 'present' or 'unverified', and the account is NOT shown absent (fail-closed)."""
    import grp  # POSIX only
    import pwd  # POSIX only

    out: dict = {}
    for name in (SVC, OTHER):
        record: dict = {}
        if system() == "macos":
            for kind in ("Users", "Groups"):
                result = run(["dscl", ".", "-read", "/" + kind + "/" + name, "RecordName"])
                text = result["stdout"] + result["stderr"]
                record[kind.lower()] = ("absent" if result["rc"] != 0 and "eDSRecordNotFound" in text
                                        else "present" if result["rc"] == 0 else "unverified")
        else:
            for kind, lookup in (("users", pwd.getpwnam), ("groups", grp.getgrnam)):
                try:
                    lookup(name)
                    record[kind] = "present"
                except KeyError:
                    record[kind] = "absent"
                except Exception as error:  # an NSS failure is never "absent"
                    record[kind] = "unverified: " + type(error).__name__
        out[name] = record
    out["all_absent"] = all(value == "absent" for name in (SVC, OTHER) for value in out[name].values())
    return out


def uid_of(name: str) -> int:
    import pwd  # POSIX only

    return pwd.getpwnam(name).pw_uid


def gid_of(name: str) -> int:
    import grp  # POSIX only

    return grp.getgrnam(name).gr_gid


# --- file-system records -----------------------------------------------------------------------------------------

def ancestors(path: str) -> list[str]:
    """'/', then every component down to and including ``path``."""
    parts = [p for p in path.split("/") if p]
    out = ["/"]
    for index in range(len(parts)):
        out.append("/" + "/".join(parts[: index + 1]))
    return out


def acl_text(path: str) -> dict:
    if system() == "macos":
        record = run(["ls", "-lde", path])
    else:
        record = run(["getfacl", "--absolute-names", "-p", path])
    return {"argv": record["argv"], "rc": record["rc"], "text": record["stdout"], "stderr": record["stderr"]}


def path_record(path: str) -> dict:
    st = os.lstat(path)
    return {"path": path, "st_dev": st.st_dev, "st_ino": st.st_ino, "uid": st.st_uid, "gid": st.st_gid,
            "mode": oct(stat.S_IMODE(st.st_mode)), "type": "dir" if stat.S_ISDIR(st.st_mode) else
            "link" if stat.S_ISLNK(st.st_mode) else "file", "acl": acl_text(path), "mount": mount_record(path)}


def snapshot(root: str) -> list[dict]:
    """Every entry below ``root`` (symbolic links not followed): identity, owner, mode, links and content hash."""
    entries = []
    for current, dirs, files in os.walk(root, followlinks=False):
        for name in sorted(dirs) + sorted(files):
            full = os.path.join(current, name)
            st = os.lstat(full)
            item = {"rel": os.path.relpath(full, root), "st_dev": st.st_dev, "st_ino": st.st_ino, "uid": st.st_uid,
                    "mode": oct(stat.S_IMODE(st.st_mode)), "nlink": st.st_nlink, "size": st.st_size}
            if stat.S_ISREG(st.st_mode):
                with open(full, "rb") as handle:
                    item["sha256"] = hashlib.sha256(handle.read()).hexdigest()
            elif stat.S_ISLNK(st.st_mode):
                item["link"] = os.readlink(full)
            entries.append(item)
        dirs.sort()
    return entries


# --- mounts and volume ownership (V-1, V-3, V-4) -----------------------------------------------------------------

def _linux_mount(path: str) -> dict:
    st = os.stat(path)
    want = f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"
    best = None
    with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            left, _, right = line.partition(" - ")
            fields = left.split()
            if len(fields) < 6 or fields[2] != want:
                continue
            mount_point = fields[4]
            if path == mount_point or path.startswith(mount_point.rstrip("/") + "/"):
                if best is None or len(mount_point) > len(best["mount_point"]):
                    rparts = right.split()
                    best = {"mount_point": mount_point, "mount_options": fields[5],
                            "fstype": rparts[0] if rparts else "", "source": rparts[1] if len(rparts) > 1 else "",
                            "super_options": rparts[2] if len(rparts) > 2 else "", "device": want}
    return best or {"device": want, "unresolved": True}


def _macos_mount(path: str) -> dict:
    df = run(["df", "-P", path])
    lines = df["stdout"].strip().splitlines()
    # F-RVSA2-03: "df -P" has six columns; the mount point (last) may contain spaces
    fields = lines[-1].split(None, 5) if len(lines) >= 2 else []
    mount_point = fields[5] if len(fields) == 6 else ""
    mount_line = ""
    for line in run(["mount"])["stdout"].splitlines():
        if " on " + mount_point + " (" in line:
            mount_line = line
    info = run(["diskutil", "info", mount_point])["stdout"] if mount_point else ""
    return {"mount_point": mount_point, "mount_line": mount_line, "diskutil_info": info,
            "v1": interpret_v1(mount_line, info)}


def mount_record(path: str) -> dict:
    if system() == "linux":
        return _linux_mount(path)
    if system() == "macos":
        return _macos_mount(path)
    return {"unsupported": True}


def interpret_v1(mount_line: str, diskutil_info: str) -> str:
    """V-1 (macOS): 'enforced', 'ignored' or 'unverified'. Anything unclear or contradictory is 'unverified'."""
    if not mount_line.strip() or not diskutil_info.strip():
        return "unverified"
    options = mount_line.rsplit("(", 1)[-1] if "(" in mount_line else ""
    noowners = re.search(r"(^|[ ,(])noowners([ ,)]|$)", options) is not None
    match = re.search(r"^\s*Owners:\s*(Enabled|Disabled)\s*$", diskutil_info, re.MULTILINE)
    if match is None:
        return "unverified"
    enabled = match.group(1) == "Enabled"
    if enabled and not noowners:
        return "enforced"
    if not enabled and noowners:
        return "ignored"
    return "unverified"


def v3_behaviour(directory_owned_by_other: str, pythonpath: str = "") -> dict:
    """V-3: a file created by the second UID must be seen by the service UID as owned by the second UID.

    ``directory_owned_by_other`` must be owned by the second UID with mode 0711, so the service UID can stat the
    file without being able to list or change the directory.
    """
    target = os.path.join(directory_owned_by_other, "v3-probe")
    created = as_account(OTHER, "create", target)
    seen = as_account(SVC, "stat", target) if created.get("ok") else {"ok": False}
    seen_root = os.lstat(target).st_uid if created.get("ok") else None
    other_uid = uid_of(OTHER)
    enforced = bool(created.get("ok")) and seen.get("st_uid") == other_uid and seen_root == other_uid
    return {"created": created, "seen_by_svc": seen, "seen_by_root_uid": seen_root, "other_uid": other_uid,
            "result": "enforced" if enforced else "not-enforced-or-unverified"}


# --- ACL operator check ------------------------------------------------------------------------------------------

def operator_acl_check(paths: list[str]) -> list[dict]:
    """List every ACL entry that lets an identity other than the service UID or root alter a path.

    On macOS it reads ``ls -lde`` lines ``N: <identity> [inherited] allow <rights>``. On Linux it reads named
    ``user:``/``group:`` entries of ``getfacl`` and reports whether the mask leaves them effective. It is the
    operating procedure of issued 40_... section 3, not a RIG Sentinel control.
    """
    findings = []
    for path in paths:
        record = acl_text(path)
        if record["rc"] != 0:  # R4 (F-RVSA5-01): an ACL that cannot be read is never "no ACL"
            raise Stop(1, f"ACL of {path} could not be read: rc {record['rc']}")
        text = record["text"]
        if system() == "macos":
            for line in text.splitlines():
                match = re.match(r"\s*\d+:\s+(\S+)\s+(inherited\s+)?(allow|deny)\s+(\S+)", line)
                if not match or match.group(3) != "allow":
                    continue
                identity = match.group(1).split(":")[-1]
                rights = set(match.group(4).split(","))
                if identity in ("everyone", "12"):  # R4 (F-RVSA5-01): any allow right for everyone is reported
                    findings.append({"path": path, "identity": identity, "inherited": bool(match.group(2)),
                                     "rights": sorted(rights)})
                    continue
                if identity in (SVC, "root") or not rights & set(MACOS_DANGEROUS_RIGHTS):
                    continue
                findings.append({"path": path, "identity": identity, "inherited": bool(match.group(2)),
                                 "rights": sorted(rights)})
        else:
            mask = None
            for line in text.splitlines():
                if line.startswith("mask::"):
                    mask = line.split("::", 1)[1][:3]
            for line in text.splitlines():
                match = re.match(r"(user|group):([^:]+):([rwx-]{3})", line)
                if not match or match.group(2) in (SVC, "root"):
                    continue
                perms = match.group(3)
                effective = "".join(p if (mask is None or mask[i] != "-") else "-" for i, p in enumerate(perms))
                if "w" in perms or "x" in perms:
                    findings.append({"path": path, "identity": match.group(2), "kind": match.group(1),
                                     "perms": perms, "mask": mask, "effective": effective})
    return findings


# --- evidence ----------------------------------------------------------------------------------------------------

def git_record(repo: str) -> dict:
    # F-RVSA2-05: storage_errors.py holds the codes C2 reports. No writer module exists in Stage A
    # (recover() is not implemented); one would be added here in Stage B.
    files = ["src/rig_sentinel/audit/safepath.py", "src/rig_sentinel/audit/storage_errors.py"]
    files += ["scripts/native_ds/" + n for n in EXPECTED_FILES]
    files += [".github/workflows/ci-sc-c4-01-stage-a.yml", ".github/workflows/ci-sc-c4-01-stage-a-macos-arm64.yml"]
    head = run(["git", "-C", repo, "-c", "safe.directory=*", "rev-parse", "HEAD"])
    blobs = run(["git", "-C", repo, "-c", "safe.directory=*", "ls-files", "-s", "--", *files])
    return {"commit": head["stdout"].strip(), "blobs": blobs["stdout"].splitlines()}


def environment_record() -> dict:
    return {"utc": now(), "system": system(), "platform": platform.platform(), "machine": platform.machine(),
            "python": sys.version, "python_executable": sys.executable, "euid": os.geteuid()}


def write_json(directory: str, name: str, data: object) -> str:
    os.makedirs(directory, exist_ok=True)
    target = os.path.join(directory, name)
    with open(target, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(data, handle, indent=2, sort_keys=True, default=str)
        handle.write("\n")
    return target


def copy_source(repo: str, base: str) -> str:
    """A root-owned, world-readable copy of ``src`` that both accounts can import (no write access for them)."""
    target = os.path.join(base, "src")
    if os.path.exists(target):
        shutil.rmtree(target)
    shutil.copytree(os.path.join(repo, "src"), target, ignore=shutil.ignore_patterns("__pycache__"))
    for current, dirs, files in os.walk(target):
        os.chown(current, 0, 0)
        os.chmod(current, 0o755)
        for name in files:
            full = os.path.join(current, name)
            os.chown(full, 0, 0)
            os.chmod(full, 0o644)
    return target


def make_dir(path: str, owner: str | None, mode: int) -> None:
    os.mkdir(path)
    uid = uid_of(owner) if owner else 0
    gid = gid_of(owner) if owner else 0
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def make_file(path: str, owner: str, mode: int, data: bytes = b'{"seq":1}\n') -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    os.write(fd, data)
    os.close(fd)
    os.chown(path, uid_of(owner), gid_of(owner))
    os.chmod(path, mode)


def build_case_tree(base: str, case: str) -> dict:
    """<base>/cases/<case>/p (root 0755) / audit (svc 0700) / CHAIN (svc 0700) / MEMBER (svc 0600);
    CHAIN_EMPTY (svc 0700, empty); <base>/cases/<case>/o (other 0700) as the second UID's own scratch space."""
    cases = os.path.join(base, "cases")
    if not os.path.isdir(cases):
        make_dir(cases, None, 0o755)
    case_dir = os.path.join(cases, case)
    if os.path.lexists(case_dir):
        shutil.rmtree(case_dir)
    make_dir(case_dir, None, 0o755)
    parent = os.path.join(case_dir, "p")
    make_dir(parent, None, 0o755)
    audit = os.path.join(parent, "audit")
    make_dir(audit, SVC, 0o700)
    chain = os.path.join(audit, CHAIN)
    make_dir(chain, SVC, 0o700)
    make_file(os.path.join(chain, MEMBER), SVC, 0o600)
    make_dir(os.path.join(audit, CHAIN_EMPTY), SVC, 0o700)
    scratch = os.path.join(case_dir, "o")
    make_dir(scratch, OTHER, 0o700)
    make_dir(os.path.join(scratch, "fake"), OTHER, 0o700)
    tree = {"case_dir": case_dir, "parent": parent, "audit": audit, "chain": chain, "scratch": scratch}
    # R4 (F-RVSA5-02): R-3 on this case's tree and its ancestors, before any DS operation of the case
    verify_identities(ancestors(chain) + [os.path.join(chain, MEMBER), os.path.join(audit, CHAIN_EMPTY), scratch,
                                          os.path.join(scratch, "fake")], "case " + case)
    return tree


def tree_paths(root: str) -> list[str]:
    """R4: ``root`` and every directory and file below it (no link followed), for verify_identities()."""
    out = [root]
    for current, dirs, files in os.walk(root, followlinks=False):
        out += [os.path.join(current, n) for n in sorted(dirs) + sorted(files)]
    return out


def traversal_problems(path: str) -> list[str]:
    """Ancestors above ``path`` that a non-privileged second UID could not traverse (invalidates DS-1/DS-2)."""
    problems = []
    for item in ancestors(path)[:-1]:
        if not os.lstat(item).st_mode & 0o001:
            problems.append(item)
    return problems


def ds1_attempts(tree: dict, pythonpath: str = "") -> list[dict]:
    """DS-1 procedure as the second UID: rename, replace and remove the chain directory and audit-root entries;
    plant a member and an entry. Each result is the real errno of the attempt."""
    audit, chain, scratch = tree["audit"], tree["chain"], tree["scratch"]
    return [
        as_account(OTHER, "rename", chain, os.path.join(audit, "chain-" + "f" * 32)),
        as_account(OTHER, "rename", os.path.join(scratch, "fake"), chain),
        as_account(OTHER, "unlink", os.path.join(chain, MEMBER)),
        as_account(OTHER, "rmdir", os.path.join(audit, CHAIN_EMPTY)),
        as_account(OTHER, "create", os.path.join(chain, "seg-000099.jsonl")),
        as_account(OTHER, "mkdir", os.path.join(audit, "chain-" + "e" * 32)),
    ]


def all_refused(attempts: list[dict]) -> bool:
    return all(a.get("ok") is False and not a.get("harness_error") and a.get("errname") in ("EACCES", "EPERM")
               for a in attempts)


def evaluate(case: str, expected: str, observed: dict, as_expected: bool, stop: Stop | None = None) -> dict:
    return {"case": case, "expected": expected, "observed": observed,
            "result": "STOP" if stop else "AS_EXPECTED" if as_expected else "NOT_AS_EXPECTED",
            "stop": str(stop) if stop else None, "utc": now()}


def main_act(argv: list[str]) -> int:
    print(json.dumps(_act(argv[0], argv[1:]), sort_keys=True))
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "act":
        sys.exit(main_act(sys.argv[2:]))
    print("ds_common.py is a library; only the 'act' entry point is runnable", file=sys.stderr)
    sys.exit(2)
