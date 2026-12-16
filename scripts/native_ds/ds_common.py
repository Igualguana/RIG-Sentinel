"""Shared helpers for the SC-C4-01 Stage A native harness (CC-SA, W-2).

The harness is NOT a pytest suite. It is run only by explicit path from the two Stage A workflows, and no file in
this directory may be named ``test_*.py``, ``*_test.py`` or ``conftest.py`` (isolation rules I-1 ... I-6).

Roles:
* the orchestrating scripts run as root (``sudo -n``) on a disposable CI runner, for setup only;
* every attempt that measures access runs as one of two dedicated, non-administrator accounts, through
  ``sudo -n -u <account>`` and the ``act`` entry point of this module;
* the service UID is ``rsds_svc``; the second UID is ``rsds_other``. They share no group.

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


def default_base() -> str:
    """A canonical base path whose ancestors are root-owned and not group- or world-writable."""
    return "/private/var/rig_ds" if system() == "macos" else "/opt/rig_ds"


BASE_NAME = "rig_ds"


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
    return base


def now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def require_root() -> None:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise Stop(1, "the orchestrator must run as root through sudo -n on the runner")


# --- commands ----------------------------------------------------------------------------------------------------

def run(argv: list[str], *, check: bool = False, timeout: int = 120, env: dict | None = None) -> dict:
    """Run a command without a shell; return a record with argv, return code and output."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)
        record = {"argv": argv, "rc": proc.returncode, "stdout": proc.stdout[-20000:], "stderr": proc.stderr[-20000:]}
    except FileNotFoundError:
        record = {"argv": argv, "rc": 127, "stdout": "", "stderr": "command not found"}
    except subprocess.TimeoutExpired:
        record = {"argv": argv, "rc": 124, "stdout": "", "stderr": "timeout"}
    if check and record["rc"] != 0:
        raise Stop(1, f"command failed: {' '.join(argv)}: {record['stderr'].strip()[:500]}")
    return record


def as_account(account: str, op: str, *args: str, pythonpath: str = "") -> dict:
    """Run one ``act`` operation as ``account`` and return its JSON result (never raises for a refusal)."""
    argv = ["sudo", "-n", "-u", account, "env", "-i", "PYTHONDONTWRITEBYTECODE=1"]
    if pythonpath:
        argv.append("PYTHONPATH=" + pythonpath)
    argv += [sys.executable, os.path.join(HARNESS_DIR, "ds_common.py"), "act", op, *args]
    record = run(argv)
    try:
        result = json.loads(record["stdout"].strip().splitlines()[-1])
    except (IndexError, ValueError):
        result = {"op": op, "ok": False, "harness_error": True, "rc": record["rc"], "stderr": record["stderr"][-2000:]}
    result["account"] = account
    return result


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


def create_accounts(log: list) -> dict:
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
    if set(ids[SVC]["groups"]) & set(ids[OTHER]["groups"]):
        raise Stop(1, "the two accounts share a group")
    return ids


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
              "no_sudo": bool(no_sudo), "admin_group": admin, "interpreter_usable": result.get("ok") is True}
    if not record["interpreter_usable"]:
        raise Stop(1, f"the interpreter cannot be run as {name}")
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
        text = acl_text(path)["text"]
        if system() == "macos":
            for line in text.splitlines():
                match = re.match(r"\s*\d+:\s+(\S+)\s+(inherited\s+)?(allow|deny)\s+(\S+)", line)
                if not match or match.group(3) != "allow":
                    continue
                identity = match.group(1).split(":")[-1]
                rights = set(match.group(4).split(","))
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
    return {"case_dir": case_dir, "parent": parent, "audit": audit, "chain": chain, "scratch": scratch}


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
