"""Setup and teardown for the SC-C4-01 Stage A harness (CC-SA, W-5).

``setup`` (as root on a disposable runner): checks the base directory and every ancestor (root-owned, not group-
or world-writable, canonical, traversable), creates the two non-administrator accounts, copies ``src`` to a
root-owned readable place, and records owner, mode, ACL, filesystem type, mount options and real ownership (V-3,
plus V-4 on Linux and V-1 on macOS) for the base and **every ancestor** (RV-SA1 F-RVSA1-04).

``teardown`` removes the accounts, detaches any harness disk image and deletes the base directory (only if it is a
real, root-owned directory) and, on Linux, the empty harness parent.

R3: nothing is created, removed or changed before every ancestor has been checked (F-RVSA3-01); see
``ds_common.preflight_base`` and ``ds_common.prepare_base``.

    sudo -n "$(command -v python)" scripts/native_ds/ds_setup.py setup --repo "$PWD" --evidence <dir>
    sudo -n "$(command -v python)" scripts/native_ds/ds_setup.py teardown --evidence <dir>
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ds_common as c  # noqa: E402


def setup(repo: str, evidence: str, base: str) -> dict:
    c.require_root()
    if c.system() not in ("linux", "macos"):
        raise c.Stop(2, "Stage A evidence is native Linux or macOS only (N-6)")
    log: list = []
    record: dict = {"environment": c.environment_record(), "git": c.git_record(repo), "base": base}
    record["base_prepare"] = c.prepare_base(base, fresh=True)  # R3: check first; STOP 4 changes nothing
    if os.path.realpath(base) != base:
        raise c.Stop(4, "the base path is not canonical")
    record["ancestors"] = [c.path_record(p) for p in c.ancestors(base)]
    bad = [r["path"] for r in record["ancestors"] if r["uid"] != 0 or int(r["mode"], 8) & 0o022]
    if bad:
        raise c.Stop(4, "base ancestors not root-owned or group/world-writable: " + ", ".join(bad))
    if c.traversal_problems(os.path.join(base, "x")):
        raise c.Stop(1, "the second UID could not traverse the base path; DS results would be invalid")
    record["staged_harness"] = c.stage_harness(base)  # R2 (P-1): before any account runs anything
    record["accounts"] = c.create_accounts(log, c.ancestors(base) + [os.path.join(base, "harness"),
                                                          record["staged_harness"]])
    record["src"] = c.copy_source(repo, base)
    # R4 (F-RVSA5-02): R-3 again once the source copy exists (base, harness, the whole <base>/src)
    c.verify_identities(c.ancestors(base) + c.tree_paths(os.path.join(base, "harness")) + c.tree_paths(record["src"]),
                        "setup")
    record["identity_checks"] = c.IDENTITY_CHECKS
    vdir = os.path.join(base, "v3")
    c.make_dir(vdir, c.OTHER, 0o711)
    record["v3_base_volume"] = c.v3_behaviour(vdir)
    shutil.rmtree(vdir)
    if record["v3_base_volume"]["result"] != "enforced":
        raise c.Stop(5, "V-3: real ownership not shown on the base volume")
    if c.system() == "macos":
        states = {r["path"]: r["mount"].get("v1") for r in record["ancestors"]}
        record["v1_ancestors"] = states
        unverified = [p for p, s in states.items() if s != "enforced"]
        if unverified:
            raise c.Stop(5, "V-1: ownership not shown as enforced for: " + ", ".join(unverified))
    record["log"] = log
    record["result"] = "READY"
    return record


def teardown(base: str) -> dict:
    c.require_root()
    log: list = []
    # R4 (R-3.6): the last check, before anything is removed. A STOP is recorded and teardown still cleans up.
    pre_check: dict = {"result": "NOT_RUN", "reason": "the base is absent or not a real directory"}
    try:
        if os.path.isdir(base) and not os.path.islink(base):
            pre_check = c.verify_identities(c.ancestors(base) + c.tree_paths(base), "before teardown")
    except c.Stop as stop:
        pre_check = {"result": "STOP", "stop": str(stop)}
    except Exception as error:  # fail-closed: an unexpected error is a STOP, never a pass
        pre_check = {"result": "STOP", "stop": "pre-teardown check error: " + repr(error)}
    # R4 (F-RVSA4-06): lstat the base before looking at <base>/vo_mnt; detach only below a safe, real directory
    base_record = c._lstat_record(base)
    unsafe = "base not present" if base_record["state"] == "absent" else c._unsafe_reason(base_record)
    for name in ("vo_mnt",):
        mount_point = os.path.join(base, name)
        if c.system() == "macos" and unsafe is None and os.path.isdir(mount_point) and \
                not os.path.islink(mount_point):
            log.append(c.run(["hdiutil", "detach", "-force", mount_point]))
        elif c.system() == "macos":
            log.append({"detach_skipped": unsafe or "no real directory at " + mount_point})
    c.delete_accounts(log)
    accounts = c.accounts_absent()  # A5L-O1: the deletion is shown, not assumed from return codes
    removal = c.remove_base(base)  # R3: lstat first; a link or an unsafe directory is refused, never followed
    still_mounted = [m for m in (os.path.join(base, "vo_mnt"),) if os.path.ismount(m)]
    # cleanup failures stay visible (F-RVSA2-04 extended to teardown): never reported as DONE
    complete = not os.path.lexists(base) and not still_mounted and not removal.get("refused") and \
        not removal.get("parent_left") and accounts["all_absent"]
    return {"log": log, "removal": removal, "removed": not os.path.lexists(base), "still_mounted": still_mounted,
            "accounts_absent": accounts,
            "complete": complete, "pre_teardown_check": pre_check, "identity_checks": c.IDENTITY_CHECKS}


def main() -> int:
    parser = argparse.ArgumentParser(description="SC-C4-01 Stage A setup and teardown")
    parser.add_argument("action", choices=("setup", "teardown"))
    parser.add_argument("--repo", default=".")
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--base", default=None)
    args = parser.parse_args()
    base = args.base or c.default_base()
    try:
        c.validate_base(base)  # F-RVSA2-13: refuse a base the harness could delete by mistake
        if args.action == "setup":
            result = setup(os.path.abspath(args.repo), args.evidence, base)
        else:
            result = teardown(base)
            result["result"] = "DONE" if result["complete"] else "INCOMPLETE"
    except c.Stop as stop:
        result = {"result": "STOP", "stop": str(stop)}
        if isinstance(stop, c.BaseUnsafe):
            result["base_preflight"] = stop.records  # R3: what was checked; nothing was changed
    except Exception:
        result = {"result": "ERROR", "error": traceback.format_exc()[-2000:]}
    # R4 (F-RVSA6-02): every identity check of this process is kept, also after a STOP or an error
    result["identity_checks"] = c.IDENTITY_CHECKS
    c.write_json(args.evidence, args.action + ".json", result)
    print(result["result"], result.get("stop") or result.get("error") or "")
    return 0 if result["result"] in ("READY", "DONE") else 3


if __name__ == "__main__":
    sys.exit(main())
