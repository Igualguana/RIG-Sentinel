"""Setup and teardown for the SC-C4-01 Stage A harness (CC-SA, W-5).

``setup`` (as root on a disposable runner): checks the base directory and every ancestor (root-owned, not group-
or world-writable, canonical, traversable), creates the two non-administrator accounts, copies ``src`` to a
root-owned readable place, and records owner, mode, ACL, filesystem type, mount options and real ownership (V-3,
plus V-4 on Linux and V-1 on macOS) for the base and **every ancestor** (RV-SA1 F-RVSA1-04).

``teardown`` removes the accounts, detaches any harness disk image and deletes the base directory.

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
    if os.path.lexists(base):
        shutil.rmtree(base)
    os.makedirs(base, 0o755)
    os.chown(base, 0, 0)
    os.chmod(base, 0o755)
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
    for name in ("vo_mnt",):
        mount_point = os.path.join(base, name)
        if c.system() == "macos" and os.path.isdir(mount_point):
            log.append(c.run(["hdiutil", "detach", "-force", mount_point]))
    c.delete_accounts(log)
    shutil.rmtree(base, ignore_errors=True)
    still_mounted = [m for m in (os.path.join(base, "vo_mnt"),) if os.path.ismount(m)]
    # cleanup failures stay visible (F-RVSA2-04 extended to teardown): never reported as DONE
    return {"log": log, "removed": not os.path.lexists(base), "still_mounted": still_mounted,
            "complete": not os.path.lexists(base) and not still_mounted}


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
    except Exception:
        result = {"result": "ERROR", "error": traceback.format_exc()[-2000:]}
    c.write_json(args.evidence, args.action + ".json", result)
    print(result["result"], result.get("stop") or result.get("error") or "")
    return 0 if result["result"] in ("READY", "DONE") else 3


if __name__ == "__main__":
    sys.exit(main())
