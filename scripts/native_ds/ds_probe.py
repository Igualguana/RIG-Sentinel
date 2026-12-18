"""Capability probe for the SC-C4-01 Stage A harness (CC-SA, W-4). Runs NO test case.

Records, on the runner it is started on, whether every capability the cases need is present (CC-SA section 4):
root through ``sudo -n``; two non-administrator accounts that share no group; the interpreter usable by both;
ACL tools; a test volume (macOS: a disk image attached with ownership on and off); the base directory and its
ancestors (root-owned, not group- or world-writable, filesystem type and options recorded); a working V-3.

A missing capability is STOP 1 for this platform (exit code 3), never a skip. The accounts and images it creates
are removed before it exits. Usage (as root on a disposable runner):

    sudo -n "$(command -v python)" scripts/native_ds/ds_probe.py --repo "$PWD" --evidence <dir>
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ds_common as c  # noqa: E402  (plain script, not a package)


def probe(repo: str, evidence: str, base: str) -> dict:
    log: list = []
    caps: dict = {}
    missing: list[str] = []
    caps["environment"] = c.environment_record()
    caps["git"] = c.git_record(repo)
    if c.system() not in ("linux", "macos"):
        missing.append("platform: Linux or macOS required (N-6)")
        return {"capabilities": caps, "missing": missing, "log": log}
    caps["root_through_sudo"] = os.geteuid() == 0
    if not caps["root_through_sudo"]:
        missing.append("root through sudo -n")
        return {"capabilities": caps, "missing": missing, "log": log}
    base_created: dict = {}  # R3.1 (F-RVSA4-01): never reused for any other result
    image = os.path.join(base, "probe.dmg")
    mount_point = os.path.join(base, "probe_mnt")
    try:
        # R3 (F-RVSA3-01): every ancestor is checked BEFORE the base is created or changed; a refusal creates,
        # removes and changes nothing. R2 (P-1): the harness is staged under the base BEFORE any account runs.
        try:
            prepared = c.prepare_base(base, fresh=False)
        except c.BaseUnsafe as stop:
            caps["base_preflight"] = stop.records
            missing.append("base or its ancestors unsafe: " + stop.reason +
                           "; nothing is created, staged or changed and no account is created")
            return {"capabilities": caps, "missing": missing, "log": log}
        caps["base_prepare"] = prepared
        base_created = prepared["created"]
        caps["staged_harness"] = c.stage_harness(base)
        try:
            assess = c.ancestors(base) + [os.path.join(base, "harness"), caps["staged_harness"]]
            caps["accounts"] = c.create_accounts(log, assess)
        except c.Stop as stop:
            missing.append("accounts: " + stop.reason)
            return {"capabilities": caps, "missing": missing, "log": log}
        caps["base_ancestors"] = [c.path_record(p) for p in c.ancestors(base)]
        bad = [r["path"] for r in caps["base_ancestors"] if r["uid"] != 0 or int(r["mode"], 8) & 0o022]
        if bad:
            missing.append("base ancestors not root-owned or group/world-writable: " + ", ".join(bad))
        if os.path.realpath(base) != base:
            missing.append("base path is not canonical")
        traversal = c.traversal_problems(os.path.join(base, "x"))
        if traversal:
            missing.append("second UID cannot traverse: " + ", ".join(traversal))
        src = c.copy_source(repo, base)
        scratch = os.path.join(base, "probe")
        if os.path.lexists(scratch):
            shutil.rmtree(scratch)
        c.make_dir(scratch, None, 0o755)
        c.make_dir(os.path.join(scratch, "svc"), c.SVC, 0o700)
        c.make_dir(os.path.join(scratch, "other"), c.OTHER, 0o711)  # V-3: the service UID must reach the file
        try:  # R4.3 (A5M-S1, ALT-1): diagnostic matrix; a failure here is recorded, never a capability
            caps["rename_semantics"] = c.rename_semantics(os.path.join(scratch, "semantics"))
        except Exception as error:
            caps["rename_semantics"] = {"error": type(error).__name__ + ": " + str(error)[:200]}
        c2 = c.as_account(c.SVC, "c2open", os.path.join(scratch, "svc"), "-", pythonpath=src)
        caps["c2_importable_as_svc"] = c2
        if not c2.get("ok"):
            missing.append("C2 cannot open a correct audit root as the service UID")
        caps["v3_base_volume"] = c.v3_behaviour(os.path.join(scratch, "other"))
        if caps["v3_base_volume"]["result"] != "enforced":
            missing.append("V-3: ownership not shown on the base volume")
        target = os.path.join(scratch, "svc")
        if c.system() == "linux":
            tools = {t: shutil.which(t) for t in ("setfacl", "getfacl")}
            caps["acl_tools"] = tools
            if not all(tools.values()):
                missing.append("ACL tools setfacl/getfacl not installed")
            else:
                setr = c.run(["setfacl", "-m", "u:" + c.OTHER + ":rwx", target])
                getr = c.acl_text(target)
                caps["acl_effective"] = {"set": setr, "get": getr}
                if setr["rc"] != 0 or ("user:" + c.OTHER) not in getr["text"]:
                    missing.append("POSIX ACLs not usable on the base volume")
                c.run(["setfacl", "-b", target])
            caps["mount_base"] = c.mount_record(base)
        else:
            setr = c.run(["chmod", "+a", c.OTHER + " allow search,delete_child", target])
            getr = c.acl_text(target)
            caps["acl_effective"] = {"set": setr, "get": getr}
            if setr["rc"] != 0 or c.OTHER not in getr["text"]:
                missing.append("macOS ACLs (chmod +a / ls -le) not usable")
            c.run(["chmod", "-N", target])
            caps["volume_tools"] = {t: shutil.which(t) for t in ("hdiutil", "diskutil")}
            os.makedirs(mount_point, 0o755, exist_ok=True)
            created = c.run(["hdiutil", "create", "-size", "16m", "-fs", "APFS", "-volname", "rsdsprobe", image])
            results = {"create": created}
            for owners in ("on", "off"):
                attach = c.run(["hdiutil", "attach", "-nobrowse", "-owners", owners, "-mountpoint", mount_point,
                                image])
                record = c.mount_record(mount_point)
                results["owners_" + owners] = {"attach": attach, "v1": record.get("v1"), "mount": record}
                c.run(["hdiutil", "detach", mount_point])
            caps["disk_image"] = results
            if created["rc"] != 0 or results["owners_on"]["v1"] != "enforced" or \
                    results["owners_off"]["v1"] != "ignored":
                missing.append("disk image with ownership on and off not available or not interpretable (V-1)")
            if os.path.exists(image):
                os.unlink(image)
            shutil.rmtree(mount_point, ignore_errors=True)
    finally:
        # F-RVSA2-04: detach the probe image even after an exception, before anything is deleted; a failure to
        # clean up stays visible as a missing capability (never hidden by ignore_errors).
        caps["cleanup"] = _cleanup(base, mount_point, image, base_created, "base_prepare" in caps, missing, log)
    return {"capabilities": caps, "missing": missing, "log": log}


def _cleanup(base: str, mount_point: str, image: str, base_created: dict, prepared: bool, missing: list,
             log: list) -> dict:
    """Same order as R2 (detach, image, accounts, directories); R3 adds the guard and the created parent."""
    cleanup: dict = {"left": []}
    if not prepared:
        c.delete_accounts(log)
        # R3: the base was never checked as safe, so nothing below it is touched (a link is never followed)
        cleanup["skipped"] = "base not prepared; no path below it was created or removed"
        return cleanup
    if c.system() == "macos" and os.path.ismount(mount_point):
        cleanup["detach"] = c.run(["hdiutil", "detach", "-force", mount_point])
        if os.path.ismount(mount_point):
            missing.append("cleanup: probe image still attached at " + mount_point)
    if os.path.exists(image):
        os.unlink(image)
    c.delete_accounts(log)
    for path in (mount_point, os.path.join(base, "probe"), os.path.join(base, "src"), os.path.join(base, "harness")):
        if not os.path.ismount(path):
            shutil.rmtree(path, ignore_errors=True)
    if base_created.get("base") and not os.path.ismount(mount_point):
        shutil.rmtree(base, ignore_errors=True)
    if base_created.get("parent") and not os.path.lexists(base):
        try:
            os.rmdir(os.path.dirname(base))
        except OSError:
            pass  # reported through "left" below
    left = [p for p in (mount_point, image, os.path.join(base, "probe"), os.path.join(base, "src"),
                        os.path.join(base, "harness")) if os.path.lexists(p)]
    if base_created.get("base") and os.path.lexists(base):
        left.append(base)
    if base_created.get("parent") and os.path.lexists(os.path.dirname(base)):
        left.append(os.path.dirname(base))
    if left:
        missing.append("cleanup: not removed: " + ", ".join(left))
    cleanup["left"] = left
    return cleanup


def main() -> int:
    parser = argparse.ArgumentParser(description="SC-C4-01 Stage A capability probe (no case is run)")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--base", default=None)
    args = parser.parse_args()
    base = args.base or c.default_base()
    try:
        c.validate_base(base)  # F-RVSA2-13
        result = probe(os.path.abspath(args.repo), args.evidence, base)
    except c.Stop as stop:
        result = {"missing": [str(stop)], "capabilities": {}, "log": []}
    except Exception:  # an unexpected error is recorded and fails the job; it is never a pass
        result = {"missing": ["probe error: " + traceback.format_exc()[-2000:]], "capabilities": {}, "log": []}
    result["mode"] = "probe-only"
    result["scope"] = "capability probe for SC-C4-01 Stage A; no DS case was run; not Stage A evidence"
    result["identity_checks"] = c.IDENTITY_CHECKS  # R4: every R-3 verification, OK or STOP
    result["result"] = "CAPABLE" if not result["missing"] else "STOP 1"
    c.write_json(args.evidence, "probe.json", result)
    print(result["result"])
    for item in result["missing"]:
        print("  missing: " + item)
    return 0 if not result["missing"] else 3


if __name__ == "__main__":
    sys.exit(main())
