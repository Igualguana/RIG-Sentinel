"""DS-1 for SC-C4-01 Stage A (CC-SA, W-6): cases 1-a ... 1-g and volume cases VO-1 ... VO-4, with the
positive control and the baseline (issued SC-C4-01 R1, 20_... section 2, 40_... section 4, 45_... section 4).

Every access result is a real attempt by the second UID (``rsds_other``); every C2 result is the real C2 code run
as the service UID (``rsds_svc``). Nothing is inferred from mode bits. Requires ``ds_setup.py setup`` first.

    sudo -n "$(command -v python)" scripts/native_ds/ds1_cases.py --evidence <dir>
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ds_common as c  # noqa: E402


def _snap(tree: dict) -> list:
    return c.snapshot(tree["case_dir"])


def control(base: str, src: str) -> dict:
    """Positive control: the DS-1 attempt succeeds on a directory made writable for the second UID."""
    tree = c.build_case_tree(base, "control")
    os.chmod(tree["audit"], 0o777)
    # R4.3 (A5M-S1, ALT-2): the moved directory is opened too. macOS refused the rename of a 0700 directory owned by
    # the service UID even in a 0777 parent (A-5 Intel, run 50312183716); the control must show the harness CAN
    # detect a successful directory rename by the second UID, whatever the platform needs on the moved directory.
    os.chmod(tree["chain"], 0o777)
    attempt = c.as_account(c.OTHER, "rename", tree["chain"], os.path.join(tree["audit"], "chain-" + "f" * 32))
    return c.evaluate("control", "the second UID's directory rename succeeds when the parent AND the moved directory "
                      "are open (the harness can detect access)", {"attempt": attempt}, attempt.get("ok") is True)


def baseline(base: str, src: str) -> dict:
    tree = c.build_case_tree(base, "baseline")
    opened = c.as_account(c.SVC, "c2open", tree["audit"], c.CHAIN, pythonpath=src)
    return c.evaluate("baseline", "C2 opens a correct audit root and chain directory as the service UID",
                      {"c2": opened, "tree": c.path_record(tree["audit"])}, opened.get("ok") is True)


def case_1a(base: str, src: str, name: str = "1-a", tree: dict | None = None) -> dict:
    tree = tree or c.build_case_tree(base, name)
    if c.traversal_problems(tree["audit"]):
        raise c.Stop(1, f"{name}: the second UID cannot traverse an ancestor; the result would be invalid")
    before = _snap(tree)
    attempts = c.ds1_attempts(tree)
    after = _snap(tree)
    acl = c.operator_acl_check([tree["audit"], tree["chain"], os.path.join(tree["chain"], c.MEMBER)])
    ok = c.all_refused(attempts) and before == after and not acl
    return c.evaluate(name, "mode 0700, no ACL: every attempt by the second UID fails; nothing changes",
                      {"attempts": attempts, "unchanged": before == after, "operator_check": acl}, ok)


def _restore(tree: dict) -> None:
    """Undo any rename the second UID managed, as root, so the next step starts from the same state."""
    moved = os.path.join(tree["audit"], "chain-" + "f" * 32)
    if os.path.isdir(moved) and not os.path.lexists(tree["chain"]):
        os.rename(moved, tree["chain"])


def case_1b(base: str, src: str) -> dict:
    """R4.4 (ALT-4 P-2): three NAMED attempts, each recorded: (i) rename the chain directory; (ii) remove the empty
    chain directory (delete_child); (iii) create a substitute chain directory (add_subdirectory). The gap is shown if
    at least one succeeds; STOP 3 if none does or the operator check misses the entry (proposed 40_ section 4)."""
    tree = c.build_case_tree(base, "1-b")
    entry = c.run(["chmod", "+a", c.OTHER + " allow search,delete_child,add_subdirectory", tree["audit"]])
    acl = c.operator_acl_check([tree["audit"]])  # before the attempts, which may remove an entry
    attempts = {"rename_chain": c.as_account(c.OTHER, "rename", tree["chain"],
                                             os.path.join(tree["audit"], "chain-" + "f" * 32))}
    _restore(tree)
    empty = os.path.join(tree["audit"], c.CHAIN_EMPTY)
    attempts["remove_empty_chain"] = c.as_account(c.OTHER, "rmdir", empty)
    substitute = os.path.join(tree["audit"], "chain-" + "b" * 32)
    attempts["create_substitute_chain"] = c.as_account(c.OTHER, "mkdir", substitute)
    if os.path.isdir(substitute) and not os.path.islink(substitute):  # undo as root before C2 opens
        os.rmdir(substitute)
    if not os.path.lexists(empty):
        c.make_dir(empty, c.SVC, 0o700)
    opened = c.as_account(c.SVC, "c2open", tree["audit"], c.CHAIN, pythonpath=src)
    shown = sorted(name for name, result in attempts.items() if result.get("ok") is True)
    reported = any(f.get("identity") == c.OTHER for f in acl)
    observed = {"set_acl": entry, "attempts": attempts, "gap_shown_by": shown, "c2": opened, "operator_check": acl,
                "macos_major": c.macos_major()}
    if not shown or not reported:
        return c.evaluate("1-b", "gap shown", observed, False,
                          c.Stop(3, "1-b shows no access through rename, removal or creation, or the entry is not "
                                    "reported: the ACL analysis (40_... section 1) is wrong; correct it"))
    return c.evaluate("1-b", "GAP SHOWN (not a success of a control): at least one of rename, removal of the empty "
                      "chain directory or creation of a substitute succeeds although the mode is 0700; C2 still "
                      "opens; the operator check reports the entry", observed,
                      entry["rc"] == 0 and opened.get("ok") is True)


def case_1c(base: str, src: str) -> dict:
    tree = c.build_case_tree(base, "1-c")
    empty = os.path.join(tree["audit"], c.CHAIN_EMPTY)
    entry = c.run(["chmod", "+a", c.OTHER + " allow delete", empty])
    acl = c.operator_acl_check([empty])  # before the attempt, which may remove the directory
    attempt = c.as_account(c.OTHER, "rmdir", empty)
    reported = any(f.get("identity") == c.OTHER for f in acl)
    return c.evaluate("1-c", "as 1-b: the entry on the chain directory itself is reported by the operator check; "
                      "the attempt result is recorded", {"set_acl": entry, "attempt": attempt, "operator_check": acl},
                      entry["rc"] == 0 and reported)


def case_1d(base: str, src: str) -> dict:
    tree = c.build_case_tree(base, "1-d")
    entry = c.run(["chmod", "+a", c.OTHER + " allow add_file,delete,write,file_inherit,directory_inherit",
                   tree["audit"]])
    new_chain = os.path.join(tree["audit"], "chain-" + "d" * 32)
    made = c.as_account(c.SVC, "mkdir", new_chain)
    member = os.path.join(new_chain, c.MEMBER)
    planted = c.as_account(c.SVC, "create", member) if made.get("ok") else {"ok": False}
    acl = c.operator_acl_check([new_chain, member]) if planted.get("ok") else []
    inherited = {f["path"] for f in acl if f.get("identity") == c.OTHER and f.get("inherited")}
    return c.evaluate("1-d", "the inheritable entry is inherited by a new chain directory and member; the operator "
                      "check reports both", {"set_acl": entry, "mkdir": made, "create": planted,
                                             "operator_check": acl},
                      entry["rc"] == 0 and inherited == {new_chain, member})


def case_1e(base: str, src: str) -> dict:
    tree = c.build_case_tree(base, "1-e")
    c.run(["chmod", "+a", c.OTHER + " allow search,delete_child,add_subdirectory", tree["audit"]])
    removed = [c.run(["chmod", "-N", p]) for p in (tree["audit"], tree["chain"])]
    result = case_1a(base, src, "1-e", tree)
    result["observed"]["chmod_N"] = removed
    result["expected"] = "after chmod -N every attempt fails again; no entry is reported"
    return result


def case_1f(base: str, src: str) -> dict:
    tree = c.build_case_tree(base, "1-f")
    entry = c.run(["setfacl", "-m", "u:" + c.OTHER + ":rwx", tree["audit"]])
    os.chmod(tree["audit"], 0o700)
    attempts = c.ds1_attempts(tree)
    opened = c.as_account(c.SVC, "c2open", tree["audit"], c.CHAIN, pythonpath=src)
    acl = c.operator_acl_check([tree["audit"]])
    matched = [f for f in acl if f.get("identity") == c.OTHER]
    # F-RVSA2-02: an empty list (entry not parsed) must not pass by vacuous truth
    ineffective = bool(matched) and all(f.get("effective") == "---" for f in matched)
    return c.evaluate("1-f", "ACL entry, then chmod 0700: every attempt fails because the mask limits the entry",
                      {"set_acl": entry, "attempts": attempts, "c2": opened, "operator_check": acl},
                      entry["rc"] == 0 and c.all_refused(attempts) and ineffective)


def case_1g(base: str, src: str) -> dict:
    tree = c.build_case_tree(base, "1-g")
    os.chmod(tree["audit"], 0o700)
    entry = c.run(["setfacl", "-m", "u:" + c.OTHER + ":rwx", tree["audit"]])
    mode = oct(os.lstat(tree["audit"]).st_mode & 0o777)
    opened = c.as_account(c.SVC, "c2open", tree["audit"], c.CHAIN, pythonpath=src)
    return c.evaluate("1-g", "ACL entry after the mode: the group bits change and C2 refuses with "
                      "UNSAFE_PERMISSIONS", {"set_acl": entry, "mode_after": mode, "c2": opened},
                      entry["rc"] == 0 and opened.get("code") == "unsafe_permissions"
                      and opened.get("label") == "directory:final")


def _image(base: str, owners: str, log: list) -> str:
    image = os.path.join(base, "vo.dmg")
    mount_point = os.path.join(base, "vo_mnt")
    if not os.path.exists(image):
        log.append(c.run(["hdiutil", "create", "-size", "32m", "-fs", "APFS", "-volname", "rsdsvo", image],
                         check=True))
    os.makedirs(mount_point, 0o755, exist_ok=True)
    c.run(["hdiutil", "detach", mount_point])
    log.append(c.run(["hdiutil", "attach", "-nobrowse", "-owners", owners, "-mountpoint", mount_point, image],
                     check=True))
    os.chown(mount_point, 0, 0)
    os.chmod(mount_point, 0o755)
    return mount_point


def case_vo1(base: str, src: str) -> dict:
    log: list = []
    mount_point = _image(base, "on", log)
    v1 = c.mount_record(mount_point)
    vdir = os.path.join(mount_point, "v3")
    c.make_dir(vdir, c.OTHER, 0o711)
    v3 = c.v3_behaviour(vdir)
    tree = c.build_case_tree(mount_point, "vo1")
    one_a = case_1a(mount_point, src, "VO-1/1-a", tree)
    ok = v1.get("v1") == "enforced" and v3["result"] == "enforced" and one_a["result"] == "AS_EXPECTED"
    return c.evaluate("VO-1", "ownership on: V-1 and V-3 agree it is enforced; 1-a holds on the volume",
                      {"v1": v1, "v3": v3, "1-a": one_a, "log": log}, ok)


def case_vo2(base: str, src: str) -> dict:
    log: list = []
    mount_point = _image(base, "off", log)
    v1 = c.mount_record(mount_point)
    refused = v1.get("v1") != "enforced"
    vdir = os.path.join(mount_point, "v3off")
    c.make_dir(vdir, c.OTHER, 0o711)
    v3 = c.v3_behaviour(vdir)
    tree = c.build_case_tree(mount_point, "vo2")
    opened = c.as_account(c.SVC, "c2open", tree["audit"], c.CHAIN, pythonpath=src)
    attempt = c.as_account(c.OTHER, "rename", tree["chain"], os.path.join(tree["audit"], "chain-" + "f" * 32))
    observed = {"v1": v1, "harness_refused_to_go_on": refused, "measurement": {"v3": v3, "c2": opened,
                                                                                "second_uid_rename": attempt},
                "log": log}
    log.append(c.run(["hdiutil", "detach", mount_point]))
    if v3["result"] == "enforced":
        return c.evaluate("VO-2", "gap shown", observed, False,
                          c.Stop(3, "VO-2: ownership still enforced with owners off; the analysis is wrong"))
    return c.evaluate("VO-2", "GAP SHOWN (not a success of a control): V-1 reports ownership ignored and the harness "
                      "refuses; the measurement records what the service UID sees, C2 and the second UID", observed,
                      v1.get("v1") == "ignored" and refused)


def case_vo3(base: str, src: str) -> dict:
    """Harness logic only (not evidence about the operating system): unclear answers are refused."""
    samples = {
        "no answer": ("", ""),
        "uninterpretable": ("garbage", "nothing useful"),
        "contradictory": ("/dev/disk9 on /x (apfs, local, noowners)", "   Owners:                    Enabled"),
        "owners line missing": ("/dev/disk9 on /x (apfs, local)", "   Volume Name: x"),
    }
    results = {k: c.interpret_v1(*v) for k, v in samples.items()}
    return c.evaluate("VO-3", "every unclear answer is 'unverified', so the harness refuses (harness logic only)",
                      {"interpretations": results}, all(v == "unverified" for v in results.values()))


def case_vo4(base: str, src: str) -> dict:
    tree = c.build_case_tree(base, "vo4")
    records = [c.path_record(p) for p in c.ancestors(tree["audit"])]
    vdir = os.path.join(tree["case_dir"], "v3")
    c.make_dir(vdir, c.OTHER, 0o711)
    v3 = c.v3_behaviour(vdir)
    mounts = [r["mount"] for r in records]
    ok = all(m.get("fstype") for m in mounts) and v3["result"] == "enforced"
    return c.evaluate("VO-4", "V-4 (type and options) recorded for every path from / to the audit root; V-3 shows "
                      "the true owner", {"paths": records, "v3": v3}, ok)


CASES = {
    "linux": (control, baseline, case_1a, case_1f, case_1g, case_vo3, case_vo4),
    "macos": (control, baseline, case_1a, case_1b, case_1c, case_1d, case_1e, case_vo1, case_vo2, case_vo3),
}


def main() -> int:
    parser = argparse.ArgumentParser(description="SC-C4-01 Stage A, DS-1")
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--base", default=None)
    args = parser.parse_args()
    base = args.base or c.default_base()
    validated = False
    results = []
    try:
        c.require_root()
        c.validate_base(base)  # F-RVSA2-13
        validated = True
        c.use_staged_harness(base)  # R2 (P-1): run the accounts from the copy staged by setup
        src = os.path.join(base, "src")
        if not os.path.isdir(src):
            raise c.Stop(1, "setup has not run")
        for function in CASES.get(c.system(), ()):
            try:
                results.append(function(base, src))
            except c.Stop as stop:
                results.append(c.evaluate(function.__name__, "", {}, False, stop))
                break
    except c.Stop as stop:
        results.append(c.evaluate("DS-1", "", {}, False, stop))
    except Exception:
        results.append(c.evaluate("DS-1", "", {"error": traceback.format_exc()[-3000:]}, False))
    finally:
        if validated:
            shutil.rmtree(os.path.join(base, "cases"), ignore_errors=True)
    c.write_json(args.evidence, "ds1.json", {"test": "DS-1", "system": c.system(), "results": results,
                                            "identity_checks": c.IDENTITY_CHECKS})
    for item in results:
        print(item["case"], item["result"], item.get("stop") or "")
    good = results and all(r["result"] == "AS_EXPECTED" for r in results)
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
