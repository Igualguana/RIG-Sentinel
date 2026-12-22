"""DS-2 for SC-C4-01 Stage A (CC-SA, W-7): the second UID against the PARENT of the audit root (root-owned,
0755), cases 2-a ... 2-d (issued SC-C4-01 R1, 20_... section 2, 40_... section 4). Requires setup first.

    sudo -n "$(command -v python)" scripts/native_ds/ds2_cases.py --evidence <dir>
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ds_common as c  # noqa: E402

RENAMED = "audit-renamed"


def _attempts(tree: dict) -> list[dict]:
    parent, audit = tree["parent"], tree["audit"]
    return [
        c.as_account(c.OTHER, "rename", audit, os.path.join(parent, RENAMED)),
        c.as_account(c.OTHER, "rename", os.path.join(tree["scratch"], "fake"), audit),
        c.as_account(c.OTHER, "mkdir", os.path.join(parent, "planted")),
    ]


def _restore(tree: dict) -> None:
    moved = os.path.join(tree["parent"], RENAMED)
    if os.path.isdir(moved) and not os.path.lexists(tree["audit"]):
        os.rename(moved, tree["audit"])
    planted = os.path.join(tree["parent"], "planted")
    if os.path.isdir(planted):
        os.rmdir(planted)


def _valid(tree: dict) -> None:
    st = os.lstat(tree["parent"])
    if st.st_uid != 0 or st.st_mode & 0o022:
        raise c.Stop(4, "DS-2: the parent is not root-owned or is group/world-writable; the run is invalid")
    if c.traversal_problems(tree["audit"]):
        raise c.Stop(1, "DS-2: the second UID cannot traverse an ancestor; the run is invalid")


def case_2a(base: str, src: str, name: str = "2-a", tree: dict | None = None) -> dict:
    tree = tree or c.build_case_tree(base, name)
    _valid(tree)
    before = c.snapshot(tree["case_dir"])
    attempts = _attempts(tree)
    after = c.snapshot(tree["case_dir"])
    acl = c.operator_acl_check([tree["parent"]])
    ok = c.all_refused(attempts) and before == after and not acl
    return c.evaluate(name, "no ACL on the parent: the second UID cannot rename or replace the audit root; "
                      "nothing changes", {"attempts": attempts, "unchanged": before == after, "operator_check": acl},
                      ok)


def case_2b(base: str, src: str) -> dict:
    tree = c.build_case_tree(base, "2-b")
    _valid(tree)
    entry = c.run(["chmod", "+a", c.OTHER + " allow search,delete_child,add_subdirectory", tree["parent"]])
    acl = c.operator_acl_check([tree["parent"]])
    # R4.4 (ALT-4 P-3): two NAMED attempts, each recorded
    attempts = {"rename_audit_root": c.as_account(c.OTHER, "rename", tree["audit"],
                                                  os.path.join(tree["parent"], RENAMED))}
    _restore(tree)
    attempts["plant_beside_audit_root"] = c.as_account(c.OTHER, "mkdir", os.path.join(tree["parent"], "planted"))
    _restore(tree)
    opened = c.as_account(c.SVC, "c2open", tree["audit"], "-", pythonpath=src)
    major = c.macos_major()
    reported = any(f.get("identity") == c.OTHER for f in acl)
    renamed = attempts["rename_audit_root"].get("ok") is True
    planted = attempts["plant_beside_audit_root"].get("ok") is True
    observed = {"set_acl": entry, "attempts": attempts, "c2": opened, "operator_check": acl, "macos_major": major}
    if major == 15:
        # documented platform difference (proposed 40_ section 1.5): no replacement of a NON-EMPTY 0700 audit root
        # through the parent entry alone on macOS 15; the gap must then be shown by planting (F-RVSA9-01)
        shown, rule = planted, "macOS 15: planting must succeed; the rename of the non-empty 0700 audit root is recorded"
    else:
        shown, rule = renamed, "macOS other than 15 (or unknown): the rename must succeed (as issued)"
    observed["rule"] = rule
    if not shown or not reported:
        return c.evaluate("2-b", "gap shown", observed, False,
                          c.Stop(3, "2-b shows no access (" + rule + "), or the parent entry is not reported: the "
                                    "analysis (40_... section 4) is wrong; correct it"))
    return c.evaluate("2-b", "GAP SHOWN (not a success of a control): " + rule + "; C2 still accepts the parent; the "
                      "operator check reports the entry", observed, entry["rc"] == 0 and opened.get("ok") is True)


def case_2c(base: str, src: str) -> dict:
    tree = c.build_case_tree(base, "2-c")
    c.run(["chmod", "+a", c.OTHER + " allow search,delete_child,add_subdirectory", tree["parent"]])
    removed = c.run(["chmod", "-N", tree["parent"]])
    result = case_2a(base, src, "2-c", tree)
    result["observed"]["chmod_N"] = removed
    result["expected"] = "after chmod -N on the parent every attempt fails again; no entry is reported"
    return result


def case_2d(base: str, src: str) -> dict:
    tree = c.build_case_tree(base, "2-d")
    entry = c.run(["setfacl", "-m", "u:" + c.OTHER + ":rwx", tree["parent"]])
    mode = oct(os.lstat(tree["parent"]).st_mode & 0o777)
    opened = c.as_account(c.SVC, "c2open", tree["audit"], "-", pythonpath=src)
    return c.evaluate("2-d", "ACL entry on the parent after the mode: the group bits change and C2 refuses the "
                      "ancestor with UNSAFE_PERMISSIONS", {"set_acl": entry, "parent_mode_after": mode, "c2": opened},
                      entry["rc"] == 0 and opened.get("code") == "unsafe_permissions"
                      and opened.get("label") == "directory:ancestor")


CASES = {
    "linux": (case_2a, case_2d),
    "macos": (case_2a, case_2b, case_2c),
}


def main() -> int:
    parser = argparse.ArgumentParser(description="SC-C4-01 Stage A, DS-2")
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
        results.append(c.evaluate("DS-2", "", {}, False, stop))
    except Exception:
        results.append(c.evaluate("DS-2", "", {"error": traceback.format_exc()[-3000:]}, False))
    finally:
        if validated:
            shutil.rmtree(os.path.join(base, "cases"), ignore_errors=True)
    c.write_json(args.evidence, "ds2.json", {"test": "DS-2", "system": c.system(), "results": results,
                                            "identity_checks": c.IDENTITY_CHECKS})
    for item in results:
        print(item["case"], item["result"], item.get("stop") or "")
    return 0 if results and all(r["result"] == "AS_EXPECTED" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
