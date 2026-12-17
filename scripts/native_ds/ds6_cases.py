"""DS-6 for SC-C4-01 Stage A (CC-SA, W-8): the real C2 code, run as the service UID, refuses every unsafe
configuration of SA-1 section 9 with the expected code AND cause, and writes nothing (issued 20_... section 2).

A refusal with another cause makes the run invalid (it is reported as NOT_AS_EXPECTED, never as a pass).

    sudo -n "$(command -v python)" scripts/native_ds/ds6_cases.py --evidence <dir>
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ds_common as c  # noqa: E402

PERM = "unsafe_permissions"


def _tree(base: str, name: str) -> dict:
    """<case>/p/anc (root 0755) / audit (svc 0700); 'anc' is the ancestor the ancestor cases change."""
    tree = c.build_case_tree(base, name)
    anc = os.path.join(tree["parent"], "anc")
    c.make_dir(anc, None, 0o755)
    audit = os.path.join(anc, "audit")
    c.make_dir(audit, c.SVC, 0o700)
    tree.update({"anc": anc, "audit2": audit})
    # R4 (F-RVSA6-04): the two nodes made here are checked like the rest of the tree, before the case's change
    c.verify_identities(c.ancestors(audit), "case " + name + " anc/audit2")
    return tree


def _run_case(base: str, src: str, name: str, change, path_of, expected: tuple[str, str]) -> dict:
    tree = _tree(base, name)
    change(tree)
    before = c.snapshot(tree["case_dir"])
    opened = c.as_account(c.SVC, "c2open", path_of(tree), "-", pythonpath=src)
    after = c.snapshot(tree["case_dir"])
    ok = (opened.get("ok") is False and opened.get("code") == expected[0] and opened.get("label") == expected[1]
          and before == after)
    return c.evaluate("DS-6 " + name, f"C2 refuses with {expected[0]} ({expected[1]}); zero writes",
                      {"c2": opened, "unchanged": before == after,
                       "paths": [c.path_record(p) for p in c.ancestors(path_of(tree))]}, ok)


def _chmod(attr: str, mode: int):
    return lambda tree: os.chmod(tree[attr], mode)


def _chown_other(attr: str, mode: int = 0o755):
    """Owned by the second UID. Mode 0755 so the service UID can open it and C2's owner check is reached: with
    0700 the open itself fails (EACCES -> STORAGE_UNAVAILABLE, 'directory:open'), which is another cause. For the
    audit root this means the owner and the mode rule both apply (limitation recorded in the A-1 record)."""
    def change(tree: dict) -> None:
        os.chown(tree[attr], c.uid_of(c.OTHER), c.gid_of(c.OTHER))
        os.chmod(tree[attr], mode)
    return change


def _symlink(tree: dict) -> None:
    os.symlink(tree["anc"], os.path.join(tree["parent"], "link"))


def _audit2(tree: dict) -> str:
    return tree["audit2"]


def _via_link(tree: dict) -> str:
    return os.path.join(tree["parent"], "link", "audit")


CONFIGS = (
    ("root-0750", _chmod("audit2", 0o750), _audit2, (PERM, "directory:final")),
    ("root-0707", _chmod("audit2", 0o707), _audit2, (PERM, "directory:final")),
    ("ancestor-0775", _chmod("anc", 0o775), _audit2, (PERM, "directory:ancestor")),
    ("ancestor-1775-sticky", _chmod("anc", 0o1775), _audit2, (PERM, "directory:ancestor")),
    ("ancestor-0757", _chmod("anc", 0o757), _audit2, (PERM, "directory:ancestor")),
    ("ancestor-1757-sticky", _chmod("anc", 0o1757), _audit2, (PERM, "directory:ancestor")),
    ("root-foreign-owner", _chown_other("audit2"), _audit2, (PERM, "directory:final")),
    ("ancestor-foreign-owner", _chown_other("anc"), _audit2, (PERM, "directory:ancestor")),
    ("symlinked-component", _symlink, _via_link, ("unsafe_path", "path:not-canonical")),
)


def baseline(base: str, src: str) -> dict:
    tree = _tree(base, "baseline")
    opened = c.as_account(c.SVC, "c2open", tree["audit2"], "-", pythonpath=src)
    return c.evaluate("DS-6 baseline", "the correct configuration opens (so each refusal has the stated cause)",
                      {"c2": opened}, opened.get("ok") is True)


def main() -> int:
    parser = argparse.ArgumentParser(description="SC-C4-01 Stage A, DS-6")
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
        if c.system() not in ("linux", "macos"):
            raise c.Stop(2, "DS-6 evidence is native Linux or macOS only")
        src = os.path.join(base, "src")
        if not os.path.isdir(src):
            raise c.Stop(1, "setup has not run")
        results.append(baseline(base, src))
        for name, change, path_of, expected in CONFIGS:
            results.append(_run_case(base, src, name, change, path_of, expected))
    except c.Stop as stop:
        results.append(c.evaluate("DS-6", "", {}, False, stop))
    except Exception:
        results.append(c.evaluate("DS-6", "", {"error": traceback.format_exc()[-3000:]}, False))
    finally:
        if validated:
            shutil.rmtree(os.path.join(base, "cases"), ignore_errors=True)
    c.write_json(args.evidence, "ds6.json", {"test": "DS-6", "system": c.system(), "results": results,
                                            "identity_checks": c.IDENTITY_CHECKS})
    for item in results:
        print(item["case"], item["result"], item.get("stop") or "")
    return 0 if results and all(r["result"] == "AS_EXPECTED" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
