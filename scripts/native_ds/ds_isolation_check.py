"""Isolation check I-6 for the SC-C4-01 Stage A harness (CC-SA, W-3).

Fails unless ``scripts/native_ds/`` holds exactly the nine authorized files and none of them could be collected or
loaded by a repository-wide ``pytest`` run: no ``test_*.py``, no ``*_test.py``, no ``conftest.py``, no
sub-directory. With ``--git-base`` it also checks I-4: the branch changes no path outside W-1 ... W-11.

Runs on any platform (it only reads names); its result is evidence of isolation, not of Stage A.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import subprocess
import sys

HARNESS = "scripts/native_ds"
EXPECTED = {
    "README.md", "ds_common.py", "ds_isolation_check.py", "ds_probe.py", "ds_setup.py",
    "ds1_cases.py", "ds2_cases.py", "ds6_cases.py", "ds_report.py",
}
AUTHORIZED_PATHS = {HARNESS + "/" + name for name in EXPECTED} | {
    ".github/workflows/ci-sc-c4-01-stage-a.yml",
    ".github/workflows/ci-sc-c4-01-stage-a-macos-arm64.yml",
}
FORBIDDEN_PATTERNS = ("test_*.py", "*_test.py", "conftest.py")


def check(root: str, git_base: str | None) -> dict:
    directory = os.path.join(root, *HARNESS.split("/"))
    problems = []
    names = sorted(os.listdir(directory)) if os.path.isdir(directory) else []
    if not names:
        problems.append("harness directory missing or empty")
    for name in names:
        full = os.path.join(directory, name)
        if name == "__pycache__" and os.path.isdir(full):
            continue  # interpreter cache from running the harness; never committed
        if os.path.isdir(full):
            problems.append(f"unexpected sub-directory: {name}")
            continue
        if any(fnmatch.fnmatch(name, pattern) for pattern in FORBIDDEN_PATTERNS):
            problems.append(f"name collectable by pytest: {name}")
        if name not in EXPECTED:
            problems.append(f"unexpected file: {name}")
    for name in sorted(EXPECTED - set(names)):
        problems.append(f"missing file: {name}")
    changed = None
    if git_base:
        tracked = subprocess.run(["git", "-C", root, "-c", "safe.directory=*", "diff", "--name-only", git_base],
                                 capture_output=True, text=True)
        untracked = subprocess.run(["git", "-C", root, "-c", "safe.directory=*", "ls-files", "--others",
                                    "--exclude-standard"], capture_output=True, text=True)
        if tracked.returncode != 0 or untracked.returncode != 0:
            problems.append("git comparison failed")
        changed = sorted(set(tracked.stdout.split()) | set(untracked.stdout.split()))
        for path in changed:
            if path not in AUTHORIZED_PATHS:
                problems.append(f"change outside W-1 ... W-11: {path}")
    return {"rule": "I-6" + (" and I-4" if git_base else ""), "files": names, "changed_since_base": changed,
            "problems": problems, "result": "PASS" if not problems else "FAIL"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--git-base", default=None, help="commit to compare against for I-4")
    parser.add_argument("--out", default=None, help="write the JSON record here")
    args = parser.parse_args()
    record = check(os.path.abspath(args.root), args.git_base)
    text = json.dumps(record, indent=2, sort_keys=True)
    print(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text + "\n")
    return 0 if record["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
