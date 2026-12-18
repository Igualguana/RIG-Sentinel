"""Report for the SC-C4-01 Stage A harness (CC-SA, W-9).

Builds the case table (expected and observed), checks that every case required on this platform ran and gave its
expected result, states the scope and the STOP status, and writes a SHA-256 manifest of the evidence directory.
Exit 0 only when every required item is AS_EXPECTED (cases mode) or the probe found every capability (probe mode).
A missing, skipped, cancelled or failed item is never counted as passed.

    sudo -n "$(command -v python)" scripts/native_ds/ds_report.py --mode probe|cases --evidence <dir>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ds_common as c  # noqa: E402

DS6 = ["DS-6 baseline"] + ["DS-6 " + name for name in (
    "root-0750", "root-0707", "ancestor-0775", "ancestor-1775-sticky", "ancestor-0757", "ancestor-1757-sticky",
    "root-foreign-owner", "ancestor-foreign-owner", "symlinked-component")]
REQUIRED = {
    "linux": {"ds1.json": ["control", "baseline", "1-a", "1-f", "1-g", "VO-3", "VO-4"],
              "ds2.json": ["2-a", "2-d"], "ds6.json": DS6},
    "macos": {"ds1.json": ["control", "baseline", "1-a", "1-b", "1-c", "1-d", "1-e", "VO-1", "VO-2", "VO-3"],
              "ds2.json": ["2-a", "2-b", "2-c"], "ds6.json": DS6},
}
SCOPE = ("SC-C4-01 Stage A only (SA-1, issued 2026-12-16): C2 and the operating system as they are; no recover() "
         "or inspect_locked() exists. Not Stage B. A result here passes nothing by itself: Stage A needs RV-A1 and "
         "a founder decision (SA-5, SA-7). 'GAP SHOWN' rows show a documented limitation, not a working control.")


def _load(evidence: str, name: str) -> dict | None:
    path = os.path.join(evidence, name)
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def build(evidence: str, mode: str) -> dict:
    """Fail-closed: STOP conditions are tracked explicitly, never inferred from message text (F-RVSA2-01)."""
    problems: list[str] = []
    stops: list[str] = []
    missing_capabilities: list[str] = []
    rows: list[dict] = []
    system = c.system()
    if mode == "probe":
        probe = _load(evidence, "probe.json")
        if probe is None:
            problems.append("probe.json missing")
            stops.append("STOP 1: probe.json missing; capabilities not shown")
        else:
            missing_capabilities = [str(m) for m in probe.get("missing", [])]
            problems += ["capability missing: " + m for m in missing_capabilities]
            if missing_capabilities or str(probe.get("result", "")).startswith("STOP") or probe.get("result") != "CAPABLE":
                stops.append("STOP 1: " + (f"{len(missing_capabilities)} capability(ies) missing"
                                           if missing_capabilities else "probe result is " + str(probe.get("result"))))
    else:
        setup = _load(evidence, "setup.json")
        if setup is None or setup.get("result") != "READY":
            problems.append("setup did not complete: " + str((setup or {}).get("stop") or (setup or {}).get("error")))
            stops.append("STOP: setup did not complete; no DS result can count")
        for file, cases in REQUIRED.get(system, {}).items():
            data = _load(evidence, file)
            got = {r["case"]: r for r in (data or {}).get("results", [])}
            for case in cases:
                row = got.get(case)
                result = row["result"] if row else "MISSING"
                rows.append({"file": file, "case": case, "result": result,
                             "expected": row.get("expected") if row else "", "stop": row.get("stop") if row else None})
                if result != "AS_EXPECTED":
                    problems.append(f"{case}: {result}")
                if row and (row.get("stop") or result == "STOP"):
                    stops.append(f"{case}: {row.get('stop') or 'STOP'}")
            for case, row in got.items():
                if case not in cases:
                    problems.append(f"unexpected row {case}: {row['result']}")
                    if row.get("stop") or row.get("result") == "STOP":
                        stops.append(f"{case}: {row.get('stop') or 'STOP'}")
        # R4: an incomplete teardown, a STOP before teardown, or any STOP in an identity check is a STOP
        teardown = _load(evidence, "teardown.json")
        if teardown is None or teardown.get("result") != "DONE":
            problems.append("teardown did not complete: " + str((teardown or {}).get("result")))
            stops.append("STOP: teardown did not complete")
        # R4 (F-RVSA6-01): fail-closed; only an explicit "OK" counts
        pre = (teardown or {}).get("pre_teardown_check") or {}
        if pre.get("result") != "OK":
            stops.append("STOP 1: check before teardown is not OK: " + str(pre.get("result")) + " " +
                         str(pre.get("stop") or pre.get("reason") or ""))
        required = {"setup.json": ("accounts", "setup"), "ds1.json": (), "ds2.json": (), "ds6.json": ()}
        for file, wheres in required.items():
            data = _load(evidence, file)
            if data is None:
                continue  # a missing file is already a STOP above (setup) or a MISSING row (cases)
            checks = data.get("identity_checks")
            if not isinstance(checks, list) or not checks:
                stops.append(f"STOP 1: {file} has no identity check")
                continue
            for check in checks:
                if not isinstance(check, dict) or check.get("result") != "OK":
                    stops.append(f"STOP 1: identity check '{(check or {}).get('where')}' in {file} is not OK: "
                                 f"{(check or {}).get('stop') or (check or {}).get('result')}")
            seen = {check.get("where") for check in checks if isinstance(check, dict)}
            for where in wheres:
                if where not in seen:
                    stops.append(f"STOP 1: {file} lacks the mandatory identity check '{where}'")
        if system not in REQUIRED:
            problems.append("platform is not Linux or macOS: never evidence (N-6)")
            stops.append("STOP 2: platform is not Linux or macOS")
    passed = not problems and not stops
    return {"mode": mode, "system": system, "environment": c.environment_record(), "scope": SCOPE, "rows": rows,
            "problems": problems, "stops": stops, "stop_active": bool(stops),
            "missing_capabilities": missing_capabilities,
            "result": "AS_EXPECTED" if passed else "NOT PASSED",
            "interpretation": ("no required item failed" if passed else
                               "NOT A PASS: a STOP or a failed, missing or skipped item is never counted as passed")}


def manifest(evidence: str) -> str:
    lines = []
    for current, _dirs, files in os.walk(evidence):
        for name in sorted(files):
            if name == "MANIFEST.sha256":
                continue
            full = os.path.join(current, name)
            with open(full, "rb") as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
            lines.append(f"{digest}  {os.path.relpath(full, evidence)}")
    target = os.path.join(evidence, "MANIFEST.sha256")
    with open(target, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(sorted(lines, key=lambda x: x[66:])) + "\n")
    return target


def hand_back(evidence: str) -> None:
    """Give the evidence back to the runner account that started sudo, so the upload step can read it."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid is None or gid is None or not hasattr(os, "chown"):
        return
    for current, dirs, files in os.walk(evidence):
        for name in [current] + [os.path.join(current, n) for n in dirs + files]:
            os.chown(name, int(uid), int(gid))


def main() -> int:
    parser = argparse.ArgumentParser(description="SC-C4-01 Stage A report")
    parser.add_argument("--mode", required=True, choices=("probe", "cases"))
    parser.add_argument("--evidence", required=True)
    args = parser.parse_args()
    os.makedirs(args.evidence, exist_ok=True)
    report = build(args.evidence, args.mode)
    c.write_json(args.evidence, "report.json", report)
    manifest(args.evidence)
    hand_back(args.evidence)
    print(report["scope"])
    for row in report["rows"]:
        print(f"{row['case']:<28} {row['result']}")
    print("RESULT:", report["result"], "| STOP active:", report["stop_active"])
    print(report["interpretation"])
    for stop in report["stops"]:
        print("  STOP - " + stop)
    for problem in report["problems"]:
        print("  - " + problem)
    return 0 if report["result"] == "AS_EXPECTED" else 1


if __name__ == "__main__":
    sys.exit(main())
