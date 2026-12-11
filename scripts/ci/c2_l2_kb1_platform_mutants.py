"""Run the CC-C2 mutants for L2 (acquire_existing_writer_lock) and K-b1 (platform_kind): portable or POSIX profile.

Usage: python scripts/ci/c2_l2_kb1_platform_mutants.py --profile {portable,posix} [--list]

Independent runner (D-CC2-5): the approved c2b, c2c, c2d and c3 runners, their mutants and their tests are
unchanged. Each mutant weakens one control in a temporary copy of src/ and runs only its named killing tests
from tests/test_audit_c2_l2_platform_kind.py (and, for M-L2-9, the unmodified C2-D suite) against it.

* Control run: every killing test of the profile must PASS on the unmutated copy (a skip is not a pass).
* A mutant is CAUGHT only if pytest exits 1 (test failures) and at least one of its own killing tests
  failed. Collection errors, usage errors, empty runs and timeouts make the run fail; they never count as
  a kill. Every anchor must match exactly once. Any NOT CAUGHT mutant fails the run.
* The portable profile runs anywhere (mocked and static killers); the POSIX profile adds the native killers
  and needs Linux or macOS with dir_fd, O_NOFOLLOW, flock and register_at_fork. A missing platform exits 2
  ("unsupported, not a success").

The repository is never modified. Child runs never inherit PYTEST_ADDOPTS, PYTEST_PLUGINS, PYTHONSTARTUP or
PYTHONINSPECT, and copies of src/ never carry bytecode. Standard library only; synthetic data only.
"""

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

REPO = pathlib.Path(__file__).resolve().parents[2]
T = "tests/test_audit_c2_l2_platform_kind.py"
C2D = "tests/test_audit_c2d_writer_lock.py"
S = "safepath.py"
TIMEOUT = 900
NL = "\n"


def t(name):
    return T + "::" + name


ABSENT_RETURN = '        return None, (StorageErrorCode.LOCK_INVALID, "lock:absent")'
KB_ANCHOR = "        return self._kind" + NL + NL + "    def _require_open(self) -> None:"

# (id, description, file, old, new, portable killers, native killers)
MUTANTS = [
    ("M-L2-1", "L2 falls back to creating the lock file", S,
     "    if not create:" + NL + ABSENT_RETURN + NL + "    problem = _posix_create_lock_file(dfd)",
     "    problem = _posix_create_lock_file(dfd)",
     [t("test_tl1_open_lock_file_without_create_refuses_an_absent_file_and_never_creates")],
     [t("test_tl1_posix_absent_lock_file_is_refused_and_nothing_changes")]),
    ("M-L2-2", "post-lock identity check skipped on the L2 path", S,
     "        after = _held_lock_problem(fd, dfd, self._locked, uid)  # type: ignore[arg-type]" + NL
     + "        if after is not None:",
     "        after = _held_lock_problem(fd, dfd, self._locked, uid)  # type: ignore[arg-type]" + NL
     + "        if after is not None and create:",
     [t("test_tl3_mocked_l2_post_lock_identity_failure_is_lock_invalid")],
     [t("test_tl3_posix_lock_file_removed_or_replaced_at_flock_is_detected_and_never_recreated")]),
    ("M-L2-3", "O_NOFOLLOW (and the shared opener) dropped on the L2 open", S,
     "    try:" + NL + "        return _posix_open_lock_fd(dfd), None" + NL + "    except FileNotFoundError:",
     "    try:" + NL + "        return (_posix_open_lock_fd(dfd) if create else os.open(_WRITER_LOCK_NAME, os.O_RDONLY,"
     + " dir_fd=dfd)), None" + NL + "    except FileNotFoundError:",
     [t("test_tl4_the_existing_only_open_is_read_only_no_follow_and_relative")],
     [t("test_tl4_posix_lock_file_attacks_are_refused_with_zero_writes[symlink]")]),
    ("M-L2-4", "L2 contention treated as success", S,
     "        if refusal is not None:" + NL + "            existing._end(LockState.INVALID)",
     "        if refusal is not None and refusal[0] is not StorageErrorCode.LOCKED:" + NL
     + "            existing._end(LockState.INVALID)",
     [t("test_tl2_tl8_tl13_mocked_l2_flock_failures_close_everything_without_retry")],
     [t("test_tl7_posix_directory_entries_are_identical_after_every_refusal"),
      t("test_tl2_posix_mutual_exclusion_with_the_real_c3_writer")]),
    ("M-L2-5", "_require_posix_write() dropped in L2", S,
     "        self._require_posix_write()" + NL + "        lock_platform = _lock_capable()",
     "        lock_platform = _lock_capable()",
     [t("test_tl11_windows_refuses_before_any_os_call"),
      t("test_tl14_closed_chain_directory_refuses_before_any_os_call"),
      t("test_tl15_incapable_posix_refuses_before_any_os_call")],
     [t("test_tl14_tk_posix_closed_chain_and_platform_kind")]),
    ("M-L2-6", "_lock_capable() check dropped in L2", S,
     "        lock_platform = _lock_capable()",
     "        lock_platform = True",
     [t("test_tl15_incapable_posix_refuses_before_any_os_call")],
     []),
    ("M-L2-7", "BaseException cleanup dropped in L2 (no _end(INVALID) before re-raise)", S,
     "        except BaseException:" + NL
     + "            existing._end(LockState.INVALID)  # M-2, as in acquire_writer_lock" + NL + "            raise",
     "        except BaseException:" + NL + "            raise",
     [t("test_tl8_mocked_l2_base_exception_cleans_up_and_propagates")],
     [t("test_tl8_posix_interrupted_flock_and_base_exception")]),
    ("M-L2-8", "an absent lock file mapped to LOCKED instead of LOCK_INVALID lock:absent", S,
     ABSENT_RETURN,
     '        return None, (StorageErrorCode.LOCKED, "lock:held")',
     [t("test_tl1_open_lock_file_without_create_refuses_an_absent_file_and_never_creates")],
     [t("test_tl1_posix_absent_lock_file_is_refused_and_nothing_changes")]),
    ("M-L2-9", "default create flipped to False (acquire_writer_lock stops creating)", S,
     "    def _acquire(self, *, create: bool = True)",
     "    def _acquire(self, *, create: bool = False)",
     [t("test_nf01_default_path_calls_the_opener_positionally_and_l2_passes_create_false"), C2D],
     [C2D]),
    ("M-KB-1", "platform_kind returns a constant", S,
     KB_ANCHOR,
     '        return "posix"' + NL + NL + "    def _require_open(self) -> None:",
     [t("test_tk1_platform_kind_is_the_value_fixed_at_construction")],
     []),
    ("M-KB-2", "platform_kind performs I/O (a listing)", S,
     KB_ANCHOR,
     "        self.list_names()" + NL + KB_ANCHOR,
     [t("test_tk2_reading_platform_kind_performs_no_io_and_changes_nothing")],
     []),
    ("M-KB-3", "platform_kind refuses after close (calls _require_open)", S,
     KB_ANCHOR,
     "        self._require_open()" + NL + KB_ANCHOR,
     [t("test_tk4_platform_kind_is_readable_and_unchanged_after_close")],
     [t("test_tl14_tk_posix_closed_chain_and_platform_kind")]),
    ("M-KB-4", "close() clears _kind", S,
     "            _close_quietly(fd)" + NL + NL + "    def __repr__(self) -> str:" + NL
     + '        return f"{type(self).__name__}(role=',
     "            _close_quietly(fd)" + NL + '            self._kind = ""' + NL + NL + "    def __repr__(self) -> str:"
     + NL + '        return f"{type(self).__name__}(role=',
     [t("test_tk4_platform_kind_is_readable_and_unchanged_after_close")],
     [t("test_tl14_tk_posix_closed_chain_and_platform_kind")]),
]

PROFILES = ("portable", "posix")


def killers(mutant, profile):
    portable, native = mutant[5], mutant[6]
    return list(portable) + (list(native) if profile == "posix" else [])


def environment_problem(profile):
    if profile == "portable":
        return None
    try:
        import fcntl
    except ImportError:
        fcntl = None
    ok = (os.name == "posix" and os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW")
          and getattr(fcntl, "flock", None) is not None and hasattr(os, "register_at_fork"))
    return None if ok else "POSIX profile needs Linux or macOS with dir_fd, O_NOFOLLOW, flock and register_at_fork"


#: Variables that could inject code or pytest options into the child runs; they are never inherited.
DROPPED_ENV = ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONSTARTUP", "PYTHONINSPECT")


def child_env(src):
    env = {key: value for key, value in os.environ.items() if key not in DROPPED_ENV}
    env.update(PYTHONPATH=str(src), PYTHONDONTWRITEBYTECODE="1")
    return env


def copy_src(destination):
    shutil.copytree(REPO / "src", destination, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))


def run_tests(src, ids, junit):
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=no", "-W", "error::Warning",
             "--junitxml", str(junit), *ids],
            cwd=str(REPO), env=child_env(src), capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return None, {}
    states = {}
    if junit.exists():
        for case in ET.parse(junit).getroot().iter("testcase"):
            if case.find("skipped") is not None:
                state = "skipped"
            elif case.find("failure") is not None or case.find("error") is not None:
                state = "failed"
            else:
                state = "passed"
            states[case.get("classname", "") + "::" + case.get("name", "")] = state
    return result, states


def matching(killer, states):
    """The JUnit outcomes a killer covers: one test (all its parametrizations) or a whole test file."""
    path, _, name = killer.partition("::")
    module = path[:-3].replace("/", ".")
    found = {}
    for key, state in states.items():
        classname, _, case = key.partition("::")
        if classname != module:
            continue
        if not name or case == name or case.startswith(name + "["):
            found[key] = state
    return found


def control_problems(ids, states):
    problems = []
    for killer in ids:
        found = matching(killer, states)
        if "::" in killer:
            if not found or any(state != "passed" for state in found.values()):
                problems.append(f"{killer}: {sorted(set(found.values())) or 'missing'}")
        elif not any(state == "passed" for state in found.values()) or "failed" in found.values():
            problems.append(f"{killer}: no pass or a failure")
    return problems


def apply(text, old, new):
    found = text.count(old)
    if found != 1 or old == new:
        return None, f"{found} matches"
    return text.replace(old, new), None


def validate():
    problems = []
    ids = [m[0] for m in MUTANTS]
    problems += [f"duplicate id {i}" for i in sorted(set(ids)) if ids.count(i) > 1]
    expected = [f"M-L2-{n}" for n in range(1, 10)] + [f"M-KB-{n}" for n in range(1, 5)]
    if ids != expected:
        problems.append("mutant set is not exactly M-L2-1..9 and M-KB-1..4")
    text = (REPO / "src" / "rig_sentinel" / "audit" / S).read_text(encoding="utf-8")
    for mutant in MUTANTS:
        _, reason = apply(text, mutant[3], mutant[4])
        if reason:
            problems.append(f"{mutant[0]}: anchor {reason}")
        if not mutant[5]:
            problems.append(f"{mutant[0]}: no portable killer")
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=PROFILES)
    parser.add_argument("--list", action="store_true", help="print the mutants and their killing tests, then exit")
    args = parser.parse_args()
    problems = validate()
    if problems:
        print("INVALID MUTANT SET: " + "; ".join(problems))
        return 1
    if args.list:
        for mutant in MUTANTS:
            print(f"{mutant[0]}: {mutant[1]} -> {', '.join(killers(mutant, args.profile))}")
        return 0
    problem = environment_problem(args.profile)
    if problem:
        print("UNSUPPORTED ENVIRONMENT (not a success): " + problem)
        return 2
    all_ids = sorted({k for m in MUTANTS for k in killers(m, args.profile)})
    work = pathlib.Path(tempfile.mkdtemp(prefix="rig-c2l2-mutants-"))
    try:
        control_src = work / "control" / "src"
        copy_src(control_src)
        probe = subprocess.run([sys.executable, "-c", "import rig_sentinel.audit.safepath as s; print(s.__file__)"],
                               env=child_env(control_src), capture_output=True, text=True, timeout=120)
        if str(control_src) not in probe.stdout:
            print("CONTROL FAILED: the mutated copy would not be imported (" + probe.stdout.strip() + ")")
            return 1
        control, states = run_tests(control_src, all_ids, work / "control.xml")
        if control is None or control.returncode != 0:
            print("CONTROL FAILED: unmutated killing tests do not pass" + NL
                  + ("timeout" if control is None else control.stdout[-3000:]))
            return 1
        problems = control_problems(all_ids, states)
        if problems:
            print("CONTROL FAILED: killing tests skipped, failed or missing: " + "; ".join(problems))
            return 1
        passed = sum(state == "passed" for state in states.values())
        print(f"control: {len(all_ids)} killers, {passed} test cases passed ({args.profile})")
        caught = 0
        failures = 0
        for mutant in MUTANTS:
            ident, name, path, old, new = mutant[:5]
            src = work / ident / "src"
            copy_src(src)
            target = src / "rig_sentinel" / "audit" / path
            mutated, reason = apply(target.read_text(encoding="utf-8"), old, new)
            if reason:
                failures += 1
                print(f"{ident}. NOT APPLIED ({reason}): {name}")
                continue
            target.write_text(mutated, encoding="utf-8")
            ids = killers(mutant, args.profile)
            result, states = run_tests(src, ids, work / f"{ident}.xml")
            if result is None:
                failures += 1
                print(f"{ident}. [TIMEOUT] {name}")
                continue
            own = {}
            for killer in ids:
                own.update(matching(killer, states))
            failed = sorted(key for key, state in own.items() if state == "failed")
            if result.returncode == 1 and failed:
                caught += 1
                print(f"{ident}. [CAUGHT] {name} (failed: {len(failed)}; first: {failed[0]})")
            elif result.returncode == 0:
                print(f"{ident}. [NOT CAUGHT] {name}")
            else:
                failures += 1
                print(f"{ident}. [ERROR exit {result.returncode}] {name}")
        print(f"profile {args.profile}: caught {caught}/{len(MUTANTS)}")
        return 0 if caught == len(MUTANTS) and failures == 0 else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
