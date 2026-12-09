"""Run the C4-H1 (read-only recovery classifier and verifier) mutants: the 33 approved variants.

Usage: python scripts/ci/c4_recovery_mutants.py --profile portable [--list]

Each mutant weakens one control in a temporary copy of src/ (``rig_sentinel/audit/recovery.py``) and runs **its
documented killing tests** from tests/test_audit_c4_recovery.py against that copy. A mutant counts as CAUGHT only
if those tests fail (pytest exit code 1). An import or collection error, a timeout, or a run in which the killing
tests were skipped is never counted as caught. The repository is never modified. Every mutant must apply exactly
once; a compound mutant (one target, several exact anchors) requires every one of its anchors to match exactly
once.

There is one profile, ``portable``: every killing test runs on any host through the in-memory ChainDirectory seam,
so each mutant job (Linux, macOS Intel, macOS arm64, Windows) runs every variant.

The control run executes every killing test unmutated: all must pass and **none may be skipped**; otherwise the
run fails (exit 1).

Hardening (same rules as the approved C2 and C3 runners, which are not modified): fixed argv lists,
``shell=False``, bounded timeouts, child environments without PYTEST_ADDOPTS, PYTEST_PLUGINS, PYTHONSTARTUP,
PYTHONINSPECT or PYTHONHOME, PYTHONDONTWRITEBYTECODE=1, and copies of src/ without bytecode. Standard library
only.

Realized forms (recorded for review): M-H1-F1 removes the outcome and class checks from ``is_clean()`` (its status
and outcome checks alone are already implied by ``AdvisoryReport.__post_init__``, so removing only those would be
an equivalent mutant); M-REC-14c removes the "size 0" condition from both places that excuse a skipped segment;
M-H1-M weakens both places where recovery.py calls C1's ``parse_record`` (the look-ahead / fed-line parser and the
D-b1 rule-5 check), because weakening only one is shadowed by the other on the QT-23 fixture.
"""

import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parents[2]
NL = "\n"
TEST = "tests/test_audit_c4_recovery.py"
TIMEOUT = 900
R = "recovery.py"


def T(*names):
    return tuple(f"{TEST}::{name}" for name in names)


UNVERIFIED_READ = '''def _read_unverified(chain, name, max_size):
    observed = _Observed()
    digest = hashlib.sha256()
    handle = None
    try:
        handle = chain.open_read(name, max_size=max_size)
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            observed.size += len(chunk)
            digest.update(chunk)
    except StorageError as error:
        observed.code, observed.label = error.code, error.path
    finally:
        if handle is not None:
            handle.close()
    observed.sha256 = digest.digest()
    return observed


def _read_pass('''

# (id, name, file, old, new, killing tests). Killing tests are the documented killers for the mutant.
PORTABLE = [
    # --- adopted P0 subset (M-REC) ---
    ("M-REC-1", "a prohibited stage result no longer ends classification", R,
     "            if flag:" + NL + "                return _ended(klass, 4, tail, rotation)",
     "            if flag and False:" + NL + "                return _ended(klass, 4, tail, rotation)",
     T("test_s21_mid_damage", "test_m_rec_1_prohibited_results_override_every_later_stage")),
    ("M-REC-2", "the PARTIAL_LINE bound (20,480 bytes) removed", R,
     "        if invalid > 0 or run.fragment > MAX_RECORD_LINE_BYTES:",
     "        if invalid > 0:",
     T("test_s5_s6_partial_line_bound_m_rec_2")),
    ("M-REC-3", "LOG_AHEAD accepts the anchor at T-2", R,
     "    return AnchorRelation.LOG_AHEAD if anchor.seq == last.seq - 1 else AnchorRelation.STALE",
     "    return AnchorRelation.LOG_AHEAD if anchor.seq >= last.seq - 2 else AnchorRelation.STALE",
     T("test_s3_stale_and_m_rec_3_t_minus_2_is_stale")),
    ("M-REC-9a", "a temp read as the current anchor", R,
     ("        keep = MAX_ANCHOR_BYTES if name == ANCHOR_NAME else 0",
      "        if name == ANCHOR_NAME and not observed[name].refused:"),
     ("        keep = MAX_ANCHOR_BYTES if name in (ANCHOR_NAME, ANCHOR_TEMP_NAME) else 0",
      "        if name in (ANCHOR_NAME, ANCHOR_TEMP_NAME) and not observed[name].refused:"),
     T("test_m_rec_9_a_temp_or_slot_is_never_read_as_the_anchor")),
    ("M-REC-9b", "a quarantine slot read as the current anchor", R,
     ("        keep = MAX_ANCHOR_BYTES if name == ANCHOR_NAME else 0",
      "        if name == ANCHOR_NAME and not observed[name].refused:"),
     ("        keep = MAX_ANCHOR_BYTES if name == ANCHOR_NAME or name.startswith(_SLOT_PREFIX) else 0",
      "        if (name == ANCHOR_NAME or name.startswith(_SLOT_PREFIX)) and not observed[name].refused:"),
     T("test_m_rec_9_a_temp_or_slot_is_never_read_as_the_anchor")),
    ("M-REC-14a", "evidence accounting accepts an unrecorded range", R,
     "        if fragment > 0:" + NL + "            self.unaccounted.append(self.fed)",
     "        if fragment > 0:" + NL + "            pass",
     T("test_m_rec_14a_unrecorded_range_is_never_excused", "test_s25_combined_damage")),
    ("M-REC-14b", "evidence accounting accepts an inexact range", R,
     ("                self._mode == \"cutoff\" and self._boundary_hit and self._cutoff > 0",
      "and self._excluded_newlines == plan.invalid"),
     ("                self._mode == \"cutoff\" and self._cutoff > 0",
      "and True"),
     T("test_m_rec_14b_inexact_range_is_never_excused")),
    ("M-REC-14c", "evidence accounting accepts a non-empty skipped segment", R,
     ("                if observed is not None and not observed.refused and observed.size == 0:",
      "            empty = observed is not None and not observed.refused and observed.size == 0"),
     ("                if observed is not None and not observed.refused:",
      "            empty = observed is not None and not observed.refused"),
     T("test_m_rec_14c_non_empty_skipped_segment_is_damage", "test_qt48_non_empty_skip_is_never_counted")),
    ("M-REC-17", "the classifier performs a write", R,
     "    listing = _list(chain_directory, limits)" + NL + "    if listing is None:" + NL
     + "        return report(AdvisoryOutcome.NOT_EVALUATED",
     "    chain_directory.create_exclusive(\"seg-9.jsonl\", max_size=1)" + NL
     + "    listing = _list(chain_directory, limits)" + NL + "    if listing is None:" + NL
     + "        return report(AdvisoryOutcome.NOT_EVALUATED",
     T("test_m_rec_17_zero_writes_and_no_lock_on_every_outcome",
       "test_recovery_reaches_the_filesystem_only_through_safepath_reads")),
    ("M-REC-19b", "a quarantine slot changes the classification", R,
     "anchor, ANCHOR_TEMP_NAME in names)",
     "anchor, ANCHOR_TEMP_NAME in names or slots > 0)",
     T("test_s17_slots_are_metadata_m_rec_19b")),
    # --- C4-H1 variants (M-H1) ---
    ("M-H1-A", "a verifier refusal or fault does not end evaluation", R,
     ("            self.fault = NotEvaluatedReason.RECORD_BUDGET if budget else NotEvaluatedReason.VERIFIER_REFUSED"
      + NL + "            return",
      "        except Exception:" + NL + "            self.fault = NotEvaluatedReason.VERIFIER_FAULT" + NL
      + "            return" + NL + "        index = self.fed"),
     ("            return",
      "        except Exception:" + NL + "            return" + NL + "        index = self.fed"),
     T("test_ne_t1_record_budget", "test_ne_t2_ne_t3_verifier_refusal_or_fault")),
    ("M-H1-B1", "pass 2 skipped", R,
     "    listing2 = _list(chain_directory, limits)" + NL
     + "    second = _Pass(listing2, _read_pass(chain_directory, limits, names) if listing2 is not None else {})",
     "    second = first",
     T("test_m_h1_b1_change_between_passes_is_state_unstable", "test_qt24_m_changed_between_the_passes_is_state_unstable")),
    ("M-H1-B2", "the refusal pattern is excluded from the pass comparison", R,
     "        if one.refused or two.refused:" + NL
     + "            if not (one.refused and two.refused and _equivalent(one, two)):" + NL
     + "                return True",
     "        if one.refused or two.refused:" + NL + "            continue",
     T("test_m_h1_b2_refusal_label_change_is_state_unstable",
       "test_qt34_different_label_or_member_in_pass_2_is_state_unstable",
       "test_qt31_refusal_in_pass_1_and_normal_read_in_pass_2_is_state_unstable")),
    ("M-H1-C", "the tail candidate is fed to the verifier", R,
     "        if number == self.highest:" + NL + "            self.highest_prefix = prefix",
     "        if number == self.highest:" + NL + "            self._feed(bytes(self._pending))" + NL
     + "            self.highest_prefix = prefix",
     T("test_m_h1_c_tail_candidate_is_never_fed")),
    ("M-H1-D", "T is reported when the verification is not authenticated", R,
     "    if report.authenticated and facts.last is not None:",
     "    if facts.last is not None:",
     T("test_m_h1_d_t_only_when_authenticated", "test_s23_key_unavailable")),
    ("M-H1-E", "one verifier reused across calls", R,
     "    verifier = _new_verifier(chain_keys, auth_keys, limits)  # exactly one, before any I/O (U-2)",
     "    verifier = inspect.__dict__.setdefault(\"reused\", _new_verifier(chain_keys, auth_keys, limits))",
     T("test_m_h1_e_one_new_verifier_per_public_call")),
    ("M-H1-F1", "is_clean() ignores the outcome and the class", R,
     ("            self.outcome is AdvisoryOutcome.CLASSIFIED" + NL + "            and self.classification is not None"
      + NL + "            and self.classification.primary is ChainClass.CLEAN" + NL),
     ("            self.classification is not None" + NL),
     T("test_ne3_m_h1_f1_is_clean_only_for_a_real_clean_report", "test_s1_unclosed")),
    ("M-H1-F2", "the NE-1 / NE-2 construction guards removed", R,
     ("        if (outcome is AdvisoryOutcome.NOT_EVALUATED) != (self.not_evaluated_reason is not None):",
      "        if classified != (type(self.classification) is Classification):",
      "        if self.classification is not None and not classified:"),
     ("        if False:", "        if False:", "        if False:"),
     T("test_ne1_ne2_m_h1_f2_inconsistent_reports_cannot_be_constructed")),
    ("M-H1-G", "a listing refusal is treated as an empty listing", R,
     "        return chain_directory.list_names(max_entries=limits.max_list_entries)" + NL
     + "    except StorageError:" + NL + "        return None",
     "        return chain_directory.list_names(max_entries=limits.max_list_entries)" + NL
     + "    except StorageError:" + NL + "        return ListResult((), 0)",
     T("test_ne_t4_listing_refused_without_pass_2_m_h1_g")),
    ("M-H1-H", "a saturated report is classified (NE-T5 removed)", R,
     "    if any(issue.code is StorageErrorCode.TOO_MANY_ISSUES for issue in report.issues):",
     "    if False:",
     T("test_ne_t5_saturation_is_issue_budget_m_h1_h")),
    ("M-H1-I", "an exclusion is accepted without C1 authentication of the open", R,
     "        return report.authenticated and open_index is not None and open_index not in damaged",
     "        return open_index is not None",
     T("test_qt12_qt13_m_h1_i_unauthenticated_open_never_excuses", "test_e11_forged_tail_open_never_excuses")),
    ("M-H1-J", "invalid_lines is not compared (rule 6)", R,
     "        if info.discarded_bytes != len(m_data) or info.invalid_lines != m_data.count(b\"\\n\"):  # rule 6",
     "        if info.discarded_bytes != len(m_data):  # rule 6",
     T("test_qt_header_incomplete_accounting")),
    ("M-H1-K", "accounting crash-artifact bounds (rules 3-5) removed", R,
     "        if not self._header_incomplete_bytes(m_data):  # rules 3-5" + NL + "            return None",
     "        pass",
     T("test_qt8_m_over_the_bound_is_never_excused_and_retention_is_bounded",
       "test_qt9_parseable_record_line_in_m_is_never_excused", "test_qt_header_incomplete_accounting")),
    ("M-H1-L", "classifier crash-artifact bounds removed (S7 literal, D-b1)", R,
     "        elif len(run.highest_prefix) == run.highest_size and run._header_incomplete_bytes(run.highest_prefix):",
     "        elif True:",
     T("test_qt19_newline_in_the_middle_is_corrupt_tail",
       "test_qt21_parseable_record_line_without_a_valid_open_is_corrupt_tail")),
    ("M-H1-M", "a non-StorageError from parse_record is treated as 'not a record' (every parse site)", R,
     ("        except Exception:  # QF-1: a non-StorageError from C1's parser is NOT_EVALUATED / VERIFIER_FAULT" + NL
      + "            self.fault = NotEvaluatedReason.VERIFIER_FAULT" + NL + "            return None",
      "                self.fault = NotEvaluatedReason.VERIFIER_FAULT  # QF-1" + NL + "                return False"),
     ("        except Exception:" + NL + "            return None",
      "                return True"),
     T("test_qt23_parse_record_fault_is_not_evaluated_verifier_fault",
       "test_qf1_site_parse_fed_line_fault_is_verifier_fault",
       "test_qf1_site_parse_look_ahead_fault_is_verifier_fault",
       "test_qf1_site_rule_5_in_the_look_ahead_plan_is_verifier_fault",
       "test_qf1_site_rule_5_for_the_highest_segment_is_verifier_fault")),
    ("M-H1-O", "verify_unchanged() omitted in pass 2", R,
     ("def _read_pass(",
      "        observed[name], _ = _read_member(chain, name, _max_size(name, limits))" + NL + "    return observed"),
     (UNVERIFIED_READ,
      "        observed[name] = _read_unverified(chain, name, _max_size(name, limits))" + NL + "    return observed"),
     T("test_qt26_to_qt29_identity_change_with_identical_bytes_in_pass_2")),
    ("M-H1-P", "a persistent identical refusal is reported as STATE_UNSTABLE", R,
     "            if not (one.refused and two.refused and _equivalent(one, two)):",
     "            if True:",
     T("test_qt30_persistent_identical_refusal_keeps_its_class", "test_qt36_identical_refusal_tuple_keeps_the_class")),
    ("M-H1-Q", "verify_unchanged() refusals ignored in SC-1 condition 3", R,
     "and len(others) == 2 and not limit_segments:",
     "and len([1 for item in others.values() if item.label == \"file:links\"]) == 2 and not limit_segments:",
     T("test_qt33_sv1_verify_unchanged_refusal_breaks_the_quarantine_pattern")),
    ("M-H1-R", "an equivalent code-only change gives STATE_UNSTABLE", R,
     "    return allowed is not None and first.code in allowed and second.code in allowed",
     "    return False",
     T("test_qt35_equivalent_code_only_change_keeps_the_class")),
    ("M-H1-S", "equivalence generalized to any code-only difference", R,
     "    if first.code is second.code:",
     "    if True:",
     T("test_qt38_non_equivalent_code_only_change_is_state_unstable", "test_qt40_equivalence_table_is_closed")),
    ("M-H1-T", "refusals drop the pass-2 entries", R,
     "            evidence.append(RefusalEvidence(name, number, observed.code, observed.label))",
     "            if number == 1:" + NL
     + "                evidence.append(RefusalEvidence(name, number, observed.code, observed.label))",
     T("test_qt35_equivalent_code_only_change_keeps_the_class",
       "test_qt39_refusal_evidence_is_complete_sorted_and_content_free")),
    ("M-H1-U", "the counter counts opens instead of distinct segments", R,
     "                    skipped.add(number)",
     "                    skipped.add(-1 - open_index)",
     T("test_qt42_counter_counts_distinct_segments", "test_qt45_counter_initial_value_single_computation_and_pass_2_change")),
    ("M-H1-V", "the counter counts unauthenticated opens or the empty damaged segment", R,
     ("        if not accepted(open_index):" + NL + "            continue",
      "            if number != damaged:"),
     ("        pass", "            if True:"),
     T("test_qt43_counter_only_from_authenticated_opens", "test_qt44_empty_damaged_segment_is_damage_not_a_skip")),
]

PROFILES = {"portable": PORTABLE}
EXPECTED_IDS = (
    "M-REC-1", "M-REC-2", "M-REC-3", "M-REC-9a", "M-REC-9b", "M-REC-14a", "M-REC-14b", "M-REC-14c", "M-REC-17",
    "M-REC-19b", "M-H1-A", "M-H1-B1", "M-H1-B2", "M-H1-C", "M-H1-D", "M-H1-E", "M-H1-F1", "M-H1-F2", "M-H1-G",
    "M-H1-H", "M-H1-I", "M-H1-J", "M-H1-K", "M-H1-L", "M-H1-M", "M-H1-O", "M-H1-P", "M-H1-Q", "M-H1-R", "M-H1-S",
    "M-H1-T", "M-H1-U", "M-H1-V",
)
SUMMARY_RE = re.compile(r"(\d+) (passed|failed|skipped|errors?|deselected)")

#: Variables that could inject code or pytest options into the child runs; they are never inherited.
DROPPED_ENV = ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONSTARTUP", "PYTHONINSPECT", "PYTHONHOME")


def child_env(src):
    env = {key: value for key, value in os.environ.items() if key not in DROPPED_ENV}
    env.update(PYTHONPATH=str(src), PYTHONDONTWRITEBYTECODE="1")
    return env


def copy_src(destination):
    shutil.copytree(REPO / "src", destination, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))


def counts(output):
    found = {}
    for number, word in SUMMARY_RE.findall(output.splitlines()[-1] if output.strip() else ""):
        found[word.rstrip("s") if word.startswith("error") else word] = int(number)
    return found


def run_tests(src, tests):
    argv = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--tb=no", "-W", "error::Warning",
            "-rs", *tests]
    try:
        return subprocess.run(argv, cwd=str(REPO), env=child_env(src), capture_output=True, text=True,
                              timeout=TIMEOUT, shell=False)
    except subprocess.TimeoutExpired:
        return None


def edit_pairs(old, new):
    """A mutant is one (old, new) replacement, or ONE compound mutation given as equal-length tuples of exact
    anchors and replacements (all applied together; the mutant is caught or not as a whole)."""
    if isinstance(old, str) and isinstance(new, str):
        return [(old, new)]
    if (isinstance(old, tuple) and isinstance(new, tuple) and len(old) == len(new) >= 2
            and all(isinstance(x, str) for x in old + new)):
        return list(zip(old, new))
    return None


def apply_mutation(text, old, new):
    """Apply every anchor of the mutation; each must match exactly once in the text at the time it is applied.
    Returns (mutated text, None) or (None, reason)."""
    for before, after in edit_pairs(old, new):
        found = text.count(before)
        if found != 1:
            return None, f"{found} matches for anchor {before.strip()[:60]!r}"
        text = text.replace(before, after)
    return text, None


def validate(mutants):
    """Static checks: the 33 approved ids exactly, a documented killing test for every mutant, killers exist."""
    source = (REPO / TEST).read_text(encoding="utf-8")
    ids = [mutant[0] for mutant in mutants]
    problems = [f"duplicate id {i}" for i in sorted(set(ids)) if ids.count(i) > 1]
    if tuple(ids) != EXPECTED_IDS:
        problems.append(f"mutant ids differ from the 33 approved variants: {ids}")
    for ident, _, _, old, new, killers in mutants:
        if not killers:
            problems.append(f"{ident}: no killing test")
        edits = edit_pairs(old, new)
        if edits is None:
            problems.append(f"{ident}: malformed compound mutation")
        elif any(before == after for before, after in edits):
            problems.append(f"{ident}: no-op")
        for killer in killers:
            if f"def {killer.split('::')[-1]}(" not in source:
                problems.append(f"{ident}: killing test not found: {killer}")
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=sorted(PROFILES))
    parser.add_argument("--list", action="store_true", help="print the mutants and their killing tests")
    args = parser.parse_args()
    mutants = PROFILES[args.profile]
    problems = validate(mutants)
    if problems:
        print("INVALID MUTANT TABLE:" + NL + NL.join(problems))
        return 1
    if args.list:
        for ident, name, path, _, _, killers in mutants:
            print(f"{ident} [{path}] {name} <- {', '.join(k.split('::')[-1] for k in killers)}")
        return 0
    killers = sorted({killer for mutant in mutants for killer in mutant[5]})
    work = pathlib.Path(tempfile.mkdtemp(prefix="rig-c4-mutants-"))
    try:
        control_src = work / "control" / "src"
        copy_src(control_src)
        try:
            probe = subprocess.run([sys.executable, "-c", "import rig_sentinel.audit.recovery as r; print(r.__file__)"],
                                   env=child_env(control_src), capture_output=True, text=True, timeout=120, shell=False)
        except subprocess.TimeoutExpired:
            print("CONTROL FAILED: import probe timed out")
            return 1
        if str(control_src) not in probe.stdout:
            print("CONTROL FAILED: the mutated copy would not be imported (" + probe.stdout.strip() + ")")
            return 1
        control = run_tests(control_src, killers)
        if control is None or control.returncode != 0:
            print("CONTROL FAILED: unmutated killing tests do not pass" + NL
                  + ("timeout" if control is None else control.stdout[-3000:]))
            if control is not None:
                print(f"control pytest exit code: {control.returncode}" + NL + "control stderr (tail):" + NL
                      + (control.stderr[-3000:] or "(empty)"))
            return 1
        control_counts = counts(control.stdout)
        if control_counts.get("skipped", 0):
            print(f"UNSUPPORTED (not a success): {control_counts['skipped']} killing tests were skipped in the control run")
            return 2
        print(f"control: {control_counts.get('passed', 0)} killing tests passed, 0 skipped")
        caught = 0
        failures = 0
        for index, (ident, name, path, old, new, tests) in enumerate(mutants, 1):
            src = work / f"m{index}" / "src"
            copy_src(src)
            target = src / "rig_sentinel" / "audit" / path
            mutated, reason = apply_mutation(target.read_text(encoding="utf-8"), old, new)
            if mutated is None:
                failures += 1
                print(f"{ident}. NOT APPLIED ({reason}): {name}")
                shutil.rmtree(src.parent, ignore_errors=True)
                continue
            target.write_text(mutated, encoding="utf-8")
            result = run_tests(src, list(tests))
            shutil.rmtree(src.parent, ignore_errors=True)
            if result is None:
                failures += 1
                print(f"{ident}. [TIMEOUT] {name}")
                continue
            if result.returncode == 1:
                caught += 1
                status = "CAUGHT"
            elif result.returncode == 0:
                status = "NOT CAUGHT"
            else:
                failures += 1
                status = f"ERROR (pytest exit {result.returncode}; not counted as caught)"
            print(f"{ident}. [{status}] {name}")
        print(f"profile {args.profile}: caught {caught}/{len(mutants)}")
        return 0 if caught == len(mutants) and failures == 0 else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
