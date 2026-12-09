"""Fail CI unless the C4-H1 recovery tests and mutants really executed as required (Genesis B2-M2-C4-H1).

Usage:
  python scripts/ci/assert_c4_recovery_coverage.py --junit c4-junit.xml --profile {linux,macos,windows-portable}
  python scripts/ci/assert_c4_recovery_coverage.py --mutants-log c4-mutants-portable.log --mutant-profile portable

JUnit mode reads the report of ``pytest tests/test_audit_c4_recovery.py`` and fails unless:
* the exact native inventory (8 ``test_native_*`` cases) and the exact portable inventory (241 cases) were
  collected: nothing missing, nothing unexpected;
* every required test function (QT-1 ... QT-49 with QT-8b, QT-35W/P, QT-38b, the SC-5 triggers and invariants,
  the state inventory, the structural tests) was collected and every one of its cases passed;
* no case failed or errored, and no portable case was skipped;
* ``linux`` and ``macos``: all 8 native cases passed (zero skips anywhere);
* ``windows-portable``: every native case was skipped with exactly the POSIX-tier reason (portable regression
  only; no native evidence is claimed).

Mutant-log mode reads the output of ``scripts/ci/c4_recovery_mutants.py`` and fails unless the control line shows
zero skips, every one of the 33 approved mutant ids has a ``[CAUGHT]`` line, no line is NOT APPLIED / NOT CAUGHT /
TIMEOUT / ERROR / UNSUPPORTED, and the summary is exactly ``profile portable: caught 33/33``.

The inventories must be updated together with the tests or the runner; a stale list fails closed.
Standard library only.
"""

import argparse
import re
import sys
import xml.etree.ElementTree as ET

MODULE = "tests.test_audit_c4_recovery"
POSIX_TIER_REASON = "POSIX-only (dir_fd, O_NOFOLLOW): native tier"
NATIVE = (
    "test_native_clean_chain_and_zero_writes",
    "test_native_empty_and_lock_only_directories_stay_unchanged",
    "test_native_hard_linked_quarantine_pattern",
    "test_native_hard_linked_segment_is_unsafe_member",
    "test_native_open_permissions_are_unsafe_member",
    "test_native_identity_change_with_identical_bytes_during_pass_2",
    "test_native_foreign_entry_and_partial_line",
    "test_native_verify_chain_files_digests",
)
EXPECTED_NATIVE = 8
EXPECTED_PORTABLE = 307
# Required test functions (parametrized cases are matched by the name before "[").
REQUIRED = (
    # structure, Issue 3, U-1, QT-40, NE-4
    "test_public_names_are_pinned", "test_recovery_imports_only_the_approved_modules",
    "test_recovery_reaches_the_filesystem_only_through_safepath_reads",
    "test_no_sub_package_exists_under_the_audit_package",
    "test_new_verifier_is_the_only_place_a_verifier_is_constructed", "test_qt40_equivalence_table_is_closed",
    "test_ne4_no_truthiness_on_results_or_enums",
    # state inventory S1 ... S25, CLEAN, precedence and boundaries
    "test_clean_chain_is_classified_clean", "test_s1_unclosed", "test_s2_log_ahead",
    "test_s3_stale_and_m_rec_3_t_minus_2_is_stale", "test_s4_temp_attribute",
    "test_s5_s6_partial_line_bound_m_rec_2", "test_s6_complete_invalid_lines_after_t_are_corrupt_tail",
    "test_s7_s15_header_incomplete_after_rotation_close", "test_s7e_empty_highest_segment",
    "test_s8_genesis_incomplete", "test_s9_orphan_directory", "test_s10_missing_anchor", "test_s11_invalid_anchor",
    "test_s12_ahead", "test_s13_divergent_is_prohibited", "test_s14_rotation_interrupted",
    "test_s16_chain_key_rotation_log_ahead_across_the_key_change", "test_s17_slots_are_metadata_m_rec_19b",
    "test_s18_quarantine_interrupted_suspected", "test_s18_other_link_patterns_are_unsafe_member",
    "test_s19_foreign_entry", "test_s20_segment_gap", "test_s21_mid_damage", "test_s22_unsafe_member",
    "test_c6_r_f7_oversized_segment_is_config_mismatch_and_oversized_anchor_unsafe", "test_s23_key_unavailable",
    "test_s24_privacy_damage", "test_s25_combined_damage",
    "test_m_rec_1_prohibited_results_override_every_later_stage",
    "test_m_rec_9_a_temp_or_slot_is_never_read_as_the_anchor", "test_composite_reduction_keeps_every_component",
    # evidence accounting and Q-R2-1 / D-b1 / Q-R2-2
    "test_m_rec_14a_unrecorded_range_is_never_excused", "test_m_rec_14b_inexact_range_is_never_excused",
    "test_m_rec_14c_non_empty_skipped_segment_is_damage", "test_qt_header_incomplete_accounting",
    "test_qt8_m_over_the_bound_is_never_excused_and_retention_is_bounded",
    "test_qt8b_large_m_is_streamed_for_its_digest_with_bounded_memory",
    "test_qt9_parseable_record_line_in_m_is_never_excused",
    "test_qt12_qt13_m_h1_i_unauthenticated_open_never_excuses", "test_e11_forged_tail_open_never_excuses",
    "test_qt14_header_incomplete_naming_its_previous_segment_excuses_nothing",
    "test_qt15_second_non_empty_segment_is_never_excused", "test_qt16_empty_segment_after_m_is_skipped",
    "test_qt17_m_changed_between_look_ahead_and_step_1_read_is_state_unstable",
    "test_qt18_header_incomplete_prefix", "test_qt19_newline_in_the_middle_is_corrupt_tail",
    "test_qt20_empty_is_empty", "test_qt21_parseable_record_line_without_a_valid_open_is_corrupt_tail",
    "test_qt22_one_complete_line_that_is_not_a_record_is_header_incomplete",
    "test_qt23_parse_record_fault_is_not_evaluated_verifier_fault",
    "test_qt24_m_changed_between_the_passes_is_state_unstable",
    "test_qt25_verify_unchanged_refusal_on_m_is_like_any_segment",
    # CF-5, SV-1, SF-3, SF3-Q1 / Q2
    "test_qt26_to_qt29_identity_change_with_identical_bytes_in_pass_2",
    "test_qt27_pass_1_identity_change_on_the_anchor_then_normal_pass_2",
    "test_qt30_persistent_identical_refusal_keeps_its_class",
    "test_qt31_refusal_in_pass_1_and_normal_read_in_pass_2_is_state_unstable",
    "test_qt32_stable_chain_twice_with_one_verify_unchanged_per_member_per_pass",
    "test_qt33_sv1_verify_unchanged_refusal_breaks_the_quarantine_pattern",
    "test_qt34_different_label_or_member_in_pass_2_is_state_unstable",
    "test_qt35_equivalent_code_only_change_keeps_the_class", "test_qt36_identical_refusal_tuple_keeps_the_class",
    "test_qt37_property_detection_is_never_reduced", "test_qt38_non_equivalent_code_only_change_is_state_unstable",
    "test_qt38b_same_code_in_both_passes_keeps_the_class",
    "test_qt39_refusal_evidence_is_complete_sorted_and_content_free", "test_qt39_foreign_entry_name_never_appears",
    # SV-O1 counter
    "test_qt41_one_empty_skipped_segment_is_counted", "test_qt42_counter_counts_distinct_segments",
    "test_qt43_counter_only_from_authenticated_opens", "test_qt44_empty_damaged_segment_is_damage_not_a_skip",
    "test_qt45_counter_initial_value_single_computation_and_pass_2_change", "test_qt46_counter_construction_bounds",
    "test_qt47_counter_never_justifies_clean", "test_qt48_non_empty_skip_is_never_counted",
    "test_qt49_counter_report_is_content_free",
    # SC-5 triggers, invariants and precedence; two-pass; U-2 / U-7 / U-8; zero writes; privacy
    "test_ne_t1_record_budget", "test_ne_t2_ne_t3_verifier_refusal_or_fault",
    "test_ne_t4_listing_refused_without_pass_2_m_h1_g", "test_ne_t5_saturation_is_issue_budget_m_h1_h",
    "test_c2_pass_2_listing_refusal_is_state_unstable", "test_precedence_state_unstable_before_not_evaluated",
    "test_m_h1_b1_change_between_passes_is_state_unstable", "test_m_h1_b2_refusal_label_change_is_state_unstable",
    "test_m_h1_c_tail_candidate_is_never_fed", "test_m_h1_d_t_only_when_authenticated",
    "test_m_h1_e_one_new_verifier_per_public_call",
    "test_ne1_ne2_m_h1_f2_inconsistent_reports_cannot_be_constructed",
    "test_ne3_m_h1_f1_is_clean_only_for_a_real_clean_report",
    "test_m_rec_17_zero_writes_and_no_lock_on_every_outcome",
    "test_ac6_marker_bytes_in_damaged_regions_never_appear",
    # DV-2 / C-DV2-1, DV-9, DV-6 corrections
    "test_dv2_t1_empty_verification_cannot_carry_invented_or_softened_results",
    "test_dv2_t2_verifier_feeding_by_refusal_kind", "test_dv2_t3_precedence_is_unchanged",
    "test_qt32b_excused_tail_keeps_one_verify_unchanged_per_member_per_pass",
    "test_prescan_differing_from_the_step_1_read_is_state_unstable",
    "test_qt32c_excused_tail_step_1_read_still_detects_substitution_change_and_refusal",
    "test_qf1_site_parse_fed_line_fault_is_verifier_fault",
    "test_qf1_site_parse_look_ahead_fault_is_verifier_fault",
    "test_qf1_site_rule_5_in_the_look_ahead_plan_is_verifier_fault",
    "test_qf1_site_rule_5_for_the_highest_segment_is_verifier_fault",
    "test_dv6_reachable_safepath_labels_are_unsafe_member_with_evidence",
    "test_dv6_refusal_evidence_accepts_exactly_the_eleven_fixed_labels",
    # D-7: A10 additional tests TA-1 ... TA-13
    "test_a10_verify_chain_files_read_refusal_is_verifier_refused",
    "test_a10_verify_chain_files_verify_unchanged_refusal_is_verifier_refused",
    "test_a10_verify_chain_files_differing_look_ahead_is_verifier_refused",
    "test_a10_refused_look_ahead_with_successful_step_1_read", "test_a10_size_and_sha256_read_refused_or_differing",
    "test_a10_ne_t3_fault_outranks_a_later_member_refusal",
    "test_a10_read_refusal_after_fed_lines_reports_no_verification",
    "test_a10_placeholders_of_stages_not_reached_in_inspect_output",
    "test_a10_unrecognized_label_in_either_pass_is_state_unstable_and_unrecorded",
    "test_a10_code_only_difference_for_new_labels_is_state_unstable",
    "test_a10_fault_then_step_1_refusal_reports_the_stage_2_class",
    "test_a10_unreproduced_pre_validation_with_another_persistent_refusal_keeps_the_class",
    "test_a10_unrecognized_label_never_appears_in_any_output",
    # A9: H-32 conditions T-DV1, T-DV4, T-DV7, T-DV12
    "test_dv1_private_platform_attribute_is_read_at_a_single_site",
    "test_dv4_lone_unexplained_temp_components_are_pinned",
    "test_dv7_imported_names_are_exactly_the_ratified_set",
    "test_dv12_chains_written_by_the_real_c3_writer_classify_as_expected",
)
EXPECTED_MUTANT_IDS = (
    "M-REC-1", "M-REC-2", "M-REC-3", "M-REC-9a", "M-REC-9b", "M-REC-14a", "M-REC-14b", "M-REC-14c", "M-REC-17",
    "M-REC-19b", "M-H1-A", "M-H1-B1", "M-H1-B2", "M-H1-C", "M-H1-D", "M-H1-E", "M-H1-F1", "M-H1-F2", "M-H1-G",
    "M-H1-H", "M-H1-I", "M-H1-J", "M-H1-K", "M-H1-L", "M-H1-M", "M-H1-O", "M-H1-P", "M-H1-Q", "M-H1-R", "M-H1-S",
    "M-H1-T", "M-H1-U", "M-H1-V",
)
EXPECTED_MUTANTS = {"portable": 33}
JUNIT_PROFILES = ("linux", "macos", "windows-portable")


def read_cases(path):
    """{name: (state, skip reason)} for the C4 module; duplicates are an error."""
    cases = {}
    duplicates = []
    for case in ET.parse(path).getroot().iter("testcase"):
        if case.get("classname") != MODULE:
            continue
        name = case.get("name") or ""
        skipped = case.find("skipped")
        if case.find("failure") is not None or case.find("error") is not None:
            state, reason = "failed", ""
        elif skipped is not None:
            state, reason = "skipped", (skipped.get("message") or "").strip()
        else:
            state, reason = "passed", ""
        if name in cases:
            duplicates.append(name)
        cases[name] = (state, reason)
    return cases, duplicates


def check_junit(path, profile):
    problems = []
    cases, duplicates = read_cases(path)
    problems += [f"duplicate test case: {name}" for name in duplicates]
    native_seen = {name for name in cases if name.startswith("test_native_")}
    portable = {name: value for name, value in cases.items() if not name.startswith("test_native_")}
    expected = set(NATIVE)
    problems += [f"native test not collected: {name}" for name in sorted(expected - native_seen)]
    problems += [f"unexpected native test (update the inventory): {name}" for name in sorted(native_seen - expected)]
    if len(NATIVE) != EXPECTED_NATIVE or len(expected) != EXPECTED_NATIVE:
        problems.append("internal: native inventory is not 8 distinct cases")
    if len(portable) != EXPECTED_PORTABLE:
        problems.append(f"portable inventory: {len(portable)} cases collected, expected {EXPECTED_PORTABLE}")
    functions = {}
    for name, value in portable.items():
        functions.setdefault(name.split("[", 1)[0], []).append(value)
    for required in REQUIRED:
        states = functions.get(required)
        if not states:
            problems.append(f"required test not collected: {required}")
        elif any(state != "passed" for state, _ in states):
            problems.append(f"required test not passed in every case: {required}")
    problems += [f"failed: {name}" for name, (state, _) in sorted(cases.items()) if state == "failed"]
    for name, (state, reason) in sorted(portable.items()):
        if state != "passed":
            problems.append(f"portable test {state}: {name}" + (f" ({reason})" if reason else ""))
    passed = tier_skipped = 0
    for name in NATIVE:
        state, reason = cases.get(name, ("missing", ""))
        if profile in ("linux", "macos"):
            ok = state == "passed"
            passed += ok
        else:  # windows-portable: the native tier must be skipped for exactly the POSIX-tier reason
            ok = state == "skipped" and reason == POSIX_TIER_REASON
            tier_skipped += ok
        if not ok:
            problems.append(f"{name}: {state}" + (f" ({reason!r})" if reason else ""))
    if profile in ("linux", "macos"):
        print(f"profile {profile}: {passed}/{EXPECTED_NATIVE} native C4 tests passed; 0 skips allowed")
    else:
        print(f"profile windows-portable: native tier skipped with the POSIX-tier reason: {tier_skipped}/"
              f"{EXPECTED_NATIVE} (required; no native evidence is claimed)")
    print(f"portable C4 tests: {sum(1 for s, _ in portable.values() if s == 'passed')}/{EXPECTED_PORTABLE} passed; "
          f"required functions: {len(REQUIRED)}")
    return problems


SUMMARY_RE = re.compile(r"^profile (portable): caught (\d+)/(\d+)$")
CAUGHT_RE = re.compile(r"^(\S+)\. \[CAUGHT\] ")
BAD_RE = re.compile(r"NOT APPLIED|NOT CAUGHT|\[TIMEOUT\]|\[ERROR|ERROR \(pytest exit|UNSUPPORTED|CONTROL FAILED|INVALID MUTANT")
CONTROL_RE = re.compile(r"^control: (\d+) killing tests passed, 0 skipped$")


def check_mutants(path, profile):
    problems = []
    with open(path, encoding="utf-8", errors="replace") as handle:
        lines = [line.rstrip("\r\n") for line in handle]
    expected = EXPECTED_MUTANTS[profile]
    if not any(CONTROL_RE.match(line) for line in lines):
        problems.append("no control line with zero skipped killing tests")
    problems += [f"bad line: {line}" for line in lines if BAD_RE.search(line)]
    caught = [CAUGHT_RE.match(line).group(1) for line in lines if CAUGHT_RE.match(line)]
    if len(caught) != len(set(caught)):
        problems.append("a mutant id is reported more than once")
    if set(caught) != set(EXPECTED_MUTANT_IDS) or len(EXPECTED_MUTANT_IDS) != expected:
        missing = sorted(set(EXPECTED_MUTANT_IDS) - set(caught))
        extra = sorted(set(caught) - set(EXPECTED_MUTANT_IDS))
        problems.append(f"caught ids differ from the 33 approved variants (missing {missing}, unexpected {extra})")
    summaries = [SUMMARY_RE.match(line) for line in lines if SUMMARY_RE.match(line)]
    if len(summaries) != 1:
        problems.append(f"expected exactly one summary line, found {len(summaries)}")
    else:
        match = summaries[0]
        found = (match.group(1), int(match.group(2)), int(match.group(3)))
        if found != (profile, expected, expected):
            problems.append(f"summary {found}, expected ({profile!r}, {expected}, {expected})")
    if len(caught) != expected:
        problems.append(f"{len(caught)} [CAUGHT] lines, expected {expected}")
    print(f"mutant profile {profile}: {len(caught)}/{expected} caught lines; summary lines {len(summaries)}")
    return problems


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--junit")
    parser.add_argument("--profile", choices=JUNIT_PROFILES)
    parser.add_argument("--mutants-log")
    parser.add_argument("--mutant-profile", choices=sorted(EXPECTED_MUTANTS))
    args = parser.parse_args()
    junit_mode = args.junit is not None or args.profile is not None
    mutant_mode = args.mutants_log is not None or args.mutant_profile is not None
    if junit_mode == mutant_mode or (junit_mode and not (args.junit and args.profile)) or (
            mutant_mode and not (args.mutants_log and args.mutant_profile)):
        parser.error("use exactly one mode: --junit with --profile, or --mutants-log with --mutant-profile")
    try:
        problems = check_junit(args.junit, args.profile) if junit_mode else check_mutants(args.mutants_log,
                                                                                         args.mutant_profile)
    except (OSError, ET.ParseError) as error:
        problems = [f"cannot read the report: {type(error).__name__}"]
    if problems:
        print("C4 COVERAGE FAILURE (skipped, missing, failed, unsupported or incomplete is not a success):")
        for problem in problems:
            print("  - " + problem)
        return 1
    print("C4 coverage requirements met")
    return 0


if __name__ == "__main__":
    sys.exit(main())
