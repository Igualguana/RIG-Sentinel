"""Genesis B2-M2-C4-H2 H2-2 (SC-C4-04): stability of the shared ``StorageErrorCode`` enum.

The 68 members that existed before H2-2 (blob 78a55299ec14424c20b6b6d87d7a339b836f4ff0) are pinned here by exact
name and exact string value. The table is written out on purpose and is never derived from the module under test.
Any later member needs its own change control and an explicit edit of this file.
"""

from __future__ import annotations

from enum import StrEnum

import pytest

from rig_sentinel.audit import recovery
from rig_sentinel.audit.recovery import AdvisoryOutcome
from rig_sentinel.audit.storage_errors import StorageError, StorageErrorCode

BASELINE = (
    ("INPUT_TYPE_INVALID", "input_type_invalid"),
    ("LINE_TOO_LONG", "line_too_long"),
    ("PARTIAL_LINE", "partial_line"),
    ("BYTE_NOT_ALLOWED", "byte_not_allowed"),
    ("DEPTH_EXCEEDED", "depth_exceeded"),
    ("UNBALANCED", "unbalanced"),
    ("TOKEN_INVALID", "token_invalid"),
    ("NUMBER_TOO_LONG", "number_too_long"),
    ("STRING_TOO_LONG", "string_too_long"),
    ("BAD_ESCAPE", "bad_escape"),
    ("SURROGATE_INVALID", "surrogate_invalid"),
    ("UNTERMINATED", "unterminated"),
    ("MALFORMED_JSON", "malformed_json"),
    ("DUPLICATE_KEY", "duplicate_key"),
    ("NON_CANONICAL", "non_canonical"),
    ("SCHEMA_INVALID", "schema_invalid"),
    ("DIGEST_MISMATCH", "digest_mismatch"),
    ("MAC_INVALID", "mac_invalid"),
    ("UNKNOWN_KEY", "unknown_key"),
    ("KEY_INVALID", "key_invalid"),
    ("KEY_PURPOSE_MISMATCH", "key_purpose_mismatch"),
    ("KEYS_NOT_INDEPENDENT", "keys_not_independent"),
    ("KEYRING_INVALID", "keyring_invalid"),
    ("NOT_VALIDATED", "not_validated"),
    ("PROJECTION_REJECTED", "projection_rejected"),
    ("PROJECTION_AUTH_FAILED", "projection_auth_failed"),
    ("PRIVACY_DAMAGE", "privacy_damage"),
    ("EPOCH_MISMATCH", "epoch_mismatch"),
    ("EMPTY_CHAIN", "empty_chain"),
    ("GENESIS_INVALID", "genesis_invalid"),
    ("CHAIN_ID_MISMATCH", "chain_id_mismatch"),
    ("SEQUENCE_GAP", "sequence_gap"),
    ("LINK_BROKEN", "link_broken"),
    ("SEGMENT_INVALID", "segment_invalid"),
    ("KEY_CHANGE_INVALID", "key_change_invalid"),
    ("DUPLICATE_EVENT_ID", "duplicate_event_id"),
    ("RECOVERY_RECORDED", "recovery_recorded"),
    ("ANCHOR_REINITIALIZED", "anchor_reinitialized"),
    ("TOO_MANY_ISSUES", "too_many_issues"),
    ("RECORD_BUDGET_EXCEEDED", "record_budget_exceeded"),
    ("UNSAFE_PATH", "unsafe_path"),
    ("UNSAFE_PERMISSIONS", "unsafe_permissions"),
    ("ATTESTATION_REQUIRED", "attestation_required"),
    ("UNSUPPORTED_PLATFORM", "unsupported_platform"),
    ("UNSUPPORTED_FILESYSTEM", "unsupported_filesystem"),
    ("KEY_FILE_MISSING", "key_file_missing"),
    ("KEY_FILE_UNSAFE", "key_file_unsafe"),
    ("KEY_FILE_FORMAT", "key_file_format"),
    ("KEY_FILE_EXISTS", "key_file_exists"),
    ("KEY_ID_MISMATCH", "key_id_mismatch"),
    ("STORAGE_UNAVAILABLE", "storage_unavailable"),
    ("FILE_MISSING", "file_missing"),
    ("FILE_UNSAFE", "file_unsafe"),
    ("FILE_EXISTS", "file_exists"),
    ("PARTIAL_WRITE", "partial_write"),
    ("DURABILITY_FAILED", "durability_failed"),
    ("DURABILITY_UNCERTAIN", "durability_uncertain"),
    ("ENTRY_LIMIT_EXCEEDED", "entry_limit_exceeded"),
    ("FILE_TOO_LARGE", "file_too_large"),
    ("LOCKED", "locked"),
    ("LOCK_INVALID", "lock_invalid"),
    ("PERMISSION_DENIED", "permission_denied"),
    ("RECOVERY_REQUIRED", "recovery_required"),
    ("ANCHOR_UPDATE_FAILED", "anchor_update_failed"),
    ("SINK_SEALED", "sink_sealed"),
    ("SINK_BUSY", "sink_busy"),
    ("KEY_CHANGE_REQUIRES_ROTATION", "key_change_requires_rotation"),
    ("INTERNAL_INVARIANT", "internal_invariant"),
)
ADDED = (  # H2-D7: exactly these four
    ("RECOVERY_PLAN_STALE", "recovery_plan_stale"),
    ("RECOVERY_PROHIBITED", "recovery_prohibited"),
    ("STATE_UNSTABLE", "state_unstable"),
    ("KEY_UNAVAILABLE", "key_unavailable"),
)
NOT_ADDED = ("ACKNOWLEDGEMENT_REQUIRED", "ROTATION_MATERIAL_REQUIRED", "QUARANTINE_FULL", "RELOCATION_MISMATCH")


def test_ts1_baseline_table_is_complete():
    assert len(BASELINE) == 68
    assert len({name for name, _ in BASELINE}) == 68 and len({value for _, value in BASELINE}) == 68


@pytest.mark.parametrize(("name", "value"), BASELINE)
def test_ts2_existing_member_keeps_name_and_value(name, value):
    member = StorageErrorCode.__members__[name]
    assert member.name == name  # an alias of another member would report that member's name
    assert type(member.value) is str and member.value == value
    assert StorageErrorCode(value) is member


@pytest.mark.parametrize(("name", "value"), ADDED)
def test_ts3_added_member_has_the_approved_name_and_value(name, value):
    member = StorageErrorCode.__members__[name]
    assert member.name == name and type(member.value) is str and member.value == value
    assert StorageErrorCode(value) is member


def test_ts4_the_member_set_is_exactly_the_baseline_plus_the_four():
    assert {name: code.value for name, code in StorageErrorCode.__members__.items()} == dict(BASELINE + ADDED)
    assert not set(NOT_ADDED) & set(StorageErrorCode.__members__)


def test_ts5_no_alias_and_no_duplicate_value():
    assert len(list(StorageErrorCode)) == len(StorageErrorCode.__members__) == 72
    assert len({code.value for code in StorageErrorCode}) == 72


def test_ts6_the_enum_stays_a_str_enum():
    assert issubclass(StorageErrorCode, StrEnum)
    assert all(str(code) == code.value for code in StorageErrorCode)


@pytest.mark.parametrize(("name", "value"), ADDED)
def test_ts7_storage_error_carries_an_added_code_unchanged(name, value):
    code = StorageErrorCode[name]
    bare, labelled = StorageError(code), StorageError(code, "recover:label")
    assert bare.code is code and str(bare) == value
    assert labelled.code is code and labelled.path == "recover:label" and str(labelled) == f"{value}: recover:label"


@pytest.mark.parametrize("name", ["STATE_UNSTABLE", "KEY_UNAVAILABLE"])
def test_ts8_a_raised_code_is_never_equal_to_the_report_outcome(name):  # IX-1
    assert StorageErrorCode[name] != AdvisoryOutcome[name]
    assert StorageErrorCode[name].value != AdvisoryOutcome[name].value


def test_ts9_issue_count_keys_follow_the_enum_and_stay_closed():  # IX-2
    for _, value in ADDED:
        assert recovery._is_counts(((value, 1),))
    for name in NOT_ADDED + ("STATE_UNSTABLE", "UNKNOWN"):
        assert not recovery._is_counts(((name, 1),))
    for name in NOT_ADDED:
        assert not recovery._is_counts(((name.lower(), 1),))
