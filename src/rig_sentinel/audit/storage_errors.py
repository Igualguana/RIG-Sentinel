"""Storage error codes for the persistent audit chain (Genesis B2-M2-C1, founder decision F10).

A separate enum from :class:`~rig_sentinel.audit.errors.AuditErrorCode`, so M2-B is unchanged
and every failure class has its own code: malformed input, non-canonical input, schema
violations, authentication failures, privacy failures and chain-structure failures are never
confused with one another. Errors carry a code and an optional fixed field path only: never
input bytes, record content or key material.
"""

from __future__ import annotations

from enum import StrEnum


class StorageErrorCode(StrEnum):
    # Input and size
    INPUT_TYPE_INVALID = "input_type_invalid"
    LINE_TOO_LONG = "line_too_long"
    PARTIAL_LINE = "partial_line"
    # Byte pre-scan
    BYTE_NOT_ALLOWED = "byte_not_allowed"
    DEPTH_EXCEEDED = "depth_exceeded"
    UNBALANCED = "unbalanced"
    TOKEN_INVALID = "token_invalid"
    NUMBER_TOO_LONG = "number_too_long"
    STRING_TOO_LONG = "string_too_long"
    BAD_ESCAPE = "bad_escape"
    SURROGATE_INVALID = "surrogate_invalid"  # H1-01: unpaired or misordered UTF-16 surrogate escape
    UNTERMINATED = "unterminated"
    # Parsing and canonical form
    MALFORMED_JSON = "malformed_json"
    DUPLICATE_KEY = "duplicate_key"
    NON_CANONICAL = "non_canonical"
    # Closed schemas
    SCHEMA_INVALID = "schema_invalid"
    # Authentication
    DIGEST_MISMATCH = "digest_mismatch"
    MAC_INVALID = "mac_invalid"
    UNKNOWN_KEY = "unknown_key"
    # Keys and configuration
    KEY_INVALID = "key_invalid"
    KEY_PURPOSE_MISMATCH = "key_purpose_mismatch"
    KEYS_NOT_INDEPENDENT = "keys_not_independent"
    KEYRING_INVALID = "keyring_invalid"
    # P2 boundary and privacy
    NOT_VALIDATED = "not_validated"
    PROJECTION_REJECTED = "projection_rejected"
    PROJECTION_AUTH_FAILED = "projection_auth_failed"
    PRIVACY_DAMAGE = "privacy_damage"
    EPOCH_MISMATCH = "epoch_mismatch"
    # Chain structure (verifier issues)
    EMPTY_CHAIN = "empty_chain"
    GENESIS_INVALID = "genesis_invalid"
    CHAIN_ID_MISMATCH = "chain_id_mismatch"
    SEQUENCE_GAP = "sequence_gap"
    LINK_BROKEN = "link_broken"
    SEGMENT_INVALID = "segment_invalid"
    KEY_CHANGE_INVALID = "key_change_invalid"
    DUPLICATE_EVENT_ID = "duplicate_event_id"
    RECOVERY_RECORDED = "recovery_recorded"
    ANCHOR_REINITIALIZED = "anchor_reinitialized"
    TOO_MANY_ISSUES = "too_many_issues"
    RECORD_BUDGET_EXCEEDED = "record_budget_exceeded"  # H1-02: more lines than max_records
    # Filesystem and key files (B2-M2-C2-B)
    UNSAFE_PATH = "unsafe_path"
    UNSAFE_PERMISSIONS = "unsafe_permissions"
    ATTESTATION_REQUIRED = "attestation_required"
    UNSUPPORTED_PLATFORM = "unsupported_platform"
    UNSUPPORTED_FILESYSTEM = "unsupported_filesystem"
    KEY_FILE_MISSING = "key_file_missing"
    KEY_FILE_UNSAFE = "key_file_unsafe"
    KEY_FILE_FORMAT = "key_file_format"
    KEY_FILE_EXISTS = "key_file_exists"
    KEY_ID_MISMATCH = "key_id_mismatch"
    STORAGE_UNAVAILABLE = "storage_unavailable"
    # Generic audit-storage files and directories (B2-M2-C2-C, D-C2C-1; key files keep the codes above)
    FILE_MISSING = "file_missing"
    FILE_UNSAFE = "file_unsafe"
    FILE_EXISTS = "file_exists"
    PARTIAL_WRITE = "partial_write"
    DURABILITY_FAILED = "durability_failed"  # a file sync failed: bytes may be visible but are not confirmed durable
    DURABILITY_UNCERTAIN = "durability_uncertain"  # a namespace change happened; its directory sync failed
    ENTRY_LIMIT_EXCEEDED = "entry_limit_exceeded"
    FILE_TOO_LARGE = "file_too_large"
    # Writer lock (B2-M2-C2-D, D-C2D-8 / D-C2D-11)
    LOCKED = "locked"  # documented flock contention only (EWOULDBLOCK / EAGAIN)
    LOCK_INVALID = "lock_invalid"  # the lock is not, or is no longer, held by this process and object
    PERMISSION_DENIED = "permission_denied"  # the lock file could not be opened or created: access denied
    # Persistent writer (B2-M2-C3, D-C3-4; additive)
    RECOVERY_REQUIRED = "recovery_required"  # on-disk state C3 does not resume from (C4 owns recovery)
    ANCHOR_UPDATE_FAILED = "anchor_update_failed"  # record durable, anchor not confirmed; the writer sealed
    SINK_SEALED = "sink_sealed"  # the writer is sealed or closed; no further write is made
    SINK_BUSY = "sink_busy"  # concurrent entry refused; writes never interleave
    KEY_CHANGE_REQUIRES_ROTATION = "key_change_requires_rotation"  # supplied keys differ from the anchored ones
    # Recovery (B2-M2-C4-H2, D-C4-7 / H2-D7; additive): reserved for the refusals of the locked recovery
    RECOVERY_PLAN_STALE = "recovery_plan_stale"  # the state digest under the lock differs from the plan's
    RECOVERY_PROHIBITED = "recovery_prohibited"  # the plan is invalid or consumed, or the state is not eligible
    STATE_UNSTABLE = "state_unstable"  # the state changed while it was re-classified under the lock
    KEY_UNAVAILABLE = "key_unavailable"  # the re-classification lacks a key it needs
    # Internal invariants (splice proof)
    INTERNAL_INVARIANT = "internal_invariant"


class StorageError(Exception):
    """A storage-layer refusal. ``path`` is a fixed field name, never a value."""

    def __init__(self, code: StorageErrorCode, path: str = "") -> None:
        if type(code) is not StorageErrorCode:
            code = StorageErrorCode.INTERNAL_INVARIANT
        if type(path) is not str:
            path = ""
        super().__init__(f"{code.value}: {path}" if path else code.value)
        self.code = code
        self.path = path
