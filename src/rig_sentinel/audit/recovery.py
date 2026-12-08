"""Read-only classification and full-chain file verification of an audit chain (Genesis B2-M2-C4-H1).

Two public functions, both strictly read-only on every platform:

* :func:`inspect` runs the lockless two-pass advisory procedure and returns an :class:`AdvisoryReport`. It never
  takes the writer lock and never writes. An advisory report authorizes nothing.
* :func:`verify_chain_files` streams ``seg-0 .. seg-n`` through bounded reads, applies evidence accounting and
  feeds complete lines to **one** new :class:`~rig_sentinel.audit.chainverify.IncrementalChainVerifier`.

The filesystem is reached only through the caller's :class:`~rig_sentinel.audit.safepath.ChainDirectory`
(``list_names`` and ``open_read``) and the returned handle's ``read``, ``verify_unchanged`` and ``close``. This
module imports no ``os``, ``io``, ``pathlib``, ``fcntl``, ``threading``, ``copy`` or ``pickle``.

Outcome precedence (after both passes): pass-1 listing refused (``NOT_EVALUATED`` / ``LISTING_REFUSED``) >
``STATE_UNSTABLE`` > ``NOT_EVALUATED`` (stage 4) > ``KEY_UNAVAILABLE`` > ``CLASSIFIED``. Only ``CLASSIFIED``
carries a class, a tier and the last valid record T, and T only when the verification is authenticated.

Operator notes:

* O-1: CLEAN describes the state of the chain. It does **not** mean that C3 can resume: C3 also refuses while
  quarantine slots or a temp exist, or when the anchored key ids differ from the writer's current keys.
* O-2: run ``inspect()`` preferably with the writer stopped. While a writer is active ``STATE_UNSTABLE`` is
  frequent. A refusal that persists identically in both passes keeps its prohibited classification.
* O-3: ``empty_segments_skipped`` is informative only. It does not mean that damage was safely recovered and it
  never means CLEAN: the chain remains DISCONTINUOUS.
* O-4: ``inspect()`` is strictly advisory. A change exactly restored between the two passes is not detected (no
  writer lock is taken); on Windows, member checks are advisory.
* QUARANTINE_INTERRUPTED_SUSPECTED means: link-count anomaly matching an interrupted quarantine; same-file
  identity NOT verified.

Reports hold only classes, tiers, counts, sequence and segment numbers, digests of persisted bytes, the chain's
own member names and fixed codes and labels: never record content, key ids, MACs, member bytes, exception text or
foreign entry names. Conditions of the inspected chain are report values; only invalid arguments raise.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal, Mapping

from rig_sentinel.audit.chainverify import (
    DEFAULT_MAX_ISSUES,
    MAX_ISSUES_LIMIT,
    MAX_RECORDS_LIMIT,
    ChainReport,
    ChainStatus,
    IncrementalChainVerifier,
)
from rig_sentinel.audit.keys import AuditKey
from rig_sentinel.audit.records import (
    MAX_ANCHOR_BYTES,
    MAX_POSITION,
    MAX_RECORD_LINE_BYTES,
    CloseReason,
    DamageKind,
    OpenReason,
    ParsedRecord,
    RecordKind,
    parse_record,
    verify_anchor,
)
from rig_sentinel.audit.safepath import (
    ANCHOR_NAME,
    ANCHOR_TEMP_NAME,
    MAX_FILE_BYTES,
    MAX_LIST_ENTRIES,
    ChainDirectory,
    ListResult,
    SafeReadFile,
    check_chain_member_name,
)
from rig_sentinel.audit.storage_errors import StorageError, StorageErrorCode

_CHUNK = 65_536  # read chunk (one chunk in memory at a time)
_LOOKAHEAD = MAX_RECORD_LINE_BYTES + 1  # 20,481: bound of every look-ahead read and of retained prefixes
_SLOTS = 8
_LOCK_NAME = ".writer.lock"  # listed, never opened (name only)
_SEGMENT_PREFIX = "seg-"
_SEGMENT_SUFFIX = ".jsonl"
_SLOT_PREFIX = ".seq_anchor.q"
_NEWLINE = 0x0A

# Fixed safepath refusal labels that may appear in RefusalEvidence.
_LABELS = frozenset({
    "file:type", "file:links", "file:permissions", "file:limit", "file:changed", "file:replaced",
    "directory:changed", "file:open", "file:read",
    # [DV-6] reachable from open_read: POSIX descriptor exhaustion (safepath.py:1882) and an undetermined
    # Windows probe failure (safepath.py:1113). Any other label stays unknown: STATE_UNSTABLE, not recorded.
    "directory:dup", "directory:filesystem",
})
# SF3-Q1 / I-2: the CLOSED table of equivalent codes. A code-only difference between the passes keeps the
# pass-1 class only for these labels and only between these codes; extending it needs a founder decision.
_EQUIVALENT_CODES = {
    "file:changed": frozenset({StorageErrorCode.FILE_UNSAFE, StorageErrorCode.UNSAFE_PATH}),
    "file:replaced": frozenset({StorageErrorCode.FILE_UNSAFE, StorageErrorCode.UNSAFE_PATH}),
}
_TAIL_KINDS = frozenset({DamageKind.PARTIAL_LINE, DamageKind.CORRUPT_TAIL})
_RECORDING_OPENS = frozenset({OpenReason.RECOVERY, OpenReason.ANCHOR_REINITIALIZED})
_CLEAN_CLOSES = frozenset({CloseReason.SHUTDOWN.value, CloseReason.SIZE.value})


def _fail(label: str) -> StorageError:
    return StorageError(StorageErrorCode.INPUT_TYPE_INVALID, label)


# --- enums --------------------------------------------------------------------------------------------------------


class AdvisoryOutcome(StrEnum):
    CLASSIFIED = "CLASSIFIED"
    STATE_UNSTABLE = "STATE_UNSTABLE"
    KEY_UNAVAILABLE = "KEY_UNAVAILABLE"
    NOT_EVALUATED = "NOT_EVALUATED"


class NotEvaluatedReason(StrEnum):
    RECORD_BUDGET = "RECORD_BUDGET"
    ISSUE_BUDGET = "ISSUE_BUDGET"
    VERIFIER_REFUSED = "VERIFIER_REFUSED"
    VERIFIER_FAULT = "VERIFIER_FAULT"
    LISTING_REFUSED = "LISTING_REFUSED"


class ChainClass(StrEnum):
    CLEAN = "CLEAN"
    UNCLOSED = "UNCLOSED"
    LOG_AHEAD = "LOG_AHEAD"
    STALE = "STALE"
    AHEAD = "AHEAD"
    MISSING = "MISSING"
    INVALID = "INVALID"
    DIVERGENT = "DIVERGENT"
    PARTIAL_LINE = "PARTIAL_LINE"
    CORRUPT_TAIL = "CORRUPT_TAIL"
    HEADER_INCOMPLETE = "HEADER_INCOMPLETE"
    EMPTY = "EMPTY"
    GENESIS_INCOMPLETE = "GENESIS_INCOMPLETE"
    ORPHAN_DIRECTORY = "ORPHAN_DIRECTORY"
    ROTATION_INTERRUPTED = "ROTATION_INTERRUPTED"
    FOREIGN_ENTRY = "FOREIGN_ENTRY"
    SEGMENT_GAP = "SEGMENT_GAP"
    MID_DAMAGE = "MID_DAMAGE"
    UNSAFE_MEMBER = "UNSAFE_MEMBER"
    QUARANTINE_INTERRUPTED_SUSPECTED = "QUARANTINE_INTERRUPTED_SUSPECTED"
    PRIVACY_DAMAGE = "PRIVACY_DAMAGE"
    COMBINED_DAMAGE = "COMBINED_DAMAGE"
    CONFIG_MISMATCH = "CONFIG_MISMATCH"


class AnchorRelation(StrEnum):
    CONSISTENT = "CONSISTENT"
    LOG_AHEAD = "LOG_AHEAD"
    STALE = "STALE"
    AHEAD = "AHEAD"
    DIVERGENT = "DIVERGENT"
    MISSING = "MISSING"
    INVALID = "INVALID"


class TailDefect(StrEnum):
    NONE = "NONE"
    PARTIAL_LINE = "PARTIAL_LINE"
    CORRUPT_TAIL = "CORRUPT_TAIL"
    HEADER_INCOMPLETE = "HEADER_INCOMPLETE"
    EMPTY = "EMPTY"


class TempAttribute(StrEnum):
    ABSENT = "ABSENT"
    EXPLAINED = "EXPLAINED"
    UNEXPLAINED = "UNEXPLAINED"


class RotationState(StrEnum):
    NONE = "NONE"
    INTERRUPTED_EPOCH = "INTERRUPTED_EPOCH"
    INTERRUPTED_KEY = "INTERRUPTED_KEY"
    INTERRUPTED_CHAIN_KEY = "INTERRUPTED_CHAIN_KEY"


class Tier(StrEnum):
    ROUTINE = "ROUTINE"
    ANOMALY = "ANOMALY"
    NOT_RECOVERABLE = "NOT_RECOVERABLE"
    PROHIBITED = "PROHIBITED"


class AccountingVerdict(StrEnum):
    ACCEPTED = "ACCEPTED"
    UNACCOUNTED_DAMAGE = "UNACCOUNTED_DAMAGE"
    NOT_EVALUATED = "NOT_EVALUATED"


class Platform(StrEnum):
    POSIX = "posix"
    NT = "nt"


_TIER_RANK = {Tier.ROUTINE: 0, Tier.ANOMALY: 1, Tier.NOT_RECOVERABLE: 2, Tier.PROHIBITED: 3}
_CLASS_TIER = {
    ChainClass.CLEAN: Tier.ROUTINE,
    ChainClass.UNCLOSED: Tier.ROUTINE,
    ChainClass.LOG_AHEAD: Tier.ROUTINE,
    ChainClass.PARTIAL_LINE: Tier.ROUTINE,
    ChainClass.HEADER_INCOMPLETE: Tier.ROUTINE,
    ChainClass.EMPTY: Tier.ROUTINE,
    ChainClass.ROTATION_INTERRUPTED: Tier.ROUTINE,
    ChainClass.STALE: Tier.ANOMALY,
    ChainClass.AHEAD: Tier.ANOMALY,
    ChainClass.MISSING: Tier.ANOMALY,
    ChainClass.INVALID: Tier.ANOMALY,
    ChainClass.CORRUPT_TAIL: Tier.ANOMALY,
    ChainClass.GENESIS_INCOMPLETE: Tier.NOT_RECOVERABLE,
    ChainClass.ORPHAN_DIRECTORY: Tier.NOT_RECOVERABLE,
    ChainClass.DIVERGENT: Tier.PROHIBITED,
    ChainClass.FOREIGN_ENTRY: Tier.PROHIBITED,
    ChainClass.SEGMENT_GAP: Tier.PROHIBITED,
    ChainClass.MID_DAMAGE: Tier.PROHIBITED,
    ChainClass.UNSAFE_MEMBER: Tier.PROHIBITED,
    ChainClass.QUARANTINE_INTERRUPTED_SUSPECTED: Tier.PROHIBITED,
    ChainClass.PRIVACY_DAMAGE: Tier.PROHIBITED,
    ChainClass.COMBINED_DAMAGE: Tier.PROHIBITED,
    ChainClass.CONFIG_MISMATCH: Tier.PROHIBITED,
}
_RELATION_CLASS = {
    AnchorRelation.LOG_AHEAD: ChainClass.LOG_AHEAD,
    AnchorRelation.STALE: ChainClass.STALE,
    AnchorRelation.AHEAD: ChainClass.AHEAD,
    AnchorRelation.MISSING: ChainClass.MISSING,
    AnchorRelation.INVALID: ChainClass.INVALID,
    AnchorRelation.DIVERGENT: ChainClass.DIVERGENT,
}
_TAIL_CLASS = {
    TailDefect.PARTIAL_LINE: ChainClass.PARTIAL_LINE,
    TailDefect.CORRUPT_TAIL: ChainClass.CORRUPT_TAIL,
    TailDefect.HEADER_INCOMPLETE: ChainClass.HEADER_INCOMPLETE,
    TailDefect.EMPTY: ChainClass.EMPTY,
}
_ROTATION_OF_CLOSE = {
    CloseReason.EPOCH_ROTATION.value: RotationState.INTERRUPTED_EPOCH,
    CloseReason.KEY_ROTATION.value: RotationState.INTERRUPTED_KEY,
    CloseReason.CHAIN_KEY_ROTATION.value: RotationState.INTERRUPTED_CHAIN_KEY,
}


# --- small validated types -----------------------------------------------------------------------------------------


def _is_count(value: object, high: int = MAX_POSITION) -> bool:
    return type(value) is int and 0 <= value <= high


def _is_hex64(value: object) -> bool:
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _is_member(name: object) -> bool:
    try:
        check_chain_member_name(name, kind="readable")
    except StorageError:
        return False
    return True


def _is_counts(value: object) -> bool:
    if type(value) is not tuple:
        return False
    keys: list[str] = []
    for pair in value:
        if type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not str or not _is_count(pair[1]):
            return False
        if pair[0] not in StorageErrorCode._value2member_map_:
            return False
        keys.append(pair[0])
    return keys == sorted(set(keys))


@dataclass(frozen=True, slots=True)
class InspectLimits:
    """Bounds for one inspection. Every field is an exact ``int`` within its bound."""

    segment_max_bytes: int
    max_records: int = MAX_RECORDS_LIMIT
    max_issues: int = DEFAULT_MAX_ISSUES
    max_list_entries: int = MAX_LIST_ENTRIES

    def __post_init__(self) -> None:
        for name, high in (("segment_max_bytes", MAX_POSITION), ("max_records", MAX_RECORDS_LIMIT),
                           ("max_issues", MAX_ISSUES_LIMIT), ("max_list_entries", MAX_LIST_ENTRIES)):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= high:
                raise _fail(f"limits:{name}")


@dataclass(frozen=True, slots=True)
class SegmentDigest:
    segment: int
    size: int
    sha256: bytes

    def __post_init__(self) -> None:
        if not _is_count(self.segment) or not _is_count(self.size):
            raise _fail("segment:number")
        if type(self.sha256) is not bytes or len(self.sha256) != 32:
            raise _fail("segment:sha256")


@dataclass(frozen=True, slots=True)
class LastValidRecord:
    """T: present only when the verification is authenticated. ``record_digest`` is C1's 64-hex digest."""

    segment: int
    seq: int
    record_digest: str

    def __post_init__(self) -> None:
        if not _is_count(self.segment) or not _is_count(self.seq):
            raise _fail("last_valid:position")
        if not _is_hex64(self.record_digest):
            raise _fail("last_valid:record_digest")


@dataclass(frozen=True, slots=True)
class RefusalEvidence:
    """One member refusal: the chain's own member name, the pass, the original code and a fixed label."""

    member: str
    pass_number: int
    code: StorageErrorCode
    label: str

    def __post_init__(self) -> None:
        if not _is_member(self.member):
            raise _fail("refusal:member")
        if type(self.pass_number) is not int or self.pass_number not in (1, 2):
            raise _fail("refusal:pass")
        if type(self.code) is not StorageErrorCode:
            raise _fail("refusal:code")
        if type(self.label) is not str or self.label not in _LABELS:
            raise _fail("refusal:label")


@dataclass(frozen=True, slots=True)
class FileVerification:
    evaluated: bool
    not_evaluated_reason: NotEvaluatedReason | None
    status: ChainStatus | None
    authenticated: bool
    accounting: AccountingVerdict
    issue_counts: tuple[tuple[str, int], ...]
    records_processed: int
    last_valid: LastValidRecord | None
    segments: tuple[SegmentDigest, ...]
    segments_complete: bool
    tail_bytes: int
    empty_segments_skipped: int

    def __post_init__(self) -> None:
        evaluated = self.evaluated
        if type(evaluated) is not bool or type(self.authenticated) is not bool:
            raise _fail("verification:flags")
        if type(self.segments_complete) is not bool:
            raise _fail("verification:flags")
        reason = self.not_evaluated_reason
        if evaluated:
            if reason is not None or type(self.status) is not ChainStatus:
                raise _fail("verification:reason")
            if type(self.accounting) is not AccountingVerdict or self.accounting is AccountingVerdict.NOT_EVALUATED:
                raise _fail("verification:accounting")
        else:
            if type(reason) is not NotEvaluatedReason or self.status is not None:
                raise _fail("verification:reason")
            if self.accounting is not AccountingVerdict.NOT_EVALUATED or self.authenticated:
                raise _fail("verification:accounting")
            if self.issue_counts != () or self.records_processed != 0 or self.empty_segments_skipped != 0:
                raise _fail("verification:not-evaluated")
        if not _is_counts(self.issue_counts) or not _is_count(self.records_processed):
            raise _fail("verification:counts")
        if self.last_valid is not None and (type(self.last_valid) is not LastValidRecord
                                            or not (evaluated and self.authenticated)):
            raise _fail("verification:last_valid")
        segments = self.segments
        if type(segments) is not tuple or any(type(s) is not SegmentDigest for s in segments):
            raise _fail("verification:segments")
        if any(a.segment >= b.segment for a, b in zip(segments, segments[1:])):
            raise _fail("verification:segments")
        if not _is_count(self.tail_bytes):
            raise _fail("verification:tail_bytes")
        if not _is_count(self.empty_segments_skipped, MAX_LIST_ENTRIES):
            raise _fail("verification:empty_segments_skipped")


@dataclass(frozen=True, slots=True)
class Classification:
    primary: ChainClass
    tier: Tier
    anchor: AnchorRelation | None
    tail: TailDefect
    temp: TempAttribute
    rotation: RotationState
    stage_ended: int

    def __post_init__(self) -> None:
        if type(self.primary) is not ChainClass or type(self.tier) is not Tier:
            raise _fail("classification:class")
        if (self.anchor is not None and type(self.anchor) is not AnchorRelation) or type(self.tail) is not TailDefect:
            raise _fail("classification:components")
        if type(self.temp) is not TempAttribute or type(self.rotation) is not RotationState:
            raise _fail("classification:components")
        if type(self.stage_ended) is not int or not 0 <= self.stage_ended <= 9:
            raise _fail("classification:stage")
        if (self.anchor is None) != (self.stage_ended <= 5):
            raise _fail("classification:anchor")
        primary_rank = _TIER_RANK[_CLASS_TIER[self.primary]]
        rank = _TIER_RANK[self.tier]
        if rank < primary_rank:
            raise _fail("classification:tier")
        # The tier may exceed the primary's own tier only through an unexplained temp (an attribute, not a class).
        if rank > primary_rank and not (self.tier is Tier.ANOMALY and self.temp is TempAttribute.UNEXPLAINED):
            raise _fail("classification:tier")
        if self.primary is ChainClass.CLEAN and not (
            self.tier is Tier.ROUTINE and self.tail is TailDefect.NONE and self.anchor is AnchorRelation.CONSISTENT
            and self.temp is TempAttribute.ABSENT and self.rotation is RotationState.NONE
        ):
            raise _fail("classification:clean")


# [DV-2] The classes a classification ended at stage 1, 2 or 3 can carry (no verification ran).
_EARLY_CLASSES = {
    1: frozenset({ChainClass.FOREIGN_ENTRY, ChainClass.SEGMENT_GAP}),
    2: frozenset({ChainClass.UNSAFE_MEMBER, ChainClass.QUARANTINE_INTERRUPTED_SUSPECTED}),
    3: frozenset({ChainClass.CONFIG_MISMATCH}),
}


def _ended_early(classification: Classification) -> bool:
    """[DV-2, C-DV2-1] A stage 1-3 prohibited class with every later component neutral (never evaluated)."""
    return (classification.primary in _EARLY_CLASSES.get(classification.stage_ended, frozenset())
            and classification.tier is Tier.PROHIBITED and classification.tail is TailDefect.NONE
            and classification.temp is TempAttribute.ABSENT and classification.rotation is RotationState.NONE)


@dataclass(frozen=True, slots=True)
class AdvisoryReport:
    platform: Platform
    lock: Literal["not_attempted"]
    marker: Literal["unlocked"]
    outcome: AdvisoryOutcome
    not_evaluated_reason: NotEvaluatedReason | None
    classification: Classification | None
    last_valid: LastValidRecord | None
    defect_counts: tuple[tuple[str, int], ...]
    slot_count: int
    free_slot_count: int
    rotation: RotationState
    verification: FileVerification | None
    refusals: tuple[RefusalEvidence, ...]

    def __post_init__(self) -> None:
        outcome = self.outcome
        if type(self.platform) is not Platform or type(outcome) is not AdvisoryOutcome:
            raise _fail("report:outcome")
        if self.lock != "not_attempted" or self.marker != "unlocked":
            raise _fail("report:lock")
        # NE-2: a reason if and only if NOT_EVALUATED.
        if (outcome is AdvisoryOutcome.NOT_EVALUATED) != (self.not_evaluated_reason is not None):
            raise _fail("report:reason")
        if self.not_evaluated_reason is not None and type(self.not_evaluated_reason) is not NotEvaluatedReason:
            raise _fail("report:reason")
        # NE-1: a class (and T) only when CLASSIFIED.
        classified = outcome is AdvisoryOutcome.CLASSIFIED
        if classified != (type(self.classification) is Classification):
            raise _fail("report:classification")
        if self.classification is not None and not classified:
            raise _fail("report:classification")
        verification = self.verification
        if verification is not None and type(verification) is not FileVerification:
            raise _fail("report:verification")
        if verification is None:
            allowed = outcome is AdvisoryOutcome.STATE_UNSTABLE or (
                self.not_evaluated_reason is NotEvaluatedReason.LISTING_REFUSED) or (
                classified and _ended_early(self.classification))  # type: ignore[arg-type]
            if not allowed:
                raise _fail("report:verification")
            if self.defect_counts != ():
                raise _fail("report:defect_counts")  # no verification ran: no C1 counts exist
            if self.not_evaluated_reason is NotEvaluatedReason.LISTING_REFUSED and (
                    self.slot_count, self.free_slot_count) != (0, 0):
                raise _fail("report:slots")
        elif outcome is AdvisoryOutcome.STATE_UNSTABLE:
            raise _fail("report:verification")  # STATE_UNSTABLE carries no verification result
        elif outcome is AdvisoryOutcome.NOT_EVALUATED:
            if verification.evaluated or verification.not_evaluated_reason is not self.not_evaluated_reason:
                raise _fail("report:verification")
        elif outcome is AdvisoryOutcome.KEY_UNAVAILABLE or classified:
            if not verification.evaluated:
                raise _fail("report:verification")
        if self.last_valid is not None and (
            not classified or verification is None or not verification.authenticated
            or self.last_valid != verification.last_valid
        ):
            raise _fail("report:last_valid")
        if self.classification is not None and self.classification.primary is ChainClass.CLEAN and not (
            verification is not None and verification.evaluated and verification.status is ChainStatus.CHAIN_VALID
            and verification.authenticated and verification.accounting is AccountingVerdict.ACCEPTED
        ):
            raise _fail("report:clean")
        if not _is_counts(self.defect_counts):
            raise _fail("report:defect_counts")
        if verification is not None and self.defect_counts != verification.issue_counts:
            raise _fail("report:defect_counts")  # the counts are exactly the verification's, never invented
        if not _is_count(self.slot_count, _SLOTS) or not _is_count(self.free_slot_count, _SLOTS) or (
                self.slot_count + self.free_slot_count > _SLOTS):
            raise _fail("report:slots")
        if type(self.rotation) is not RotationState or (
                self.classification is not None and self.rotation is not self.classification.rotation):
            raise _fail("report:rotation")
        refusals = self.refusals
        if type(refusals) is not tuple or any(type(r) is not RefusalEvidence for r in refusals):
            raise _fail("report:refusals")
        keys = [(r.member, r.pass_number) for r in refusals]
        if keys != sorted(keys):
            raise _fail("report:refusals")

    def is_clean(self) -> bool:
        """NE-3: True only for a CLASSIFIED, CLEAN, evaluated, authenticated CHAIN_VALID result."""
        verification = self.verification
        return (
            self.outcome is AdvisoryOutcome.CLASSIFIED
            and self.classification is not None
            and self.classification.primary is ChainClass.CLEAN
            and verification is not None
            and verification.evaluated is True
            and verification.status is ChainStatus.CHAIN_VALID
            and verification.authenticated is True
        )


# --- the verifier seam (U-2: exactly one per public call, before any I/O) ------------------------------------------


def _new_verifier(chain_keys: object, auth_keys: object, limits: InspectLimits) -> IncrementalChainVerifier:
    """The only place a verifier is constructed. Keyrings are checked here by C1 (codes and labels of C1)."""
    return IncrementalChainVerifier(chain_keys=chain_keys, auth_keys=auth_keys, max_issues=limits.max_issues,
                                    max_records=limits.max_records)


def _check_arguments(chain_directory: object, limits: object) -> None:
    if type(chain_directory) is not ChainDirectory:
        raise _fail("inspect:directory")
    if type(limits) is not InspectLimits:
        raise _fail("inspect:limits")


def _platform_of(chain_directory: ChainDirectory) -> Platform:
    # Documented private coupling (as C3's L-2 does for AuditDirectory._kind): the platform kind is a fact the
    # directory object already holds; reading it performs no I/O. C2-C exposes no public accessor for it.
    kind = chain_directory._kind
    return Platform.NT if kind == "nt" else Platform.POSIX


def _segment_number(name: str) -> int | None:
    if name.startswith(_SEGMENT_PREFIX) and name.endswith(_SEGMENT_SUFFIX):
        return int(name[len(_SEGMENT_PREFIX):-len(_SEGMENT_SUFFIX)])
    return None


def _segment_name(number: int) -> str:
    return f"{_SEGMENT_PREFIX}{number}{_SEGMENT_SUFFIX}"


def _max_size(name: str, limits: InspectLimits) -> int:
    if _segment_number(name) is None:
        return MAX_ANCHOR_BYTES
    return min(limits.segment_max_bytes, MAX_FILE_BYTES)


def _list(chain_directory: ChainDirectory, limits: InspectLimits) -> ListResult | None:
    try:
        return chain_directory.list_names(max_entries=limits.max_list_entries)
    except StorageError:
        return None


# --- bounded member reads -----------------------------------------------------------------------------------------


@dataclass(slots=True)
class _Observed:
    """One member read of one pass: (size, SHA-256) or a refusal (code, label). Private; never reported raw."""

    size: int = 0
    sha256: bytes = b""
    code: StorageErrorCode | None = None
    label: str = ""

    @property
    def refused(self) -> bool:
        return self.code is not None

    def key(self) -> tuple[Any, ...]:
        return ("refused", self.label) if self.refused else ("read", self.size, self.sha256)


def _read_member(chain: ChainDirectory, name: str, max_size: int, consume: Any = None,
                 keep: int = 0) -> tuple[_Observed, bytes]:
    """Open, read in bounded chunks, then ``verify_unchanged()``. ``consume(chunk)`` never raises an Exception.

    Returns the observation and at most ``keep`` leading bytes."""
    observed = _Observed()
    digest = hashlib.sha256()
    kept = bytearray()
    handle: SafeReadFile | None = None
    try:
        handle = chain.open_read(name, max_size=max_size)
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            observed.size += len(chunk)
            digest.update(chunk)
            if len(kept) < keep:
                kept += chunk[:keep - len(kept)]
            if consume is not None:
                consume(chunk)
        handle.verify_unchanged()
    except StorageError as error:
        observed.code, observed.label = error.code, error.path
    finally:
        if handle is not None:
            handle.close()
    observed.sha256 = digest.digest()
    return observed, bytes(kept)


def _peek(chain: ChainDirectory, name: str, max_size: int) -> _Observed | bytes:
    """A bounded look-ahead read (at most 20,481 bytes retained). Returns the bytes or the refusal."""
    data = bytearray()
    handle: SafeReadFile | None = None
    try:
        handle = chain.open_read(name, max_size=max_size)
        while len(data) < _LOOKAHEAD:
            chunk = handle.read(_LOOKAHEAD - len(data))
            if not chunk:
                break
            data += chunk
    except StorageError as error:
        return _Observed(code=error.code, label=error.path)
    finally:
        if handle is not None:
            handle.close()
    return bytes(data)


# --- the file verifier ----------------------------------------------------------------------------------------------


def _digest_only(chain: ChainDirectory, name: str, max_size: int) -> _Observed:
    """Size and SHA-256 in bounded chunks, without ``verify_unchanged()``: the step-1 read stays the single
    verified read of the member in the pass (QT-32), and this read must equal it (else STATE_UNSTABLE)."""
    observed = _Observed()
    digest = hashlib.sha256()
    handle: SafeReadFile | None = None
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


@dataclass(slots=True)
class _Record:
    index: int
    segment: int
    seq: int
    digest: str
    kind: RecordKind
    chain_id: str
    chain_key_id: str
    auth_key_id: str | None
    close_reason: str | None


@dataclass(slots=True)
class _Plan:
    """An exclusion decided by the look-ahead, accepted only if C1 authenticates its open."""

    kind: str  # "tail" (bytes at the end of segment n) or "header" (the whole segment m)
    segment: int  # n for "tail", m for "header"
    open_segment: int
    open_digest: str
    discarded: int
    invalid: int
    damage_kind: DamageKind
    applied: bool = False  # the bytes matched exactly and were not fed
    open_index: int | None = None
    position: int = 0  # fed count at the excluded bytes


@dataclass(slots=True)
class _Facts:
    """What stage 4 needs (private; content-free)."""

    highest: int | None = None
    tail: TailDefect = TailDefect.NONE
    last: _Record | None = None
    captured: _Record | None = None
    privacy: bool = False
    mid: bool = False
    combined: bool = False
    rotation: RotationState = RotationState.NONE
    unclosed: bool = False
    clean_close: bool = False


class _Run:
    """One pass-1 file verification over the listed segments, in number order."""

    def __init__(self, verifier: IncrementalChainVerifier, chain: ChainDirectory, limits: InspectLimits,
                 numbers: list[int], capture_seq: int | None) -> None:
        self.verifier = verifier
        self.chain = chain
        self.limits = limits
        self.numbers = numbers
        self.capture_seq = capture_seq
        self.max_size = min(limits.segment_max_bytes, MAX_FILE_BYTES)
        self.highest = numbers[-1] if numbers else None
        self.fault: NotEvaluatedReason | None = None
        self.member_refused = False
        self.unstable = False
        self.fed = 0
        self.observed: dict[int, _Observed] = {}
        self.digests: list[SegmentDigest] = []
        self.complete_until_fault = True
        self.seg_start: dict[int, int] = {}
        self.peeked: dict[int, _Observed | bytes] = {}
        self.plans: list[_Plan] = []
        self.opens: list[tuple[int, int, int, int | None, DamageKind | None]] = []  # index, seg, prev, damaged, kind
        self.unaccounted: list[int] = []  # positions (fed count before the damage)
        self.local_mid: list[int] = []  # unfed invalid lines of the highest segment followed by a record
        self.last: _Record | None = None
        self.last_before_highest: _Record | None = None
        self.captured: _Record | None = None
        self.header_auth: str | None = None
        self.first_of: dict[int, _Record | None] = {}
        self.highest_prefix = b""
        self.highest_size = 0
        self.fragment = 0
        self.suffix_fail_start: int | None = None
        self.suffix_oversize = 0
        self.pending_oversize: list[int] = []
        # per-segment streaming state
        self._segment = 0
        self._mode = "feed"
        self._cutoff = 0
        self._pos = 0
        self._pending = bytearray()
        self._pending_len = 0
        self._boundary_hit = False
        self._excluded_newlines = 0
        self._first_line = True

    # -- feeding ----------------------------------------------------------------------------------------------------

    def _parse(self, line: bytes) -> ParsedRecord | None:
        try:
            return parse_record(line)
        except StorageError:
            return None
        except Exception:  # QF-1: a non-StorageError from C1's parser is NOT_EVALUATED / VERIFIER_FAULT
            self.fault = NotEvaluatedReason.VERIFIER_FAULT
            return None

    def _feed(self, line: bytes) -> None:
        if self.fault is not None or self.member_refused:
            return  # NE-6: a verifier that raised is never fed again; after a refusal nothing more is fed
        try:
            self.verifier.feed(line)
        except StorageError as error:
            budget = error.code is StorageErrorCode.RECORD_BUDGET_EXCEEDED and error.path == "lines"
            self.fault = NotEvaluatedReason.RECORD_BUDGET if budget else NotEvaluatedReason.VERIFIER_REFUSED
            return
        except Exception:
            self.fault = NotEvaluatedReason.VERIFIER_FAULT
            return
        index = self.fed
        self.fed += 1
        record = self._parse(line)
        segment = self._segment
        if record is None:
            if self.fault is None and segment == self.highest and self.suffix_fail_start is None:
                self.suffix_fail_start = index
            if self._first_line:
                self.first_of[segment] = None
            self._first_line = False
            return
        auth_id = self.header_auth
        if record.kind is RecordKind.SEGMENT_OPEN and record.header is not None:
            auth_id = record.header.auth_key_id
            self.header_auth = auth_id
            header = record.header
            if header.reason in _RECORDING_OPENS and header.previous_segment is not None:
                recovery = header.recovery
                self.opens.append((index, record.segment, header.previous_segment.segment,
                                   None if recovery is None else recovery.damaged_segment,
                                   None if recovery is None else recovery.damage_kind))
        reason = None
        if record.kind is RecordKind.SEGMENT_CLOSE and record.body is not None:
            value = record.body.get("reason")
            reason = value if type(value) is str else None
        entry = _Record(index, record.segment, record.seq, record.record_digest, record.kind, record.chain_id,
                        record.chain_key_id, auth_id, reason)
        if self._first_line:
            self.first_of[segment] = entry
            for plan in self.plans:
                if plan.open_segment == segment and plan.open_digest == record.record_digest:
                    plan.open_index = index
        self._first_line = False
        if segment == self.highest:
            self.local_mid.extend(self.pending_oversize)  # unfed invalid lines followed by a record
            self.pending_oversize = []
            self.suffix_fail_start = None
            self.suffix_oversize = 0
        self.last = entry
        if self.capture_seq is not None and self.captured is None and record.seq == self.capture_seq:
            self.captured = entry

    # -- streaming one segment ------------------------------------------------------------------------------------------

    def _line(self, line: bytes | None, end: int) -> None:
        """A complete line ending at offset ``end``; ``None`` if it exceeds MAX_RECORD_LINE_BYTES (never fed)."""
        if self._mode == "skip":
            return
        if self._mode == "cutoff":
            if end == self._cutoff:
                self._boundary_hit = True
            elif end > self._cutoff:
                self._excluded_newlines += 1
                return
        if line is not None:
            self._feed(line)
            return
        # An over-long complete line is never fed (U-7).
        self._first_line = False
        if self._segment == self.highest:
            self.pending_oversize.append(self.fed)
            self.suffix_oversize += 1
        else:
            self.unaccounted.append(self.fed)

    def _consume(self, chunk: bytes) -> None:
        start = 0
        length = len(chunk)
        while start < length:
            newline = chunk.find(b"\n", start)
            stop = length if newline < 0 else newline + 1
            piece = chunk[start:stop]
            self._pending_len += len(piece)
            if self._pending_len <= MAX_RECORD_LINE_BYTES:
                self._pending += piece
            elif self._pending:
                self._pending = bytearray()  # cannot be a valid line any more; keep only its length
            self._pos += len(piece)
            if newline >= 0:
                complete = bytes(self._pending) if self._pending_len <= MAX_RECORD_LINE_BYTES else None
                self._pending = bytearray()
                self._pending_len = 0
                self._line(complete, self._pos)
            start = stop

    def _begin_segment(self, number: int, mode: str, cutoff: int = 0) -> None:
        self._segment = number
        self._mode = mode
        self._cutoff = cutoff
        self._pos = 0
        self._pending = bytearray()
        self._pending_len = 0
        self._boundary_hit = cutoff == 0
        self._excluded_newlines = 0
        self._first_line = True
        self.seg_start[number] = self.fed
        if number == self.highest:
            self.last_before_highest = self.last

    # -- look-ahead (R-F6; at most two retained reads of at most 20,481 bytes) ----------------------------------------

    def _peek_cached(self, number: int) -> _Observed | bytes:
        if number not in self.peeked:
            self.peeked[number] = _peek(self.chain, _segment_name(number), self.max_size)
        return self.peeked[number]

    def _first_open(self, data: bytes) -> ParsedRecord | None:
        newline = data.find(b"\n")
        if newline < 0:
            return None
        record = self._parse(data[:newline + 1])
        if record is None or record.kind is not RecordKind.SEGMENT_OPEN or record.header is None:
            return None
        header = record.header
        if header.reason not in _RECORDING_OPENS or header.recovery is None or header.previous_segment is None:
            return None
        return record

    def _plan_after(self, position: int) -> _Plan | None:
        """Decide, before segment n is fed, whether a later recovery open excuses bytes of n or a whole m."""
        n = self.numbers[position]
        later = self.numbers[position + 1:]
        empties: list[int] = []
        found: list[tuple[int, bytes]] = []
        for number in later:
            data = self._peek_cached(number)
            if type(data) is not bytes:
                return None  # refused; its own read decides (and a different outcome there is STATE_UNSTABLE)
            if data == b"":
                empties.append(number)
                continue
            found.append((number, data))
            if len(found) == 2:
                break
            if self._first_open(data) is not None or self.fault is not None:
                break  # the first non-empty segment starts with a recording open: no candidate m before it
        if not found:
            return None
        first_segment, first_data = found[0]
        record = self._first_open(first_data)
        if self.fault is not None:
            return None
        if record is not None:
            header = record.header
            assert header is not None and header.recovery is not None and header.previous_segment is not None
            info = header.recovery
            if header.previous_segment.segment != n or header.reason is not OpenReason.RECOVERY:
                return None
            if info.damaged_segment == n and info.damage_kind in _TAIL_KINDS and info.discarded_bytes > 0:
                return _Plan("tail", n, first_segment, record.record_digest, info.discarded_bytes,
                             info.invalid_lines, info.damage_kind)
            if (info.damage_kind is DamageKind.HEADER_INCOMPLETE and info.damaged_segment in empties
                    and info.discarded_bytes == 0 and info.invalid_lines == 0):
                return _Plan("header", info.damaged_segment, first_segment, record.record_digest, 0, 0,
                             info.damage_kind)  # Q-R2-2: an empty damaged segment, 0 / 0
            return None
        if len(found) < 2:
            return None
        m, m_data = found[0]
        open_segment, open_data = found[1]
        record = self._first_open(open_data)
        if self.fault is not None or record is None:
            return None
        header = record.header
        assert header is not None and header.recovery is not None and header.previous_segment is not None
        info = header.recovery
        if (header.reason is not OpenReason.RECOVERY or info.damage_kind is not DamageKind.HEADER_INCOMPLETE
                or info.damaged_segment != m or header.previous_segment.segment != n):
            return None  # rule 1 (a header_incomplete open names a later segment m > n)
        if not self._header_incomplete_bytes(m_data):  # rules 3-5
            return None
        if info.discarded_bytes != len(m_data) or info.invalid_lines != m_data.count(b"\n"):  # rule 6
            return None
        return _Plan("header", m, open_segment, record.record_digest, info.discarded_bytes, info.invalid_lines,
                     info.damage_kind)

    def _header_incomplete_bytes(self, data: bytes) -> bool:
        """Rules 3-5 of the bounded HEADER_INCOMPLETE (D-b1). ``data`` holds at most 20,481 leading bytes."""
        if len(data) > MAX_RECORD_LINE_BYTES:
            return False  # rule 3: more than 20,480 bytes
        newlines = data.count(b"\n")
        if newlines > 1 or (newlines == 1 and data[-1] != _NEWLINE):
            return False  # rule 4
        if newlines == 1:
            try:
                parse_record(data)
            except StorageError:
                return True  # rule 5: the complete line is not a record
            except Exception:
                self.fault = NotEvaluatedReason.VERIFIER_FAULT  # QF-1
                return False
            return False
        return True

    def _prescan(self, number: int) -> _Observed:
        return _digest_only(self.chain, _segment_name(number), self.max_size)

    # -- the run ------------------------------------------------------------------------------------------------------

    def run(self) -> None:
        stopped = False
        for position, number in enumerate(self.numbers):
            plan: _Plan | None = None
            prescan: _Observed | None = None
            active = self.fault is None and not self.member_refused and not stopped
            header_plan = next((p for p in self.plans if p.kind == "header" and p.segment == number), None)
            # An empty segment holds no record, so it is never a recovery's previous segment: no look-ahead
            # (this also keeps a run of empty segments linear).
            if active and header_plan is None and number != self.highest and self.peeked.get(number) != b"":
                plan = self._plan_after(position)
                if plan is not None:
                    self.plans.append(plan)
                    if plan.kind == "tail":
                        prescan = self._prescan(number)
            if header_plan is not None and active:
                self._begin_segment(number, "skip")  # the excused segment m: read, digested, never fed
            elif plan is not None and plan.kind == "tail" and prescan is not None and not prescan.refused:
                self._begin_segment(number, "cutoff", max(prescan.size - plan.discarded, 0))
            else:
                self._begin_segment(number, "feed" if active else "skip")
            keep = _LOOKAHEAD
            observed, prefix = _read_member(self.chain, _segment_name(number), self.max_size, self._consume, keep)
            self.observed[number] = observed
            self._compare_peek(number, observed, prefix)
            if observed.refused:
                self.member_refused = True
                stopped = True
                continue
            if self.fault is None and not self.member_refused and not stopped:
                self.digests.append(SegmentDigest(number, observed.size, observed.sha256))
            else:
                self.complete_until_fault = False
            self._end_segment(number, observed, plan, prescan, header_plan, prefix)
        if self.fault is not None or self.member_refused:
            self.complete_until_fault = False

    def _compare_peek(self, number: int, observed: _Observed, prefix: bytes) -> None:
        peeked = self.peeked.pop(number, None)
        if peeked is None:
            return
        if type(peeked) is not bytes:
            if not observed.refused:
                self.unstable = True
            return
        if observed.refused:
            return
        if len(peeked) < _LOOKAHEAD:
            same = observed.size == len(peeked) and prefix == peeked
        else:
            same = prefix[:_LOOKAHEAD] == peeked
        if not same:
            self.unstable = True  # a look-ahead read differs from the step-1 read (spec 12.4 item 1)

    def _end_segment(self, number: int, observed: _Observed, plan: _Plan | None, prescan: _Observed | None,
                     header_plan: _Plan | None, prefix: bytes) -> None:
        fragment = self._pending_len
        if number == self.highest:
            self.highest_prefix = prefix
            self.highest_size = observed.size
            self.fragment = fragment
            return
        if header_plan is not None:
            header_plan.position = self.fed
            if observed.size == header_plan.discarded and self._mode == "skip":
                header_plan.applied = True
            else:
                self.unaccounted.append(self.fed)
            return
        if self._mode == "skip":
            return
        if plan is not None and plan.kind == "tail":
            plan.position = self.fed
            if prescan is None or prescan.refused or prescan.size != observed.size or (
                    prescan.sha256 != observed.sha256):
                self.unstable = True
            exact = (
                self._mode == "cutoff" and self._boundary_hit and self._cutoff > 0
                and observed.size - self._cutoff == plan.discarded and self._excluded_newlines == plan.invalid
                and self._kind_matches(plan)
            )
            if exact:
                plan.applied = True
            else:
                self.unaccounted.append(self.fed)  # unfed or inexact: never excused
            return
        if fragment > 0:
            self.unaccounted.append(self.fed)  # a trailing fragment in a non-final segment, not excused

    @staticmethod
    def _kind_matches(plan: _Plan) -> bool:
        """The recorded kind must be exactly the observed defect (evidence accounting: exact kind)."""
        if plan.damage_kind is DamageKind.PARTIAL_LINE:
            return plan.invalid == 0 and 1 <= plan.discarded <= MAX_RECORD_LINE_BYTES
        if plan.damage_kind is DamageKind.CORRUPT_TAIL:
            return plan.invalid >= 1 or plan.discarded > MAX_RECORD_LINE_BYTES
        return False


def _between(run: _Run, low: int, high: int) -> list[int]:
    """Listed segment numbers strictly between ``low`` and ``high`` (bounded by the listing)."""
    if high - low - 1 <= len(run.numbers):
        return [number for number in range(low + 1, high) if number in run.observed]
    return [number for number in run.numbers if low < number < high]


def _empty_segments_skipped(run: _Run, accepted: Any) -> int:
    """SV-O1: the number of DISTINCT segments verified empty and skipped under an authenticated recovery open.

    Computed once per verification (pass 1); never the damaged segment; never a non-empty segment."""
    skipped: set[int] = set()
    for open_index, segment, previous, damaged, _kind in run.opens:
        if not accepted(open_index):
            continue
        for number in _between(run, previous, segment):
            if number != damaged:
                observed = run.observed.get(number)
                if observed is not None and not observed.refused and observed.size == 0:
                    skipped.add(number)
    return len(skipped)


def _accounting(run: _Run, report: ChainReport, damaged: set[int],
                structural: set[int]) -> tuple[list[int], Any]:
    """Evidence accounting: every damaged or unfed range outside the highest segment must be excused exactly by
    an authenticated recovery open. Returns the unexcused positions and the acceptance predicate."""

    def accepted(open_index: int | None) -> bool:
        return report.authenticated and open_index is not None and open_index not in damaged

    unaccounted = list(run.unaccounted)
    for plan in run.plans:
        if plan.applied and not accepted(plan.open_index):
            unaccounted.append(plan.position)  # never excused without C1 authentication
    excused_header = {plan.segment for plan in run.plans if plan.kind == "header" and plan.applied
                      and accepted(plan.open_index)}
    for open_index, segment, previous, damaged_segment, _kind in run.opens:
        for number in _between(run, previous, segment):
            observed = run.observed.get(number)
            empty = observed is not None and not observed.refused and observed.size == 0
            if number in excused_header:
                continue
            if empty and number != damaged_segment and accepted(open_index):
                continue
            unaccounted.append(run.seg_start.get(number, open_index))
    highest_start = run.seg_start.get(run.highest, run.fed) if run.highest is not None else run.fed
    unaccounted.extend(index for index in structural if index < highest_start)
    return unaccounted, accepted


def _stage4_facts(run: _Run, report: ChainReport, damaged: set[int], structural: set[int],
                  unaccounted: list[int]) -> _Facts:
    facts = _Facts(highest=run.highest, captured=run.captured)
    facts.privacy = any(issue.code is StorageErrorCode.PRIVACY_DAMAGE for issue in report.issues)
    if run.highest is None:
        return facts
    highest = run.highest
    start = run.seg_start.get(highest, run.fed)
    first = run.first_of.get(highest)
    valid_header = (first is not None and first.kind is RecordKind.SEGMENT_OPEN and first.segment == highest
                    and first.index not in damaged)
    if valid_header:
        tail_start = run.suffix_fail_start if run.suffix_fail_start is not None else run.fed
        last = run.last
        invalid = (run.fed - tail_start) + len(run.pending_oversize)
        if invalid > 0 or run.fragment > MAX_RECORD_LINE_BYTES:
            facts.tail = TailDefect.CORRUPT_TAIL
        elif run.fragment > 0:
            facts.tail = TailDefect.PARTIAL_LINE
    else:
        tail_start = start
        last = run.last_before_highest
        if highest == 0 or last is None:
            facts.tail = TailDefect.NONE
            last = None
        elif run.highest_size == 0:
            facts.tail = TailDefect.EMPTY
        elif len(run.highest_prefix) == run.highest_size and run._header_incomplete_bytes(run.highest_prefix):
            facts.tail = TailDefect.HEADER_INCOMPLETE
        else:
            facts.tail = TailDefect.CORRUPT_TAIL  # D-b1: headerless content outside the crash-artifact bounds
    facts.last = last
    if last is None:
        return facts  # stage 5 decides (no valid record)
    # Damage at or before T is MID_DAMAGE. Damage after T outside the highest segment is COMBINED_DAMAGE with a
    # non-empty tail defect (S25), else MID_DAMAGE. Privacy damage is its own class (S24).
    if any(index <= last.index for index in structural if index < tail_start) or run.local_mid:
        facts.mid = True
    outside = unaccounted  # every unaccounted position lies outside the highest segment
    if any(position <= last.index for position in outside):
        facts.mid = True
    elif outside:
        if facts.tail in (TailDefect.PARTIAL_LINE, TailDefect.CORRUPT_TAIL, TailDefect.HEADER_INCOMPLETE):
            facts.combined = True
        else:
            facts.mid = True
    if last.kind is RecordKind.SEGMENT_CLOSE:
        if last.close_reason in _CLEAN_CLOSES:
            facts.clean_close = True
        else:
            facts.rotation = _ROTATION_OF_CLOSE.get(last.close_reason or "", RotationState.NONE)
            facts.unclosed = facts.rotation is RotationState.NONE
    else:
        facts.unclosed = True
    return facts


@dataclass(slots=True)
class _Verified:
    verification: FileVerification
    run: _Run
    facts: _Facts | None
    report: ChainReport | None


def _verify_files(verifier: IncrementalChainVerifier, chain: ChainDirectory, limits: InspectLimits,
                  numbers: list[int], *, capture_seq: int | None = None) -> _Verified:
    """Stream every listed segment through ONE verifier (constructed by the caller through ``_new_verifier``)."""
    run = _Run(verifier, chain, limits, numbers, capture_seq)
    run.run()
    digests = tuple(run.digests)
    tail = run.fragment if run.highest is not None and not run.member_refused else 0

    def not_evaluated(reason: NotEvaluatedReason) -> _Verified:
        return _Verified(FileVerification(
            evaluated=False, not_evaluated_reason=reason, status=None, authenticated=False,
            accounting=AccountingVerdict.NOT_EVALUATED, issue_counts=(), records_processed=0, last_valid=None,
            segments=digests, segments_complete=False, tail_bytes=tail, empty_segments_skipped=0), run, None, None)

    if run.fault is not None:
        return not_evaluated(run.fault)
    if run.member_refused or run.unstable:
        return not_evaluated(NotEvaluatedReason.VERIFIER_REFUSED)  # inspect() turns these into its own outcomes
    report: ChainReport | None = None
    reason: NotEvaluatedReason | None = None
    try:
        report = verifier.finish()
    except StorageError as error:
        budget = error.code is StorageErrorCode.RECORD_BUDGET_EXCEEDED and error.path == "lines"
        reason = NotEvaluatedReason.RECORD_BUDGET if budget else NotEvaluatedReason.VERIFIER_REFUSED
    except Exception:
        reason = NotEvaluatedReason.VERIFIER_FAULT
    if reason is not None or report is None:
        return not_evaluated(reason or NotEvaluatedReason.VERIFIER_FAULT)
    if any(issue.code is StorageErrorCode.TOO_MANY_ISSUES for issue in report.issues):
        return not_evaluated(NotEvaluatedReason.ISSUE_BUDGET)  # NE-T5: saturation is never a basis
    damaged = {issue.index for issue in report.issues if issue.severity is ChainStatus.DAMAGED}
    structural = {issue.index for issue in report.issues if issue.severity is ChainStatus.DAMAGED
                  and issue.code is not StorageErrorCode.PRIVACY_DAMAGE}
    unaccounted, accepted = _accounting(run, report, damaged, structural)
    facts = _stage4_facts(run, report, damaged, structural, unaccounted)
    if run.fault is not None:  # a parser fault while deciding the D-b1 bounds
        return not_evaluated(run.fault)
    counts: dict[str, int] = {}
    for issue in report.issues:
        counts[issue.code.value] = counts.get(issue.code.value, 0) + 1
    last_valid = None
    if report.authenticated and facts.last is not None:
        last_valid = LastValidRecord(facts.last.segment, facts.last.seq, facts.last.digest)
    verification = FileVerification(
        evaluated=True, not_evaluated_reason=None, status=report.status, authenticated=report.authenticated,
        accounting=AccountingVerdict.UNACCOUNTED_DAMAGE if unaccounted else AccountingVerdict.ACCEPTED,
        issue_counts=tuple(sorted(counts.items())), records_processed=report.records, last_valid=last_valid,
        segments=digests, segments_complete=run.complete_until_fault and len(digests) == len(numbers),
        tail_bytes=tail, empty_segments_skipped=_empty_segments_skipped(run, accepted))
    return _Verified(verification, run, facts, report)


def _numbers(listing: ListResult) -> list[int]:
    return sorted(number for number in (_segment_number(name) for name in listing.names) if number is not None)


def verify_chain_files(
    chain_directory: ChainDirectory,
    *,
    chain_keys: Mapping[str, AuditKey],
    auth_keys: Mapping[str, AuditKey],
    limits: InspectLimits,
) -> FileVerification:
    """The full-chain file verifier: one listing, bounded reads of ``seg-0 .. seg-n``, one new verifier.

    It does not classify and does not read the anchor, temp or slots. A member refusal or a look-ahead read that
    differs from the full read is reported as not evaluated (``VERIFIER_REFUSED``)."""
    _check_arguments(chain_directory, limits)
    verifier = _new_verifier(chain_keys, auth_keys, limits)  # before any I/O (U-2)
    listing = _list(chain_directory, limits)
    if listing is None:
        return FileVerification(
            evaluated=False, not_evaluated_reason=NotEvaluatedReason.LISTING_REFUSED, status=None,
            authenticated=False, accounting=AccountingVerdict.NOT_EVALUATED, issue_counts=(), records_processed=0,
            last_valid=None, segments=(), segments_complete=False, tail_bytes=0, empty_segments_skipped=0)
    return _verify_files(verifier, chain_directory, limits, _numbers(listing)).verification


# --- inspect(): the two-pass advisory procedure ----------------------------------------------------------------------


def _segments_open(chain: ChainDirectory, limits: InspectLimits, numbers: list[int]) -> bool:
    """[DV-2] Pre-validation: True if every segment opens. Run before any line is fed, so an open-time refusal
    (stage 2 or 3) never feeds the verifier. Nothing is read; the step-1 reads decide the result."""
    for number in numbers:
        name = _segment_name(number)
        try:
            handle = chain.open_read(name, max_size=_max_size(name, limits))
        except StorageError:
            return False
        handle.close()
    return True


@dataclass(slots=True)
class _Pass:
    listing: ListResult | None
    observed: dict[str, _Observed]


def _read_pass(chain: ChainDirectory, limits: InspectLimits, names: tuple[str, ...]) -> dict[str, _Observed]:
    observed: dict[str, _Observed] = {}
    for name in names:
        if name == _LOCK_NAME:
            continue  # name only; never opened
        observed[name], _ = _read_member(chain, name, _max_size(name, limits))
    return observed


def _equivalent(first: _Observed, second: _Observed) -> bool:
    """SF-3 / SF3-Q1: the same refusal in both passes (identical, or a code-only change inside the closed table)."""
    if first.label != second.label:
        return False
    if first.code is second.code:
        return True
    allowed = _EQUIVALENT_CODES.get(first.label)
    return allowed is not None and first.code in allowed and second.code in allowed


def _passes_differ(first: _Pass, second: _Pass) -> bool:
    if second.listing is None or first.listing is None:
        return True
    if (first.listing.names, first.listing.other_entries) != (second.listing.names, second.listing.other_entries):
        return True
    for name, one in first.observed.items():
        two = second.observed.get(name)
        if two is None:
            return True
        if one.refused or two.refused:
            if not (one.refused and two.refused and _equivalent(one, two)):
                return True
        elif (one.size, one.sha256) != (two.size, two.sha256):
            return True
    return False


def _stage2(observed: dict[str, _Observed]) -> tuple[ChainClass | None, ChainClass | None]:
    """SC-1 / SV-1 / R-F7: (stage-2 class, stage-3 class) from the pass-1 refusals."""
    refused = {name: item for name, item in observed.items() if item.refused}
    if not refused:
        return None, None
    limit_segments = {name for name, item in refused.items()
                      if _segment_number(name) is not None and item.label == "file:limit"}
    others = {name: item for name, item in refused.items() if name not in limit_segments}
    if not others:
        return None, ChainClass.CONFIG_MISMATCH
    sources = [name for name, item in others.items()
               if name in (ANCHOR_NAME, ANCHOR_TEMP_NAME) and item.label == "file:links"]
    slots = [name for name, item in others.items() if name.startswith(_SLOT_PREFIX) and item.label == "file:links"]
    if len(sources) == 1 and len(slots) == 1 and len(others) == 2 and not limit_segments:
        return ChainClass.QUARANTINE_INTERRUPTED_SUSPECTED, None
    return ChainClass.UNSAFE_MEMBER, (ChainClass.CONFIG_MISMATCH if limit_segments else None)


def _anchor_relation(anchor: Any, facts: _Facts) -> AnchorRelation:
    last = facts.last
    assert last is not None
    if anchor is None:
        return AnchorRelation.INVALID
    if anchor.chain_id != last.chain_id or anchor.generation < 1:
        return AnchorRelation.INVALID
    if anchor.seq > last.seq:
        return AnchorRelation.AHEAD

    def names(record: _Record | None) -> bool:
        return record is not None and (record.segment, record.seq, record.digest, record.chain_key_id,
                                       record.auth_key_id) == (anchor.segment, anchor.seq, anchor.record_digest,
                                                               anchor.chain_key_id, anchor.auth_key_id)

    if anchor.seq == last.seq:
        return AnchorRelation.CONSISTENT if names(last) else AnchorRelation.DIVERGENT
    captured = facts.captured
    if captured is None or captured.index >= last.index or not names(captured):
        return AnchorRelation.DIVERGENT
    return AnchorRelation.LOG_AHEAD if anchor.seq == last.seq - 1 else AnchorRelation.STALE


def _verified_anchor(data: bytes | None, chain_keys: dict[str, AuditKey]) -> Any:
    if data is None:
        return None
    try:
        return verify_anchor(data, chain_keys)
    except Exception:  # unparseable, MAC-invalid under every supplied K_chain, unknown key: INVALID (fail-closed)
        return None


def _ended(primary: ChainClass, stage: int, tail: TailDefect = TailDefect.NONE,
           rotation: RotationState = RotationState.NONE, anchor: AnchorRelation | None = None) -> Classification:
    return Classification(primary=primary, tier=_CLASS_TIER[primary], anchor=anchor, tail=tail,
                          temp=TempAttribute.ABSENT, rotation=rotation, stage_ended=stage)


def _classify_stage4_on(verified: _Verified, anchor_present: bool, anchor: Any, temp_present: bool) -> Classification:
    facts = verified.facts
    verification = verified.verification
    assert facts is not None
    tail, rotation = facts.tail, facts.rotation
    # Stage 4: prohibited findings end classification (MID_DAMAGE, PRIVACY_DAMAGE, COMBINED_DAMAGE).
    if facts.last is not None:
        for flag, klass in ((facts.mid, ChainClass.MID_DAMAGE), (facts.privacy, ChainClass.PRIVACY_DAMAGE),
                            (facts.combined, ChainClass.COMBINED_DAMAGE)):
            if flag:
                return _ended(klass, 4, tail, rotation)
    elif facts.privacy:
        return _ended(ChainClass.PRIVACY_DAMAGE, 4, tail, rotation)
    # Stage 5: no valid record at all.
    if facts.last is None:
        klass = ChainClass.GENESIS_INCOMPLETE if facts.highest is not None else ChainClass.ORPHAN_DIRECTORY
        return _ended(klass, 5, tail, rotation)
    # Stage 6: the anchor relation (only .seq_anchor; never the temp or a slot).
    relation = _anchor_relation(anchor, facts) if anchor_present else AnchorRelation.MISSING
    if relation is AnchorRelation.DIVERGENT:
        return _ended(ChainClass.DIVERGENT, 6, tail, rotation, relation)
    # Stage 7: the temp attribute.
    temp = TempAttribute.ABSENT
    if temp_present:
        explained = relation is AnchorRelation.LOG_AHEAD or (
            relation is AnchorRelation.CONSISTENT and tail is not TailDefect.NONE)
        temp = TempAttribute.EXPLAINED if explained else TempAttribute.UNEXPLAINED
    # Stage 9: compose. Components in the fixed stage order; primary = highest tier, earliest stage on ties.
    components: list[ChainClass] = []
    if tail is not TailDefect.NONE:
        components.append(_TAIL_CLASS[tail])
    if rotation is not RotationState.NONE:
        components.append(ChainClass.ROTATION_INTERRUPTED)
    if facts.unclosed and relation is AnchorRelation.CONSISTENT:
        components.append(ChainClass.UNCLOSED)  # S1: the anchor names T, and T is not a SHUTDOWN / SIZE close
    if relation in _RELATION_CLASS:
        components.append(_RELATION_CLASS[relation])
    tiers = [_CLASS_TIER[klass] for klass in components]
    if temp is TempAttribute.UNEXPLAINED:
        tiers.append(Tier.ANOMALY)
    tier = max(tiers, key=lambda t: _TIER_RANK[t]) if tiers else Tier.ROUTINE
    if components:
        primary = max(components, key=lambda k: (_TIER_RANK[_CLASS_TIER[k]], -components.index(k)))
    elif (facts.clean_close and temp is TempAttribute.ABSENT and relation is AnchorRelation.CONSISTENT
          and verification.status is ChainStatus.CHAIN_VALID and verification.authenticated
          and verification.accounting is AccountingVerdict.ACCEPTED):
        primary = ChainClass.CLEAN
    else:
        # No class component, but CLEAN is not reachable (an unexplained temp, or a DISCONTINUOUS chain whose
        # recovery is recorded). Reported as UNCLOSED: routine, never CLEAN (implementation decision DV-4/DV-5).
        primary = ChainClass.UNCLOSED
    return Classification(primary=primary, tier=tier, anchor=relation, tail=tail, temp=temp, rotation=rotation,
                          stage_ended=9)


def _refusal_evidence(passes: list[_Pass]) -> tuple[tuple[RefusalEvidence, ...], bool]:
    evidence: list[RefusalEvidence] = []
    unlisted = False
    for number, item in enumerate(passes, 1):
        for name, observed in item.observed.items():
            if not observed.refused:
                continue
            if observed.label not in _LABELS:
                unlisted = True  # not a fixed member label: the observation is unreliable (STATE_UNSTABLE)
                continue
            evidence.append(RefusalEvidence(name, number, observed.code, observed.label))  # type: ignore[arg-type]
    evidence.sort(key=lambda r: (r.member, r.pass_number))
    return tuple(evidence), unlisted


def inspect(
    chain_directory: ChainDirectory,
    *,
    chain_keys: Mapping[str, AuditKey],
    auth_keys: Mapping[str, AuditKey],
    limits: InspectLimits,
) -> AdvisoryReport:
    """The lockless two-pass advisory inspection (same procedure on every platform; zero writes)."""
    _check_arguments(chain_directory, limits)
    verifier = _new_verifier(chain_keys, auth_keys, limits)  # exactly one, before any I/O (U-2)
    chain_ring: dict[str, AuditKey] = dict(chain_keys)  # already checked by C1 above
    empty_ring = not chain_keys or not auth_keys
    platform = _platform_of(chain_directory)

    def report(outcome: AdvisoryOutcome, *, reason: NotEvaluatedReason | None = None,
               classification: Classification | None = None, verification: FileVerification | None = None,
               slots: int = 0, passes: tuple[_Pass, ...] = ()) -> AdvisoryReport:
        evidence, _ = _refusal_evidence(list(passes))
        last_valid = verification.last_valid if (classification is not None and verification is not None
                                                 and verification.authenticated) else None
        counts = verification.issue_counts if verification is not None else ()
        return AdvisoryReport(
            platform=platform, lock="not_attempted", marker="unlocked", outcome=outcome, not_evaluated_reason=reason,
            classification=classification, last_valid=last_valid, defect_counts=counts, slot_count=slots,
            free_slot_count=_SLOTS - slots if passes else 0,
            rotation=classification.rotation if classification is not None else RotationState.NONE,
            verification=verification, refusals=evidence)

    # --- pass 1 ---
    listing = _list(chain_directory, limits)
    if listing is None:
        return report(AdvisoryOutcome.NOT_EVALUATED, reason=NotEvaluatedReason.LISTING_REFUSED)
    names = listing.names
    numbers = _numbers(listing)
    slots = sum(1 for name in names if name.startswith(_SLOT_PREFIX))
    stage1: ChainClass | None = None
    if listing.other_entries > 0:
        stage1 = ChainClass.FOREIGN_ENTRY
    elif numbers != list(range(len(numbers))) or any(number > MAX_POSITION for number in numbers):
        stage1 = ChainClass.SEGMENT_GAP
    others = tuple(name for name in names if _segment_number(name) is None and name != _LOCK_NAME)
    observed: dict[str, _Observed] = {}
    anchor_data: bytes | None = None
    for name in others:
        keep = MAX_ANCHOR_BYTES if name == ANCHOR_NAME else 0
        observed[name], data = _read_member(chain_directory, name, MAX_ANCHOR_BYTES, keep=keep)
        if name == ANCHOR_NAME and not observed[name].refused:
            anchor_data = data
    anchor = _verified_anchor(anchor_data, chain_ring)
    verified: _Verified | None = None
    early = stage1 is not None or any(item.refused for item in observed.values())
    if not early:
        # [DV-2] An open-time refusal is found before the verifier is fed. A refusal raised by a later read or
        # verify_unchanged() can still follow fed lines: finish() is then never called and the verifier's state
        # is discarded (U-2, NE-6); no C1 result is produced or reported.
        early = not _segments_open(chain_directory, limits, numbers)
    if early:
        for number in numbers:
            name = _segment_name(number)
            observed[name], _ = _read_member(chain_directory, name, _max_size(name, limits))
    else:
        capture = anchor.seq if anchor is not None else None
        verified = _verify_files(verifier, chain_directory, limits, numbers, capture_seq=capture)
        for number in numbers:
            observed[_segment_name(number)] = verified.run.observed[number]
    first = _Pass(listing, observed)
    # --- pass 2 (always; never skipped) ---
    listing2 = _list(chain_directory, limits)
    second = _Pass(listing2, _read_pass(chain_directory, limits, names) if listing2 is not None else {})
    passes = (first, second)
    _, unlisted = _refusal_evidence(list(passes))
    unstable = _passes_differ(first, second) or unlisted or (verified is not None and verified.run.unstable)
    if unstable:
        return report(AdvisoryOutcome.STATE_UNSTABLE, slots=slots, passes=passes)
    stage2, stage3 = _stage2(observed)
    if stage1 is not None:
        return report(AdvisoryOutcome.CLASSIFIED, classification=_ended(stage1, 1), slots=slots, passes=passes)
    if stage2 is not None:
        return report(AdvisoryOutcome.CLASSIFIED, classification=_ended(stage2, 2), slots=slots, passes=passes)
    if stage3 is not None:
        return report(AdvisoryOutcome.CLASSIFIED, classification=_ended(stage3, 3), slots=slots, passes=passes)
    if verified is None:
        # A pre-validation refusal that no pass-1 read reproduced: the directory changed during the pass.
        return report(AdvisoryOutcome.STATE_UNSTABLE, slots=slots, passes=passes)
    verification = verified.verification
    if not verification.evaluated:
        return report(AdvisoryOutcome.NOT_EVALUATED, reason=verification.not_evaluated_reason,
                      verification=verification, slots=slots, passes=passes)
    chain_report = verified.report
    assert chain_report is not None
    codes = {issue.code for issue in chain_report.issues}
    if (chain_report.status is ChainStatus.UNVERIFIABLE and StorageErrorCode.EMPTY_CHAIN not in codes
            and (StorageErrorCode.UNKNOWN_KEY in codes or empty_ring)):
        return report(AdvisoryOutcome.KEY_UNAVAILABLE, verification=verification, slots=slots, passes=passes)
    classification = _classify_stage4_on(verified, ANCHOR_NAME in names, anchor, ANCHOR_TEMP_NAME in names)
    return report(AdvisoryOutcome.CLASSIFIED, classification=classification, verification=verification,
                  slots=slots, passes=passes)


__all__ = [
    "AccountingVerdict",
    "AdvisoryOutcome",
    "AdvisoryReport",
    "AnchorRelation",
    "ChainClass",
    "Classification",
    "FileVerification",
    "InspectLimits",
    "LastValidRecord",
    "NotEvaluatedReason",
    "Platform",
    "RefusalEvidence",
    "RotationState",
    "SegmentDigest",
    "TailDefect",
    "TempAttribute",
    "Tier",
    "inspect",
    "verify_chain_files",
]
