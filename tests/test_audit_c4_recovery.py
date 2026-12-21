"""Genesis B2-M2-C4-H1: read-only classifier, advisory inspect() and full-chain file verifier (recovery.py).

Test tiers:
* Portable: every classification, accounting and two-pass rule, through an in-memory ChainDirectory seam
  (``list_names`` / ``open_read`` / ``SafeReadFile``) patched at class level, with both platform kinds (posix, nt).
  Every write-capable or lock primitive is patched to fail, so a call would fail the test.
* POSIX native (``test_native_*``): real descriptor-relative reads in a private directory under the home
  directory, including hard links, an identity change between the passes and a zero-write snapshot.

Test ids QT-1 ... QT-49 (with QT-8b, QT-35W/P, QT-38b) follow the approved index; S-ids follow the R1 inventory.
All data is synthetic.
"""

import ast
import hashlib
import itertools
import json
import os
import random
import stat
import sys
import tracemalloc
from pathlib import Path

import pytest
from audit_fixtures import FIXED_AUDIT_NOW, auth_key, ref_key
from policy_fixtures import baseline_engine, make_request
from test_audit_c1_chain import loaded as c1_loaded
from test_audit_c1_chain import rechain as c1_rechain
from test_audit_c3_writer import SMALL as C3_SMALL
from test_audit_c3_writer import FakeFS as C3FakeFS
from test_audit_c3_writer import auth2 as c3_auth2
from test_audit_c3_writer import install as c3_install
from test_audit_c3_writer import new_sink as c3_new_sink
from test_audit_c3_writer import validated as c3_validated

import rig_sentinel.audit as audit_package
from rig_sentinel.audit import (
    AUDIT_EVENT_SCHEMA_V3,
    AuditEventBuilder,
    AuditKey,
    AuditKeys,
    KeyPurpose,
    ProjectionEpoch,
    ProjectionProfile,
    check_projection_persistable,
    project,
)
from rig_sentinel.audit import records as rec
from rig_sentinel.audit import recovery as rv
from rig_sentinel.audit import safepath as sp
from rig_sentinel.audit.chainverify import ChainStatus, IncrementalChainVerifier
from rig_sentinel.audit.recovery import (
    AccountingVerdict,
    AdvisoryOutcome,
    AdvisoryReport,
    AnchorRelation,
    ChainClass,
    Classification,
    FileVerification,
    InspectLimits,
    LastValidRecord,
    NotEvaluatedReason,
    Platform,
    RefusalEvidence,
    RotationState,
    SegmentDigest,
    TailDefect,
    TempAttribute,
    Tier,
    inspect,
    verify_chain_files,
)
from rig_sentinel.audit.safepath import AuditDirectory, ChainDirectory, ListResult
from rig_sentinel.audit.storage_errors import StorageError, StorageErrorCode

SRC = Path(rv.__file__).resolve()
AUDIT_DIR = Path(audit_package.__file__).resolve().parent
CHAIN_MATERIAL = bytes(range(200, 232))
CHAIN2_MATERIAL = bytes(range(160, 192))
FORGER_MATERIAL = bytes(range(120, 152))
CHAIN_ID = "c4" * 16
CHAIN_DIR = "chain-" + CHAIN_ID
NOW = "2026-12-04T12:00:00.000000Z"
L = rec.MAX_RECORD_LINE_BYTES
LIMITS = InspectLimits(segment_max_bytes=1 << 21)
ANCHOR = ".seq_anchor"
TEMP = ".seq_anchor.tmp"
LOCK = ".writer.lock"
MARKER = b"ZZMARKERZZ"
EC = StorageErrorCode
_IDS = itertools.count(1)

IS_POSIX_NATIVE = sp._platform() == "posix" and sp._posix_write_capable()
POSIX_TIER_REASON = "POSIX-only (dir_fd, O_NOFOLLOW): native tier"
posix_only = pytest.mark.skipif(not IS_POSIX_NATIVE, reason=POSIX_TIER_REASON)
KINDS = pytest.mark.parametrize("kind", ["posix", "nt"])


# --- keys, records and chains ----------------------------------------------------------------------------------


def chain_key(material=CHAIN_MATERIAL):
    return AuditKey.from_bytes(KeyPurpose.CHAIN, material)


KEYED = ProjectionEpoch.keyed(ref_key())


def validated(auth=None, **overrides):
    auth = auth or auth_key()
    request = make_request(**overrides)
    record = baseline_engine().evaluate(request)
    keys = AuditKeys(ref=ref_key(), auth=auth)
    builder = AuditEventBuilder(keys, clock=lambda: FIXED_AUDIT_NOW, id_factory=lambda: f"{next(_IDS):032x}",
                                event_schema=AUDIT_EVENT_SCHEMA_V3)
    envelope = project(builder.build_envelope(record, request), keys, profile=ProjectionProfile.KEYED)
    result = check_projection_persistable(envelope, {auth.key_id: auth}, expected_epoch=KEYED)
    assert result.ok
    return result.validated


def rings(*chain_keys, auths=None):
    chain = {k.key_id: k for k in (chain_keys or (chain_key(),))}
    auth = {k.key_id: k for k in (auths if auths is not None else (auth_key(),))}
    return {"chain_keys": chain, "auth_keys": auth}


class Built:
    """Builds segments with the pure C1 builders: what a C3 writer (and later recovery) would leave on disk."""

    def __init__(self, key=None, auth=None):
        self.key = key or chain_key()
        self.auth = auth or auth_key()
        self.segments = {}
        self.records = []  # (segment, seq, digest, chain_key_id, auth_key_id, kind)
        self.segment = 0
        self.first_seq = 0
        self.open(rec.OpenReason.GENESIS)

    @property
    def seq(self):
        return len(self.records)

    @property
    def last(self):
        return self.records[-1]

    def _add(self, line):
        parsed = rec.parse_record(line)
        self.segments.setdefault(parsed.segment, bytearray()).extend(line)
        self.records.append((parsed.segment, parsed.seq, parsed.record_digest, parsed.chain_key_id,
                             self.auth.key_id, parsed.kind))
        return self

    def position(self):
        return rec.ChainPosition(CHAIN_ID, self.segment, self.seq, self.last[2] if self.records else None)

    def open(self, reason, *, recovery=None, segment=None, key=None, auth=None):
        previous = None
        if reason is not rec.OpenReason.GENESIS:
            last = self.last
            previous = rec.PreviousSegment(last[0], last[1], last[2])
            self.segment = self.segment + 1 if segment is None else segment
        self.key = key or self.key
        self.auth = auth or self.auth
        self.first_seq = self.seq
        return self._add(rec.build_segment_open(
            position=self.position(), created_at=NOW, reason=reason, auth_key_id=self.auth.key_id,
            chain_key=self.key, epoch=KEYED, previous_segment=previous, recovery=recovery, writer_version="0.1.0"))

    def event(self, **overrides):
        return self._add(rec.build_event_record(validated(auth=self.auth, **overrides), auth_key=self.auth,
                                                epoch=KEYED, position=self.position(), chain_key=self.key))

    def close(self, reason=rec.CloseReason.SHUTDOWN):
        count = self.seq - self.first_seq + 1
        return self._add(rec.build_segment_close(position=self.position(), chain_key=self.key, record_count=count,
                                                 reason=reason))

    def raw(self, segment, data):
        self.segments.setdefault(segment, bytearray()).extend(data)
        return self

    def empty(self, segment):
        self.segments.setdefault(segment, bytearray())
        return self

    def recovery(self, kind, damaged, discarded=0, invalid=0, *, segment=None, reason=rec.OpenReason.RECOVERY,
                 key=None, unconfirmed=()):
        last = self.last
        info = rec.RecoveryInfo(damaged_segment=damaged, damage_kind=kind, last_valid_seq=last[1],
                                last_valid_record_digest=last[2], discarded_bytes=discarded, invalid_lines=invalid,
                                unconfirmed_seqs=tuple(unconfirmed))
        if key is None:
            return self.open(reason, recovery=info, segment=segment)
        saved = self.key
        self.open(reason, recovery=info, segment=segment, key=key)
        self.key = saved
        return self

    def anchor(self, seq=None, *, generation=None, key=None, chain_id=CHAIN_ID, digest=None, segment=None):
        record = self.records[-1 if seq is None else seq]
        return rec.build_anchor(chain_id=chain_id, segment=record[0] if segment is None else segment, seq=record[1],
                                record_digest=digest or record[2], auth_key_id=record[4],
                                generation=record[1] + 1 if generation is None else generation,
                                chain_key=key or chain_key())

    def files(self, *, anchor=True, lock=True):
        out = {f"seg-{n}.jsonl": bytes(data) for n, data in self.segments.items()}
        if anchor:
            out[ANCHOR] = self.anchor()
        if lock:
            out[LOCK] = b""
        return out


def clean():
    return Built().event().close()


# --- the in-memory ChainDirectory seam ------------------------------------------------------------------------------


class FakeFile:
    def __init__(self, data):
        self.data = bytes(data)


class FakeReader:
    def __init__(self, fs, name, file, max_size, pass_number):
        self.fs, self.name, self.file, self.max, self.pass_number = fs, name, file, max_size, pass_number
        self.snapshot = file.data
        self.pos = 0
        self.chunks = 0

    def read(self, max_bytes):
        self.fs.calls.append(("read", self.name))
        refusal = self.fs.refusals.get((self.name, self.pass_number, "read"))
        if refusal:
            raise StorageError(*refusal)
        chunk = self.snapshot[self.pos:self.pos + min(max_bytes, self.max - self.pos + 1)]
        if self.pos + len(chunk) > self.max:
            raise StorageError(EC.FILE_TOO_LARGE, "file:limit")
        self.pos += len(chunk)
        self.chunks += 1
        hook = self.fs.read_hooks.pop((self.name, self.pass_number, self.chunks), None)
        if hook is not None:
            hook(self.fs)
        return chunk

    def verify_unchanged(self):
        self.fs.verify_calls[(self.name, self.pass_number)] = self.fs.verify_calls.get(
            (self.name, self.pass_number), 0) + 1
        refusal = self.fs.refusals.get((self.name, self.pass_number, "verify"))
        if refusal:
            raise StorageError(*refusal)
        if self.fs.entries.get(self.name) is not self.file:
            raise StorageError(EC.UNSAFE_PATH if self.fs.kind == "nt" else EC.FILE_UNSAFE, "file:replaced")
        if self.file.data != self.snapshot:
            raise StorageError(EC.FILE_UNSAFE, "file:changed")

    def close(self):
        self.fs.calls.append(("close", self.name))


class FakeChainFS:
    """One chain directory in memory. ``refusals[(name, pass, phase)] = (code, label)`` injects refusals."""

    def __init__(self, files, *, kind="posix", other=0):
        self.kind = kind
        self.entries = {name: FakeFile(data) for name, data in files.items()}
        self.other = other
        self.lists = 0
        self.refusals = {}
        self.list_refusals = {}
        self.before_list = {}
        self.read_hooks = {}
        self.open_hooks = {}
        self.opens = {}
        self.verify_calls = {}
        self.calls = []

    @property
    def pass_number(self):
        return max(self.lists, 1)

    def list_names(self, max_entries):
        self.calls.append(("list_names", max_entries))
        self.lists += 1
        for hook in self.before_list.pop(self.lists, []):
            hook(self)
        if self.lists in self.list_refusals:
            raise StorageError(*self.list_refusals[self.lists])
        names = sorted(name for name in self.entries if sp._is_listed_member(name))
        others = self.other + len(self.entries) - len(names)
        if len(names) + others > max_entries:
            raise StorageError(EC.ENTRY_LIMIT_EXCEEDED, "directory:entries")
        return ListResult(tuple(names), others)

    def open_read(self, name, max_size):
        self.calls.append(("open_read", name))
        sp.check_chain_member_name(name, kind="readable")
        nth = self.opens[(name, self.pass_number)] = self.opens.get((name, self.pass_number), 0) + 1
        hook = self.open_hooks.pop((name, self.pass_number, nth), None)
        if hook is not None:
            hook(self)
        refusal = self.refusals.get((name, self.pass_number, "open"))
        if refusal:
            raise StorageError(*refusal)
        file = self.entries.get(name)
        if file is None:
            raise StorageError(EC.FILE_MISSING, "file:open")
        if len(file.data) > max_size:
            raise StorageError(EC.FILE_TOO_LARGE, "file:limit")
        return FakeReader(self, name, file, max_size, self.pass_number)

    def snapshot(self):
        return {name: (id(file), file.data) for name, file in self.entries.items()}

    def replace(self, name, data=None):
        self.entries[name] = FakeFile(self.entries[name].data if data is None else data)


_ACTIVE = {}
WRITE_PRIMITIVES = ("acquire_writer_lock", "create_exclusive", "open_append", "replace_atomically",
                    "link_no_replace", "sync", "remove_created")


@pytest.fixture
def fake(monkeypatch):
    forbidden_calls = []

    def list_names(self, *, max_entries=sp.MAX_LIST_ENTRIES):
        return _ACTIVE[id(self)].list_names(max_entries)

    def open_read(self, name, *, max_size):
        return _ACTIVE[id(self)].open_read(name, max_size)

    def forbidden(name):
        def call(*_args, **_kwargs):
            forbidden_calls.append(name)
            raise AssertionError(f"C4-H1 must never call {name}")
        return call

    monkeypatch.setattr(ChainDirectory, "list_names", list_names)
    monkeypatch.setattr(ChainDirectory, "open_read", open_read)
    for name in WRITE_PRIMITIVES:
        monkeypatch.setattr(ChainDirectory, name, forbidden(name))
    monkeypatch.setattr(AuditDirectory, "verify_chain_named", forbidden("verify_chain_named"))

    def make(files, *, kind="posix", other=0):
        fs = FakeChainFS(files, kind=kind, other=other)
        path = ("C:\\audit\\" if kind == "nt" else "/fake/audit/") + CHAIN_DIR
        chain = ChainDirectory(_kind=kind, _fd=None, _path=path, _identities=((1, 2),) if kind == "nt" else ())
        _ACTIVE[id(chain)] = fs
        fs.forbidden_calls = forbidden_calls
        return chain, fs

    yield make
    _ACTIVE.clear()
    assert forbidden_calls == [], forbidden_calls


def run(make, files, *, kind="posix", other=0, keys=None, limits=LIMITS, setup=None):
    chain, fs = make(files, kind=kind, other=other)
    if setup is not None:
        setup(fs)
    before = fs.snapshot()
    report = inspect(chain, limits=limits, **(keys or rings()))
    assert fs.forbidden_calls == []
    assert fs.snapshot() == before or setup is not None  # zero writes (hooks may change the model themselves)
    return report, fs


def verify_files(make, files, *, keys=None, limits=LIMITS, kind="posix"):
    chain, fs = make(files, kind=kind)
    return verify_chain_files(chain, limits=limits, **(keys or rings())), fs


def klass(report):
    assert report.outcome is AdvisoryOutcome.CLASSIFIED, (report.outcome, report.not_evaluated_reason)
    return report.classification.primary


def components(report):
    c = report.classification
    return (c.primary, c.tier, c.anchor, c.tail, c.temp, c.rotation)


def accounting(report):
    return report.verification.accounting


def damaged_n_m_open(m_bytes, *, discarded=None, invalid=None, extra=None, key=None, damaged=None):
    """n = seg-1 (closed by size), m = seg-2 (headerless bytes), open = seg-3 (header_incomplete) + close."""
    chain = Built().event().close(rec.CloseReason.SIZE).open(rec.OpenReason.ROTATION).event()
    chain.raw(2, m_bytes)
    if extra is not None:
        chain.raw(3, extra)
    open_segment = 4 if extra is not None else 3
    chain.recovery(rec.DamageKind.HEADER_INCOMPLETE, 2 if damaged is None else damaged,
                   len(m_bytes) if discarded is None else discarded,
                   m_bytes.count(b"\n") if invalid is None else invalid, segment=open_segment, key=key)
    return chain.close()


def tail_damaged(fragment, *, kind=rec.DamageKind.PARTIAL_LINE, discarded=None, invalid=0, key=None):
    """seg-0 ends with damaged bytes; seg-1 is a recovery open recording them; then a shutdown close."""
    chain = Built().event()
    chain.raw(0, fragment)
    chain.recovery(kind, 0, len(fragment) if discarded is None else discarded, invalid, key=key)
    return chain.close()


# === structure (Issue 3, U-1, AC-8.2) ================================================================================


def _tree():
    return ast.parse(SRC.read_text(encoding="utf-8"))


def test_public_names_are_pinned():
    assert set(rv.__all__) == {
        "inspect", "verify_chain_files", "InspectLimits", "AdvisoryReport", "Classification", "FileVerification",
        "SegmentDigest", "LastValidRecord", "RefusalEvidence", "AdvisoryOutcome", "NotEvaluatedReason",
        "ChainClass", "AnchorRelation", "TailDefect", "TempAttribute", "RotationState", "Tier",
        "AccountingVerdict", "Platform",
    }
    assert len(rv.__all__) == 19 and len(set(rv.__all__)) == 19
    assert "QUARANTINE_FULL" not in ChainClass.__members__


def test_recovery_imports_only_the_approved_modules():
    allowed_stdlib = {"__future__", "dataclasses", "enum", "hashlib", "typing"}
    allowed_audit = {"chainverify", "records", "safepath", "storage_errors", "keys"}
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name in allowed_stdlib, alias.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module.startswith("rig_sentinel."):
                assert module.split(".")[:2] == ["rig_sentinel", "audit"] and module.split(".")[2] in allowed_audit
                assert all(not alias.name.startswith("_") for alias in node.names), module
            else:
                assert module in allowed_stdlib, module


def test_recovery_reaches_the_filesystem_only_through_safepath_reads():
    text = SRC.read_text(encoding="utf-8")
    for name in ("acquire_writer_lock", "verify_chain_named", "create_exclusive", "open_append", "replace_atomically",
                 "link_no_replace", "remove_created", ".sync(", "_Verifier", "verify_chain("):
        assert name not in text.replace("open_read(", "").replace(".open_read", ""), name
    called = set()
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            called.add(node.func.attr)
    filesystem = {"list_names", "open_read", "read", "verify_unchanged", "close"}
    assert filesystem <= called
    assert not called & {"acquire_writer_lock", "create_exclusive", "open_append", "replace_atomically",
                         "link_no_replace", "remove_created", "sync"}


def test_no_sub_package_exists_under_the_audit_package():
    assert [p.name for p in AUDIT_DIR.iterdir() if p.is_dir() and p.name != "__pycache__"] == []
    assert (AUDIT_DIR / "recovery.py").is_file()


def test_new_verifier_is_the_only_place_a_verifier_is_constructed():
    sites = []
    for node in ast.walk(_tree()):
        if isinstance(node, ast.FunctionDef):
            for inner in ast.walk(node):
                if isinstance(inner, ast.Call) and getattr(inner.func, "id", None) == "IncrementalChainVerifier":
                    sites.append(node.name)
    assert sites == ["_new_verifier"]


def test_qt40_equivalence_table_is_closed():
    both = frozenset({EC.FILE_UNSAFE, EC.UNSAFE_PATH})
    assert rv._EQUIVALENT_CODES == {"file:changed": both, "file:replaced": both}
    for label in ("file:open", "file:read", "file:links", "file:type", "file:permissions", "file:limit",
                  "directory:changed"):
        one = rv._Observed(code=EC.STORAGE_UNAVAILABLE, label=label)
        two = rv._Observed(code=EC.FILE_MISSING, label=label)
        assert not rv._equivalent(one, two)
    assert not rv._equivalent(rv._Observed(code=EC.FILE_UNSAFE, label="file:changed"),
                              rv._Observed(code=EC.STORAGE_UNAVAILABLE, label="file:changed"))
    assert rv._equivalent(rv._Observed(code=EC.FILE_UNSAFE, label="file:replaced"),
                          rv._Observed(code=EC.UNSAFE_PATH, label="file:replaced"))


def test_ne4_no_truthiness_on_results_or_enums():
    for kind in (AdvisoryReport, Classification, FileVerification, InspectLimits, LastValidRecord, RefusalEvidence,
                 SegmentDigest, AdvisoryOutcome, NotEvaluatedReason, ChainClass, AnchorRelation, TailDefect,
                 TempAttribute, RotationState, Tier, AccountingVerdict, Platform):
        assert "__bool__" not in vars(kind) and ("__len__" not in vars(kind) or issubclass(kind, str)), kind
    for kind in (AdvisoryReport, Classification, FileVerification, InspectLimits, LastValidRecord, RefusalEvidence,
                 SegmentDigest):
        assert kind.__dataclass_params__.frozen and hasattr(kind, "__slots__")


def test_enum_values_are_fixed_ascii():
    for kind in (AdvisoryOutcome, NotEvaluatedReason, ChainClass, AnchorRelation, TailDefect, TempAttribute,
                 RotationState, Tier, AccountingVerdict):
        assert all(member.value == member.name for member in kind)
    assert {p.value for p in Platform} == {"posix", "nt"}


# === configuration (stage 0): refusals before any I/O ===================================================================


@pytest.mark.parametrize("field,value", [
    ("segment_max_bytes", 0), ("segment_max_bytes", True), ("segment_max_bytes", 2 ** 53),
    ("max_records", 0), ("max_records", 10_000_001), ("max_issues", 0), ("max_issues", 100_001),
    ("max_list_entries", 0), ("max_list_entries", 1_000_001), ("max_records", 1.0),
])
def test_inspect_limits_bounds(field, value):
    kwargs = {"segment_max_bytes": 1024, field: value}
    with pytest.raises(StorageError) as info:
        InspectLimits(**kwargs)
    assert (info.value.code, info.value.path) == (EC.INPUT_TYPE_INVALID, f"limits:{field}")


def test_inspect_limits_defaults():
    limits = InspectLimits(segment_max_bytes=64 << 20)
    assert (limits.max_records, limits.max_issues, limits.max_list_entries) == (10_000_000, 1_000, 1_000_000)
    with pytest.raises(TypeError):
        InspectLimits()


@pytest.mark.parametrize("function", [inspect, verify_chain_files])
def test_argument_errors_are_refused_before_any_io(fake, function):
    chain, fs = fake(clean().files())
    with pytest.raises(StorageError) as info:
        function(object(), limits=LIMITS, **rings())
    assert (info.value.code, info.value.path) == (EC.INPUT_TYPE_INVALID, "inspect:directory")
    with pytest.raises(StorageError) as info:
        function(chain, limits={"segment_max_bytes": 1}, **rings())
    assert (info.value.code, info.value.path) == (EC.INPUT_TYPE_INVALID, "inspect:limits")
    with pytest.raises(StorageError) as info:
        function(chain, limits=LIMITS, chain_keys=[chain_key()], auth_keys={})
    assert info.value.code is EC.KEYRING_INVALID
    with pytest.raises(StorageError) as info:
        function(chain, limits=LIMITS, chain_keys={"x": chain_key()}, auth_keys={})
    assert info.value.code is EC.KEYRING_INVALID
    assert fs.calls == []


# === CLEAN and the state inventory S1 ... S25 ==============================================================================


@KINDS
def test_clean_chain_is_classified_clean(fake, kind):
    chain = clean()
    report, fs = run(fake, chain.files(), kind=kind)
    assert components(report) == (ChainClass.CLEAN, Tier.ROUTINE, AnchorRelation.CONSISTENT, TailDefect.NONE,
                                  TempAttribute.ABSENT, RotationState.NONE)
    assert report.is_clean() and report.platform is Platform(kind)
    assert (report.lock, report.marker) == ("not_attempted", "unlocked")
    assert report.verification.status is ChainStatus.CHAIN_VALID and report.verification.authenticated
    assert report.verification.accounting is AccountingVerdict.ACCEPTED
    assert report.last_valid == LastValidRecord(0, 2, chain.records[-1][2])
    assert report.refusals == () and report.slot_count == 0 and report.free_slot_count == 8
    assert report.defect_counts == ()
    assert fs.lists == 2


def test_size_close_is_clean_and_lock_is_name_only(fake):
    chain = Built().event().close(rec.CloseReason.SIZE)
    report, fs = run(fake, chain.files())
    assert klass(report) is ChainClass.CLEAN
    assert ("open_read", LOCK) not in fs.calls


def test_s1_unclosed(fake):
    chain = Built().event().event()
    report, _ = run(fake, chain.files())
    assert components(report) == (ChainClass.UNCLOSED, Tier.ROUTINE, AnchorRelation.CONSISTENT, TailDefect.NONE,
                                  TempAttribute.ABSENT, RotationState.NONE)
    assert not report.is_clean()


def test_s2_log_ahead(fake):
    chain = Built().event().close()
    files = chain.files(anchor=False)
    files[ANCHOR] = chain.anchor(chain.seq - 2)
    report, _ = run(fake, files)
    assert components(report)[:3] == (ChainClass.LOG_AHEAD, Tier.ROUTINE, AnchorRelation.LOG_AHEAD)


def test_s3_stale_and_m_rec_3_t_minus_2_is_stale(fake):
    chain = Built().event().event().close()
    files = chain.files(anchor=False)
    files[ANCHOR] = chain.anchor(chain.seq - 3)
    report, _ = run(fake, files)
    assert components(report)[:3] == (ChainClass.STALE, Tier.ANOMALY, AnchorRelation.STALE)
    files[ANCHOR] = chain.anchor(0)
    assert klass(run(fake, files)[0]) is ChainClass.STALE


@pytest.mark.parametrize("anchor_seq,expected", [(-2, TempAttribute.EXPLAINED), (-1, TempAttribute.UNEXPLAINED)])
def test_s4_temp_attribute(fake, anchor_seq, expected):
    chain = Built().event().close()
    files = chain.files(anchor=False)
    files[ANCHOR] = chain.anchor(chain.seq + anchor_seq)
    files[TEMP] = b"anything; a temp is never read as an anchor\n"
    report, _ = run(fake, files)
    assert report.classification.temp is expected
    if expected is TempAttribute.UNEXPLAINED:
        assert report.classification.tier is Tier.ANOMALY and not report.is_clean()
    else:
        assert report.classification.primary is ChainClass.LOG_AHEAD and report.classification.tier is Tier.ROUTINE


def test_s4_temp_with_a_consistent_anchor_and_a_tail_beyond_it_is_explained(fake):
    chain = Built().event().close()
    files = chain.files()
    files["seg-0.jsonl"] += b'{"partial'
    files[TEMP] = b"x"
    report, _ = run(fake, files)
    assert components(report)[:5] == (ChainClass.PARTIAL_LINE, Tier.ROUTINE, AnchorRelation.CONSISTENT,
                                      TailDefect.PARTIAL_LINE, TempAttribute.EXPLAINED)


@pytest.mark.parametrize("size,expected", [(1, ChainClass.PARTIAL_LINE), (L, ChainClass.PARTIAL_LINE),
                                           (L + 1, ChainClass.CORRUPT_TAIL)])
def test_s5_s6_partial_line_bound_m_rec_2(fake, size, expected):
    files = clean().files()
    files["seg-0.jsonl"] += b"x" * size
    report, _ = run(fake, files)
    assert klass(report) is expected
    assert report.verification.tail_bytes == size
    assert report.classification.anchor is AnchorRelation.CONSISTENT


def test_s6_complete_invalid_lines_after_t_are_corrupt_tail(fake):
    files = clean().files()
    files["seg-0.jsonl"] += b"not a record\n" * 3 + b'{"x'
    report, _ = run(fake, files)
    assert components(report)[:4] == (ChainClass.CORRUPT_TAIL, Tier.ANOMALY, AnchorRelation.CONSISTENT,
                                      TailDefect.CORRUPT_TAIL)
    assert report.verification.status is ChainStatus.DAMAGED


def test_s6_over_long_complete_line_after_t_is_corrupt_tail_and_never_fed(fake, monkeypatch):
    files = clean().files()
    files["seg-0.jsonl"] += b"y" * L + b"\n"
    seen = record_fed_lines(monkeypatch)
    report, _ = run(fake, files)
    assert klass(report) is ChainClass.CORRUPT_TAIL
    assert all(len(line) <= L and line.endswith(b"\n") for line in seen)


def test_s7_s15_header_incomplete_after_rotation_close(fake):
    chain = Built().event().close(rec.CloseReason.EPOCH_ROTATION)
    files = chain.files()
    files["seg-1.jsonl"] = b'{"record_schema":"rig.aud'
    report, _ = run(fake, files)
    assert components(report) == (ChainClass.HEADER_INCOMPLETE, Tier.ROUTINE, AnchorRelation.CONSISTENT,
                                  TailDefect.HEADER_INCOMPLETE, TempAttribute.ABSENT, RotationState.INTERRUPTED_EPOCH)


def test_s7e_empty_highest_segment(fake):
    chain = Built().event().close(rec.CloseReason.SIZE)
    files = chain.files()
    files["seg-1.jsonl"] = b""
    report, _ = run(fake, files)
    assert components(report)[:4] == (ChainClass.EMPTY, Tier.ROUTINE, AnchorRelation.CONSISTENT, TailDefect.EMPTY)


@pytest.mark.parametrize("seg0", [b"", b'{"partial', b"garbage\n"])
def test_s8_genesis_incomplete(fake, seg0):
    report, _ = run(fake, {"seg-0.jsonl": seg0, LOCK: b""})
    assert components(report)[:3] == (ChainClass.GENESIS_INCOMPLETE, Tier.NOT_RECOVERABLE, None)
    assert report.classification.stage_ended == 5 and report.last_valid is None


@pytest.mark.parametrize("files", [{LOCK: b""}, {}])
def test_s9_orphan_directory(fake, files):
    report, _ = run(fake, files)
    assert components(report)[:3] == (ChainClass.ORPHAN_DIRECTORY, Tier.NOT_RECOVERABLE, None)


def test_s10_missing_anchor(fake):
    report, _ = run(fake, clean().files(anchor=False))
    assert components(report)[:3] == (ChainClass.MISSING, Tier.ANOMALY, AnchorRelation.MISSING)


@pytest.mark.parametrize("case", ["garbage", "mac", "unknown-key", "chain-id", "generation-0"])
def test_s11_invalid_anchor(fake, case):
    chain = clean()
    files = chain.files(anchor=False)
    files[ANCHOR] = {
        "garbage": b"not an anchor\n",
        "mac": chain.anchor().replace(b'"mac":"', b'"mac":"0', 1)[:-66] + b'"}\n',
        "unknown-key": chain.anchor(key=chain_key(FORGER_MATERIAL)),
        "chain-id": chain.anchor(chain_id="d4" * 16),
        "generation-0": chain.anchor(generation=0),
    }[case]
    report, _ = run(fake, files)
    assert components(report)[:3] == (ChainClass.INVALID, Tier.ANOMALY, AnchorRelation.INVALID)


def test_s12_ahead(fake):
    chain = Built().event().close()
    files = chain.files()
    files["seg-0.jsonl"] = bytes(chain.segments[0]).rsplit(b"\n", 2)[0] + b"\n"  # the close record removed
    report, _ = run(fake, files)
    assert components(report)[:3] == (ChainClass.AHEAD, Tier.ANOMALY, AnchorRelation.AHEAD)


@pytest.mark.parametrize("case", ["digest", "segment", "earlier-digest"])
def test_s13_divergent_is_prohibited(fake, case):
    chain = Built().event().event().close()
    files = chain.files(anchor=False)
    if case == "digest":
        files[ANCHOR] = chain.anchor(digest="ab" * 32)
    elif case == "segment":
        files[ANCHOR] = chain.anchor(seq=1, segment=1)
    else:
        files[ANCHOR] = chain.anchor(seq=1, digest="cd" * 32)
    files[TEMP] = b"x"
    report, _ = run(fake, files)
    assert components(report)[:3] == (ChainClass.DIVERGENT, Tier.PROHIBITED, AnchorRelation.DIVERGENT)
    assert report.classification.stage_ended == 6


@pytest.mark.parametrize("reason,state", [
    (rec.CloseReason.EPOCH_ROTATION, RotationState.INTERRUPTED_EPOCH),
    (rec.CloseReason.KEY_ROTATION, RotationState.INTERRUPTED_KEY),
    (rec.CloseReason.CHAIN_KEY_ROTATION, RotationState.INTERRUPTED_CHAIN_KEY),
])
def test_s14_rotation_interrupted(fake, reason, state):
    report, _ = run(fake, Built().event().close(reason).files())
    assert components(report) == (ChainClass.ROTATION_INTERRUPTED, Tier.ROUTINE, AnchorRelation.CONSISTENT,
                                  TailDefect.NONE, TempAttribute.ABSENT, state)
    assert report.rotation is state and not report.is_clean()


def test_s16_chain_key_rotation_log_ahead_across_the_key_change(fake):
    chain = Built().event().close(rec.CloseReason.CHAIN_KEY_ROTATION)
    chain.open(rec.OpenReason.CHAIN_KEY_ROTATION, key=chain_key(CHAIN2_MATERIAL))
    files = chain.files(anchor=False)
    files[ANCHOR] = chain.anchor(chain.seq - 2)
    report, _ = run(fake, files, keys=rings(chain_key(), chain_key(CHAIN2_MATERIAL)))
    assert components(report)[:3] == (ChainClass.LOG_AHEAD, Tier.ROUTINE, AnchorRelation.LOG_AHEAD)
    assert report.classification.rotation is RotationState.NONE


@pytest.mark.parametrize("slots", [0, 1, 8])
def test_s17_slots_are_metadata_m_rec_19b(fake, slots):
    files = clean().files()
    for index in range(slots):
        files[f".seq_anchor.q{index}"] = clean().anchor()
    report, _ = run(fake, files)
    assert klass(report) is ChainClass.CLEAN and report.is_clean()
    assert (report.slot_count, report.free_slot_count) == (slots, 8 - slots)


def test_s18_quarantine_interrupted_suspected(fake):
    def setup(fs):
        fs.refusals[(ANCHOR, 1, "open")] = fs.refusals[(ANCHOR, 2, "open")] = (EC.FILE_UNSAFE, "file:links")
        fs.refusals[(".seq_anchor.q3", 1, "open")] = fs.refusals[(".seq_anchor.q3", 2, "open")] = (
            EC.FILE_UNSAFE, "file:links")
    files = clean().files()
    files[".seq_anchor.q3"] = files[ANCHOR]
    report, _ = run(fake, files, setup=setup)
    assert components(report)[:3] == (ChainClass.QUARANTINE_INTERRUPTED_SUSPECTED, Tier.PROHIBITED, None)
    assert report.classification.stage_ended == 2 and not report.is_clean()


@pytest.mark.parametrize("pattern", ["source-only", "slot-only", "two-sources", "segment-links"])
def test_s18_other_link_patterns_are_unsafe_member(fake, pattern):
    files = clean().files()
    files[".seq_anchor.q3"] = files[ANCHOR]
    files[TEMP] = b"x"
    names = {"source-only": [ANCHOR], "slot-only": [".seq_anchor.q3"], "two-sources": [ANCHOR, TEMP,
                                                                                         ".seq_anchor.q3"],
             "segment-links": ["seg-0.jsonl", ANCHOR, ".seq_anchor.q3"]}[pattern]

    def setup(fs):
        for name in names:
            for number in (1, 2):
                fs.refusals[(name, number, "open")] = (EC.FILE_UNSAFE, "file:links")
    report, _ = run(fake, files, setup=setup)
    assert klass(report) is ChainClass.UNSAFE_MEMBER


@KINDS
def test_s19_foreign_entry(fake, kind):
    report, _ = run(fake, clean().files(), other=1, kind=kind)
    assert components(report)[:3] == (ChainClass.FOREIGN_ENTRY, Tier.PROHIBITED, None)
    assert report.classification.stage_ended == 1 and report.verification is None


@pytest.mark.parametrize("names", [["seg-0.jsonl", "seg-2.jsonl"], ["seg-1.jsonl"],
                                   ["seg-0.jsonl", "seg-9007199254740992.jsonl"]])
def test_s20_segment_gap(fake, names):
    files = {name: b"" for name in names}
    files.update({"seg-0.jsonl": bytes(clean().segments[0])} if "seg-0.jsonl" in names else {})
    report, _ = run(fake, files)
    assert components(report)[:3] == (ChainClass.SEGMENT_GAP, Tier.PROHIBITED, None)


def test_s21_mid_damage(fake):
    chain = Built().event()
    chain.raw(0, b"garbage line\n")
    chain.event().close()
    report, _ = run(fake, chain.files())
    assert components(report)[:3] == (ChainClass.MID_DAMAGE, Tier.PROHIBITED, None)
    assert report.classification.stage_ended == 4


@pytest.mark.parametrize("label,code", [
    ("file:type", EC.FILE_UNSAFE), ("file:permissions", EC.FILE_UNSAFE), ("file:changed", EC.FILE_UNSAFE),
    ("file:open", EC.STORAGE_UNAVAILABLE), ("file:limit", EC.FILE_TOO_LARGE), ("file:replaced", EC.UNSAFE_PATH),
    ("directory:changed", EC.UNSAFE_PATH), ("file:read", EC.STORAGE_UNAVAILABLE),
])
@pytest.mark.parametrize("member", [ANCHOR, "seg-0.jsonl", TEMP])
def test_s22_unsafe_member(fake, label, code, member):
    files = clean().files()
    files[TEMP] = b"x"
    phase = "read" if label == "file:read" else "open"

    def setup(fs):
        fs.refusals[(member, 1, phase)] = fs.refusals[(member, 2, phase)] = (code, label)
    report, _ = run(fake, files, setup=setup)
    expected = ChainClass.CONFIG_MISMATCH if (label == "file:limit" and member.startswith("seg-")) else (
        ChainClass.UNSAFE_MEMBER)
    assert components(report)[:3] == (expected, Tier.PROHIBITED, None)
    assert report.refusals == (RefusalEvidence(member, 1, code, label), RefusalEvidence(member, 2, code, label))


def test_c6_r_f7_oversized_segment_is_config_mismatch_and_oversized_anchor_unsafe(fake):
    files = clean().files()
    files["seg-0.jsonl"] += b"x" * 100
    report, _ = run(fake, files, limits=InspectLimits(segment_max_bytes=len(files["seg-0.jsonl"]) - 1))
    assert components(report)[:3] == (ChainClass.CONFIG_MISMATCH, Tier.PROHIBITED, None)
    assert report.classification.stage_ended == 3
    files = clean().files()
    files[ANCHOR] = b"x" * 1025
    assert klass(run(fake, files)[0]) is ChainClass.UNSAFE_MEMBER


@pytest.mark.parametrize("case", ["unknown-chain-key", "unknown-auth-key", "empty-chain-ring", "empty-auth-ring"])
def test_s23_key_unavailable(fake, case):
    keys = {
        "unknown-chain-key": rings(chain_key(FORGER_MATERIAL)),
        "unknown-auth-key": rings(auths=[AuditKey.from_bytes(KeyPurpose.AUTH, bytes(range(80, 112)))]),
        "empty-chain-ring": {"chain_keys": {}, "auth_keys": rings()["auth_keys"]},
        "empty-auth-ring": {"chain_keys": rings()["chain_keys"], "auth_keys": {}},
    }[case]
    report, _ = run(fake, clean().files(), keys=keys)
    assert report.outcome is AdvisoryOutcome.KEY_UNAVAILABLE
    assert report.classification is None and report.last_valid is None and not report.is_clean()
    assert report.verification.evaluated and report.verification.status is ChainStatus.UNVERIFIABLE
    assert report.verification.last_valid is None  # M-H1-D: T only when authenticated


def test_s23_damage_is_never_hidden_as_a_key_problem(fake):
    files = Built().event().files()
    files["seg-0.jsonl"] += b"garbage\n"
    report, _ = run(fake, files, keys=rings(chain_key(FORGER_MATERIAL)))
    assert report.outcome is AdvisoryOutcome.CLASSIFIED
    assert report.verification.status is ChainStatus.DAMAGED and not report.verification.authenticated
    assert report.last_valid is None


def test_s24_privacy_damage(fake):
    records = c1_loaded(Built().event().close().segments[0].splitlines(keepends=True))
    records[1]["envelope"]["projection"]["engine"]["policy_id"] = "a1" * 32
    lines = c1_rechain(records, CHAIN_MATERIAL)
    chain = Built()
    files = {"seg-0.jsonl": b"".join(lines), LOCK: b""}
    parsed = rec.parse_record(lines[-1])
    files[ANCHOR] = rec.build_anchor(chain_id=parsed.chain_id, segment=0, seq=parsed.seq,
                                     record_digest=parsed.record_digest, auth_key_id=chain.auth.key_id,
                                     generation=parsed.seq + 1, chain_key=chain_key())
    report, _ = run(fake, files)
    assert components(report)[:3] == (ChainClass.PRIVACY_DAMAGE, Tier.PROHIBITED, None)


def test_s25_combined_damage(fake):
    chain = Built().event()
    chain.raw(0, b'{"partial')  # an unrecorded PARTIAL_LINE in n
    files = chain.files()
    files["seg-1.jsonl"] = b'{"record_sch'  # plus a partial header in n + 1
    report, _ = run(fake, files)
    assert components(report)[:3] == (ChainClass.COMBINED_DAMAGE, Tier.PROHIBITED, None)
    assert report.verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE


@pytest.mark.parametrize("case", ["foreign", "mid", "divergent"])
def test_m_rec_1_prohibited_results_override_every_later_stage(fake, case):
    if case == "mid":
        # Real MID_DAMAGE: an invalid complete line BEFORE T, inside one chain; the anchor is that chain's own valid
        # anchor naming T (CONSISTENT), so only the stage-4 prohibition can make the result prohibited.
        chain = Built().event()
        chain.raw(0, b"garbage\n")
        chain.event().close()
    else:
        chain = Built().event().close()
    files = chain.files()
    files[TEMP] = b"x"  # an unexplained temp: only an early end keeps it from being evaluated
    other = 1 if case == "foreign" else 0
    if case == "divergent":
        files[ANCHOR] = chain.anchor(digest="ef" * 32)
    if case == "mid":
        assert rec.verify_anchor(files[ANCHOR], rings()["chain_keys"]).record_digest == chain.records[-1][2]
    report, _ = run(fake, files, other=other)
    expected = {"foreign": (ChainClass.FOREIGN_ENTRY, 1), "mid": (ChainClass.MID_DAMAGE, 4),
                "divergent": (ChainClass.DIVERGENT, 6)}[case]
    assert (report.classification.primary, report.classification.stage_ended) == expected
    assert report.classification.tier is Tier.PROHIBITED and not report.is_clean()
    assert report.classification.temp is TempAttribute.ABSENT  # the pipeline ended before stage 7
    if case == "mid":
        assert report.verification.status is ChainStatus.DAMAGED and report.verification.authenticated


@pytest.mark.parametrize("where", ["temp", "slot"])
def test_m_rec_9_a_temp_or_slot_is_never_read_as_the_anchor(fake, where):
    chain = Built().event().event().close()
    files = chain.files(anchor=False)
    files[ANCHOR] = chain.anchor(chain.seq - 3)  # STALE
    files[TEMP if where == "temp" else ".seq_anchor.q0"] = chain.anchor()  # a valid anchor naming T
    report, _ = run(fake, files)
    assert report.classification.anchor is AnchorRelation.STALE and klass(report) is ChainClass.STALE


def test_composite_reduction_keeps_every_component(fake):
    chain = Built().event().close()
    files = chain.files(anchor=False)
    files[ANCHOR] = chain.anchor(chain.seq - 2)
    files["seg-0.jsonl"] += b'{"part'
    report, _ = run(fake, files)
    assert components(report) == (ChainClass.PARTIAL_LINE, Tier.ROUTINE, AnchorRelation.LOG_AHEAD,
                                  TailDefect.PARTIAL_LINE, TempAttribute.ABSENT, RotationState.NONE)
    files[ANCHOR] = chain.anchor(chain.seq - 3)
    report, _ = run(fake, files)
    assert components(report)[:4] == (ChainClass.STALE, Tier.ANOMALY, AnchorRelation.STALE, TailDefect.PARTIAL_LINE)


# === evidence accounting: M-REC-14a/b/c and Q-R2-1 (QT-1 ... QT-17) ====================================================


def test_m_rec_14a_unrecorded_range_is_never_excused(fake):
    chain = Built().event().close(rec.CloseReason.SIZE)
    chain.raw(0, b'{"partial')
    chain.open(rec.OpenReason.ROTATION).close()
    files = chain.files()
    report, _ = run(fake, files)
    assert report.verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE
    assert klass(report) is ChainClass.MID_DAMAGE
    verification, _ = verify_files(fake, files)
    assert verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE


def test_m_rec_14b_inexact_range_is_never_excused(fake):
    for discarded in (7, 9):
        report, _ = run(fake, tail_damaged(b'{"partia', discarded=discarded).files())
        assert report.verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE
        assert report.classification.tier is Tier.PROHIBITED and not report.is_clean()
    positive, _ = run(fake, tail_damaged(b'{"partia').files())
    assert positive.verification.accounting is AccountingVerdict.ACCEPTED


def test_m_rec_14c_non_empty_skipped_segment_is_damage(fake):
    chain = Built().event()
    chain.raw(1, b"skipped but not empty\n")
    chain.recovery(rec.DamageKind.UNCONFIRMED, 0, segment=2).close()
    report, _ = run(fake, chain.files())
    assert report.verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE
    assert report.verification.status is ChainStatus.DAMAGED and report.verification.empty_segments_skipped == 0


def test_partial_line_and_corrupt_tail_recorded_by_an_authentic_open_are_accepted(fake):
    report, _ = run(fake, tail_damaged(b'{"partial line').files())
    assert report.verification.accounting is AccountingVerdict.ACCEPTED
    assert report.verification.status is ChainStatus.DISCONTINUOUS
    assert klass(report) is ChainClass.UNCLOSED and not report.is_clean()  # DISCONTINUOUS is never CLEAN
    damaged = b"bad line one\n" + b"bad line two\n" + b'{"frag'
    report, _ = run(fake, tail_damaged(damaged, kind=rec.DamageKind.CORRUPT_TAIL, invalid=2).files())
    assert report.verification.accounting is AccountingVerdict.ACCEPTED
    report, _ = run(fake, tail_damaged(damaged, kind=rec.DamageKind.PARTIAL_LINE, invalid=2).files())
    assert report.verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE  # exact kind required


@pytest.mark.parametrize("qt,m_bytes,overrides,expected", [
    ("QT-1", b"", {}, AccountingVerdict.ACCEPTED),
    ("QT-2", b'{"record_schema":"rig.audit-record/v2","kind":"segment_open","ch' + b"a" * 37, {},
     AccountingVerdict.ACCEPTED),
    ("QT-3", bytes(4096), {}, AccountingVerdict.ACCEPTED),
    ("QT-4", b"z" * (L - 1) + b"\n", {}, AccountingVerdict.ACCEPTED),
    ("QT-5", b"p" * 100, {"invalid": 1}, AccountingVerdict.UNACCOUNTED_DAMAGE),
    ("QT-6", b"z" * (L - 1) + b"\n", {"invalid": 0}, AccountingVerdict.UNACCOUNTED_DAMAGE),
    ("QT-7", b"p" * 100, {"discarded": 99}, AccountingVerdict.UNACCOUNTED_DAMAGE),
    ("QT-10", b"p" * 50 + b"\n" + b"q" * 49, {}, AccountingVerdict.UNACCOUNTED_DAMAGE),
    ("QT-11", b"one\n" + b"two\n", {}, AccountingVerdict.UNACCOUNTED_DAMAGE),
])
def test_qt_header_incomplete_accounting(fake, qt, m_bytes, overrides, expected):
    chain = damaged_n_m_open(m_bytes, **overrides)
    report, _ = run(fake, chain.files())
    assert report.verification.accounting is expected, qt
    if expected is AccountingVerdict.ACCEPTED:
        assert report.verification.status is ChainStatus.DISCONTINUOUS
        assert report.verification.empty_segments_skipped == 0
        assert klass(report) is ChainClass.UNCLOSED
    else:
        assert report.classification.tier is Tier.PROHIBITED


def test_qt8_m_over_the_bound_is_never_excused_and_retention_is_bounded(fake):
    m_bytes = b"w" * (L + 1)
    chain = damaged_n_m_open(m_bytes)
    files = chain.files()
    tracemalloc.start()
    try:
        report, _ = run(fake, files)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert report.verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE
    digests = {d.segment: d for d in report.verification.segments}
    assert digests[2] == SegmentDigest(2, L + 1, hashlib.sha256(m_bytes).digest())
    assert peak < 8 << 20


def test_qt8b_large_m_is_streamed_for_its_digest_with_bounded_memory(fake):
    m_bytes = b"v" * (1 << 20)
    chain = damaged_n_m_open(m_bytes)
    files = chain.files()
    chain_dir, fs = fake(files)
    tracemalloc.start()
    try:
        verification = verify_chain_files(chain_dir, limits=LIMITS, **rings())
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE
    assert {d.segment: d.sha256 for d in verification.segments}[2] == hashlib.sha256(m_bytes).digest()
    assert peak < (1 << 20) // 2 + (1 << 20)  # one chunk plus bounded retention, not a second copy of m


def test_qt9_parseable_record_line_in_m_is_never_excused(fake):
    line = bytes(clean().segments[0]).splitlines(keepends=True)[1]
    report, _ = run(fake, damaged_n_m_open(line).files())
    assert report.verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE


@pytest.mark.parametrize("qt", ["QT-12", "QT-13"])
def test_qt12_qt13_m_h1_i_unauthenticated_open_never_excuses(fake, qt):
    m_bytes = b"p" * 100
    forger = chain_key(FORGER_MATERIAL)
    chain = damaged_n_m_open(m_bytes, key=forger)
    files = chain.files()
    if qt == "QT-12":  # MAC-invalid open, every accounting field exact: only authentication differs
        files = forged_mac(damaged_n_m_open(m_bytes).files(), "seg-3.jsonl")
    report, _ = run(fake, files, keys=rings())
    assert report.verification is not None and report.verification.accounting is not AccountingVerdict.ACCEPTED
    assert not report.is_clean()
    if report.outcome is AdvisoryOutcome.CLASSIFIED:
        assert report.verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE
        assert report.classification.tier is Tier.PROHIBITED
    else:
        assert report.outcome is AdvisoryOutcome.KEY_UNAVAILABLE  # an unknown key: never ACCEPTED
    positive, _ = run(fake, damaged_n_m_open(m_bytes).files())
    assert positive.verification.accounting is AccountingVerdict.ACCEPTED


def forged_mac(files, name):
    """Flip one hex digit of the chain MAC of the first record of ``name`` (every other field unchanged)."""
    data = files[name]
    first, rest = data.split(b"\n", 1)
    record = json.loads(first)
    mac = record["chain_auth"]["mac"]
    record["chain_auth"]["mac"] = ("0" if mac[0] != "0" else "1") + mac[1:]
    out = dict(files)
    out[name] = json.dumps(record, separators=(",", ":"), sort_keys=True).encode() + b"\n" + rest
    return out


def test_e11_forged_tail_open_never_excuses(fake):
    files = forged_mac(tail_damaged(b'{"partial').files(), "seg-1.jsonl")
    report, _ = run(fake, files)
    assert report.verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE
    assert report.verification.status is ChainStatus.DAMAGED and not report.is_clean()


def test_qt14_header_incomplete_naming_its_previous_segment_excuses_nothing(fake):
    chain = damaged_n_m_open(b"p" * 100, damaged=1)
    report, _ = run(fake, chain.files())
    assert report.verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE


def test_qt15_second_non_empty_segment_is_never_excused(fake):
    report, _ = run(fake, damaged_n_m_open(b"p" * 100, extra=b"other\n").files())
    assert report.verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE


def test_qt16_empty_segment_after_m_is_skipped(fake):
    chain = Built().event().close(rec.CloseReason.SIZE).open(rec.OpenReason.ROTATION).event()
    chain.raw(2, b"p" * 100).empty(3)
    chain.recovery(rec.DamageKind.HEADER_INCOMPLETE, 2, 100, 0, segment=4).close()
    report, _ = run(fake, chain.files())
    assert report.verification.accounting is AccountingVerdict.ACCEPTED
    assert report.verification.empty_segments_skipped == 1


def test_qt17_m_changed_between_look_ahead_and_step_1_read_is_state_unstable(fake):
    chain = damaged_n_m_open(b"p" * 100)

    def setup(fs):
        def change(fs):
            fs.entries["seg-2.jsonl"] = FakeFile(b"q" * 100)
        fs.open_hooks[("seg-1.jsonl", 1, 3)] = change  # n's step-1 open: after pre-validation and look-ahead
    report, _ = run(fake, chain.files(), setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE and report.classification is None


# === D-b1 classifier bounds (QT-18 ... QT-22) ===========================================================================


def _headerless(fake, data):
    chain = Built().event().close(rec.CloseReason.SIZE)
    files = chain.files()
    files["seg-1.jsonl"] = data
    return run(fake, files)[0]


def test_qt18_header_incomplete_prefix(fake):
    assert klass(_headerless(fake, b'{"record_schema":"rig.audit-record/v2"' + b"b" * 62)) is (
        ChainClass.HEADER_INCOMPLETE)


def test_qt19_newline_in_the_middle_is_corrupt_tail(fake):
    report = _headerless(fake, b"p" * 50 + b"\n" + b"q" * 49)
    assert components(report)[:2] == (ChainClass.CORRUPT_TAIL, Tier.ANOMALY)


def test_qt20_empty_is_empty(fake):
    assert klass(_headerless(fake, b"")) is ChainClass.EMPTY


def test_qt21_parseable_record_line_without_a_valid_open_is_corrupt_tail(fake):
    line = bytes(clean().segments[0]).splitlines(keepends=True)[1]
    report = _headerless(fake, line)
    assert components(report)[:2] == (ChainClass.CORRUPT_TAIL, Tier.ANOMALY)


def test_qt22_one_complete_line_that_is_not_a_record_is_header_incomplete(fake):
    assert klass(_headerless(fake, b"z" * 99 + b"\n")) is ChainClass.HEADER_INCOMPLETE


def test_headerless_over_the_bound_is_corrupt_tail(fake):
    assert klass(_headerless(fake, b"z" * (L + 1))) is ChainClass.CORRUPT_TAIL


# === QF-1 and conditions (c), (d): QT-23 ... QT-25 =========================================================================


def test_qt23_parse_record_fault_is_not_evaluated_verifier_fault(fake, monkeypatch):
    chain = damaged_n_m_open(b"z" * (L - 1) + b"\n")
    real = rv.parse_record

    def faulty(line):
        if line == b"z" * (L - 1) + b"\n":
            raise RuntimeError("injected fault " + MARKER.decode())
        return real(line)
    monkeypatch.setattr(rv, "parse_record", faulty)
    report, _ = run(fake, chain.files())
    assert (report.outcome, report.not_evaluated_reason) == (AdvisoryOutcome.NOT_EVALUATED,
                                                             NotEvaluatedReason.VERIFIER_FAULT)
    assert report.classification is None and report.verification.accounting is AccountingVerdict.NOT_EVALUATED
    assert MARKER not in repr(report).encode()


def test_qt24_m_changed_between_the_passes_is_state_unstable(fake):
    def setup(fs):
        fs.before_list[2] = [lambda fs: fs.replace("seg-2.jsonl", b"q" * 100)]
    report, _ = run(fake, damaged_n_m_open(b"p" * 100).files(), setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE


@pytest.mark.parametrize("member", ["seg-2.jsonl", "seg-1.jsonl"])
def test_qt25_verify_unchanged_refusal_on_m_is_like_any_segment(fake, member):
    files = damaged_n_m_open(b"p" * 100).files()

    def both(fs):
        fs.refusals[(member, 1, "verify")] = fs.refusals[(member, 2, "verify")] = (EC.FILE_UNSAFE, "file:changed")
    report, _ = run(fake, files, setup=both)
    assert components(report)[:3] == (ChainClass.UNSAFE_MEMBER, Tier.PROHIBITED, None)

    def second(fs):
        fs.refusals[(member, 2, "verify")] = (EC.FILE_UNSAFE, "file:changed")
    report, _ = run(fake, files, setup=second)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE


# === CF-5, SV-1, SF-3 (QT-26 ... QT-40) ==================================================================================


@KINDS
@pytest.mark.parametrize("qt,member", [("QT-26", "seg-0.jsonl"), ("QT-27", ANCHOR), ("QT-28", TEMP),
                                       ("QT-29", ".seq_anchor.q3"), ("QT-25", "seg-2.jsonl")])
def test_qt26_to_qt29_identity_change_with_identical_bytes_in_pass_2(fake, qt, member, kind):
    files = damaged_n_m_open(b"p" * 100).files() if qt == "QT-25" else clean().files()
    files[TEMP] = b"x"
    files[".seq_anchor.q3"] = clean().anchor()

    def setup(fs):
        fs.read_hooks[(member, 2, 1)] = lambda fs: fs.replace(member)  # same bytes, new identity
    report, fs = run(fake, files, setup=setup, kind=kind)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE, qt
    assert report.classification is None and report.verification is None
    code = EC.UNSAFE_PATH if kind == "nt" else EC.FILE_UNSAFE
    assert RefusalEvidence(member, 2, code, "file:replaced") in report.refusals


def test_qt27_pass_1_identity_change_on_the_anchor_then_normal_pass_2(fake):
    def setup(fs):
        fs.read_hooks[(ANCHOR, 1, 1)] = lambda fs: fs.replace(ANCHOR)
    report, _ = run(fake, clean().files(), setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE
    assert report.refusals == (RefusalEvidence(ANCHOR, 1, EC.FILE_UNSAFE, "file:replaced"),)


def test_qt30_persistent_identical_refusal_keeps_its_class(fake):
    def setup(fs):
        for number in (1, 2):
            fs.refusals[("seg-0.jsonl", number, "verify")] = (EC.FILE_UNSAFE, "file:links")
    report, _ = run(fake, clean().files(), setup=setup)
    assert klass(report) is ChainClass.UNSAFE_MEMBER


def test_qt31_refusal_in_pass_1_and_normal_read_in_pass_2_is_state_unstable(fake):
    def setup(fs):
        fs.refusals[("seg-0.jsonl", 1, "open")] = (EC.FILE_UNSAFE, "file:changed")
    report, _ = run(fake, clean().files(), setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE and not report.is_clean()


def test_qt32_stable_chain_twice_with_one_verify_unchanged_per_member_per_pass(fake):
    files = clean().files()
    files[TEMP] = b"x"
    files[".seq_anchor.q0"] = clean().anchor()
    files = dict(files, **{"seg-1.jsonl": b""})
    for _ in range(2):
        report, fs = run(fake, files)
        assert report.outcome is AdvisoryOutcome.CLASSIFIED
        readable = [name for name in files if name != LOCK]
        assert fs.verify_calls == {(name, number): 1 for name in readable for number in (1, 2)}
    report, _ = run(fake, clean().files())
    assert report.is_clean()


def test_qt33_sv1_verify_unchanged_refusal_breaks_the_quarantine_pattern(fake):
    files = clean().files()
    files[".seq_anchor.q3"] = files[ANCHOR]

    def setup(fs):
        for number in (1, 2):
            fs.refusals[(ANCHOR, number, "open")] = (EC.FILE_UNSAFE, "file:links")
            fs.refusals[(".seq_anchor.q3", number, "open")] = (EC.FILE_UNSAFE, "file:links")
            fs.refusals[("seg-0.jsonl", number, "verify")] = (EC.FILE_UNSAFE, "file:changed")
    report, _ = run(fake, files, setup=setup)
    assert klass(report) is ChainClass.UNSAFE_MEMBER


@pytest.mark.parametrize("case", ["label", "member"])
def test_qt34_different_label_or_member_in_pass_2_is_state_unstable(fake, case):
    def setup(fs):
        fs.refusals[("seg-0.jsonl", 1, "verify")] = (EC.FILE_UNSAFE, "file:changed")
        if case == "label":
            fs.refusals[("seg-0.jsonl", 2, "verify")] = (EC.FILE_UNSAFE, "file:replaced")
        else:
            fs.refusals[(ANCHOR, 2, "verify")] = (EC.FILE_UNSAFE, "file:changed")
    report, _ = run(fake, clean().files(), setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE


@pytest.mark.parametrize("qt,kind", [("QT-35W", "nt"), ("QT-35P", "posix")])
def test_qt35_equivalent_code_only_change_keeps_the_class(fake, qt, kind):
    def setup(fs):
        fs.refusals[("seg-0.jsonl", 1, "open")] = (EC.UNSAFE_PATH, "file:changed")
        fs.refusals[("seg-0.jsonl", 2, "verify")] = (EC.FILE_UNSAFE, "file:changed")
    report, _ = run(fake, clean().files(), setup=setup, kind=kind)
    assert klass(report) is ChainClass.UNSAFE_MEMBER, qt
    assert report.refusals == (RefusalEvidence("seg-0.jsonl", 1, EC.UNSAFE_PATH, "file:changed"),
                               RefusalEvidence("seg-0.jsonl", 2, EC.FILE_UNSAFE, "file:changed"))


@KINDS
def test_qt36_identical_refusal_tuple_keeps_the_class(fake, kind):
    def setup(fs):
        for number in (1, 2):
            fs.refusals[(ANCHOR, number, "verify")] = (EC.FILE_UNSAFE, "file:changed")
    report, _ = run(fake, clean().files(), setup=setup, kind=kind)
    assert klass(report) is ChainClass.UNSAFE_MEMBER


def _old_rule(first, second):
    return {(n, lab) for n, (c, lab) in first.items()} != {(n, lab) for n, (c, lab) in second.items()}


def test_qt37_property_detection_is_never_reduced(fake):
    rng = random.Random(4)
    labels = ["file:changed", "file:replaced", "file:open", "file:links"]
    codes = [EC.FILE_UNSAFE, EC.UNSAFE_PATH, EC.STORAGE_UNAVAILABLE, EC.FILE_MISSING]
    members = ["seg-0.jsonl", ANCHOR]
    for _ in range(60):
        first = {m: (rng.choice(codes), rng.choice(labels)) for m in members if rng.random() < 0.6}
        second = {m: (rng.choice(codes), rng.choice(labels)) for m in members if rng.random() < 0.6}
        if rng.random() < 0.4:
            second = dict(first)

        def setup(fs, first=first, second=second):
            for member, refusal in first.items():
                fs.refusals[(member, 1, "open")] = refusal
            for member, refusal in second.items():
                fs.refusals[(member, 2, "open")] = refusal
        report, _ = run(fake, clean().files(), setup=setup)
        if _old_rule(first, second):
            assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE
        elif first:
            same = all(first[m][0] is second[m][0] or (
                first[m][1] in ("file:changed", "file:replaced")
                and {first[m][0], second[m][0]} <= {EC.FILE_UNSAFE, EC.UNSAFE_PATH}) for m in first)
            if same:
                assert report.outcome is AdvisoryOutcome.CLASSIFIED and report.classification.tier is Tier.PROHIBITED
            else:
                assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE  # SF3-Q2
        if first or second:
            assert not report.is_clean()
            if report.classification is not None:
                assert report.classification.tier is not Tier.ROUTINE


@KINDS
def test_qt38_non_equivalent_code_only_change_is_state_unstable(fake, kind):
    files = clean().files()

    # (a) Isolated: the same member, the same label "file:open", only the code differs between the passes
    # (pass 1 STORAGE_UNAVAILABLE, pass 2 FILE_MISSING). Nothing else changes: the file stays, so the listings and
    # every other member are identical and only the refusal-code comparison (SF3-Q1/Q2) can decide.
    def code_only(fs):
        fs.refusals[("seg-0.jsonl", 1, "open")] = (EC.STORAGE_UNAVAILABLE, "file:open")
        fs.refusals[("seg-0.jsonl", 2, "open")] = (EC.FILE_MISSING, "file:open")
    report, fs = run(fake, files, setup=code_only, kind=kind)
    assert fs.lists == 2 and "seg-0.jsonl" in fs.entries  # both passes listed the same, unchanged directory
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE
    assert report.refusals == (RefusalEvidence("seg-0.jsonl", 1, EC.STORAGE_UNAVAILABLE, "file:open"),
                               RefusalEvidence("seg-0.jsonl", 2, EC.FILE_MISSING, "file:open"))

    # (b) The matrix fixture as written (pass 2 FILE_MISSING because a hook removed the member): STATE_UNSTABLE.
    def removed(fs):
        fs.refusals[("seg-0.jsonl", 1, "open")] = (EC.STORAGE_UNAVAILABLE, "file:open")
        fs.before_list[2] = [lambda fs: fs.entries.pop("seg-0.jsonl") and None]
    report, _ = run(fake, files, setup=removed, kind=kind)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE

    def same_code(fs):
        fs.refusals[("seg-0.jsonl", 1, "open")] = (EC.STORAGE_UNAVAILABLE, "file:open")
        fs.refusals[("seg-0.jsonl", 2, "open")] = (EC.STORAGE_UNAVAILABLE, "file:open")
    report, _ = run(fake, files, setup=same_code, kind=kind)
    assert klass(report) is ChainClass.UNSAFE_MEMBER


@KINDS
def test_qt38b_same_code_in_both_passes_keeps_the_class(fake, kind):
    def setup(fs):
        for number in (1, 2):
            fs.refusals[("seg-0.jsonl", number, "open")] = (EC.FILE_MISSING, "file:open")
    report, _ = run(fake, clean().files(), setup=setup, kind=kind)
    assert klass(report) is ChainClass.UNSAFE_MEMBER


@KINDS
def test_qt39_refusal_evidence_is_complete_sorted_and_content_free(fake, kind):
    files = clean().files()
    files[TEMP] = MARKER

    def setup(fs):
        fs.refusals[(TEMP, 1, "open")] = (EC.FILE_UNSAFE, "file:type")
        fs.refusals[(ANCHOR, 2, "verify")] = (EC.UNSAFE_PATH, "directory:changed")
        fs.refusals[("seg-0.jsonl", 1, "verify")] = (EC.FILE_UNSAFE, "file:changed")
    report, _ = run(fake, files, setup=setup, kind=kind, other=1)
    assert report.refusals == (
        RefusalEvidence(ANCHOR, 2, EC.UNSAFE_PATH, "directory:changed"),
        RefusalEvidence(TEMP, 1, EC.FILE_UNSAFE, "file:type"),
        RefusalEvidence("seg-0.jsonl", 1, EC.FILE_UNSAFE, "file:changed"),
    )
    assert MARKER not in repr(report).encode()
    for outcome_setup in (None, "listing"):
        def refuse(fs, outcome_setup=outcome_setup):
            if outcome_setup == "listing":
                fs.list_refusals[1] = (EC.ENTRY_LIMIT_EXCEEDED, "directory:entries")
            fs.refusals[(TEMP, 1, "open")] = fs.refusals[(TEMP, 2, "open")] = (EC.FILE_UNSAFE, "file:type")
        report, _ = run(fake, files, setup=refuse, kind=kind)
        assert report.refusals == (() if outcome_setup else (RefusalEvidence(TEMP, 1, EC.FILE_UNSAFE, "file:type"),
                                                             RefusalEvidence(TEMP, 2, EC.FILE_UNSAFE, "file:type")))
    for bad in ({"member": "foreign.txt"}, {"pass_number": 3}, {"pass_number": True}, {"label": "file:other"},
                {"code": "FILE_UNSAFE"}, {"member": "seg-1.jsonl\n"}):
        kwargs = {"member": ANCHOR, "pass_number": 1, "code": EC.FILE_UNSAFE, "label": "file:type", **bad}
        with pytest.raises(StorageError):
            RefusalEvidence(**kwargs)


def test_qt39_foreign_entry_name_never_appears(fake):
    files = clean().files()
    files["foreign-" + MARKER.decode()] = b"x"
    report, _ = run(fake, files)
    assert klass(report) is ChainClass.FOREIGN_ENTRY
    assert MARKER not in repr(report).encode()


def test_unlisted_refusal_label_is_state_unstable_never_a_class(fake):
    def setup(fs):
        for number in (1, 2):
            fs.refusals[(ANCHOR, number, "open")] = (EC.STORAGE_UNAVAILABLE, "directory:unknown")
    report, _ = run(fake, clean().files(), setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE and report.refusals == ()


# === SV-O1 counter (QT-41 ... QT-49) =======================================================================================


def skipped_chain(empties=(1,), *, second=False, key=None):
    chain = Built().event().event().event()
    for number in empties:
        chain.empty(number)
    chain.recovery(rec.DamageKind.UNCONFIRMED, 0, segment=max(empties) + 1, key=key)
    if second:
        chain.event().event()
        chain.empty(chain.segment + 1)
        chain.recovery(rec.DamageKind.UNCONFIRMED, chain.segment, segment=chain.segment + 2)
    return chain.close()


def test_qt41_one_empty_skipped_segment_is_counted(fake):
    report, _ = run(fake, skipped_chain().files())
    assert report.verification.accounting is AccountingVerdict.ACCEPTED
    assert report.verification.empty_segments_skipped == 1


def test_qt42_counter_counts_distinct_segments(fake):
    report, _ = run(fake, skipped_chain((1, 2)).files())
    assert report.verification.empty_segments_skipped == 2
    report, _ = run(fake, skipped_chain((1,), second=True).files())
    assert report.verification.empty_segments_skipped == 2


@pytest.mark.parametrize("case", ["mac-invalid", "unknown-key"])
def test_qt43_counter_only_from_authenticated_opens(fake, case):
    forger = chain_key(FORGER_MATERIAL)
    if case == "unknown-key":
        files = skipped_chain(key=forger).files()
    else:
        files = forged_mac(skipped_chain().files(), "seg-2.jsonl")
    report, _ = run(fake, files)
    assert report.verification.empty_segments_skipped == 0
    assert report.verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE or (
        report.outcome is AdvisoryOutcome.KEY_UNAVAILABLE)
    verification, _ = verify_files(fake, files)
    assert verification.empty_segments_skipped == 0
    assert verification.accounting is AccountingVerdict.UNACCOUNTED_DAMAGE


def test_qt44_empty_damaged_segment_is_damage_not_a_skip(fake):
    report, _ = run(fake, damaged_n_m_open(b"").files())
    assert report.verification.accounting is AccountingVerdict.ACCEPTED
    assert report.verification.empty_segments_skipped == 0


def test_qt45_counter_initial_value_single_computation_and_pass_2_change(fake, monkeypatch):
    calls = []
    real = rv._empty_segments_skipped

    def counted(*args):
        calls.append(1)
        return real(*args)
    monkeypatch.setattr(rv, "_empty_segments_skipped", counted)
    report, _ = run(fake, skipped_chain().files(), limits=InspectLimits(segment_max_bytes=1 << 20, max_records=2))
    assert report.outcome is AdvisoryOutcome.NOT_EVALUATED and report.verification.empty_segments_skipped == 0
    calls.clear()
    report, _ = run(fake, skipped_chain().files())
    assert report.verification.empty_segments_skipped == 1 and calls == [1]

    def grow(fs):
        fs.before_list[2] = [lambda fs: fs.replace("seg-1.jsonl", b"x")]
    report, _ = run(fake, skipped_chain().files(), setup=grow)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE


@pytest.mark.parametrize("bad", [-1, True, 1_000_001])
def test_qt46_counter_construction_bounds(bad):
    with pytest.raises(StorageError):
        evaluated_verification(empty_segments_skipped=bad)
    with pytest.raises(StorageError):
        not_evaluated_verification(empty_segments_skipped=1)
    assert evaluated_verification(empty_segments_skipped=1_000_000).empty_segments_skipped == 1_000_000


def test_qt47_counter_never_justifies_clean(fake):
    report, _ = run(fake, skipped_chain().files())
    assert report.verification.empty_segments_skipped == 1
    assert report.verification.status is ChainStatus.DISCONTINUOUS
    assert not report.is_clean() and report.classification.primary is not ChainClass.CLEAN
    assert dict(report.defect_counts)[StorageErrorCode.RECOVERY_RECORDED.value] == 1


def test_qt48_non_empty_skip_is_never_counted(fake):
    chain = Built().event()
    chain.raw(1, b"data\n")
    chain.recovery(rec.DamageKind.UNCONFIRMED, 0, segment=2).close()
    report, _ = run(fake, chain.files())
    assert report.verification.status is ChainStatus.DAMAGED and report.verification.empty_segments_skipped == 0


def test_qt49_counter_report_is_content_free(fake):
    chain = Built().event()
    chain.empty(1)
    chain.recovery(rec.DamageKind.PARTIAL_LINE, 0, 0, segment=2).close()
    files = skipped_chain().files()
    files[TEMP] = MARKER
    report, _ = run(fake, files)
    text = repr(report).encode()
    assert MARKER not in text and b"seg-" not in text and CHAIN_ID.encode() not in text


# === SC-5: NOT_EVALUATED triggers, invariants and precedence ==============================================================


def test_ne_t1_record_budget(fake):
    files = clean().files()
    report, _ = run(fake, files, limits=InspectLimits(segment_max_bytes=1 << 20, max_records=2))
    assert (report.outcome, report.not_evaluated_reason) == (AdvisoryOutcome.NOT_EVALUATED,
                                                             NotEvaluatedReason.RECORD_BUDGET)
    assert report.classification is None and not report.is_clean()
    assert report.verification.segments_complete is False and report.verification.status is None
    exact, _ = run(fake, files, limits=InspectLimits(segment_max_bytes=1 << 20, max_records=3))
    assert exact.is_clean()


class ExplodingVerifier:
    def __init__(self, where, error):
        self.where, self.error, self.fed = where, error, 0

    def feed(self, line):
        self.fed += 1
        if self.where == "feed":
            raise self.error

    def finish(self):
        raise self.error


@pytest.mark.parametrize("where", ["feed", "finish"])
@pytest.mark.parametrize("error,reason", [
    (StorageError(EC.INPUT_TYPE_INVALID, "verifier:failed"), NotEvaluatedReason.VERIFIER_REFUSED),
    (RuntimeError("boom " + MARKER.decode()), NotEvaluatedReason.VERIFIER_FAULT),
])
def test_ne_t2_ne_t3_verifier_refusal_or_fault(fake, monkeypatch, where, error, reason):
    doubles = []

    def factory(chain_keys, auth_keys, limits):
        doubles.append(ExplodingVerifier(where, error))
        return doubles[-1]
    monkeypatch.setattr(rv, "_new_verifier", factory)
    report, _ = run(fake, clean().files())
    assert (report.outcome, report.not_evaluated_reason) == (AdvisoryOutcome.NOT_EVALUATED, reason)
    assert report.classification is None and report.last_valid is None and not report.is_clean()
    assert len(doubles) == 1 and (where == "finish" or doubles[0].fed == 1)  # NE-6: never fed again
    assert MARKER not in repr(report).encode()


def test_ne_t4_listing_refused_without_pass_2_m_h1_g(fake):
    files = clean().files()
    report, fs = run(fake, files, limits=InspectLimits(segment_max_bytes=1 << 20, max_list_entries=2))
    assert (report.outcome, report.not_evaluated_reason) == (AdvisoryOutcome.NOT_EVALUATED,
                                                             NotEvaluatedReason.LISTING_REFUSED)
    assert report.verification is None and fs.lists == 1 and report.refusals == ()
    verification, _ = verify_files(fake, files, limits=InspectLimits(segment_max_bytes=1 << 20, max_list_entries=2))
    assert verification.not_evaluated_reason is NotEvaluatedReason.LISTING_REFUSED


def test_ne_t5_saturation_is_issue_budget_m_h1_h(fake):
    chain = Built().event()
    chain.raw(0, b"invalid\n" * 1001)
    chain.event().close()
    files = chain.files()
    report, _ = run(fake, files)
    assert (report.outcome, report.not_evaluated_reason) == (AdvisoryOutcome.NOT_EVALUATED,
                                                             NotEvaluatedReason.ISSUE_BUDGET)
    assert report.classification is None
    small = clean().files()
    small["seg-0.jsonl"] += b"bad\n" * 3
    report, _ = run(fake, small, limits=InspectLimits(segment_max_bytes=1 << 20, max_issues=2))
    assert report.not_evaluated_reason is NotEvaluatedReason.ISSUE_BUDGET


def test_c2_pass_2_listing_refusal_is_state_unstable(fake):
    def setup(fs):
        fs.list_refusals[2] = (EC.STORAGE_UNAVAILABLE, "directory:list")
    report, _ = run(fake, clean().files(), setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE


def test_precedence_state_unstable_before_not_evaluated(fake):
    def setup(fs):
        fs.before_list[2] = [lambda fs: fs.replace("seg-0.jsonl", fs.entries["seg-0.jsonl"].data + b"x")]
    report, _ = run(fake, clean().files(), setup=setup,
                    limits=InspectLimits(segment_max_bytes=1 << 20, max_records=2))
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE


@pytest.mark.parametrize("change", ["append", "listing", "other-entries", "anchor"])
def test_m_h1_b1_change_between_passes_is_state_unstable(fake, change):
    def setup(fs):
        def mutate(fs):
            if change == "append":
                fs.replace("seg-0.jsonl", fs.entries["seg-0.jsonl"].data + b"x")
            elif change == "listing":
                fs.entries[TEMP] = FakeFile(b"x")
            elif change == "other-entries":
                fs.other += 1
            else:
                fs.replace(ANCHOR, clean().anchor(0))
        fs.before_list[2] = [mutate]
    report, _ = run(fake, clean().files(), setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE
    assert report.classification is None and report.verification is None and not report.is_clean()


def test_m_h1_b2_refusal_label_change_is_state_unstable(fake):
    def setup(fs):
        fs.refusals[(ANCHOR, 1, "open")] = (EC.FILE_UNSAFE, "file:type")
        fs.refusals[(ANCHOR, 2, "open")] = (EC.FILE_UNSAFE, "file:permissions")
    report, _ = run(fake, clean().files(), setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE


def record_fed_lines(monkeypatch):
    seen = []
    real = rv._new_verifier

    class Recording:
        def __init__(self, inner):
            self.inner = inner

        def feed(self, line):
            seen.append(line)
            return self.inner.feed(line)

        def finish(self):
            return self.inner.finish()

    monkeypatch.setattr(rv, "_new_verifier", lambda *args: Recording(real(*args)))
    return seen


def test_m_h1_c_tail_candidate_is_never_fed(fake, monkeypatch):
    seen = record_fed_lines(monkeypatch)
    chain = clean()
    files = chain.files()
    tail = b'{"partial line ' + MARKER
    files["seg-0.jsonl"] += tail
    report, _ = run(fake, files)
    assert klass(report) is ChainClass.PARTIAL_LINE and report.verification.tail_bytes == len(tail)
    assert seen and all(line.endswith(b"\n") and len(line) <= L for line in seen)
    assert all(MARKER not in line for line in seen)
    assert b"".join(seen) == bytes(chain.segments[0])


def test_m_h1_d_t_only_when_authenticated(fake):
    report, _ = run(fake, clean().files(), keys={"chain_keys": rings()["chain_keys"], "auth_keys": {}})
    assert report.last_valid is None and report.verification.last_valid is None
    files = clean().files()
    files["seg-0.jsonl"] += b"garbage\n"
    verification, _ = verify_files(fake, files, keys=rings(chain_key(FORGER_MATERIAL)))
    assert verification.last_valid is None and not verification.authenticated


def test_m_h1_e_one_new_verifier_per_public_call(fake, monkeypatch):
    made = []
    real = rv._new_verifier

    def factory(*args):
        made.append(real(*args))
        return made[-1]
    monkeypatch.setattr(rv, "_new_verifier", factory)
    first, _ = run(fake, clean().files())
    second, _ = run(fake, Built().event().event().close().files())
    assert first.is_clean() and second.is_clean() and len(made) == 2 and made[0] is not made[1]
    assert first.last_valid.seq == 2 and second.last_valid.seq == 3
    verification, _ = verify_files(fake, clean().files())
    assert verification.evaluated and len(made) == 3


def evaluated_verification(**overrides):
    kwargs = dict(evaluated=True, not_evaluated_reason=None, status=ChainStatus.CHAIN_VALID, authenticated=True,
                  accounting=AccountingVerdict.ACCEPTED, issue_counts=(), records_processed=3,
                  last_valid=LastValidRecord(0, 2, "ab" * 32), segments=(SegmentDigest(0, 10, bytes(32)),),
                  segments_complete=True, tail_bytes=0, empty_segments_skipped=0)
    kwargs.update(overrides)
    return FileVerification(**kwargs)


def not_evaluated_verification(**overrides):
    kwargs = dict(evaluated=False, not_evaluated_reason=NotEvaluatedReason.RECORD_BUDGET, status=None,
                  authenticated=False, accounting=AccountingVerdict.NOT_EVALUATED, issue_counts=(),
                  records_processed=0, last_valid=None, segments=(), segments_complete=False, tail_bytes=0,
                  empty_segments_skipped=0)
    kwargs.update(overrides)
    return FileVerification(**kwargs)


CLEAN_CLASS = Classification(ChainClass.CLEAN, Tier.ROUTINE, AnchorRelation.CONSISTENT, TailDefect.NONE,
                             TempAttribute.ABSENT, RotationState.NONE, 9)


def report_of(**overrides):
    kwargs = dict(platform=Platform.POSIX, lock="not_attempted", marker="unlocked", outcome=AdvisoryOutcome.CLASSIFIED,
                  not_evaluated_reason=None, classification=CLEAN_CLASS, last_valid=None, defect_counts=(),
                  slot_count=0, free_slot_count=8, rotation=RotationState.NONE, verification=evaluated_verification(),
                  refusals=())
    kwargs.update(overrides)
    return AdvisoryReport(**kwargs)


@pytest.mark.parametrize("overrides", [
    {"outcome": AdvisoryOutcome.STATE_UNSTABLE},  # a class without CLASSIFIED (NE-1)
    {"outcome": AdvisoryOutcome.NOT_EVALUATED, "classification": None},  # no reason (NE-2)
    {"not_evaluated_reason": NotEvaluatedReason.RECORD_BUDGET},  # a reason without NOT_EVALUATED (NE-2)
    {"classification": None},  # CLASSIFIED without a class
    {"verification": evaluated_verification(status=ChainStatus.DISCONTINUOUS)},  # CLEAN invariant
    {"verification": evaluated_verification(authenticated=False, last_valid=None)},
    {"verification": evaluated_verification(accounting=AccountingVerdict.UNACCOUNTED_DAMAGE)},
    {"verification": None},
    {"outcome": AdvisoryOutcome.KEY_UNAVAILABLE, "classification": None, "last_valid": LastValidRecord(0, 2, "ab" * 32)},
    {"lock": "held"}, {"marker": "locked"}, {"slot_count": 9}, {"free_slot_count": 9},
    {"rotation": RotationState.INTERRUPTED_KEY}, {"defect_counts": (("NOT_A_CODE", 1),)},
    {"refusals": (RefusalEvidence("seg-0.jsonl", 1, EC.FILE_UNSAFE, "file:type"),
                  RefusalEvidence(ANCHOR, 1, EC.FILE_UNSAFE, "file:type"))},
])
def test_ne1_ne2_m_h1_f2_inconsistent_reports_cannot_be_constructed(overrides):
    with pytest.raises(StorageError):
        report_of(**overrides)


def test_ne3_m_h1_f1_is_clean_only_for_a_real_clean_report(fake):
    assert report_of().is_clean()
    for outcome, reason in ((AdvisoryOutcome.STATE_UNSTABLE, None), (AdvisoryOutcome.KEY_UNAVAILABLE, None)):
        report = report_of(outcome=outcome, not_evaluated_reason=reason, classification=None,
                           verification=None if outcome is AdvisoryOutcome.STATE_UNSTABLE else
                           evaluated_verification(status=ChainStatus.UNVERIFIABLE, authenticated=False,
                                                  last_valid=None))
        assert not report.is_clean()
    for reason in NotEvaluatedReason:
        verification = None if reason is NotEvaluatedReason.LISTING_REFUSED else not_evaluated_verification(
            not_evaluated_reason=reason)
        report = report_of(outcome=AdvisoryOutcome.NOT_EVALUATED, not_evaluated_reason=reason, classification=None,
                           verification=verification,
                           free_slot_count=0 if reason is NotEvaluatedReason.LISTING_REFUSED else 8)
        assert not report.is_clean()
    for primary in ChainClass:
        if primary is ChainClass.CLEAN:
            continue
        tier = rv._CLASS_TIER[primary]
        stage = 4 if tier is Tier.PROHIBITED else 9
        classification = Classification(primary, tier, None if stage <= 5 else AnchorRelation.CONSISTENT,
                                        TailDefect.NONE, TempAttribute.ABSENT, RotationState.NONE, stage)
        assert not report_of(classification=classification).is_clean()


def test_classification_construction_guards():
    for args in (
        (ChainClass.MID_DAMAGE, Tier.ROUTINE, None, TailDefect.NONE, TempAttribute.ABSENT, RotationState.NONE, 4),
        (ChainClass.CLEAN, Tier.ROUTINE, AnchorRelation.LOG_AHEAD, TailDefect.NONE, TempAttribute.ABSENT,
         RotationState.NONE, 9),
        (ChainClass.CLEAN, Tier.ROUTINE, AnchorRelation.CONSISTENT, TailDefect.NONE, TempAttribute.EXPLAINED,
         RotationState.NONE, 9),
        (ChainClass.CLEAN, Tier.ROUTINE, AnchorRelation.CONSISTENT, TailDefect.EMPTY, TempAttribute.ABSENT,
         RotationState.NONE, 9),
        (ChainClass.CLEAN, Tier.ROUTINE, AnchorRelation.CONSISTENT, TailDefect.NONE, TempAttribute.ABSENT,
         RotationState.INTERRUPTED_KEY, 9),
        (ChainClass.UNCLOSED, Tier.PROHIBITED, AnchorRelation.CONSISTENT, TailDefect.NONE, TempAttribute.ABSENT,
         RotationState.NONE, 9),
        (ChainClass.UNCLOSED, Tier.ROUTINE, None, TailDefect.NONE, TempAttribute.ABSENT, RotationState.NONE, 9),
        (ChainClass.UNCLOSED, Tier.ROUTINE, AnchorRelation.CONSISTENT, TailDefect.NONE, TempAttribute.ABSENT,
         RotationState.NONE, 10),
    ):
        with pytest.raises(StorageError):
            Classification(*args)


def test_small_type_guards():
    for build in (lambda: LastValidRecord(0, 1, "AB" * 32), lambda: LastValidRecord(-1, 1, "ab" * 32),
                  lambda: SegmentDigest(0, 1, bytes(31)), lambda: SegmentDigest(0, True, bytes(32)),
                  lambda: evaluated_verification(status=None), lambda: not_evaluated_verification(authenticated=True),
                  lambda: not_evaluated_verification(issue_counts=(("MAC_INVALID", 1),)),
                  lambda: evaluated_verification(segments=(SegmentDigest(1, 0, bytes(32)), SegmentDigest(0, 0,
                                                                                                         bytes(32))))):
        with pytest.raises(StorageError):
            build()


# === zero writes (AC-1.6, M-REC-17), no lock (AC-7.3), privacy (AC-6) ======================================================


@KINDS
@pytest.mark.parametrize("scenario", ["clean", "orphan", "empty", "foreign", "budget", "listing", "unstable", "keys"])
def test_m_rec_17_zero_writes_and_no_lock_on_every_outcome(fake, kind, scenario):
    files = {"orphan": {LOCK: b""}, "empty": {}}.get(scenario, clean().files())
    limits = LIMITS
    if scenario == "budget":
        limits = InspectLimits(segment_max_bytes=1 << 20, max_records=1)
    if scenario == "listing":
        limits = InspectLimits(segment_max_bytes=1 << 20, max_list_entries=1)
    chain, fs = fake(files, kind=kind, other=1 if scenario == "foreign" else 0)
    if scenario == "unstable":
        fs.before_list[2] = [lambda fs: fs.entries.__setitem__(TEMP, FakeFile(b"x"))]
    before = {name: (id(f), f.data) for name, f in fs.entries.items() if not (scenario == "unstable" and name == TEMP)}
    keys = {"chain_keys": {}, "auth_keys": {}} if scenario == "keys" else rings()
    inspect(chain, limits=limits, **keys)
    verify_chain_files(chain, limits=limits, **keys)
    after = {name: (id(f), f.data) for name, f in fs.entries.items() if not (scenario == "unstable" and name == TEMP)}
    assert after == before and fs.forbidden_calls == []
    assert {op for op, _ in fs.calls} <= {"list_names", "open_read", "read", "close"}


def test_ac6_marker_bytes_in_damaged_regions_never_appear(fake):
    chain = Built().event()
    chain.raw(0, MARKER + b" damaged line\n")
    chain.event()
    files = chain.files()
    files["seg-0.jsonl"] += MARKER
    files[TEMP] = MARKER
    files[".seq_anchor.q1"] = MARKER
    report, _ = run(fake, files)
    verification, _ = verify_files(fake, files)
    for text in (repr(report), str(report), repr(verification)):
        assert MARKER.decode() not in text
        assert chain.key.key_id not in text and chain.auth.key_id not in text


def test_verify_chain_files_on_a_clean_chain(fake):
    chain = clean()
    verification, fs = verify_files(fake, chain.files())
    assert verification.evaluated and verification.status is ChainStatus.CHAIN_VALID
    assert verification.accounting is AccountingVerdict.ACCEPTED and verification.segments_complete
    assert verification.last_valid == LastValidRecord(0, 2, chain.records[-1][2])
    assert verification.segments == (SegmentDigest(0, len(chain.segments[0]),
                                                   hashlib.sha256(bytes(chain.segments[0])).digest()),)
    assert all(name.startswith("seg-") for op, name in fs.calls if op == "open_read")


def test_verify_chain_files_member_refusal_is_not_evaluated(fake):
    chain, fs = fake(clean().files())
    fs.refusals[("seg-0.jsonl", 1, "open")] = (EC.FILE_UNSAFE, "file:links")
    verification = verify_chain_files(chain, limits=LIMITS, **rings())
    assert not verification.evaluated and verification.not_evaluated_reason is NotEvaluatedReason.VERIFIER_REFUSED


def test_key_unavailable_rule_requires_no_empty_chain(fake):
    report, _ = run(fake, {"seg-0.jsonl": b"", LOCK: b""}, keys={"chain_keys": {}, "auth_keys": {}})
    assert klass(report) is ChainClass.GENESIS_INCOMPLETE


def test_multi_segment_clean_chain_with_rotations(fake):
    chain = Built().event().close(rec.CloseReason.SIZE).open(rec.OpenReason.ROTATION).event().event()
    chain.close(rec.CloseReason.SIZE).open(rec.OpenReason.ROTATION).close()
    report, _ = run(fake, chain.files())
    assert report.is_clean() and len(report.verification.segments) == 3


# === POSIX native tier =======================================================================================================


@pytest.fixture
def native_root():
    import shutil
    import tempfile

    home = os.path.realpath(os.path.expanduser("~"))
    base = tempfile.mkdtemp(prefix="rig-c4-", dir=home)
    os.chmod(base, 0o700)
    yield base
    shutil.rmtree(base, ignore_errors=True)


def _plant(root, files):
    with AuditDirectory.open(root) as audit:
        audit.open_chain(CHAIN_DIR, create=True).close()
    directory = os.path.join(root, CHAIN_DIR)
    for name, data in files.items():
        fd = os.open(os.path.join(directory, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
    return directory


def _native_snapshot(directory):
    out = {}
    for name in sorted(os.listdir(directory)):
        st = os.lstat(os.path.join(directory, name))
        with open(os.path.join(directory, name), "rb") as handle:
            out[name] = (st.st_ino, st.st_nlink, st.st_size, stat.S_IMODE(st.st_mode), handle.read())
    return out


def _native_inspect(root, **kwargs):
    with AuditDirectory.open(root) as audit:
        chain = audit.open_chain(CHAIN_DIR)
        try:
            return inspect(chain, limits=LIMITS, **rings(), **kwargs)
        finally:
            chain.close()


@posix_only
def test_native_clean_chain_and_zero_writes(native_root):
    directory = _plant(native_root, clean().files())
    before = _native_snapshot(directory)
    report = _native_inspect(native_root)
    assert report.is_clean() and report.platform is Platform.POSIX
    assert _native_snapshot(directory) == before


@posix_only
def test_native_empty_and_lock_only_directories_stay_unchanged(native_root):
    for files in ({}, {LOCK: b""}):
        directory = _plant(native_root, files)
        before = _native_snapshot(directory)
        assert klass(_native_inspect(native_root)) is ChainClass.ORPHAN_DIRECTORY
        assert _native_snapshot(directory) == before
        import shutil
        shutil.rmtree(directory)


@posix_only
def test_native_hard_linked_quarantine_pattern(native_root):
    directory = _plant(native_root, clean().files())
    os.link(os.path.join(directory, ANCHOR), os.path.join(directory, ".seq_anchor.q0"))
    before = _native_snapshot(directory)
    report = _native_inspect(native_root)
    assert klass(report) is ChainClass.QUARANTINE_INTERRUPTED_SUSPECTED
    assert {(r.member, r.label) for r in report.refusals} == {(ANCHOR, "file:links"), (".seq_anchor.q0", "file:links")}
    assert _native_snapshot(directory) == before


@posix_only
def test_native_hard_linked_segment_is_unsafe_member(native_root):
    directory = _plant(native_root, clean().files())
    os.link(os.path.join(directory, "seg-0.jsonl"), os.path.join(directory, ".seq_anchor.q1"))
    assert klass(_native_inspect(native_root)) is ChainClass.UNSAFE_MEMBER


@posix_only
def test_native_open_permissions_are_unsafe_member(native_root):
    directory = _plant(native_root, clean().files())
    os.chmod(os.path.join(directory, ANCHOR), 0o640)
    report = _native_inspect(native_root)
    assert klass(report) is ChainClass.UNSAFE_MEMBER
    assert RefusalEvidence(ANCHOR, 1, EC.FILE_UNSAFE, "file:permissions") in report.refusals


@posix_only
def test_native_identity_change_with_identical_bytes_during_pass_2(native_root, monkeypatch):
    directory = _plant(native_root, clean().files())
    path = os.path.join(directory, "seg-0.jsonl")
    lists = []
    real_list = ChainDirectory.list_names
    real_read = sp.SafeReadFile.read

    def counting_list(self, **kwargs):
        lists.append(1)
        return real_list(self, **kwargs)

    def read(self, max_bytes):
        data = real_read(self, max_bytes)
        if len(lists) == 2 and self._name == "seg-0.jsonl" and data:
            with open(path, "rb") as handle:
                content = handle.read()
            os.unlink(path)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, content)
            os.close(fd)
            lists.append("replaced")
        return data
    monkeypatch.setattr(ChainDirectory, "list_names", counting_list)
    monkeypatch.setattr(sp.SafeReadFile, "read", read)
    report = _native_inspect(native_root)
    assert "replaced" in lists
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE
    # The open seg-0 was unlinked and re-created under the same name: on POSIX the still-open (original) inode
    # now has st_nlink == 0, and SafeReadFile.verify_unchanged() checks the link count before the name identity
    # (safepath.py:1462-1464), so this scenario is refused as "file:changed" (never "file:replaced").
    assert RefusalEvidence("seg-0.jsonl", 2, EC.FILE_UNSAFE, "file:changed") in report.refusals


@posix_only
def test_native_foreign_entry_and_partial_line(native_root):
    files = clean().files()
    files["seg-0.jsonl"] += b'{"partial'
    directory = _plant(native_root, files)
    assert klass(_native_inspect(native_root)) is ChainClass.PARTIAL_LINE
    with open(os.path.join(directory, "foreign"), "wb"):
        pass
    report = _native_inspect(native_root)
    assert klass(report) is ChainClass.FOREIGN_ENTRY and b"foreign" not in repr(report).encode()


@posix_only
def test_native_verify_chain_files_digests(native_root):
    chain = clean()
    _plant(native_root, chain.files())
    with AuditDirectory.open(native_root) as audit:
        with audit.open_chain(CHAIN_DIR) as directory:
            verification = verify_chain_files(directory, limits=LIMITS, **rings())
    assert verification.status is ChainStatus.CHAIN_VALID
    assert verification.segments[0].sha256 == hashlib.sha256(bytes(chain.segments[0])).digest()


# === DV-2 / C-DV2-1 and DV-9 corrections (P-1 ... P-3; founder remediation authorization) ======================================================


def _early(primary, stage, **overrides):
    values = dict(tier=Tier.PROHIBITED, anchor=None, tail=TailDefect.NONE, temp=TempAttribute.ABSENT,
                  rotation=RotationState.NONE, stage_ended=stage)
    values.update(overrides)
    return Classification(primary, **values)


@pytest.mark.parametrize("overrides", [
    {"classification": _early(ChainClass.UNCLOSED, 2, tier=Tier.ROUTINE)},
    {"classification": _early(ChainClass.UNSAFE_MEMBER, 2), "defect_counts": (("mac_invalid", 3),)},
    {"classification": _early(ChainClass.FOREIGN_ENTRY, 0)},
    {"classification": _early(ChainClass.FOREIGN_ENTRY, 1, tail=TailDefect.CORRUPT_TAIL)},
    {"classification": _early(ChainClass.UNSAFE_MEMBER, 2, rotation=RotationState.INTERRUPTED_KEY),
     "rotation": RotationState.INTERRUPTED_KEY},
    {"classification": _early(ChainClass.UNSAFE_MEMBER, 2, temp=TempAttribute.UNEXPLAINED, tier=Tier.PROHIBITED)},
    {"classification": _early(ChainClass.MID_DAMAGE, 2)},
    {"classification": _early(ChainClass.CONFIG_MISMATCH, 1)},
    {"outcome": AdvisoryOutcome.STATE_UNSTABLE, "classification": None, "verification": evaluated_verification()},
    {"outcome": AdvisoryOutcome.STATE_UNSTABLE, "classification": None, "verification": None,
     "defect_counts": (("mac_invalid", 1),)},
    {"outcome": AdvisoryOutcome.NOT_EVALUATED, "not_evaluated_reason": NotEvaluatedReason.LISTING_REFUSED,
     "classification": None, "verification": None, "defect_counts": (("mac_invalid", 1),), "free_slot_count": 0},
    {"outcome": AdvisoryOutcome.NOT_EVALUATED, "not_evaluated_reason": NotEvaluatedReason.LISTING_REFUSED,
     "classification": None, "verification": None, "slot_count": 2, "free_slot_count": 6},
    {"outcome": AdvisoryOutcome.NOT_EVALUATED, "not_evaluated_reason": NotEvaluatedReason.RECORD_BUDGET,
     "classification": None, "verification": None},
    {"outcome": AdvisoryOutcome.KEY_UNAVAILABLE, "classification": None, "verification": None},
    {"defect_counts": (("mac_invalid", 1),)},
])
def test_dv2_t1_empty_verification_cannot_carry_invented_or_softened_results(overrides):
    base = {"verification": None, "classification": _early(ChainClass.UNSAFE_MEMBER, 2)}
    if "verification" not in overrides and overrides.get("outcome") is None and "defect_counts" in overrides and (
            "classification" not in overrides):
        base = {}
    with pytest.raises(StorageError):
        report_of(**{**base, **overrides})
    for stage, classes in rv._EARLY_CLASSES.items():
        for primary in classes:
            assert not report_of(verification=None, classification=_early(primary, stage)).is_clean()


@pytest.mark.parametrize("case", ["foreign", "anchor-open", "seg-1-open", "seg-1-limit", "seg-0-verify",
                                  "seg-1-read", "transient-open"])
def test_dv2_t2_verifier_feeding_by_refusal_kind(fake, monkeypatch, case):
    chain = Built().event().close(rec.CloseReason.SIZE).open(rec.OpenReason.ROTATION).event().close()
    log = {"feed": 0, "finish": 0}
    real = rv._new_verifier

    class Recording:
        def __init__(self, inner):
            self.inner = inner

        def feed(self, line):
            log["feed"] += 1
            return self.inner.feed(line)

        def finish(self):
            log["finish"] += 1
            return self.inner.finish()
    monkeypatch.setattr(rv, "_new_verifier", lambda *args: Recording(real(*args)))
    refusal = {"anchor-open": (ANCHOR, "open", EC.FILE_UNSAFE, "file:links"),
               "seg-1-open": ("seg-1.jsonl", "open", EC.FILE_UNSAFE, "file:links"),
               "seg-1-limit": ("seg-1.jsonl", "open", EC.FILE_TOO_LARGE, "file:limit"),
               "seg-0-verify": ("seg-0.jsonl", "verify", EC.FILE_UNSAFE, "file:changed"),
               "seg-1-read": ("seg-1.jsonl", "read", EC.STORAGE_UNAVAILABLE, "file:read")}.get(case)

    def setup(fs):
        if refusal is not None:
            member, phase, code, label = refusal
            fs.refusals[(member, 1, phase)] = fs.refusals[(member, 2, phase)] = (code, label)
        if case == "transient-open":
            def refuse_once(fs):
                fs.refusals[("seg-1.jsonl", 1, "open")] = (EC.FILE_UNSAFE, "file:links")

                def clear(fs):
                    fs.refusals.pop(("seg-1.jsonl", 1, "open"), None)
                fs.open_hooks[("seg-1.jsonl", 1, 2)] = clear
            fs.open_hooks[("seg-1.jsonl", 1, 1)] = refuse_once
    report, _ = run(fake, chain.files(), setup=setup, other=1 if case == "foreign" else 0)
    assert log["finish"] == 0 and not report.is_clean()
    if case == "transient-open":
        assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE and log["feed"] == 0
        return
    assert report.outcome is AdvisoryOutcome.CLASSIFIED and report.verification is None
    assert report.defect_counts == () and report.last_valid is None
    assert report.classification.tier is Tier.PROHIBITED and report.classification.stage_ended in (1, 2, 3)
    if case in ("foreign", "anchor-open", "seg-1-open", "seg-1-limit"):
        assert log["feed"] == 0  # open-time refusals never feed the verifier (pre-validation)
    expected = {"seg-1-limit": ChainClass.CONFIG_MISMATCH, "foreign": ChainClass.FOREIGN_ENTRY}
    assert report.classification.primary is expected.get(case, ChainClass.UNSAFE_MEMBER)


def test_dv2_t3_precedence_is_unchanged(fake):
    def change(fs):
        fs.before_list[2] = [lambda fs: fs.replace("seg-0.jsonl", fs.entries["seg-0.jsonl"].data + b"x")]
    report, _ = run(fake, clean().files(), other=1, setup=change)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE

    def listing(fs):
        fs.list_refusals[1] = (EC.STORAGE_UNAVAILABLE, "directory:list")
        fs.refusals[(ANCHOR, 1, "open")] = (EC.FILE_UNSAFE, "file:links")
    report, _ = run(fake, clean().files(), setup=listing)
    assert report.not_evaluated_reason is NotEvaluatedReason.LISTING_REFUSED and report.verification is None


@pytest.mark.parametrize("kind", [rec.DamageKind.PARTIAL_LINE, rec.DamageKind.CORRUPT_TAIL])
def test_qt32b_excused_tail_keeps_one_verify_unchanged_per_member_per_pass(fake, kind):
    damaged = b'{"partial' if kind is rec.DamageKind.PARTIAL_LINE else b"bad one\n" + b'{"frag'
    chain = tail_damaged(damaged, kind=kind, invalid=0 if kind is rec.DamageKind.PARTIAL_LINE else 1)
    files = chain.files()
    report, fs = run(fake, files)
    assert report.verification.accounting is AccountingVerdict.ACCEPTED
    readable = [name for name in files if name != LOCK]
    assert fs.verify_calls == {(name, number): 1 for name in readable for number in (1, 2)}


def test_prescan_differing_from_the_step_1_read_is_state_unstable(fake):
    def setup(fs):
        def change(fs):
            fs.entries["seg-0.jsonl"] = FakeFile(fs.entries["seg-0.jsonl"].data.replace(b'{"partia', b'{"PARTIA'))
        fs.open_hooks[("seg-0.jsonl", 1, 3)] = change  # pre-validation, pre-scan, then the step-1 open
    report, _ = run(fake, tail_damaged(b'{"partia').files(), setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE


@pytest.mark.parametrize("case", ["replaced-same-bytes", "changed-in-place", "refused-both-passes",
                                  "refused-pass-1"])
def test_qt32c_excused_tail_step_1_read_still_detects_substitution_change_and_refusal(fake, case):
    """P-3 condition: with an excused tail, the pre-scan no longer calls verify_unchanged(); the verified step-1
    read of the same segment must still catch a substitution, an in-place change and a refusal."""
    files = tail_damaged(b'{"partia').files()

    def setup(fs):
        def during_step_1(fs):
            if case == "replaced-same-bytes":
                fs.replace("seg-0.jsonl")  # new identity, identical bytes
            else:
                fs.entries["seg-0.jsonl"].data = fs.entries["seg-0.jsonl"].data + b"x"  # same identity, changed
        if case in ("replaced-same-bytes", "changed-in-place"):
            # open 1: pre-validation, open 2: pre-scan, open 3: the verified step-1 read
            fs.open_hooks[("seg-0.jsonl", 1, 3)] = lambda fs: fs.read_hooks.__setitem__(
                ("seg-0.jsonl", 1, 1), during_step_1)
        if case == "refused-both-passes":
            for number in (1, 2):
                fs.refusals[("seg-0.jsonl", number, "verify")] = (EC.FILE_UNSAFE, "file:changed")
        if case == "refused-pass-1":
            fs.refusals[("seg-0.jsonl", 1, "verify")] = (EC.FILE_UNSAFE, "file:changed")
    report, fs = run(fake, files, setup=setup)
    assert not report.is_clean() and report.verification is None
    if case == "refused-both-passes":
        assert klass(report) is ChainClass.UNSAFE_MEMBER
    else:
        assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE
    label = "file:replaced" if case == "replaced-same-bytes" else "file:changed"
    assert RefusalEvidence("seg-0.jsonl", 1, EC.FILE_UNSAFE, label) in report.refusals
    assert fs.verify_calls[("seg-0.jsonl", 1)] == 1  # exactly the step-1 read verified the member in pass 1


@KINDS
@pytest.mark.parametrize("code,label", [(EC.STORAGE_UNAVAILABLE, "directory:dup"),
                                        (EC.UNSUPPORTED_FILESYSTEM, "directory:filesystem")])
def test_dv6_reachable_safepath_labels_are_unsafe_member_with_evidence(fake, kind, code, label):
    def both(fs):
        for number in (1, 2):
            fs.refusals[(ANCHOR, number, "open")] = (code, label)
    report, _ = run(fake, clean().files(), setup=both, kind=kind)
    assert klass(report) is ChainClass.UNSAFE_MEMBER
    assert report.refusals == (RefusalEvidence(ANCHOR, 1, code, label), RefusalEvidence(ANCHOR, 2, code, label))

    def once(fs):
        fs.refusals[(ANCHOR, 1, "open")] = (code, label)
    report, _ = run(fake, clean().files(), setup=once, kind=kind)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE
    assert report.refusals == (RefusalEvidence(ANCHOR, 1, code, label),)


def test_dv6_refusal_evidence_accepts_exactly_the_eleven_fixed_labels():
    assert rv._LABELS == frozenset({
        "file:type", "file:links", "file:permissions", "file:limit", "file:changed", "file:replaced",
        "directory:changed", "file:open", "file:read", "directory:dup", "directory:filesystem"})
    for label in rv._LABELS:
        assert RefusalEvidence(ANCHOR, 1, EC.FILE_UNSAFE, label).label == label
    for label in ("directory:closed", "path:member-name", "file:max-size", "file:closed", "file:read-size"):
        with pytest.raises(StorageError):
            RefusalEvidence(ANCHOR, 1, EC.FILE_UNSAFE, label)
    assert set(rv._EQUIVALENT_CODES) == {"file:changed", "file:replaced"}  # I-2: the table is not extended


# === QF-1 per call site (Gemini F-Q4-1): each parse_record site must turn a fault into VERIFIER_FAULT alone ===========


def _fault_at(monkeypatch, target, site, via=None):
    """Make recovery.py's parse_record raise RuntimeError for ``target`` bytes only when called from ``site``
    (and, if given, when that function was called from ``via``). C1's own binding is not affected."""
    real = rv.parse_record
    hits = []

    def faulty(line):
        caller = sys._getframe(1)
        if line == target and caller.f_code.co_name == site and (via is None or caller.f_back.f_code.co_name == via):
            hits.append(site)
            raise RuntimeError("injected parse fault " + MARKER.decode())
        return real(line)
    monkeypatch.setattr(rv, "parse_record", faulty)
    return hits


def _assert_verifier_fault(report, hits):
    assert hits, "the fault was never injected: the call site was not reached"
    assert (report.outcome, report.not_evaluated_reason) == (AdvisoryOutcome.NOT_EVALUATED,
                                                             NotEvaluatedReason.VERIFIER_FAULT)
    assert report.classification is None and report.last_valid is None and not report.is_clean()
    assert report.verification.accounting is AccountingVerdict.NOT_EVALUATED
    assert MARKER not in repr(report).encode()


def test_qf1_site_parse_fed_line_fault_is_verifier_fault(fake, monkeypatch):
    chain = clean()
    target = bytes(chain.segments[0]).splitlines(keepends=True)[1]  # an ordinary fed record line
    hits = _fault_at(monkeypatch, target, "_parse", via="_feed")
    report, _ = run(fake, chain.files())
    _assert_verifier_fault(report, hits)


def test_qf1_site_parse_look_ahead_fault_is_verifier_fault(fake, monkeypatch):
    chain = Built().event().close(rec.CloseReason.SIZE).open(rec.OpenReason.ROTATION).event().close()
    target = bytes(chain.segments[1]).splitlines(keepends=True)[0]  # the next segment's first line
    hits = _fault_at(monkeypatch, target, "_parse", via="_first_open")
    report, _ = run(fake, chain.files())
    _assert_verifier_fault(report, hits)


def test_qf1_site_rule_5_in_the_look_ahead_plan_is_verifier_fault(fake, monkeypatch):
    m_bytes = b"z" * (L - 1) + b"\n"
    hits = _fault_at(monkeypatch, m_bytes, "_header_incomplete_bytes", via="_plan_after")
    report, _ = run(fake, damaged_n_m_open(m_bytes).files())
    _assert_verifier_fault(report, hits)


def test_qf1_site_rule_5_for_the_highest_segment_is_verifier_fault(fake, monkeypatch):
    line = b"z" * 99 + b"\n"  # QT-22 shape: one complete line that is not a record
    files = Built().event().close(rec.CloseReason.SIZE).files()
    files["seg-1.jsonl"] = line
    hits = _fault_at(monkeypatch, line, "_header_incomplete_bytes", via="_stage4_facts")
    report, _ = run(fake, files)
    _assert_verifier_fault(report, hits)


def test_tests_are_ascii_and_named_for_the_coverage_guard():
    data = Path(__file__).read_bytes()
    assert all(byte < 128 for byte in data)
    assert sys.version_info >= (3, 11)


# === D-7: A10 additional tests TA-1 ... TA-13 (test-only; separate from A9) =========================================
# TA-1 ... TA-10: A10 tests/60_ADDITIONAL_TEST_DESIGN_A10.md; TA-11: RC-D1 / A-8-R1 (G-2); TA-12: X-1 (A.1-R1, A.3-R1);
# TA-13: B-11-R1 (U-10). Open ordinals (FakeChainFS.opens) per pass: in verify_chain_files() a later segment is opened
# first by the look-ahead of the segment before it, then by its step-1 read; with an excused tail, segment n is opened
# by the size-and-SHA-256 read, then by its step-1 read. inspect() adds one pre-validation open per segment first.


def two_segments():
    return Built().event().close(rec.CloseReason.SIZE).open(rec.OpenReason.ROTATION).event().close()


def _refuse_on_open(fs, member, nth, phase, refusal, *, clear_on=None):
    """Make ``phase`` of ``member`` refused from its nth open in pass 1; cleared again at open ``clear_on``."""
    def set_it(fs):
        fs.refusals[(member, 1, phase)] = refusal

    def clear(fs):
        fs.refusals.pop((member, 1, phase), None)
    fs.open_hooks[(member, 1, nth)] = set_it
    if clear_on is not None:
        fs.open_hooks[(member, 1, clear_on)] = clear


def _assert_verifier_refused(verification):
    assert verification.evaluated is False
    assert verification.not_evaluated_reason is NotEvaluatedReason.VERIFIER_REFUSED
    assert verification.status is None and verification.authenticated is False and verification.last_valid is None
    assert verification.accounting is AccountingVerdict.NOT_EVALUATED and verification.issue_counts == ()
    assert verification.segments_complete is False


def _read_after_nth_open(fs, member, nth):
    """True if a read of ``member`` was attempted after its nth open_read call."""
    opens = [i for i, call in enumerate(fs.calls) if call == ("open_read", member)]
    return len(opens) >= nth and ("read", member) in fs.calls[opens[nth - 1]:]


def test_a10_verify_chain_files_read_refusal_is_verifier_refused(fake):
    """TA-1 (T1-R (a), F-2): a refusal raised by the step-1 read of a segment."""
    directory, fs = fake(two_segments().files())
    _refuse_on_open(fs, "seg-1.jsonl", 2, "read", (EC.STORAGE_UNAVAILABLE, "file:read"))  # open 1: look-ahead
    verification = verify_chain_files(directory, limits=LIMITS, **rings())
    _assert_verifier_refused(verification)
    assert fs.opens[("seg-1.jsonl", 1)] == 2 and _read_after_nth_open(fs, "seg-1.jsonl", 2)
    assert [digest.segment for digest in verification.segments] == [0] and not fs.open_hooks  # hook reached


def test_a10_verify_chain_files_verify_unchanged_refusal_is_verifier_refused(fake):
    """TA-2 (T1-R (a), F-2): a refusal raised by verify_unchanged() after the step-1 read."""
    directory, fs = fake(two_segments().files())
    fs.refusals[("seg-0.jsonl", 1, "verify")] = (EC.FILE_UNSAFE, "file:changed")
    verification = verify_chain_files(directory, limits=LIMITS, **rings())
    _assert_verifier_refused(verification)
    assert fs.verify_calls[("seg-0.jsonl", 1)] == 1 and verification.segments == ()


@pytest.mark.parametrize("change", ["appended", "same-size"])
def test_a10_verify_chain_files_differing_look_ahead_is_verifier_refused(fake, change):
    """TA-3 (T1-R (c), F-2): the look-ahead read of seg-1 differs from its step-1 read."""
    directory, fs = fake(two_segments().files())

    def mutate(fs):
        data = fs.entries["seg-1.jsonl"].data
        fs.replace("seg-1.jsonl", data + b"x" if change == "appended" else data[:-2] + b"X" + data[-1:])
    fs.open_hooks[("seg-1.jsonl", 1, 2)] = mutate  # open 1: look-ahead, open 2: the step-1 read
    verification = verify_chain_files(directory, limits=LIMITS, **rings())
    _assert_verifier_refused(verification)
    assert fs.opens[("seg-1.jsonl", 1)] == 2 and not fs.open_hooks  # hook reached


def test_a10_refused_look_ahead_with_successful_step_1_read(fake):
    """TA-4 (T1-R (b), N-2, B-2): a refused look-ahead while the step-1 read succeeds."""
    directory, fs = fake(two_segments().files())
    _refuse_on_open(fs, "seg-1.jsonl", 1, "open", (EC.FILE_UNSAFE, "file:links"), clear_on=2)
    verification = verify_chain_files(directory, limits=LIMITS, **rings())
    _assert_verifier_refused(verification)
    assert fs.opens[("seg-1.jsonl", 1)] == 2 and _read_after_nth_open(fs, "seg-1.jsonl", 2) and not fs.open_hooks

    def setup(fs):  # inspect(): open 1 is the pre-validation, open 2 the look-ahead, open 3 the step-1 read
        _refuse_on_open(fs, "seg-1.jsonl", 2, "open", (EC.FILE_UNSAFE, "file:links"), clear_on=3)
    report, fs = run(fake, two_segments().files(), setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE and report.verification is None
    assert report.refusals == () and fs.opens[("seg-1.jsonl", 1)] == 3 and not fs.open_hooks


@pytest.mark.parametrize("case", ["refused", "size-differs", "sha256-differs"])
def test_a10_size_and_sha256_read_refused_or_differing(fake, case):
    """TA-5 (T1-R (b)/(c), A-7): the size-and-SHA-256 read of an excused-tail segment is refused or differs."""
    files = tail_damaged(b'{"partia').files()

    def arrange(fs, digest_open, step_1_open):
        if case == "refused":
            _refuse_on_open(fs, "seg-0.jsonl", digest_open, "open", (EC.FILE_UNSAFE, "file:links"),
                            clear_on=step_1_open)
            return

        def change(fs):
            data = fs.entries["seg-0.jsonl"].data
            fs.replace("seg-0.jsonl", data + b"x" if case == "size-differs" else data.replace(b'{"partia', b'{"PARTIA'))
        fs.open_hooks[("seg-0.jsonl", 1, step_1_open)] = change

    directory, fs = fake(files)
    arrange(fs, 1, 2)  # verify_chain_files(): open 1 is the size-and-SHA-256 read, open 2 the step-1 read
    verification = verify_chain_files(directory, limits=LIMITS, **rings())
    _assert_verifier_refused(verification)
    assert fs.opens[("seg-0.jsonl", 1)] == 2 and not fs.open_hooks  # the size-and-SHA-256 read happened

    report, fs = run(fake, files, setup=lambda fs: arrange(fs, 2, 3))  # inspect(): open 1 is the pre-validation
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE and report.verification is None
    assert report.refusals == () and fs.opens[("seg-0.jsonl", 1)] == 3 and not fs.open_hooks


@pytest.mark.parametrize("fault", ["NE-T1", "NE-T3"])
def test_a10_ne_t3_fault_outranks_a_later_member_refusal(fake, monkeypatch, fault):
    """TA-6 (T1-R precedence): an NE-T1 / NE-T3 condition, then a later step-1 read refusal: NE-T1 / NE-T3 is reported."""
    chain = two_segments()
    limits, hits = LIMITS, None
    if fault == "NE-T1":
        limits = InspectLimits(segment_max_bytes=1 << 21, max_records=1)
    else:
        hits = _fault_at(monkeypatch, bytes(chain.segments[0]).splitlines(keepends=True)[1], "_parse", via="_feed")
    directory, fs = fake(chain.files())
    _refuse_on_open(fs, "seg-1.jsonl", 2, "read", (EC.STORAGE_UNAVAILABLE, "file:read"))
    verification = verify_chain_files(directory, limits=limits, **rings())
    expected = NotEvaluatedReason.RECORD_BUDGET if fault == "NE-T1" else NotEvaluatedReason.VERIFIER_FAULT
    assert verification.evaluated is False and verification.not_evaluated_reason is expected
    assert hits is None or hits
    assert fs.opens[("seg-1.jsonl", 1)] == 2 and _read_after_nth_open(fs, "seg-1.jsonl", 2)  # refusal reached
    assert not fs.open_hooks


def _recording_verifier(monkeypatch, log):
    real = rv._new_verifier

    class Recording:
        def __init__(self, inner):
            self.inner = inner

        def feed(self, line):
            log["feed"] += 1
            try:
                return self.inner.feed(line)
            except StorageError as error:
                log["raised"].append(error.code)
                raise

        def finish(self):
            log["finish"] += 1
            return self.inner.finish()
    monkeypatch.setattr(rv, "_new_verifier", lambda *args: Recording(real(*args)))


def test_a10_read_refusal_after_fed_lines_reports_no_verification(fake, monkeypatch):
    """TA-7 (T2-R case 2, K-1): lines of seg-0 are fed, then seg-1's step-1 read is refused."""
    log = {"feed": 0, "finish": 0, "raised": []}
    _recording_verifier(monkeypatch, log)

    def setup(fs):
        for number in (1, 2):
            fs.refusals[("seg-1.jsonl", number, "read")] = (EC.STORAGE_UNAVAILABLE, "file:read")
    report, _ = run(fake, two_segments().files(), setup=setup)
    assert log["feed"] > 0 and log["finish"] == 0  # the verifier was fed, then discarded without finish()
    assert klass(report) is ChainClass.UNSAFE_MEMBER and report.classification.stage_ended == 2
    assert report.verification is None and report.defect_counts == () and report.last_valid is None


def _placeholder_corpus():
    """Existing fixtures (no new chain shapes); a temp file is added wherever the stage allows it."""
    def with_temp(files):
        files = dict(files)
        files[TEMP] = b"x"
        return files
    divergent = Built().event().event().close()
    divergent_files = divergent.files(anchor=False)
    divergent_files[ANCHOR] = divergent.anchor(digest="ab" * 32)
    mid = Built().event()
    mid.raw(0, b"garbage line\n")
    mid.event().close()
    oversized = clean().files()
    oversized["seg-0.jsonl"] += b"x" * 100

    def anchor_refused(fs):
        for number in (1, 2):
            fs.refusals[(ANCHOR, number, "open")] = (EC.FILE_UNSAFE, "file:links")
    gap = {"seg-0.jsonl": bytes(clean().segments[0]), "seg-2.jsonl": b""}
    return [
        ("foreign", with_temp(clean().files()), {"other": 1}),
        ("gap", with_temp(gap), {}),
        ("anchor-refused", with_temp(clean().files()), {"setup": anchor_refused}),
        ("oversized", with_temp(oversized), {"limits": InspectLimits(segment_max_bytes=len(oversized["seg-0.jsonl"]) - 1)}),
        ("mid", with_temp(mid.files()), {}),
        ("genesis-incomplete", with_temp({"seg-0.jsonl": b"", LOCK: b""}), {}),
        ("orphan", with_temp({LOCK: b""}), {}),
        ("divergent", with_temp(divergent_files), {}),
        ("clean-with-temp", with_temp(clean().files()), {}),
        ("tail", with_temp(tail_damaged(b'{"partia').files()), {}),
        ("rotation", with_temp(Built().event().close(rec.CloseReason.EPOCH_ROTATION).files()), {}),
        ("skipped", with_temp(skipped_chain().files()), {}),
        ("header-incomplete", with_temp(damaged_n_m_open(b"z" * 99 + b"\n").files()), {}),
    ]


def test_a10_placeholders_of_stages_not_reached_in_inspect_output(fake):
    """TA-8 (T3-R, D-8 (a), R-2): placeholders of the stages not reached, as a property of inspect() output."""
    stages = set()
    for name, files, kwargs in _placeholder_corpus():
        report, _ = run(fake, files, **kwargs)
        assert report.outcome is AdvisoryOutcome.CLASSIFIED, (name, report.outcome)
        c = report.classification
        stages.add(c.stage_ended)
        if c.stage_ended <= 6:
            assert c.temp is TempAttribute.ABSENT, name  # a temp file exists: ABSENT means "not evaluated"
        assert (c.anchor is None) == (c.stage_ended <= 5), name
        if c.stage_ended in (1, 2, 3):
            assert c.tail is TailDefect.NONE and c.rotation is RotationState.NONE, name
    assert {1, 2, 3, 4, 5, 6, 9} <= stages, stages  # the corpus reaches every stage that can end classification


@pytest.mark.parametrize("passes", ["pass-1", "pass-2", "both"])
def test_a10_unrecognized_label_in_either_pass_is_state_unstable_and_unrecorded(fake, passes):
    """TA-9 (T5-R, B-3 ... B-6, H-33, RC-D9): an unrecognized label in either pass is STATE_UNSTABLE, never recorded;
    fixed-label refusals of other members are still recorded."""
    files = clean().files()
    files[TEMP] = b"x"

    def setup(fs):
        for number in {"pass-1": (1,), "pass-2": (2,), "both": (1, 2)}[passes]:
            fs.refusals[(ANCHOR, number, "open")] = (EC.STORAGE_UNAVAILABLE, "directory:closed")
        for number in (1, 2):
            fs.refusals[(TEMP, number, "open")] = (EC.FILE_UNSAFE, "file:links")
    report, _ = run(fake, files, setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE and report.classification is None
    assert all(evidence.label != "directory:closed" for evidence in report.refusals)
    assert report.refusals == (RefusalEvidence(TEMP, 1, EC.FILE_UNSAFE, "file:links"),
                               RefusalEvidence(TEMP, 2, EC.FILE_UNSAFE, "file:links"))


@pytest.mark.parametrize("label", ["directory:dup", "directory:filesystem"])
def test_a10_code_only_difference_for_new_labels_is_state_unstable(fake, label):
    """TA-10 (T5-R): the two DV-6 labels have no equivalent codes; a code-only change is STATE_UNSTABLE."""
    def setup(fs):
        fs.refusals[(ANCHOR, 1, "open")] = (EC.STORAGE_UNAVAILABLE, label)
        fs.refusals[(ANCHOR, 2, "open")] = (EC.FILE_UNSAFE, label)
    report, _ = run(fake, clean().files(), setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE and report.classification is None
    assert report.refusals == (RefusalEvidence(ANCHOR, 1, EC.STORAGE_UNAVAILABLE, label),
                               RefusalEvidence(ANCHOR, 2, EC.FILE_UNSAFE, label))
    assert label not in rv._EQUIVALENT_CODES


@pytest.mark.parametrize("fault", ["NE-T1", "NE-T3"])
def test_a10_fault_then_step_1_refusal_reports_the_stage_2_class(fake, monkeypatch, fault):
    """TA-11 (A-8-R1, G-2): an NE condition occurs inside the verifier while seg-0 is fed, then seg-1's step-1 read
    is refused (in both passes): the stage-2 class is reported, never NOT_EVALUATED; the event is not reported."""
    chain = two_segments()
    log = {"feed": 0, "finish": 0, "raised": []}
    _recording_verifier(monkeypatch, log)
    limits, hits = LIMITS, None
    if fault == "NE-T1":
        limits = InspectLimits(segment_max_bytes=1 << 21, max_records=1)
    else:
        hits = _fault_at(monkeypatch, bytes(chain.segments[0]).splitlines(keepends=True)[1], "_parse", via="_feed")

    def setup(fs):
        for number in (1, 2):
            fs.refusals[("seg-1.jsonl", number, "read")] = (EC.STORAGE_UNAVAILABLE, "file:read")
    report, _ = run(fake, chain.files(), setup=setup, limits=limits)
    if fault == "NE-T1":
        assert EC.RECORD_BUDGET_EXCEEDED in log["raised"]  # the NE-T1 event really occurred inside the verifier
    else:
        assert hits  # the NE-T3 event really occurred
    assert log["finish"] == 0
    assert report.outcome is AdvisoryOutcome.CLASSIFIED and report.not_evaluated_reason is None
    assert klass(report) is ChainClass.UNSAFE_MEMBER and report.classification.stage_ended == 2
    assert report.verification is None and report.defect_counts == () and not report.is_clean()


def test_a10_unreproduced_pre_validation_with_another_persistent_refusal_keeps_the_class(fake):
    """TA-12 (X-1, A.1-R1, A.3-R1): a pre-validation refusal of seg-0 that its step-1 read does not reproduce,
    together with a fixed-label refusal of seg-1 repeated in pass 2: the stage-2 prohibited class is reported;
    the pre-validation STATE_UNSTABLE is decided after stages 1-3."""
    def transient(fs):
        _refuse_on_open(fs, "seg-0.jsonl", 1, "open", (EC.FILE_UNSAFE, "file:links"), clear_on=2)

    def combined(fs):
        transient(fs)
        for number in (1, 2):
            fs.refusals[("seg-1.jsonl", number, "read")] = (EC.STORAGE_UNAVAILABLE, "file:read")
    control, fs = run(fake, two_segments().files(), setup=transient)
    assert control.outcome is AdvisoryOutcome.STATE_UNSTABLE  # the pre-validation instability alone
    assert fs.opens[("seg-0.jsonl", 1)] == 2 and not fs.open_hooks
    report, fs = run(fake, two_segments().files(), setup=combined)
    assert fs.opens[("seg-0.jsonl", 1)] == 2 and not fs.open_hooks  # pre-validation refused, then step-1 read
    assert klass(report) is ChainClass.UNSAFE_MEMBER and report.classification.tier is Tier.PROHIBITED
    assert report.classification.stage_ended == 2 and report.verification is None
    assert report.refusals == (RefusalEvidence("seg-1.jsonl", 1, EC.STORAGE_UNAVAILABLE, "file:read"),
                               RefusalEvidence("seg-1.jsonl", 2, EC.STORAGE_UNAVAILABLE, "file:read"))


def test_a10_unrecognized_label_never_appears_in_any_output(fake):
    """TA-13 (B-11-R1, U-10, RC-D9): an unrecognized label never reaches any public output of inspect() or
    verify_chain_files(); the classification rules are not changed (STATE_UNSTABLE / VERIFIER_REFUSED)."""
    label = "member:" + MARKER.decode()
    files = clean().files()
    files[TEMP] = b"x"

    def setup(fs):
        for number in (1, 2):
            fs.refusals[(ANCHOR, number, "open")] = (EC.STORAGE_UNAVAILABLE, label)
        fs.refusals[(TEMP, 1, "read")] = (EC.STORAGE_UNAVAILABLE, label)
    report, _ = run(fake, files, setup=setup)
    assert report.outcome is AdvisoryOutcome.STATE_UNSTABLE
    assert all(evidence.label != label for evidence in report.refusals)
    assert MARKER not in repr(report).encode()

    directory, fs = fake(two_segments().files())
    fs.refusals[("seg-0.jsonl", 1, "read")] = (EC.STORAGE_UNAVAILABLE, label)
    verification = verify_chain_files(directory, limits=LIMITS, **rings())
    _assert_verifier_refused(verification)
    assert MARKER not in repr(verification).encode()


# === A9: Group 1 conditions of H-32 (T-DV1, T-DV4, T-DV7, T-DV12; test-only) =========================================
# Designs: M2_C4_H1_GROUP1_RECORD_AND_A3_A6/20_A9_PREPARED_TEST_DESIGNS.md (872f3be7...); interpretations recorded in
# H-32 (A2 / DV-1, A4 / DV-4, A5 / DV-7, A7 / DV-12) and the A2-A8 matrix. These tests change no issued text.


def _c2_private_names():
    """Every private (single-underscore) attribute name of the C2-C objects recovery.py receives."""
    names = set()
    for cls in (ChainDirectory, sp.SafeReadFile):
        candidates = set(dir(cls)) | set(getattr(cls, "__dataclass_fields__", {})) | set(getattr(cls, "__slots__", ()))
        names |= {name for name in candidates if name.startswith("_") and not name.startswith("__")}
    return names


def _enclosing_function(tree):
    owner = {}

    def visit(node, function):
        for child in ast.iter_child_nodes(node):
            inner = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else function
            owner[child] = inner
            visit(child, inner)
    visit(tree, None)
    return owner


def test_dv1_private_platform_attribute_is_read_at_a_single_site():
    """T-DV1 (H-32, A2 / DV-1), H2-1 (CC-C4) form: recovery.py reads **no** private attribute of ChainDirectory /
    SafeReadFile; the platform comes from the public ``platform_kind`` (CC-C2). The name is the ratified identifier
    (H1-Q1 (a)). Two conditions (P-2): no direct access such as ``obj._kind``, and no equivalent access through
    ``getattr`` / ``setattr`` / ``hasattr`` / ``delattr`` or through a string literal naming a private attribute."""
    private = _c2_private_names()
    assert {"_kind", "_fd", "_path", "_identities"} <= private  # the check is not vacuous
    tree = _tree()
    owner = _enclosing_function(tree)
    sites = [(owner[node], node.attr, ast.unparse(node.value)) for node in ast.walk(tree)
             if isinstance(node, ast.Attribute) and node.attr in private]
    assert sites == []
    reflective = [(owner[node], ast.unparse(node)) for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                  and node.func.id in {"getattr", "setattr", "hasattr", "delattr"} and len(node.args) >= 2
                  and isinstance(node.args[1], ast.Constant) and node.args[1].value in private]
    assert reflective == []
    literals = [(owner[node], node.value) for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in private]
    assert literals == []


# IFACE (B6-R8) section 1 rule 2, the names it enumerates, plus the public names ratified under DV-7 (A2-A8 matrix, A5
# item 2); the standard-library names are those of the reviewed import block (recovery.py:36-41).
_IFACE_ENUMERATED = {
    ("rig_sentinel.audit.records", name) for name in ("parse_record", "MAX_RECORD_LINE_BYTES", "MAX_ANCHOR_BYTES")
} | {
    ("rig_sentinel.audit.safepath", name) for name in ("ChainDirectory", "SafeReadFile", "ListResult", "MAX_LIST_ENTRIES")
} | {
    ("rig_sentinel.audit.storage_errors", "StorageError"), ("rig_sentinel.audit.storage_errors", "StorageErrorCode"),
    ("rig_sentinel.audit.keys", "AuditKey"),
}
_DV7_RATIFIED = {
    ("rig_sentinel.audit.records", name) for name in (
        "verify_anchor", "MAX_POSITION", "ParsedRecord", "RecordKind", "OpenReason", "CloseReason", "DamageKind")
} | {
    ("rig_sentinel.audit.chainverify", name) for name in (
        "MAX_ISSUES_LIMIT", "MAX_RECORDS_LIMIT", "ChainReport", "ChainStatus", "IncrementalChainVerifier",
        "DEFAULT_MAX_ISSUES")
} | {
    ("rig_sentinel.audit.safepath", name) for name in (
        "ANCHOR_NAME", "ANCHOR_TEMP_NAME", "MAX_FILE_BYTES", "check_chain_member_name")
} | {("typing", "Mapping")}
_STDLIB_REVIEWED = {("__future__", "annotations"), ("hashlib", None), ("dataclasses", "dataclass"),
                    ("enum", "StrEnum"), ("typing", "Any"), ("typing", "Literal")}


def test_dv7_imported_names_are_exactly_the_ratified_set():
    """T-DV7 (H-32, A5 / DV-7): the set of (module, name) imported by recovery.py is exactly the ratified set;
    every audit name is public and exists in its module; no import is renamed."""
    imported = set()
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.asname is None, alias.name
                imported.add((alias.name, None))
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, node.module
            for alias in node.names:
                assert alias.asname is None, alias.name
                imported.add((node.module, alias.name))
    expected = _IFACE_ENUMERATED | _DV7_RATIFIED | _STDLIB_REVIEWED
    assert len(expected) == 34
    assert imported == expected, (sorted(imported - expected, key=str), sorted(expected - imported, key=str))
    for module, name in imported:
        if module.startswith("rig_sentinel."):
            assert not name.startswith("_")
            assert hasattr(__import__(module, fromlist=[name]), name), (module, name)


def test_dv4_lone_unexplained_temp_components_are_pinned(fake):
    """T-DV4 (H-32, A4 / DV-4): genesis, one event, SHUTDOWN close, its own anchor, and a .seq_anchor.tmp that
    nothing explains. The temp is the only non-trivial component: primary UNCLOSED, tier ANOMALY, stage 9."""
    chain = Built().event().close()
    files = chain.files()
    control, _ = run(fake, dict(files))
    assert control.is_clean()  # without the temp the same chain is CLEAN: the temp is the only non-trivial part
    files[TEMP] = b"anything; a temp is never read as an anchor\n"
    report, _ = run(fake, files)
    assert report.outcome is AdvisoryOutcome.CLASSIFIED
    assert components(report) == (ChainClass.UNCLOSED, Tier.ANOMALY, AnchorRelation.CONSISTENT, TailDefect.NONE,
                                  TempAttribute.UNEXPLAINED, RotationState.NONE)
    assert report.classification.stage_ended == 9
    assert not report.is_clean()


def _c3_written_chain(case):
    """Write a chain with the real C3 writer (LocalJsonlSink) through the C3 in-memory seam; return its files."""
    c3_fs = C3FakeFS()
    with pytest.MonkeyPatch.context() as patch:  # the C3 seam is installed only while the writer runs
        c3_install(patch, c3_fs)
        sink = c3_new_sink(c3_fs, limits=C3_SMALL if case == "size_rotation" else None)
        sink.append(c3_validated())
        if case == "events":
            sink.append(c3_validated())
        elif case == "size_rotation":
            sink.append(c3_validated())
            sink.append(c3_validated())
        elif case == "key_rotations":
            sink.rotate_epoch(ProjectionEpoch.unlinked())
            sink.append(c3_validated(unlinked=True))
            sink.rotate_auth_key(c3_auth2())
            sink.append(c3_validated(auth=c3_auth2(), unlinked=True))
            sink.rotate_chain_key(chain_key(CHAIN2_MATERIAL))
            sink.append(c3_validated(auth=c3_auth2(), unlinked=True))
        sink.close()
        files = {name: bytes(file.data) for name, file in c3_fs.directory(sink.chain_id).entries.items()}
    return files


def _closes_and_opens(files):
    reasons = []
    for name in sorted((n for n in files if n.startswith("seg-")), key=lambda n: int(n[4:-6])):
        for line in files[name].split(b"\n")[:-1]:
            record = rec.parse_record(line + b"\n")
            if record.kind is rec.RecordKind.SEGMENT_CLOSE:
                reasons.append(("close", record.body["reason"]))
            elif record.kind is rec.RecordKind.SEGMENT_OPEN:
                reasons.append(("open", record.header.reason.value))
    return reasons


@pytest.mark.parametrize("case", ["events", "size_rotation", "key_rotations"])
def test_dv12_chains_written_by_the_real_c3_writer_classify_as_expected(fake, case):
    """T-DV12 (H-32, A7 / DV-12): chains written by the real C3 writer, including a size rotation and epoch,
    auth-key and chain-key rotations, classify as CLEAN with the anchor CONSISTENT. If this fails: stop and escalate
    (a code review, not a test change). A writer stopped right after a rotation close is not producible through the
    public C3 API and is not asserted."""
    files = _c3_written_chain(case)
    reasons = _closes_and_opens(files)
    segments = sorted(n for n in files if n.startswith("seg-"))
    assert ANCHOR in files and TEMP not in files
    if case == "events":
        assert reasons == [("open", "genesis"), ("close", "shutdown")] and segments == ["seg-0.jsonl"]
    elif case == "size_rotation":
        assert ("close", "size") in reasons and ("open", "rotation") in reasons and len(segments) >= 2
    else:
        assert {("close", "epoch_rotation"), ("close", "key_rotation"), ("close", "chain_key_rotation")} <= set(reasons)
        assert len(segments) == 4
    keys = rings(chain_key(), chain_key(CHAIN2_MATERIAL), auths=(auth_key(), c3_auth2())) if case == "key_rotations" \
        else rings()
    report, _ = run(fake, files, keys=keys)
    assert report.outcome is AdvisoryOutcome.CLASSIFIED, (report.outcome, report.not_evaluated_reason)
    assert report.classification.anchor is AnchorRelation.CONSISTENT
    assert report.classification.primary is ChainClass.CLEAN
    assert report.is_clean()
