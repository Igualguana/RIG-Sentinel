"""Genesis B2-M2-C4-H1 / CCR-C1: ``IncrementalChainVerifier`` (design V3 with REV-1 and REV-2).

Equivalence matrix EQ-1 to EQ-19 against the batch :func:`verify_chain`
(EQ-17 to EQ-19 and EQ-10b: REV-2 fail-first ``feed`` and the configuration snapshot):

* EQ-1   every existing ``verify_chain`` call in the C1, C1-H1 and C3 suites, compared live
* EQ-2   empty input under every keyring combination (plus ``max_issues=1``)
* EQ-3   ``max_issues`` saturation        EQ-4  ``max_records`` budget
* EQ-5   empty keyrings                   EQ-6  closed-state refusals
* EQ-7   configuration errors             EQ-8  element types
* EQ-9   seeded random chains with damage EQ-10 structure (verify_chain unchanged, API)
* EQ-11  bounded memory                   EQ-12 to EQ-16 REV-1 failure semantics

EQ-1 runs the existing suites in a subprocess with a spy (``RIG_V3_EQ1_SPY=1``, this module
loaded with ``-p``) that compares every batch call with the incremental verifier.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import inspect
import json
import os
import pathlib
import pickle
import random
import re
import subprocess
import sys
import tracemalloc

import pytest

import rig_sentinel.audit.chainverify as cv
from rig_sentinel.audit.chainverify import (
    DEFAULT_MAX_ISSUES,
    ChainStatus,
    IncrementalChainVerifier,
    VerifierState,
    verify_chain,
)
from rig_sentinel.audit.storage_errors import StorageError, StorageErrorCode

_SPY_MODE = os.environ.get("RIG_V3_EQ1_SPY") == "1"
_ORIGINAL_VERIFY_CHAIN = verify_chain
_TESTS_DIR = pathlib.Path(__file__).resolve().parent
_REPO_DIR = _TESTS_DIR.parent

if not _SPY_MODE:  # the helpers are not needed (and not imported) when this module is the EQ-1 plugin
    import test_audit_c1_chain as c1
    from audit_fixtures import auth_key

    from rig_sentinel.audit import ProjectionEpoch
    from rig_sentinel.audit import records as rec


# --- helpers -------------------------------------------------------------------------------------


def incremental(lines, **config):
    verifier = IncrementalChainVerifier(**config)
    for data in lines:
        verifier.feed(data)
    return verifier.finish()


def assert_equivalent(lines, **config):
    batch = verify_chain(list(lines), **config)
    assert incremental(lines, **config) == batch
    return batch


def error_of(call, *args, **kwargs):
    with pytest.raises(StorageError) as info:
        call(*args, **kwargs)
    return info.value


def refused(call, path):
    error = error_of(call)
    assert error.code is StorageErrorCode.INPUT_TYPE_INVALID and error.path == path


def rings(**kwargs):
    return c1.rings(**kwargs)


GARBAGE = b"not a record\n"


# --- EQ-1: every existing verify_chain call, compared live (subprocess spy) ----------------------


class _EquivalenceSpy:
    """Wraps verify_chain: returns the batch result unchanged and compares the incremental result."""

    def __init__(self):
        self.compared = 0
        self.container_skipped = 0
        self.other = 0
        self.mismatches = []
        self.signature = inspect.signature(_ORIGINAL_VERIFY_CHAIN)

    def __call__(self, *args, **kwargs):
        try:
            bound = self.signature.bind(*args, **kwargs)
        except TypeError:
            self.other += 1
            return _ORIGINAL_VERIFY_CHAIN(*args, **kwargs)
        lines = bound.arguments.get("lines")
        config = {key: value for key, value in bound.arguments.items() if key != "lines"}
        error = None
        try:
            report = _ORIGINAL_VERIFY_CHAIN(*args, **kwargs)
        except StorageError as caught:
            error = caught
        except BaseException:
            self.other += 1
            raise
        if error is not None:
            self._compare_error(error, config)
            raise error
        self._compare_report(report, lines, config)
        return report

    def _compare_report(self, report, lines, config):
        try:
            result = incremental(lines, **config)
        except BaseException as caught:  # noqa: BLE001 - any divergence is recorded
            self.mismatches.append(f"incremental raised {type(caught).__name__} where batch returned {report!r}")
            return
        self.compared += 1
        if result != report:
            self.mismatches.append(f"report differs: batch={report!r} incremental={result!r}")

    def _compare_error(self, error, config):
        if error.path == "lines":  # container type or length: no incremental equivalent (EQ-4 covers)
            self.container_skipped += 1
            return
        try:
            IncrementalChainVerifier(**config)
        except StorageError as caught:
            self.compared += 1
            if (caught.code, caught.path) != (error.code, error.path) or caught.__context__ is not None:
                self.mismatches.append(f"config error differs: batch={error.code}/{error.path} "
                                       f"incremental={caught.code}/{caught.path}")
            return
        except BaseException as caught:  # noqa: BLE001
            self.mismatches.append(f"constructor raised {type(caught).__name__} for {error.code}/{error.path}")
            return
        self.mismatches.append(f"constructor accepted a configuration batch refused: {error.code}/{error.path}")


_SPY = None
_PATCHED = []


def pytest_configure(config):  # only called when this module is loaded as a plugin (-p)
    global _SPY
    if _SPY_MODE:
        _SPY = _EquivalenceSpy()


def pytest_collection_finish(session):
    if _SPY is None:
        return
    for module in list(sys.modules.values()):
        if getattr(module, "verify_chain", None) is _ORIGINAL_VERIFY_CHAIN:
            _PATCHED.append(module)
            module.verify_chain = _SPY


def pytest_terminal_summary(terminalreporter):
    if _SPY is None:
        return
    terminalreporter.write_line(f"EQ1-SPY compared={_SPY.compared} container_skipped={_SPY.container_skipped} "
                                f"other={_SPY.other} mismatches={len(_SPY.mismatches)} "
                                f"patched_modules={len(_PATCHED)}")
    for mismatch in _SPY.mismatches[:50]:
        terminalreporter.write_line(f"EQ1-MISMATCH {mismatch}")


def pytest_unconfigure(config):
    for module in _PATCHED:
        module.verify_chain = _ORIGINAL_VERIFY_CHAIN
    _PATCHED.clear()


EQ1_SUITES = ("test_audit_c1_chain.py", "test_audit_c1h1_hardening.py", "test_audit_c3_writer.py")


def test_eq1_every_existing_verify_chain_call_is_equivalent():
    env = dict(os.environ)
    env["RIG_V3_EQ1_SPY"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = os.pathsep.join([str(_REPO_DIR / "src"), str(_TESTS_DIR)])
    command = [sys.executable, "-B", "-m", "pytest", "-p", "no:cacheprovider", "-p", "test_audit_c1_incremental_verifier",
               "-q", "-W", "ignore::pytest.PytestAssertRewriteWarning"] + [str(_TESTS_DIR / name) for name in EQ1_SUITES]
    result = subprocess.run(command, cwd=_REPO_DIR, env=env, capture_output=True, text=True, timeout=1800, check=False)
    output = result.stdout + result.stderr
    assert result.returncode == 0, output[-4000:]
    match = re.search(r"EQ1-SPY compared=(\d+) container_skipped=(\d+) other=(\d+) mismatches=(\d+) "
                      r"patched_modules=(\d+)", output)
    assert match, output[-4000:]
    compared, skipped, _other, mismatches, patched = (int(group) for group in match.groups())
    assert mismatches == 0, output[-4000:]
    assert patched >= 4  # the three suites and jsonl.py (resume verification)
    assert compared >= 100 and skipped >= 1


# --- EQ-2: empty input ---------------------------------------------------------------------------


@pytest.mark.parametrize("chain_ring, auth_ring", [(True, True), (False, True), (True, False), (False, False)],
                         ids=["both", "no-chain", "no-auth", "none"])
@pytest.mark.parametrize("max_issues", [1, DEFAULT_MAX_ISSUES])
def test_eq2_empty_input(chain_ring, auth_ring, max_issues):
    config = dict(chain_keys=rings()["chain_keys"] if chain_ring else {},
                  auth_keys=rings()["auth_keys"] if auth_ring else {}, max_issues=max_issues)
    report = assert_equivalent([], **config)
    assert [issue.code for issue in report.issues] == [StorageErrorCode.EMPTY_CHAIN]
    assert report.status is ChainStatus.UNVERIFIABLE and report.authenticated is False and report.records == 0


# --- EQ-3: max_issues saturation -----------------------------------------------------------------


def _saturation_inputs():
    valid = c1.Chain().event().event().event().lines
    return {
        "first-line": [GARBAGE] * 6,
        "mid-chain": valid[:2] + [GARBAGE] * 3 + valid[2:],
        "at-last-line": valid + [GARBAGE] * 2,
        "after-cut-off": [GARBAGE] * 3 + valid + [GARBAGE] * 5,
    }


@pytest.mark.parametrize("max_issues", [1, 2, DEFAULT_MAX_ISSUES])
@pytest.mark.parametrize("name", ["first-line", "mid-chain", "at-last-line", "after-cut-off"])
def test_eq3_issue_saturation(name, max_issues):
    lines = _saturation_inputs()[name]
    batch = verify_chain(lines, **rings(), max_issues=max_issues)
    verifier = IncrementalChainVerifier(**rings(), max_issues=max_issues)
    for data in lines:
        verifier.feed(data)
    saturated = verifier.state is VerifierState.SATURATED
    assert verifier.finish() == batch
    if batch.issues and batch.issues[-1].code is StorageErrorCode.TOO_MANY_ISSUES:
        assert saturated and batch.status is ChainStatus.DAMAGED and batch.records <= len(lines)
    else:
        assert not saturated


def test_eq3_saturated_lines_are_counted_but_not_processed():
    lines = [GARBAGE] * 4
    verifier = IncrementalChainVerifier(**rings(), max_issues=1)
    for data in lines:
        verifier.feed(data)
    report = verifier.finish()
    assert report.records == 2 and report.issues[-1].code is StorageErrorCode.TOO_MANY_ISSUES
    assert report == verify_chain(lines, **rings(), max_issues=1)


# --- EQ-4: max_records budget --------------------------------------------------------------------


@pytest.mark.parametrize("max_records", [1, 2, 1000])
@pytest.mark.parametrize("delta", [-1, 0, 1])
@pytest.mark.parametrize("saturate", [False, True])
def test_eq4_record_budget(max_records, delta, saturate):
    count = max_records + delta
    lines = [GARBAGE] * count
    config = dict(chain_keys={}, auth_keys={}, max_records=max_records, max_issues=1 if saturate else 100_000)
    if delta <= 0:
        assert_equivalent(lines, **config)
        return
    batch_error = error_of(verify_chain, lines, **config)
    verifier = IncrementalChainVerifier(**config)
    for data in lines[:max_records]:
        verifier.feed(data)
    error = error_of(verifier.feed, lines[max_records])
    assert (error.code, error.path) == (batch_error.code, batch_error.path) == (
        StorageErrorCode.RECORD_BUDGET_EXCEEDED, "lines")
    assert error.__context__ is None
    assert verifier.state is VerifierState.FAILED
    refused(verifier.finish, "verifier:failed")
    refused(lambda: verifier.feed(GARBAGE), "verifier:failed")


# --- EQ-5: empty keyrings ------------------------------------------------------------------------


def _keyring_chains():
    valid = c1.Chain().event().event().lines
    damaged = list(valid)
    damaged[2] = damaged[2].replace(b'"seq":2', b'"seq":3')
    unknown = c1.Chain(key=c1.chain_key(c1.NEW_CHAIN_MATERIAL)).event().lines
    # No event records: a missing K_auth produces no issue, so only B5 makes the result UNVERIFIABLE.
    no_events = c1.Chain().close().open(rec.OpenReason.ROTATION).lines
    recovery = c1.Chain()
    recovery = recovery.open(rec.OpenReason.RECOVERY, recovery=c1._recovery(recovery)).lines
    return {"valid": valid, "damaged": damaged, "unknown-key": unknown, "no-events": no_events,
            "recovery-no-events": recovery}


@pytest.mark.parametrize("name", ["valid", "damaged", "unknown-key", "no-events", "recovery-no-events"])
@pytest.mark.parametrize("rings_kind", ["none", "chain-only", "auth-only", "both"])
def test_eq5_keyrings(name, rings_kind):
    full = rings()
    config = dict(chain_keys=full["chain_keys"] if rings_kind in ("chain-only", "both") else {},
                  auth_keys=full["auth_keys"] if rings_kind in ("auth-only", "both") else {})
    report = assert_equivalent(_keyring_chains()[name], **config)
    if rings_kind != "both":
        assert report.authenticated is False and report.status in (ChainStatus.UNVERIFIABLE, ChainStatus.DAMAGED)


# --- EQ-6: closed-state refusals -----------------------------------------------------------------


def test_eq6_finished_refuses_everything():
    verifier = IncrementalChainVerifier(**rings())
    for data in c1.Chain().event().lines:
        verifier.feed(data)
    verifier.finish()
    refused(verifier.finish, "verifier:finished")
    refused(lambda: verifier.feed(GARBAGE), "verifier:finished")
    assert verifier.state is VerifierState.FINISHED


def test_eq6_failed_refuses_everything():
    verifier = IncrementalChainVerifier(chain_keys={}, auth_keys={}, max_records=1)
    verifier.feed(GARBAGE)
    error_of(verifier.feed, GARBAGE)
    for _ in range(2):
        refused(verifier.finish, "verifier:failed")
        refused(lambda: verifier.feed(GARBAGE), "verifier:failed")
    assert verifier.state is VerifierState.FAILED


# --- EQ-7: configuration errors ------------------------------------------------------------------


def _configuration_errors():
    dependent = c1.AuditKey.from_bytes(c1.KeyPurpose.CHAIN, c1.AUTH_MATERIAL)
    return {
        "chain-none": dict(chain_keys=None),
        "chain-wrong-id": dict(chain_keys={"0" * 32: c1.chain_key()}),
        "chain-auth-purpose": dict(chain_keys={auth_key().key_id: auth_key()}),
        "auth-chain-purpose": dict(auth_keys={c1.chain_key().key_id: c1.chain_key()}),
        "auth-list": dict(auth_keys=[auth_key()]),
        "dependent": dict(chain_keys={dependent.key_id: dependent}),
        "upper-chain-id": dict(expected_chain_id="C1" * 16),
        "short-chain-id": dict(expected_chain_id="c1"),
        "int-chain-id": dict(expected_chain_id=7),
        "zero-issues": dict(max_issues=0),
        "bool-issues": dict(max_issues=True),
        "huge-issues": dict(max_issues=cv.MAX_ISSUES_LIMIT + 1),
        "zero-records": dict(max_records=0),
        "str-records": dict(max_records="zq-canary"),
        "huge-records": dict(max_records=cv.MAX_RECORDS_LIMIT + 1),
        "labels-list": dict(readable_labels=["x"]),
        "issues-before-labels": dict(max_issues=0, readable_labels=["x"]),
        "issues-before-records": dict(max_issues=0, max_records=0),
        "rings-first": dict(chain_keys=None, max_issues=0),
    }


CONFIGURATION_ERROR_CASES = [
    "chain-none", "chain-wrong-id", "chain-auth-purpose", "auth-chain-purpose", "auth-list", "dependent",
    "upper-chain-id", "short-chain-id", "int-chain-id", "zero-issues", "bool-issues", "huge-issues",
    "zero-records", "str-records", "huge-records", "labels-list", "issues-before-labels",
    "issues-before-records", "rings-first",
]


@pytest.mark.parametrize("name", CONFIGURATION_ERROR_CASES)
def test_eq7_configuration_errors_match_batch(name):
    config = rings()
    config.update(_configuration_errors()[name])
    batch = error_of(verify_chain, c1.Chain().lines, **config)
    incremental_error = error_of(IncrementalChainVerifier, **config)
    assert (incremental_error.code, incremental_error.path) == (batch.code, batch.path)
    assert incremental_error.__context__ is None


# --- EQ-8: element types -------------------------------------------------------------------------


@pytest.mark.parametrize("element", [
    "line-without-newline", "over-long", "str", "none", "bytearray", "int", "empty-bytes", "nul",
])
@pytest.mark.parametrize("position", ["first", "middle", "last"])
def test_eq8_element_types(element, position):
    lines = c1.Chain().event().event().lines
    values = {
        "line-without-newline": lines[1][:-1],
        "over-long": b"{" + b"a" * 30_000 + b"}\n",
        "str": lines[1].decode(),
        "none": None,
        "bytearray": bytearray(lines[1]),
        "int": 7,
        "empty-bytes": b"",
        "nul": b"\x00\n",
    }
    sequence = list(lines)
    index = {"first": 0, "middle": 1, "last": len(sequence) - 1}[position]
    sequence[index] = values[element]
    assert_equivalent(sequence, **rings())


# --- EQ-9: seeded random chains with injected damage ---------------------------------------------


def _random_chain(rnd):
    chain = c1.Chain()
    used_new_chain_key = used_auth2 = False
    for _ in range(rnd.randint(1, 7)):
        op = rnd.choice(["event", "event", "event", "marker", "rotate", "chain-key", "auth-key", "epoch",
                         "recovery", "reinit", "close"])
        if op == "event":
            chain.event()
        elif op == "marker":
            chain.marker()
        elif op == "rotate":
            chain.close().open(rec.OpenReason.ROTATION)
        elif op == "chain-key":
            chain.close(rec.CloseReason.CHAIN_KEY_ROTATION)
            chain.key = c1.chain_key(c1.NEW_CHAIN_MATERIAL)
            used_new_chain_key = True
            chain.open(rec.OpenReason.CHAIN_KEY_ROTATION)
        elif op == "auth-key":
            chain.close(rec.CloseReason.KEY_ROTATION)
            chain.auth = c1.auth2()
            used_auth2 = True
            chain.open(rec.OpenReason.KEY_ROTATION)
        elif op == "epoch":
            chain.close(rec.CloseReason.EPOCH_ROTATION)
            chain.epoch = ProjectionEpoch.unlinked()
            chain.open(rec.OpenReason.EPOCH_ROTATION)
        elif op == "recovery":
            chain.open(rec.OpenReason.RECOVERY, recovery=c1._recovery(chain))
        elif op == "reinit":
            chain.open(rec.OpenReason.ANCHOR_REINITIALIZED, recovery=c1._recovery(chain, rec.DamageKind.ANCHOR_MISSING))
        else:
            chain.close()
    return chain.lines, used_new_chain_key, used_auth2


def _damage(rnd, lines):
    lines = list(lines)
    for _ in range(rnd.randint(0, 3)):
        if not lines:
            break
        kind = rnd.choice(["mac", "delete", "swap", "garbage", "duplicate", "seq", "truncate"])
        index = rnd.randrange(len(lines))
        if kind == "mac":
            try:
                record = json.loads(lines[index])
                mac = record["chain_auth"]["mac"]
            except (ValueError, TypeError, KeyError):
                continue  # an earlier damage already made this line unreadable
            record["chain_auth"]["mac"] = ("0" if mac[0] != "0" else "1") + mac[1:]
            lines[index] = c1.canonical_json(record) + b"\n"
        elif kind == "delete":
            del lines[index]
        elif kind == "swap" and len(lines) > 1:
            other = rnd.randrange(len(lines))
            lines[index], lines[other] = lines[other], lines[index]
        elif kind == "garbage":
            lines[index] = GARBAGE
        elif kind == "duplicate":
            lines.insert(index, lines[index])
        elif kind == "seq":
            lines[index] = re.sub(rb'"seq":(\d+)', lambda m: b'"seq":' + str(int(m.group(1)) + 1).encode(),
                                  lines[index], count=1)
        else:
            lines[index] = lines[index][: max(1, len(lines[index]) // 2)]
    return lines


@pytest.mark.parametrize("seed", range(60))
def test_eq9_seeded_random_chains(seed):
    rnd = random.Random(seed)
    lines, new_chain_key, auth2_used = _random_chain(rnd)
    lines = _damage(rnd, lines)
    chain_keys = [c1.chain_key()] + ([c1.chain_key(c1.NEW_CHAIN_MATERIAL)] if new_chain_key or rnd.random() < 0.2 else [])
    auths = [auth_key()] + ([c1.auth2()] if auth2_used or rnd.random() < 0.2 else [])
    if rnd.random() < 0.2:
        chain_keys = chain_keys[1:]
    if rnd.random() < 0.2:
        auths = auths[1:]
    config = dict(chain_keys={k.key_id: k for k in chain_keys}, auth_keys={k.key_id: k for k in auths},
                  max_issues=rnd.choice([1, 2, 3, DEFAULT_MAX_ISSUES]))
    if rnd.random() < 0.3:
        config["expected_chain_id"] = rnd.choice([c1.CHAIN_ID, "ab" * 16])
    if rnd.random() < 0.2:
        config["readable_labels"] = rnd.choice([set(), frozenset({"policy"}), {"policy", "agent"}])
    if rnd.random() < 0.3:
        config["max_records"] = max(1, len(lines))
    assert_equivalent(lines, **config)


# --- EQ-10: structure ----------------------------------------------------------------------------

BASELINE_DEFINITIONS = {  # SHA-256 of each definition's source at d73e220 (blob 4f4964f6), LF line ends
    "ChainStatus": "334dd3d5352637723d5ab4c5c3342198c8c967b726a2efc2b9735fffe7d6471a",
    "ChainIssue": "1b344c7119cd4dd38a2f47cec79ca2767c31e7fc72a5dee500b4195f9163cf6f",
    "ChainReport": "06d13a6c6e01829b09565aefd1f4fa35c985b91403ca103a2f7f49d587ff7fcd",
    "_TooManyIssues": "3c1c6f00de887d671897315644fcafa139128fe47d32768105517c9f4209e912",
    "_require_auth_keyring": "254213452578459acdd8626781e4296dd7314387530d2f41b90d697c2893be1f",
    "_Verifier": "bf4b39e6492fd4028ed59536ea231f317f5fbbde7e58903c3e981529afd78442",
    "verify_chain": "685d583597e53a88a1b8993b69ec366524aeae7f2389bebef3aff93c3d3d24e2",
}


def _definitions():
    text = pathlib.Path(cv.__file__).read_bytes().decode("ascii").replace("\r\n", "\n")
    out = {}
    for node in ast.parse(text).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            out[node.name] = hashlib.sha256(ast.get_source_segment(text, node, padded=True).encode()).hexdigest()
    return out


def test_eq10_verify_chain_and_every_baseline_definition_are_byte_identical():
    definitions = _definitions()
    for name, digest in BASELINE_DEFINITIONS.items():
        assert definitions[name] == digest, name
    assert set(definitions) - set(BASELINE_DEFINITIONS) == {"VerifierState", "IncrementalChainVerifier"}


def test_eq10_public_api_gains_only_the_incremental_verifier():
    assert cv.__all__ == ["DEFAULT_MAX_ISSUES", "DEFAULT_MAX_RECORDS", "ChainIssue", "ChainReport", "ChainStatus",
                          "IncrementalChainVerifier", "VerifierState", "verify_chain"]
    assert [state.value for state in VerifierState] == ["OPEN", "SATURATED", "FINISHED", "FAILED"]


def test_eq10_not_picklable_or_copyable_and_repr_shows_only_the_state():
    verifier = IncrementalChainVerifier(**rings())
    for call in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError):
            call(verifier)
    verifier.feed(c1.Chain().lines[0])
    assert repr(verifier) == "IncrementalChainVerifier(state=OPEN)"
    with pytest.raises(AttributeError):
        verifier.extra = 1


def test_eq10_configuration_is_snapshotted_at_construction():
    lines = c1.Chain().event().lines
    config = rings()
    labels = set()
    verifier = IncrementalChainVerifier(**config, readable_labels=labels)
    config["chain_keys"].clear()
    config["auth_keys"].clear()
    labels.add("policy")
    for data in lines:
        verifier.feed(data)
    assert verifier.finish() == verify_chain(lines, **rings(), readable_labels=set())


def test_eq10_private_verifier_is_not_referenced_outside_chainverify():
    audit_dir = pathlib.Path(cv.__file__).resolve().parent
    for path in sorted(audit_dir.glob("*.py")):
        if path.name != "chainverify.py":
            assert "_Verifier" not in path.read_text(encoding="utf-8"), path.name


# --- EQ-11: bounded memory -----------------------------------------------------------------------


def _segments(count):
    chain = c1.Chain()
    for _ in range(count):
        chain.close().open(rec.OpenReason.ROTATION)
    return chain.lines


def _peak(lines):
    verifier = IncrementalChainVerifier(**rings())
    tracemalloc.start()
    try:
        for data in lines:
            verifier.feed(data)
        report = verifier.finish()
        return tracemalloc.get_traced_memory()[1], report
    finally:
        tracemalloc.stop()


def test_eq11_memory_is_bounded_independent_of_chain_length():
    small, large = _segments(25), _segments(250)
    small_peak, small_report = _peak(small)
    large_peak, large_report = _peak(large)
    assert small_report.status is large_report.status is ChainStatus.CHAIN_VALID
    assert large_report.records == len(large) == 10 * len(small) - 9
    assert large_peak < small_peak * 2 + 64 * 1024, (small_peak, large_peak)


# --- EQ-12 to EQ-16: REV-1 failure semantics -----------------------------------------------------


class Injected(Exception):
    pass


def raising(exception):
    def construct(**_fields):
        raise exception

    return construct


def _assert_failed_closed(verifier):
    assert verifier.state is VerifierState.FAILED
    refused(verifier.finish, "verifier:failed")
    refused(lambda: verifier.feed(GARBAGE), "verifier:failed")
    assert verifier.state is VerifierState.FAILED


def _open_with(lines, **extra):
    verifier = IncrementalChainVerifier(**rings(), **extra)
    for data in lines:
        verifier.feed(data)
    return verifier


def test_eq12a_fault_while_adding_empty_chain(monkeypatch):
    injected = Injected("empty-chain")
    original = cv._Verifier.issue

    def issue(self, index, seq, code, severity):
        if code is StorageErrorCode.EMPTY_CHAIN:
            raise injected
        return original(self, index, seq, code, severity)

    monkeypatch.setattr(cv._Verifier, "issue", issue)
    verifier = _open_with([])
    with pytest.raises(Injected) as info:
        verifier.finish()
    assert info.value is injected
    monkeypatch.undo()  # the closed-state checks run against the real code, never the injected fault
    _assert_failed_closed(verifier)


@pytest.mark.parametrize("fed", ["none", "lines"])
def test_eq12b_fault_while_constructing_the_report(monkeypatch, fed):
    injected = Injected("report")
    lines = [] if fed == "none" else c1.Chain().event().lines
    verifier = _open_with(lines)
    monkeypatch.setattr(cv, "ChainReport", raising(injected))
    with pytest.raises(Injected) as info:
        verifier.finish()
    assert info.value is injected
    monkeypatch.undo()  # the closed-state checks run against the real code, never the injected fault
    _assert_failed_closed(verifier)


def test_eq12c_fault_from_saturated(monkeypatch):
    injected = Injected("saturated")
    verifier = _open_with([GARBAGE] * 3, max_issues=1)
    assert verifier.state is VerifierState.SATURATED
    monkeypatch.setattr(cv, "ChainReport", raising(injected))
    with pytest.raises(Injected) as info:
        verifier.finish()
    assert info.value is injected
    monkeypatch.undo()  # the closed-state checks run against the real code, never the injected fault
    _assert_failed_closed(verifier)


@pytest.mark.parametrize("exception_type", [KeyboardInterrupt, SystemExit, MemoryError])
def test_eq13_base_exceptions_during_finish_fail_closed(monkeypatch, exception_type):
    injected = exception_type()
    verifier = _open_with(c1.Chain().event().lines)
    monkeypatch.setattr(cv, "ChainReport", raising(injected))
    with pytest.raises(exception_type) as info:
        verifier.finish()
    assert info.value is injected
    monkeypatch.undo()  # the closed-state checks run against the real code, never the injected fault
    _assert_failed_closed(verifier)


@pytest.mark.parametrize("exception_type", [RuntimeError, KeyboardInterrupt, SystemExit])
def test_eq14_exception_escaping_feed_fails_closed(monkeypatch, exception_type):
    injected = exception_type()
    verifier = _open_with(c1.Chain().lines)

    def line(self, index, data):
        raise injected

    monkeypatch.setattr(cv._Verifier, "line", line)
    with pytest.raises(exception_type) as info:
        verifier.feed(GARBAGE)
    assert info.value is injected
    monkeypatch.undo()
    _assert_failed_closed(verifier)


def test_eq15_state_is_failed_while_the_report_is_constructed(monkeypatch):
    lines = c1.Chain().event().lines
    verifier = _open_with(lines)
    seen = []
    original = cv.ChainReport

    def construct(**fields):
        seen.append(verifier.state)
        return original(**fields)

    monkeypatch.setattr(cv, "ChainReport", construct)
    report = verifier.finish()
    assert seen == [VerifierState.FAILED]
    assert verifier.state is VerifierState.FINISHED
    monkeypatch.setattr(cv, "ChainReport", original)
    assert report == verify_chain(lines, **rings())


def test_eq15_fault_on_the_finished_write_returns_no_report(monkeypatch):
    injected = Injected("finished-write")
    verifier = _open_with(c1.Chain().event().lines)
    original = IncrementalChainVerifier._set_state

    def set_state(self, state):
        if state is VerifierState.FINISHED:
            raise injected
        original(self, state)

    monkeypatch.setattr(IncrementalChainVerifier, "_set_state", set_state)
    with pytest.raises(Injected) as info:
        verifier.finish()
    assert info.value is injected
    monkeypatch.setattr(IncrementalChainVerifier, "_set_state", original)
    _assert_failed_closed(verifier)


def test_eq16_reentrant_calls_during_finalization_are_rejected(monkeypatch):
    lines = c1.Chain().event().lines
    verifier = _open_with(lines)
    original = cv.ChainReport
    reentrant = []

    def construct(**fields):
        for call in (verifier.finish, lambda: verifier.feed(GARBAGE)):
            try:
                call()
            except StorageError as error:
                reentrant.append((error.code, error.path))
            else:
                reentrant.append("ACCEPTED")
        return original(**fields)

    monkeypatch.setattr(cv, "ChainReport", construct)
    report = verifier.finish()
    monkeypatch.setattr(cv, "ChainReport", original)
    assert reentrant == [(StorageErrorCode.INPUT_TYPE_INVALID, "verifier:failed")] * 2
    assert verifier.state is VerifierState.FINISHED
    assert report == verify_chain(lines, **rings())
    refused(verifier.finish, "verifier:finished")


# --- EQ-10b: the shallow configuration snapshot relies on immutable keys (I-V3-16) ----------------


@pytest.mark.parametrize("attribute", ["_material", "_purpose", "_key_id", "unexpected"])
def test_eq10b_audit_keys_are_immutable(attribute):
    for key in (c1.chain_key(), auth_key()):
        with pytest.raises(AttributeError):
            setattr(key, attribute, b"x")


# --- EQ-17 to EQ-19: REV-2 fail-first feed (I-V3-13 to I-V3-15) ----------------------------------


def _fault_on_state(monkeypatch, target, exception, *, nth=1):
    """Make the nth write of ``target`` through the state seam raise ``exception``."""
    original = IncrementalChainVerifier._set_state
    seen = {"count": 0}

    def set_state(self, state):
        if state is target:
            seen["count"] += 1
            if seen["count"] == nth:
                raise exception
        original(self, state)

    monkeypatch.setattr(IncrementalChainVerifier, "_set_state", set_state)


@pytest.mark.parametrize("exception_type", [RuntimeError, KeyboardInterrupt, SystemExit])
def test_eq17a_exception_from_processing_leaves_failed(monkeypatch, exception_type):
    injected = exception_type()
    lines = c1.Chain().event().lines
    verifier = _open_with(lines[:1])
    monkeypatch.setattr(cv._Verifier, "line", lambda self, index, data: (_ for _ in ()).throw(injected))
    with pytest.raises(exception_type) as info:
        verifier.feed(lines[1])
    assert info.value is injected
    monkeypatch.undo()
    _assert_failed_closed(verifier)


@pytest.mark.parametrize("exception_type", [Injected, KeyboardInterrupt])
def test_eq17b_fault_on_the_open_write_leaves_failed(monkeypatch, exception_type):
    injected = exception_type()
    lines = c1.Chain().event().lines
    verifier = _open_with(lines[:1])
    _fault_on_state(monkeypatch, VerifierState.OPEN, injected)
    with pytest.raises(exception_type) as info:
        verifier.feed(lines[1])
    assert info.value is injected
    monkeypatch.undo()
    _assert_failed_closed(verifier)


@pytest.mark.parametrize("path", ["cut-off", "already-saturated"])
def test_eq17c_fault_on_a_saturated_write_leaves_failed(monkeypatch, path):
    injected = Injected(path)
    verifier = _open_with([GARBAGE] if path == "cut-off" else [GARBAGE] * 2, max_issues=1)
    assert verifier.state is (VerifierState.OPEN if path == "cut-off" else VerifierState.SATURATED)
    _fault_on_state(monkeypatch, VerifierState.SATURATED, injected)
    with pytest.raises(Injected) as info:
        verifier.feed(GARBAGE)
    assert info.value is injected
    monkeypatch.undo()
    _assert_failed_closed(verifier)


@pytest.mark.parametrize("second_interrupt_at_write", [None, 1, 2, 3])
def test_eq17d_d1_regression_swallowed_interrupts_never_yield_chain_valid(monkeypatch, second_interrupt_at_write):
    # D1: line 0 is not a genesis record. Processing of line 0 is interrupted and, optionally, a second
    # interrupt lands on the nth state write of that same feed() call (the old handler window). The
    # caller swallows every interrupt and keeps feeding. No path may ever report CHAIN_VALID.
    lines = [b"not a genesis record\n"] + c1.Chain().event().event().lines[1:]
    assert verify_chain(lines, **rings()).status is ChainStatus.DAMAGED
    verifier = IncrementalChainVerifier(**rings())
    original_line, original_set = cv._Verifier.line, IncrementalChainVerifier._set_state
    writes = {"count": 0}

    def interrupted_line(self, index, data):
        raise KeyboardInterrupt

    def interrupted_set(self, state):
        writes["count"] += 1
        if writes["count"] == second_interrupt_at_write:
            raise KeyboardInterrupt
        original_set(self, state)

    monkeypatch.setattr(cv._Verifier, "line", interrupted_line)
    monkeypatch.setattr(IncrementalChainVerifier, "_set_state", interrupted_set)
    try:
        verifier.feed(lines[0])
    except KeyboardInterrupt:
        pass  # the caller swallows the interrupt(s)
    monkeypatch.undo()
    del original_line, original_set
    for data in lines[1:]:
        try:
            verifier.feed(data)
        except StorageError as error:
            assert (error.code, error.path) == (StorageErrorCode.INPUT_TYPE_INVALID, "verifier:failed")
    try:
        report = verifier.finish()
    except StorageError as error:
        assert (error.code, error.path) == (StorageErrorCode.INPUT_TYPE_INVALID, "verifier:failed")
        return
    # Only an interrupt before the fail-first write leaves nothing consumed; the caller then fed
    # lines[1:] itself, and the result must be exactly the batch result for that input.
    assert report.status is not ChainStatus.CHAIN_VALID
    assert report == verify_chain(lines[1:], **rings())


@pytest.mark.parametrize("exception_type", [Injected, KeyboardInterrupt])
def test_eq17e_fault_on_the_fail_first_write_consumes_nothing(monkeypatch, exception_type):
    # MV-20 killer: a fault while writing FAILED (step 1) must leave the counter and the verifier untouched.
    injected = exception_type()
    lines = c1.Chain().event().event().lines
    verifier = _open_with(lines[:1], max_records=len(lines))
    _fault_on_state(monkeypatch, VerifierState.FAILED, injected)
    with pytest.raises(exception_type) as info:
        verifier.feed(lines[1])
    assert info.value is injected
    monkeypatch.undo()
    assert verifier.state is VerifierState.OPEN
    for data in lines[1:]:  # the same line again: nothing was counted or processed
        verifier.feed(data)
    assert verifier.finish() == verify_chain(lines, **rings(), max_records=len(lines))


@pytest.mark.parametrize("hook", ["chain_mac", "line"])
@pytest.mark.parametrize("reentry", ["finish", "feed"])
def test_eq18_d2_d3_regression_reentry_during_feed_is_rejected(monkeypatch, hook, reentry):
    lines = c1.Chain().event().event().lines
    if reentry == "finish":
        lines[1] = _with_bad_mac(lines[1])  # D2: the re-entrant report must never be CHAIN_VALID
    verifier = IncrementalChainVerifier(**rings())
    original = getattr(cv._Verifier, hook)
    outcomes = []

    def reentrant(self, index, *args):
        if index == 1 and not outcomes:
            call = verifier.finish if reentry == "finish" else (lambda: verifier.feed(lines[2]))
            try:
                outcomes.append(call())
            except StorageError as error:
                outcomes.append((error.code, error.path))
        return original(self, index, *args)

    monkeypatch.setattr(cv._Verifier, hook, reentrant)
    for data in lines:
        verifier.feed(data)
    monkeypatch.undo()
    assert outcomes == [(StorageErrorCode.INPUT_TYPE_INVALID, "verifier:failed")]
    assert verifier.state is VerifierState.OPEN
    assert verifier.finish() == verify_chain(lines, **rings())


def _with_bad_mac(line):
    record = json.loads(line)
    mac = record["chain_auth"]["mac"]
    record["chain_auth"]["mac"] = ("0" if mac[0] != "0" else "1") + mac[1:]
    return c1.canonical_json(record) + b"\n"


@pytest.mark.parametrize("start", ["open", "saturated-cut-off"])
def test_eq19_state_is_failed_while_a_line_is_processed(monkeypatch, start):
    verifier = IncrementalChainVerifier(**rings(), max_issues=1 if start != "open" else DEFAULT_MAX_ISSUES)
    original = cv._Verifier.line
    seen = []

    def observe(self, index, data):
        seen.append(verifier.state)
        return original(self, index, data)

    monkeypatch.setattr(cv._Verifier, "line", observe)
    lines = c1.Chain().event().lines if start == "open" else [GARBAGE] * 2
    for data in lines:
        verifier.feed(data)
    assert seen == [VerifierState.FAILED] * len(lines)
    assert verifier.state is (VerifierState.OPEN if start == "open" else VerifierState.SATURATED)
