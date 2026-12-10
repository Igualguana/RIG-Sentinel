"""Genesis B2-M2-C4-H2 CC-C2: L2 (``ChainDirectory.acquire_existing_writer_lock``) and K-b1 (``platform_kind``).

Scope: the issued N9 limited amendment (C1), items 3 and 4. Test ids TL-n and TK-n refer to the CC-C2
dossier (``30_MANDATORY_TESTS_AND_MUTANTS.md``). TL-6 (repeated recovery) and TK-7 (the C4 migration) belong
to C4 and are covered there by reference; TK-6 (C3 unchanged) is the unmodified C3 suites and mutants.

Test tiers (mocked tests are never evidence of native platform behaviour):
* Portable / mocked: refusal before any OS call, the ``create`` parameter (NF-01), error mapping, cleanup,
  and the read-only platform accessor, on any host.
* POSIX native (Linux/macOS CI): real flock on a private directory under the home directory; the real C3
  writer; helper subprocesses (fork, stress). Every subprocess wait is bounded.
* Linux native: descriptor counting through /proc/self/fd.
* NTFS native: Windows refuses before any filesystem I/O.
The lock is advisory: these tests never claim protection against processes that ignore it. All data is
synthetic.
"""

import ast
import contextlib
import errno
import inspect
import os
import stat
import subprocess
import sys

import pytest

from rig_sentinel.audit import safepath as sp
from rig_sentinel.audit.safepath import AuditDirectory, ChainDirectory, LockState, WindowsAttestation
from rig_sentinel.audit.storage_errors import StorageError, StorageErrorCode

IS_WINDOWS = os.name == "nt"
IS_POSIX_LOCK = sp._platform() == "posix" and sp._posix_write_capable() and sp._lock_capable()
IS_LINUX = sys.platform == "linux"
IS_ROOT = IS_POSIX_LOCK and os.geteuid() == 0
NTFS_DIR = os.environ.get("RIG_SENTINEL_NTFS_TEST_DIR")
ATTESTED = WindowsAttestation(local_fixed_ntfs=True, acl_recipe_applied=True, dedicated_account=True)
CHAIN = "chain-" + "fedcba9876543210" * 2
LOCK_NAME = ".writer.lock"
ABSENT = (StorageErrorCode.LOCK_INVALID, "lock:absent")
WAIT = 30  # seconds: every subprocess interaction is bounded

posix_only = pytest.mark.skipif(not IS_POSIX_LOCK, reason="POSIX-only (flock, dir_fd)")
linux_only = pytest.mark.skipif(not (IS_POSIX_LOCK and IS_LINUX), reason="Linux-only")
non_root = pytest.mark.skipif(IS_ROOT, reason="ownership and permission cases cannot be produced as root")
ntfs_only = pytest.mark.skipif(not (IS_WINDOWS and NTFS_DIR),
                               reason="needs an authorized native NTFS directory (RIG_SENTINEL_NTFS_TEST_DIR)")


def error_of(fn, *args, **kwargs):
    with pytest.raises(StorageError) as info:
        fn(*args, **kwargs)
    assert info.value.__context__ is None and info.value.__cause__ is None
    return info.value


def pair_of(fn, *args, **kwargs):
    error = error_of(fn, *args, **kwargs)
    return (error.code, error.path)


def is_closed(number):
    try:
        os.fstat(number)
    except OSError:
        return True
    return False


GUARDED = ("open", "close", "dup", "fstat", "stat", "lstat", "mkdir", "unlink", "rename", "replace", "link", "chmod",
           "fchmod", "write", "read", "fsync", "scandir", "listdir")


@contextlib.contextmanager
def no_os_calls():
    """Every listed os function records and fails, only inside the block."""
    calls = []
    saved = {}
    for name in GUARDED:
        if hasattr(sp.os, name):
            saved[name] = getattr(sp.os, name)
            setattr(sp.os, name, (lambda name: lambda *a, **k: calls.append(name) or (_ for _ in ()).throw(
                AssertionError("os." + name)))(name))
    try:
        yield calls
    finally:
        for name, real in saved.items():
            setattr(sp.os, name, real)


def _stat(*, ino=7, nlink=1, size=0, mode=stat.S_IFREG | 0o600, uid=4242, dev=99):
    return os.stat_result((mode, ino, dev, nlink, uid, 0, size, 0, 0, 0))


def _slots(obj):
    return {name: getattr(obj, name) for name in ("_closed", "_fd", "_identities", "_kind", "_path")}


# --- Portable: K-b1, the read-only platform accessor -------------------------------------------------------------


@pytest.mark.parametrize("cls", [AuditDirectory, ChainDirectory])
@pytest.mark.parametrize("kind", ["posix", "nt"])
def test_tk1_platform_kind_is_the_value_fixed_at_construction(cls, kind):
    directory = cls(_kind=kind, _fd=None, _path="/a/" + CHAIN, _identities=())
    assert directory.platform_kind == kind == directory._kind
    assert type(directory.platform_kind) is str


@pytest.mark.parametrize("kind", ["posix", "nt"])
def test_tk2_reading_platform_kind_performs_no_io_and_changes_nothing(kind):
    directory = ChainDirectory(_kind=kind, _fd=None, _path="/a/" + CHAIN, _identities=((1, 2),))
    before = _slots(directory)
    with no_os_calls() as calls:
        for _ in range(3):
            assert directory.platform_kind == kind
    assert calls == [] and _slots(directory) == before


def test_tk3_platform_kind_is_read_only():
    directory = ChainDirectory(_kind="posix", _fd=None, _path="/a/" + CHAIN, _identities=())
    with pytest.raises(AttributeError):
        directory.platform_kind = "nt"  # type: ignore[misc]
    with pytest.raises(AttributeError):
        del directory.platform_kind  # type: ignore[misc]
    assert directory.platform_kind == "posix" and directory._kind == "posix"
    assert isinstance(inspect.getattr_static(ChainDirectory, "platform_kind"), property)
    accessor = inspect.getattr_static(ChainDirectory, "platform_kind")
    assert accessor.fset is None and accessor.fdel is None


@pytest.mark.parametrize("cls", [AuditDirectory, ChainDirectory])
@pytest.mark.parametrize("kind", ["posix", "nt"])
def test_tk4_platform_kind_is_readable_and_unchanged_after_close(cls, kind):
    directory = cls(_kind=kind, _fd=None, _path="/a/" + CHAIN, _identities=())
    directory.close()
    assert directory._closed
    with no_os_calls() as calls:
        assert directory.platform_kind == kind
        assert directory.platform_kind == kind
    assert calls == [] and directory._kind == kind


def test_tk5_every_construction_path_uses_only_posix_or_nt_and_repr_is_unchanged():
    tree = ast.parse(inspect.getsource(sp))
    kinds = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            called = ast.unparse(node.func)
            if called in ("cls", "AuditDirectory", "ChainDirectory"):
                for keyword in node.keywords:
                    if keyword.arg == "_kind":
                        kinds.append(ast.literal_eval(keyword.value))
    assert kinds and set(kinds) == {"posix", "nt"}
    returns = {ast.literal_eval(n.value) for n in ast.walk(_function(tree, "_platform"))
               if isinstance(n, ast.Return) and n.value is not None}
    assert returns == {"nt", "posix", None}
    chain = ChainDirectory(_kind="nt", _fd=None, _path="C:\\audit\\" + CHAIN, _identities=())
    assert repr(chain) == str(chain) == "ChainDirectory(role='chain', closed=False)"
    audit = AuditDirectory(_kind="posix", _fd=None, _path="/a", _identities=())
    assert repr(audit) == "AuditDirectory(role='audit_root', closed=False)"
    assert "platform_kind" not in repr(chain) and "nt" not in repr(chain)


def test_tk8_other_methods_still_refuse_after_close():
    chain = ChainDirectory(_kind="posix", _fd=None, _path="/a/" + CHAIN, _identities=())
    chain.close()
    assert chain.platform_kind == "posix"
    with no_os_calls() as calls:
        assert pair_of(chain.list_names) == (StorageErrorCode.STORAGE_UNAVAILABLE, "directory:closed")
        assert pair_of(chain.acquire_writer_lock) == (StorageErrorCode.STORAGE_UNAVAILABLE, "directory:closed")
        assert pair_of(chain.acquire_existing_writer_lock) == (StorageErrorCode.STORAGE_UNAVAILABLE,
                                                               "directory:closed")
    assert calls == []


# --- Portable: L2 refuses before any OS call ------------------------------------------------------------------


def test_tl11_windows_refuses_before_any_os_call():
    chain = ChainDirectory(_kind="nt", _fd=None, _path="C:\\audit\\" + CHAIN, _identities=((1, 2),))
    with no_os_calls() as calls:
        problem = pair_of(chain.acquire_existing_writer_lock)
    assert problem == (StorageErrorCode.UNSUPPORTED_PLATFORM, "file:write-windows") and calls == []
    assert "msvcrt" not in vars(sp)


def test_tl14_closed_chain_directory_refuses_before_any_os_call():
    chain = ChainDirectory(_kind="posix", _fd=None, _path="/a/" + CHAIN, _identities=())
    chain._closed = True
    with no_os_calls() as calls:
        problem = pair_of(chain.acquire_existing_writer_lock)
    assert problem == (StorageErrorCode.STORAGE_UNAVAILABLE, "directory:closed") and calls == []


def test_tl15_incapable_posix_refuses_before_any_os_call(monkeypatch):
    chain = ChainDirectory(_kind="posix", _fd=-1, _path="/a/" + CHAIN, _identities=())
    monkeypatch.setattr(sp, "_posix_write_capable", lambda: False)
    with no_os_calls() as calls:
        first = pair_of(chain.acquire_existing_writer_lock)
    monkeypatch.setattr(sp, "_posix_write_capable", lambda: True)
    monkeypatch.setattr(sp, "_lock_capable", lambda: False)
    with no_os_calls() as more:
        second = pair_of(chain.acquire_existing_writer_lock)
    assert first == (StorageErrorCode.UNSUPPORTED_PLATFORM, "file:write-platform")
    assert second == (StorageErrorCode.UNSUPPORTED_PLATFORM, "lock:platform")
    assert calls == [] and more == []
    chain._fd = None


# --- Portable: _posix_open_lock_file(create=False) never creates -------------------------------------------------


def _opener(events, results):
    def open_fd(dfd):
        events.append("open")
        result = results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result
    return open_fd


def test_tl1_open_lock_file_without_create_refuses_an_absent_file_and_never_creates(monkeypatch):
    events = []
    monkeypatch.setattr(sp, "_posix_create_lock_file", lambda dfd: events.append("create") or None)
    monkeypatch.setattr(sp, "_posix_open_lock_fd", _opener(events, [FileNotFoundError(errno.ENOENT, "x")]))
    assert sp._posix_open_lock_file(3, create=False) == (None, ABSENT)
    assert events == ["open"]  # one open attempt, no creation, no retry
    events.clear()
    monkeypatch.setattr(sp, "_posix_open_lock_fd", _opener(events, [57]))
    assert sp._posix_open_lock_file(3, create=False) == (57, None) and events == ["open"]


@pytest.mark.parametrize("number, expected", [
    (errno.EACCES, (StorageErrorCode.PERMISSION_DENIED, "lock:open-denied")),
    (errno.EPERM, (StorageErrorCode.PERMISSION_DENIED, "lock:open-denied")),
    (errno.ELOOP, (StorageErrorCode.UNSAFE_PATH, "lock:open")),
    (errno.ENXIO, (StorageErrorCode.FILE_UNSAFE, "lock:type")),
    (errno.EISDIR, (StorageErrorCode.FILE_UNSAFE, "lock:type")),
    (errno.EIO, (StorageErrorCode.STORAGE_UNAVAILABLE, "lock:open")),
])
def test_tl1_other_open_failures_keep_their_existing_codes(monkeypatch, number, expected):
    events = []
    monkeypatch.setattr(sp, "_posix_create_lock_file", lambda dfd: events.append("create") or None)
    for create in (True, False):
        monkeypatch.setattr(sp, "_posix_open_lock_fd", _opener(events, [OSError(number, "synthetic")]))
        if create:
            result = sp._posix_open_lock_file(3)
        else:
            result = sp._posix_open_lock_file(3, create=False)
        assert result == (None, expected)
        assert result[1][0] is not StorageErrorCode.LOCKED
    assert "create" not in events


def test_tl1_the_default_still_creates_once(monkeypatch):
    events = []
    monkeypatch.setattr(sp, "_posix_create_lock_file", lambda dfd: events.append("create") or None)
    monkeypatch.setattr(sp, "_posix_open_lock_fd", _opener(events, [FileNotFoundError(errno.ENOENT, "x"), 58]))
    assert sp._posix_open_lock_file(3) == (58, None) and events == ["open", "create", "open"]


def test_tl4_the_existing_only_open_is_read_only_no_follow_and_relative(monkeypatch):
    for flag, value in (("O_NOFOLLOW", 0x10000000), ("O_CLOEXEC", 0x20000000), ("O_NOCTTY", 0x40000000)):
        monkeypatch.setattr(sp.os, flag, getattr(os, flag, value), raising=False)
    opens = []
    monkeypatch.setattr(sp.os, "open", lambda name, flags, **kwargs: opens.append((name, flags, kwargs)) or 77)
    monkeypatch.setattr(sp, "_posix_create_lock_file", lambda dfd: pytest.fail("created"))
    assert sp._posix_open_lock_file(5, create=False) == (77, None)
    [(name, flags, kwargs)] = opens
    assert name == LOCK_NAME and kwargs == {"dir_fd": 5}
    assert flags & sp.os.O_NOFOLLOW and flags & sp.os.O_CLOEXEC
    assert flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | getattr(os, "O_TRUNC", 0)) == 0


# --- Mocked: L2 through the real acquisition code with a stub fcntl ----------------------------------------------


class StubFcntl:
    LOCK_SH, LOCK_EX, LOCK_NB, LOCK_UN = 1, 2, 4, 8

    def __init__(self):
        self.calls = []
        self.effect = None

    def flock(self, fd, operation):
        self.calls.append(operation)
        if isinstance(self.effect, BaseException):
            raise self.effect


class L2Harness:
    """A posix-kind ChainDirectory over real descriptors (closing is observable), stub fcntl and stat.

    Its ``_posix_open_lock_file`` stand-in records exactly how it was called, so the NF-01 call shape is
    observed: the default path must call it positionally, the L2 path with ``create=False``.
    """

    def __init__(self, monkeypatch, tmp_path):
        self.monkeypatch = monkeypatch
        self.calls = []
        self.fds = []
        self.opened_locks = []
        self.dups = []
        self.fcntl = StubFcntl()
        self.fstat_result = _stat()
        self.named_result = _stat()
        self.open_problem = None
        self.base = tmp_path / "fds"
        self.base.mkdir()
        self.chain = ChainDirectory(_kind="posix", _fd=self._real_fd("chain"), _path="/a/" + CHAIN, _identities=())
        monkeypatch.setattr(sp, "_posix_write_capable", lambda: True)
        monkeypatch.setattr(sp, "_lock_capable", lambda: True)
        monkeypatch.setattr(sp.os, "geteuid", lambda: 4242, raising=False)
        monkeypatch.setattr(sp, "fcntl", self.fcntl)
        monkeypatch.setattr(sp, "_posix_open_lock_file", self._open_lock_file)
        real_dup, real_fstat, real_stat = os.dup, os.fstat, os.stat

        def dup(fd):
            new = real_dup(fd)
            self.dups.append(new)
            return new

        def fstat(fd):
            real = real_fstat(fd)
            if fd not in self.opened_locks:
                return real
            return self.fstat_result

        def stat_(path, *args, **kwargs):
            if path == LOCK_NAME and "dir_fd" in kwargs:
                if isinstance(self.named_result, BaseException):
                    raise self.named_result
                return self.named_result
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(sp.os, "dup", dup)
        monkeypatch.setattr(sp.os, "fstat", fstat)
        monkeypatch.setattr(sp.os, "stat", stat_)

    def _real_fd(self, name):
        path = self.base / (name + str(len(self.fds)))
        path.write_bytes(b"")
        fd = os.open(str(path), os.O_RDONLY)
        self.fds.append(fd)
        return fd

    def _open_lock_file(self, *args, **kwargs):
        self.calls.append((len(args), dict(kwargs)))
        if self.open_problem is not None:
            return None, self.open_problem
        fd = self._real_fd("lock")
        self.opened_locks.append(fd)
        return fd, None

    def all_closed(self):
        return all(is_closed(fd) for fd in self.opened_locks + self.dups)

    def cleanup(self):
        self.monkeypatch.undo()
        for fd in self.fds:
            if not is_closed(fd):
                os.close(fd)


@pytest.fixture
def l2(monkeypatch, tmp_path):
    harness = L2Harness(monkeypatch, tmp_path)
    yield harness
    sp._HELD_LOCKS.clear()
    harness.cleanup()


def test_nf01_default_path_calls_the_opener_positionally_and_l2_passes_create_false(l2):
    lock = l2.chain.acquire_writer_lock()
    lock.release()
    existing = l2.chain.acquire_existing_writer_lock()
    existing.release()
    assert l2.calls == [(1, {}), (1, {"create": False})]


def test_mocked_l2_acquire_verify_and_release(l2):
    lock = l2.chain.acquire_existing_writer_lock()
    assert lock.state is LockState.HELD and lock.held
    assert l2.fcntl.calls == [StubFcntl.LOCK_EX | StubFcntl.LOCK_NB]
    lock.verify_held()
    lock.release()
    assert lock.state is LockState.RELEASED and l2.all_closed()
    assert StubFcntl.LOCK_UN not in l2.fcntl.calls


def test_mocked_l2_absent_lock_file_is_refused_and_closes_everything(l2):
    l2.open_problem = ABSENT
    assert pair_of(l2.chain.acquire_existing_writer_lock) == ABSENT
    assert l2.fcntl.calls == [] and l2.all_closed() and l2.dups and not sp._HELD_LOCKS


@pytest.mark.parametrize("number, expected", [
    (errno.EWOULDBLOCK, (StorageErrorCode.LOCKED, "lock:held")),
    (errno.EAGAIN, (StorageErrorCode.LOCKED, "lock:held")),
    (errno.EACCES, (StorageErrorCode.STORAGE_UNAVAILABLE, "lock:flock-denied")),
    (errno.EINTR, (StorageErrorCode.STORAGE_UNAVAILABLE, "lock:interrupted")),
    (errno.ENOTSUP, (StorageErrorCode.UNSUPPORTED_FILESYSTEM, "lock:unsupported")),
])
def test_tl2_tl8_tl13_mocked_l2_flock_failures_close_everything_without_retry(l2, number, expected):
    l2.fcntl.effect = OSError(number, "synthetic")
    assert pair_of(l2.chain.acquire_existing_writer_lock) == expected
    assert len(l2.fcntl.calls) == 1 and l2.all_closed() and not sp._HELD_LOCKS


@pytest.mark.parametrize("exception", [KeyboardInterrupt(), SystemExit(3), RuntimeError("handler")])
def test_tl8_mocked_l2_base_exception_cleans_up_and_propagates(l2, exception):
    l2.fcntl.effect = exception
    with pytest.raises(type(exception)) as info:
        l2.chain.acquire_existing_writer_lock()
    assert info.value is exception
    assert l2.all_closed() and l2.dups and not sp._HELD_LOCKS


@pytest.mark.parametrize("named, label", [
    (_stat(ino=8), "lock:substituted"),
    (FileNotFoundError(errno.ENOENT, "gone"), "lock:substituted"),
    (_stat(nlink=2), "lock:links"),
])
def test_tl3_mocked_l2_post_lock_identity_failure_is_lock_invalid(l2, named, label):
    l2.named_result = named
    assert pair_of(l2.chain.acquire_existing_writer_lock) == (StorageErrorCode.LOCK_INVALID, label)
    assert l2.all_closed() and not sp._HELD_LOCKS


@pytest.mark.parametrize("opened, label", [
    (_stat(mode=stat.S_IFREG | 0o644), "lock:permissions"),
    (_stat(uid=1), "lock:permissions"),
    (_stat(nlink=2), "lock:links"),
    (_stat(size=1), "lock:size"),
    (_stat(mode=stat.S_IFIFO | 0o600), "lock:type"),
])
def test_tl4_mocked_l2_unsafe_lock_file_is_refused(l2, opened, label):
    l2.fstat_result = opened
    assert pair_of(l2.chain.acquire_existing_writer_lock) == (StorageErrorCode.FILE_UNSAFE, label)
    assert l2.fcntl.calls == [] and l2.all_closed()


def test_tl5_mocked_l2_lock_becomes_inherited_in_a_forked_child(l2):
    lock = l2.chain.acquire_existing_writer_lock()
    sp._invalidate_inherited_locks()  # what the at-fork hook runs in the child
    assert lock.state is LockState.INHERITED and not lock.held and l2.all_closed()
    assert pair_of(lock.verify_held) == (StorageErrorCode.LOCK_INVALID, "lock:forked")


# --- Portable: static structure ---------------------------------------------------------------------------------


def _function(tree, name, owner=None):
    scopes = [tree]
    if owner is not None:
        scopes = [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == owner]
    matches = [n for scope in scopes for n in ast.walk(scope) if isinstance(n, ast.FunctionDef) and n.name == name]
    assert len(matches) == 1, name
    return matches[0]


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        inner = _dotted(node.value)
        return f"{inner}.{node.attr}" if inner else None
    return None


def test_l2_entry_point_refuses_first_and_never_creates_or_unlocks():
    tree = ast.parse(inspect.getsource(sp))
    method = _function(tree, "acquire_existing_writer_lock", "ChainDirectory")
    body = method.body[1:] if isinstance(method.body[0], ast.Expr) else method.body
    assert ast.unparse(body[0]) == "self._require_posix_write()"
    forbidden_calls = {"os.unlink", "os.remove", "os.rename", "os.replace", "os.chmod", "os.fchmod", "os.truncate",
                       "os.ftruncate", "os.write", "os.link", "os.mkdir", "os.rmdir", "os.open", "fcntl.lockf",
                       "fcntl.fcntl", "_posix_create_lock_file", "_posix_open_lock_file"}
    forbidden_attributes = {"LOCK_UN", "LOCK_SH", "O_CREAT", "O_RDWR", "O_WRONLY", "O_TRUNC", "O_APPEND",
                            "_fd", "_locked", "_owner", "_state"}
    calls = [_dotted(n.func) for n in ast.walk(method) if isinstance(n, ast.Call)]
    assert not set(calls) & forbidden_calls
    assert not {n.attr for n in ast.walk(method) if isinstance(n, ast.Attribute)} & forbidden_attributes
    acquires = [n for n in ast.walk(method) if isinstance(n, ast.Call) and _dotted(n.func) == "existing._acquire"]
    assert len(acquires) == 1 and [ast.unparse(k) for k in acquires[0].keywords] == ["create=False"]
    assert calls.count("_lock_capable") == 1


def test_nf01_static_call_shapes_are_exact():
    tree = ast.parse(inspect.getsource(sp))
    default = _function(tree, "acquire_writer_lock", "ChainDirectory")
    [call] = [n for n in ast.walk(default) if isinstance(n, ast.Call) and _dotted(n.func) == "lock._acquire"]
    assert call.args == [] and call.keywords == []  # unchanged: acquire_writer_lock still creates
    acquire = _function(tree, "_acquire", "WriterLock")
    opens = [n for n in ast.walk(acquire) if isinstance(n, ast.Call) and _dotted(n.func) == "_posix_open_lock_file"]
    shapes = sorted((len(n.args), tuple(ast.unparse(k) for k in n.keywords)) for n in opens)
    assert shapes == [(1, ()), (1, ("create=False",))]
    for name in ("_acquire", "_posix_open_lock_file"):
        function = _function(tree, name, "WriterLock" if name == "_acquire" else None)
        [default_value] = function.args.kw_defaults
        assert [a.arg for a in function.args.kwonlyargs] == ["create"] and ast.literal_eval(default_value) is True
    opener = _function(tree, "_posix_open_lock_file")
    absent = [n for n in ast.walk(opener) if isinstance(n, ast.Constant) and n.value == "lock:absent"]
    assert len(absent) == 1
    everywhere = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and n.value == "lock:absent"]
    assert len(everywhere) == 1  # one label, used once; no new error code


# --- POSIX native -----------------------------------------------------------------------------------------------


@pytest.fixture
def audit_root():
    import shutil
    import tempfile

    home = os.path.realpath(os.path.expanduser("~"))
    base = tempfile.mkdtemp(prefix="rig-c2l2-", dir=home)
    os.chmod(base, 0o700)
    yield base
    for directory, _, _ in os.walk(base):
        with contextlib.suppress(OSError):
            os.chmod(directory, 0o700)
    shutil.rmtree(base, ignore_errors=True)
    sp._HELD_LOCKS.clear()


@pytest.fixture
def chain(audit_root):
    with AuditDirectory.open(audit_root) as audit:
        directory = audit.open_chain(CHAIN, create=True)
    yield directory, os.path.join(audit_root, CHAIN)
    directory.close()
    sp._HELD_LOCKS.clear()


def snapshot(path):
    """Names, types, sizes, modes, link counts, identities and mtimes of every entry, plus the directory's own."""
    entries = []
    for name in sorted(os.listdir(path)):
        info = os.lstat(os.path.join(path, name))
        entries.append((name, stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode), info.st_size, info.st_nlink,
                        info.st_ino, info.st_mtime_ns))
    own = os.lstat(path)
    return entries, (own.st_ino, own.st_mtime_ns, stat.S_IMODE(own.st_mode))


def _create_lock_file(directory):
    directory.acquire_writer_lock().release()


def _command(code, *args):
    return [sys.executable, "-c", code, *args]


def _run(code, *args):
    return subprocess.run(_command(code, *args), capture_output=True, text=True, timeout=WAIT,
                          stdin=subprocess.DEVNULL)


@posix_only
def test_tl1_posix_absent_lock_file_is_refused_and_nothing_changes(chain):
    directory, path = chain
    before = snapshot(path)
    assert pair_of(directory.acquire_existing_writer_lock) == ABSENT
    assert pair_of(directory.acquire_existing_writer_lock) == ABSENT  # repeatable: still absent
    assert snapshot(path) == before
    assert not os.path.lexists(os.path.join(path, LOCK_NAME))
    _create_lock_file(directory)  # the default path still creates it (unchanged C2-D behaviour)
    with directory.acquire_existing_writer_lock() as lock:
        assert lock.held
        lock.verify_held()
    info = os.stat(os.path.join(path, LOCK_NAME))
    assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 0 and info.st_nlink == 1


@posix_only
def test_tl2_posix_mutual_exclusion_with_the_real_c3_writer(chain, audit_root):
    from audit_fixtures import auth_key, ref_key

    from rig_sentinel.audit import AuditKey, KeyPurpose, ProjectionEpoch
    from rig_sentinel.audit.jsonl import LocalJsonlSink
    from rig_sentinel.audit.keyfile import KeySet

    keys = KeySet(auth=auth_key(), chain=AuditKey.from_bytes(KeyPurpose.CHAIN, bytes(range(200, 232))),
                  ref=ref_key())
    epoch = ProjectionEpoch.keyed(ref_key())
    ticks = iter(range(1, 10_000))

    def clock():
        n = next(ticks)
        return f"2026-12-10T{n // 3600 % 24:02d}:{n // 60 % 60:02d}:{n % 60:02d}.000000Z"

    with AuditDirectory.open(audit_root) as audit:
        sink = LocalJsonlSink.create_chain(audit, keys=keys, epoch=epoch, clock=clock)
        name = "chain-" + sink.chain_id
        c3_path = os.path.join(audit_root, name)
        with audit.open_chain(name) as c3_chain:
            before = snapshot(c3_path)
            assert pair_of(c3_chain.acquire_existing_writer_lock) == (StorageErrorCode.LOCKED, "lock:held")
            assert snapshot(c3_path) == before  # the refused L2 side wrote nothing
            sink.close()
            with c3_chain.acquire_existing_writer_lock() as lock:
                held = snapshot(c3_path)
                error = error_of(LocalJsonlSink.resume_chain, audit, sink.chain_id, keys=keys, epoch=epoch,
                                 clock=clock)
                assert error.code is StorageErrorCode.LOCKED
                assert snapshot(c3_path) == held  # the refused C3 side wrote nothing
                lock.verify_held()
        resumed = LocalJsonlSink.resume_chain(audit, sink.chain_id, keys=keys, epoch=epoch, clock=clock)
        resumed.close()


@posix_only
@pytest.mark.parametrize("change", ["unlinked", "replaced"])
def test_tl3_posix_lock_file_removed_or_replaced_at_flock_is_detected_and_never_recreated(chain, monkeypatch, change):
    directory, path = chain
    _create_lock_file(directory)
    lock_path = os.path.join(path, LOCK_NAME)
    real = sp.fcntl.flock

    def flock(fd, operation):
        if change == "unlinked":
            os.unlink(lock_path)
        else:
            spare = os.path.join(path, "seg-7.jsonl")
            with open(spare, "wb"):
                pass
            os.chmod(spare, 0o600)
            os.replace(spare, lock_path)
        return real(fd, operation)

    monkeypatch.setattr(sp.fcntl, "flock", flock)
    code, label = pair_of(directory.acquire_existing_writer_lock)
    monkeypatch.undo()
    assert code is StorageErrorCode.LOCK_INVALID and label in ("lock:substituted", "lock:changed")
    if change == "unlinked":
        assert not os.path.lexists(lock_path)  # L2 never recreates it
        assert pair_of(directory.acquire_existing_writer_lock) == ABSENT
    else:
        with directory.acquire_existing_writer_lock() as lock:  # the replacement is a valid lock file
            assert lock.held


@posix_only
@non_root
@pytest.mark.parametrize("attack", ["symlink", "hardlink", "fifo", "directory", "mode", "nonempty"])
def test_tl4_posix_lock_file_attacks_are_refused_with_zero_writes(chain, attack):
    import signal

    directory, path = chain
    lock_path = os.path.join(path, LOCK_NAME)
    target = os.path.join(path, "seg-0.jsonl")
    if attack == "symlink":
        with open(target, "wb"):
            pass
        os.chmod(target, 0o600)
        os.symlink("seg-0.jsonl", lock_path)
        expected = (StorageErrorCode.UNSAFE_PATH, "lock:open")
    elif attack == "hardlink":
        _create_lock_file(directory)
        os.link(lock_path, target)
        expected = (StorageErrorCode.FILE_UNSAFE, "lock:links")
    elif attack == "fifo":
        os.mkfifo(lock_path, 0o600)
        expected = (StorageErrorCode.FILE_UNSAFE, "lock:type")
    elif attack == "directory":
        os.mkdir(lock_path, 0o700)
        expected = (StorageErrorCode.FILE_UNSAFE, "lock:type")
    elif attack == "mode":
        _create_lock_file(directory)
        os.chmod(lock_path, 0o640)
        expected = (StorageErrorCode.FILE_UNSAFE, "lock:permissions")
    else:
        _create_lock_file(directory)
        os.chmod(lock_path, 0o600)
        with open(lock_path, "ab") as handle:
            handle.write(b"x")
        expected = (StorageErrorCode.FILE_UNSAFE, "lock:size")
    before = snapshot(path)

    def timed_out(signum, frame):
        raise TimeoutError("lock acquisition blocked")

    previous = signal.signal(signal.SIGALRM, timed_out)
    signal.alarm(10)
    try:
        assert pair_of(directory.acquire_existing_writer_lock) == expected
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
    assert snapshot(path) == before


FORK_HELPER = r"""
import os, sys
from rig_sentinel.audit.safepath import AuditDirectory, LockState
from rig_sentinel.audit.storage_errors import StorageError, StorageErrorCode
root, name = sys.argv[1], sys.argv[2]
with AuditDirectory.open(root) as audit:
    chain = audit.open_chain(name)
lock = chain.acquire_existing_writer_lock()
pid = os.fork()
if pid == 0:
    status = 0
    if lock.state is not LockState.INHERITED or lock.held:
        status = 1
    try:
        lock.verify_held()
        status = 2
    except StorageError as error:
        if error.code is not StorageErrorCode.LOCK_INVALID or error.path != "lock:forked":
            status = 3
    os._exit(status)
_, status = os.waitpid(pid, 0)
problems = []
if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
    problems.append("child status " + str(status))
try:
    lock.verify_held()
except StorageError as error:
    problems.append("parent lost the lock: " + error.code.value)
lock.release()
print("OK" if not problems else "FAIL " + "; ".join(problems), flush=True)
sys.exit(0 if not problems else 9)
"""


@posix_only
def test_tl5_posix_fork_while_an_l2_lock_is_held(chain, audit_root):
    directory, path = chain
    _create_lock_file(directory)
    result = _run(FORK_HELPER, audit_root, CHAIN)
    assert (result.returncode, result.stdout.strip()) == (0, "OK"), result.stderr[-2000:]


@posix_only
def test_tl7_posix_directory_entries_are_identical_after_every_refusal(chain):
    directory, path = chain
    before = snapshot(path)
    assert pair_of(directory.acquire_existing_writer_lock) == ABSENT
    assert snapshot(path) == before
    _create_lock_file(directory)
    with_lock = snapshot(path)
    with directory.acquire_writer_lock():
        assert pair_of(directory.acquire_existing_writer_lock) == (StorageErrorCode.LOCKED, "lock:held")
        assert snapshot(path) == with_lock
    assert snapshot(path) == with_lock


@posix_only
def test_tl8_posix_interrupted_flock_and_base_exception(chain, monkeypatch):
    directory, path = chain
    _create_lock_file(directory)
    calls = []

    def interrupted(fd, operation):
        calls.append(operation)
        raise InterruptedError(errno.EINTR, "synthetic")

    monkeypatch.setattr(sp.fcntl, "flock", interrupted)
    assert pair_of(directory.acquire_existing_writer_lock) == (StorageErrorCode.STORAGE_UNAVAILABLE,
                                                               "lock:interrupted")
    assert len(calls) == 1  # no retry

    def handler(fd, operation):
        raise KeyboardInterrupt

    monkeypatch.setattr(sp.fcntl, "flock", handler)
    with pytest.raises(KeyboardInterrupt):
        directory.acquire_existing_writer_lock()
    monkeypatch.undo()
    with directory.acquire_existing_writer_lock() as lock:  # nothing was left locked or open
        assert lock.held


@linux_only
def test_tl9_linux_no_descriptor_leak(chain):
    directory, path = chain

    def count():
        return len(os.listdir("/proc/self/fd"))

    start = count()
    for _ in range(20):
        assert pair_of(directory.acquire_existing_writer_lock) == ABSENT
    assert count() == start
    _create_lock_file(directory)
    start = count()
    for _ in range(20):
        directory.acquire_existing_writer_lock().release()
    with directory.acquire_writer_lock():
        for _ in range(20):
            assert pair_of(directory.acquire_existing_writer_lock)[0] is StorageErrorCode.LOCKED
    assert count() == start


STRESS_HELPER = r"""
import os, sys, time
from rig_sentinel.audit.safepath import AuditDirectory
from rig_sentinel.audit.storage_errors import StorageError, StorageErrorCode
root, name, token_dir, entry, rounds = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
token = os.path.join(token_dir, "holder")
with AuditDirectory.open(root) as audit:
    chain = audit.open_chain(name)
done = 0
deadline = time.monotonic() + 25
while done < rounds and time.monotonic() < deadline:
    try:
        lock = getattr(chain, entry)()
    except StorageError as error:
        if error.code is not StorageErrorCode.LOCKED:
            print("ERROR " + error.code.value + " " + error.path, flush=True)
            sys.exit(4)
        continue
    try:
        fd = os.open(token, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print("BOTH HELD", flush=True)
        sys.exit(5)
    os.close(fd)
    lock.verify_held()
    os.unlink(token)
    lock.release()
    done += 1
print("DONE " + str(done), flush=True)
sys.exit(0 if done == rounds else 6)
"""


@posix_only
def test_tl10_posix_stress_interleaving_with_the_default_writer_path(chain, audit_root, tmp_path):
    directory, path = chain
    _create_lock_file(directory)
    lock_identity = os.stat(os.path.join(path, LOCK_NAME)).st_ino
    procs = [subprocess.Popen(_command(STRESS_HELPER, audit_root, CHAIN, str(tmp_path), entry, "150"),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL)
             for entry in ("acquire_existing_writer_lock", "acquire_writer_lock")]
    outputs = []
    for proc in procs:
        try:
            out, err = proc.communicate(timeout=WAIT + 10)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate(timeout=WAIT)
        outputs.append((proc.returncode, out.strip(), err[-1000:]))
    assert [o[:2] for o in outputs] == [(0, "DONE 150"), (0, "DONE 150")], outputs
    assert os.stat(os.path.join(path, LOCK_NAME)).st_ino == lock_identity  # never recreated or replaced
    assert sorted(os.listdir(path)) == [LOCK_NAME]


HOLDER = r"""
import os, sys
from rig_sentinel.audit.safepath import AuditDirectory
root, name, entry = sys.argv[1], sys.argv[2], sys.argv[3]
with AuditDirectory.open(root) as audit:
    chain = audit.open_chain(name)
lock = getattr(chain, entry)()
print("HELD", flush=True)
sys.stdin.readline()
lock.release()
"""


@posix_only
@pytest.mark.parametrize("entry", ["acquire_writer_lock", "acquire_existing_writer_lock"])
def test_tl12_posix_parity_of_both_entry_points(chain, audit_root, entry):
    import fcntl

    directory, path = chain
    acquire = getattr(directory, entry)
    if entry == "acquire_existing_writer_lock":
        assert pair_of(acquire) == ABSENT  # the only intended difference: no creation
        _create_lock_file(directory)
    first = acquire()
    assert first.held and first.state is LockState.HELD
    for other in (directory.acquire_writer_lock, directory.acquire_existing_writer_lock):
        assert pair_of(other) == (StorageErrorCode.LOCKED, "lock:held")
    for number in (first._fd, first._dfd):
        assert fcntl.fcntl(number, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
    assert fcntl.fcntl(first._fd, fcntl.F_GETFL) & getattr(os, "O_ACCMODE", 3) == os.O_RDONLY
    first.verify_held()
    first.release()
    assert first.state is LockState.RELEASED
    assert pair_of(first.verify_held) == (StorageErrorCode.LOCK_INVALID, "lock:released")
    proc = subprocess.Popen(_command(HOLDER, audit_root, CHAIN, entry), stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert proc.stdout.readline().strip() == "HELD"
        for other in (directory.acquire_writer_lock, directory.acquire_existing_writer_lock):
            assert pair_of(other) == (StorageErrorCode.LOCKED, "lock:held")
    finally:
        proc.stdin.close()
        proc.wait(timeout=WAIT)
        proc.stdout.close()
        proc.stderr.close()
    assert proc.returncode == 0
    with acquire() as again:
        assert again.held


@posix_only
def test_tl13_posix_unsupported_flock_is_refused_with_zero_writes(chain, monkeypatch):
    directory, path = chain
    _create_lock_file(directory)
    before = snapshot(path)

    def unsupported(fd, operation):
        raise OSError(errno.ENOTSUP, "synthetic")

    monkeypatch.setattr(sp.fcntl, "flock", unsupported)
    assert pair_of(directory.acquire_existing_writer_lock) == (StorageErrorCode.UNSUPPORTED_FILESYSTEM,
                                                               "lock:unsupported")
    monkeypatch.undo()
    assert snapshot(path) == before


@posix_only
def test_tl14_tk_posix_closed_chain_and_platform_kind(audit_root):
    with AuditDirectory.open(audit_root) as audit:
        assert audit.platform_kind == "posix"
        directory = audit.open_chain(CHAIN, create=True)
    assert audit.platform_kind == "posix"  # after close
    assert directory.platform_kind == "posix"
    directory.close()
    assert directory.platform_kind == "posix"
    assert pair_of(directory.acquire_existing_writer_lock) == (StorageErrorCode.STORAGE_UNAVAILABLE,
                                                               "directory:closed")
    assert os.listdir(os.path.join(audit_root, CHAIN)) == []


# --- NTFS native: Windows refuses before any filesystem I/O -----------------------------------------------------


@pytest.fixture
def ntfs_base():
    import tempfile

    return tempfile.mkdtemp(prefix="c2l2-", dir=NTFS_DIR)


@ntfs_only
def test_ntfs_existing_writer_lock_is_refused_before_any_io(ntfs_base):
    root = os.path.join(ntfs_base, "audit")
    os.mkdir(root)
    os.mkdir(os.path.join(root, CHAIN))
    before = os.stat(os.path.join(root, CHAIN)).st_mtime_ns
    with AuditDirectory.open(root, windows_attestation=ATTESTED) as audit, audit.open_chain(CHAIN) as chain:
        with no_os_calls() as calls:
            problem = pair_of(chain.acquire_existing_writer_lock)
        assert problem == (StorageErrorCode.UNSUPPORTED_PLATFORM, "file:write-windows") and calls == []
    assert os.listdir(os.path.join(root, CHAIN)) == []
    assert os.stat(os.path.join(root, CHAIN)).st_mtime_ns == before
    assert "msvcrt" not in vars(sp)


@ntfs_only
def test_ntfs_platform_kind_is_nt_and_survives_close(ntfs_base):
    root = os.path.join(ntfs_base, "audit")
    os.mkdir(root)
    os.mkdir(os.path.join(root, CHAIN))
    with AuditDirectory.open(root, windows_attestation=ATTESTED) as audit:
        chain = audit.open_chain(CHAIN)
        with no_os_calls() as calls:
            assert audit.platform_kind == "nt" and chain.platform_kind == "nt"
        assert calls == []
    chain.close()
    with no_os_calls() as calls:
        assert audit.platform_kind == "nt" and chain.platform_kind == "nt"
    assert calls == []
