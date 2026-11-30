"""Zone-wide exclusive writer and durable uncertain-operation fence.

All production DNS mutations must use the same private directory on RU188.
No CLI or production deployment here. A retained fence is deliberately not
cleared by elapsed time or by a matching snapshot: a remote operation may
still be pending. Terminal operation recovery is a separate step.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat

ROOT = Path("/root/mnebyvpn-controller/dns-writer")
LOCK = "mnebyvpn.site.lock"
PENDING = "mnebyvpn.site.pending"
OPERATION = "mnebyvpn.site.operation.json"


class WriterError(RuntimeError):
    pass


def private(meta, *, directory=False):
    return ((stat.S_ISDIR(meta.st_mode) if directory else
             stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
            and meta.st_uid == os.geteuid() and not meta.st_mode & 0o077)


@contextmanager
def locked(root):
    root = Path(root)
    if not root.is_absolute() or root.resolve() != root:
        raise WriterError("Expected a canonical private writer directory")
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if not private(os.fstat(directory), directory=True):
            raise WriterError("Unsafe writer directory")
        lock = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW |
                       os.O_CLOEXEC | os.O_NONBLOCK, 0o600, dir_fd=directory)
        try:
            if not private(os.fstat(lock)):
                raise WriterError("Unsafe writer lock")
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield None
                return
            yield directory
        finally:
            os.close(lock)
    finally:
        os.close(directory)


def fenced(directory):
    try:
        meta = os.stat(PENDING, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not private(meta):
        raise WriterError("Unsafe pending marker")
    return True


def arm(directory):
    fd = os.open(PENDING, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
    try:
        os.write(fd, b"unresolved DNS write\n")
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(directory)


def save_operation(directory, context):
    raw = json.dumps(context, sort_keys=True, separators=(",", ":")).encode()
    if len(raw) > 8192:
        raise WriterError("Oversized operation journal")
    fd = os.open(OPERATION, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
    finally:
        # Even a partially written file must leave the pending marker intact.
        os.fsync(directory)


def read_operation(directory):
    try:
        fd = os.open(OPERATION, os.O_RDONLY | os.O_NOFOLLOW |
                     os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        meta = os.fstat(fd)
        if not private(meta) or not 1 <= meta.st_size <= 8192:
            raise WriterError("Unsafe operation journal")
        with os.fdopen(os.dup(fd), "rb") as source:
            raw = source.read(8193)
        if len(raw) != meta.st_size:
            raise WriterError("Changed operation journal")
        try:
            context = json.loads(raw)
        except ValueError:
            raise WriterError("Invalid operation journal") from None
        if not isinstance(context, dict):
            raise WriterError("Invalid operation journal")
        return context
    finally:
        os.close(fd)


def clear(directory):
    # Crash between unlink operations conservatively leaves the pending fence.
    try:
        os.unlink(OPERATION, dir_fd=directory)
    except FileNotFoundError:
        pass
    os.fsync(directory)
    os.unlink(PENDING, dir_fd=directory)
    os.fsync(directory)


def guarded_add(adapter, country, fleet_root, intent_root, *, root=ROOT):
    with locked(root) as directory:
        if directory is None:
            return {"status": "WAIT_LOCK", "authoritative_verified": False,
                    "published": False, "write_attempted": False}
        pending = fenced(directory)
        context = read_operation(directory)
        if pending:
            if context is not None and hasattr(adapter, "_recover_operation"):
                result = adapter._recover_operation(country, fleet_root, intent_root, context)
                if result.get("status") == "API_MATCHED":
                    clear(directory)
                return result
            return {"status": "WAIT_PROVIDER", "authoritative_verified": False,
                    "published": False, "write_attempted": False}
        if context is not None:
            raise WriterError("Operation journal without pending marker")
        armed = False

        def before_write():
            nonlocal armed
            arm(directory)
            armed = True

        def remember_operation(context):
            if not armed:
                raise WriterError("Operation received before write fence")
            save_operation(directory, context)

        result = adapter._add_from_inventory(country, fleet_root, intent_root,
                                             before_write=before_write,
                                             remember_operation=remember_operation)
        if armed and result.get("status") == "API_MATCHED":
            clear(directory)
        return result
