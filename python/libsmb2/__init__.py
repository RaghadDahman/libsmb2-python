"""Python bindings for libsmb2 (SMB2/3 client library).

Two levels of API on one Session:

* file helpers: read_file, write_file, stat, listdir, mkdir, rmdir, unlink, rename
* raw requests: create (with create contexts), close, notify, ioctl, lock, echo, each
  available blocking (``create``) or as a Request (``create_async``)

A Session is not thread safe: use one per thread.
"""
import errno as _errno
import struct as _struct
from collections import namedtuple as _namedtuple
from typing import Iterable, List, Optional, Sequence, Tuple, Union

from . import constants
from . import createctx
from .constants import *  # noqa: F401,F403  (re-exported for convenience)
from ._libsmb2 import Session as _Session

__all__ = ["Session", "Request", "SMBError", "NotifyOverflow", "CreateResult", "Change", "constants", "createctx"]


class SMBError(OSError):
    """An SMB request failed. errno is mapped from the NT status, which is kept in nt_status."""

    def __init__(self, err: int, message: str, nt_status: int = 0):
        super().__init__(err, message)
        self.nt_status = nt_status


class NotifyOverflow(SMBError):
    """STATUS_NOTIFY_ENUM_DIR: the server's change buffer overflowed. Re-enumerate the directory."""


Change = _namedtuple("Change", "action name")

_CreateFields = _namedtuple(
    "_CreateFields",
    "file_id create_action oplock_level flags creation_time last_access_time last_write_time change_time "
    "allocation_size end_of_file file_attributes contexts")


class CreateResult(_CreateFields):
    """Reply to CREATE. Times are raw FILETIME values. `contexts` holds the reply's create contexts."""

    __slots__ = ()

    def parse_contexts(self) -> List[Tuple[bytes, bytes]]:
        return createctx.parse_contexts(self.contexts)


def _smb_path(path: str) -> str:
    """SMB wants backslashes and no leading separator. '' is the share root."""
    return path.replace("/", "\\").lstrip("\\")


# OSError only picks FileNotFoundError, PermissionError, ... when it is built directly; a subclass has
# to inherit from them explicitly so `except FileNotFoundError` works for SMB failures too.
_BUILTIN_BY_ERRNO = {
    _errno.ENOENT: FileNotFoundError,
    _errno.EEXIST: FileExistsError,
    _errno.EACCES: PermissionError,
    _errno.EPERM: PermissionError,
    _errno.ENOTDIR: NotADirectoryError,
    _errno.EISDIR: IsADirectoryError,
    _errno.ETIMEDOUT: TimeoutError,
    _errno.ECONNRESET: ConnectionResetError,
    _errno.ECONNREFUSED: ConnectionRefusedError,
}
_exc_cache = {}


def _exception_class(err: int, base=SMBError):
    builtin = _BUILTIN_BY_ERRNO.get(err)
    if builtin is None:
        return base
    key = (base, builtin)
    if key not in _exc_cache:
        _exc_cache[key] = type("SMB" + builtin.__name__, (base, builtin), {})
    return _exc_cache[key]


def _raise(r: dict):
    base = NotifyOverflow if r["status"] == constants.STATUS_NOTIFY_ENUM_DIR else SMBError
    err = r["errno"] or _errno.EIO
    raise _exception_class(err, base)(err, r["message"] or f"status 0x{r['status']:08x}", r["status"])


class Request:
    """One outstanding request. Nothing happens on the wire until the session is serviced:
    call wait() / result(), or Session.poll()."""

    def __init__(self, session: "Session", request_id: int, convert):
        self._session = session
        self._id = request_id
        self._convert = convert
        self._result = None
        self._taken = False

    @property
    def id(self) -> int:
        return self._id

    @property
    def done(self) -> bool:
        return self._taken or self._session.is_done(self._id)

    def wait(self, timeout: Optional[float] = None) -> bool:
        """Service the session until this request completes. timeout is in seconds (None = forever)."""
        if self._taken:
            return True
        return self._session.wait(self._id, -1 if timeout is None else int(timeout * 1000))

    def result(self, timeout: Optional[float] = None):
        """Wait, then return the converted reply or raise SMBError. Raises TimeoutError on timeout."""
        if not self._taken:
            if not self.wait(timeout):
                raise TimeoutError("request did not complete in time")
            self._result = self._session.take(self._id)
            self._taken = True
        r = self._result
        if r["status"] != 0:
            _raise(r)
        return self._convert(r)

    def cancel(self) -> None:
        """Ask the server to cancel. The request still completes, normally with STATUS_CANCELLED."""
        if not self._taken and not self._session.is_done(self._id):
            self._session.submit_cancel(self._id)


class Session(_Session):
    """An SMB2/3 session on one share.

        with Session() as s:
            s.connect("server.example.com", "share", "user", "password")
            h = s.create("hello.txt", desired_access=GENERIC_READ, disposition=FILE_OPEN)
            s.close(h.file_id)
    """

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.disconnect()
        return False

    # ------------------------------------------------------------------ create / close
    def create_async(self, path: str = "", *, desired_access: int = constants.FILE_READ_DATA | constants.FILE_READ_ATTRIBUTES,
                     file_attributes: int = 0, share_access: int = constants.FILE_SHARE_ALL,
                     disposition: int = constants.FILE_OPEN, options: int = 0,
                     oplock: int = constants.OPLOCK_NONE, impersonation: int = 2,
                     contexts: Union[bytes, "createctx.ContextBuilder", None] = None) -> Request:
        """Queue a CREATE. `contexts` is encoded bytes or a ContextBuilder."""
        if isinstance(contexts, createctx.ContextBuilder):
            contexts = contexts.build()
        rid = self.submit_create(_smb_path(path), desired_access, file_attributes, share_access, disposition,
                                 options, oplock, impersonation, bytes(contexts or b""))
        return Request(self, rid, lambda r: CreateResult(
            r["file_id"], r["create_action"], r["oplock_level"], r["flags"], r["creation_time"],
            r["last_access_time"], r["last_write_time"], r["change_time"], r["allocation_size"],
            r["end_of_file"], r["file_attributes"], r["contexts"]))

    def create(self, path: str = "", *, timeout: Optional[float] = None, **kwargs) -> CreateResult:
        """Blocking CREATE. See create_async for the keyword arguments."""
        return self.create_async(path, **kwargs).result(timeout)

    def open_directory(self, path: str = "") -> CreateResult:
        """Open a directory handle (the share root by default), for notify or listing."""
        return self.create(path, desired_access=constants.FILE_LIST_DIRECTORY | constants.FILE_READ_ATTRIBUTES
                           | constants.SYNCHRONIZE, options=constants.FILE_DIRECTORY_FILE)

    def close_async(self, file_id: bytes) -> Request:
        return Request(self, self.submit_close(file_id, 0), lambda r: None)

    def close(self, file_id: bytes, timeout: Optional[float] = None) -> None:
        """CLOSE a handle returned by create(). (disconnect() closes the whole session.)"""
        self.close_async(file_id).result(timeout)

    # ------------------------------------------------------------------ change notify
    def notify_async(self, file_id: bytes, *, filter: int = constants.NOTIFY_CHANGE_ALL, watch_tree: bool = False,
                     output_len: int = 65536) -> Request:
        """Queue CHANGE_NOTIFY on a directory handle. Completes when something changes.
        Note: a session timeout set with set_timeout() also applies to this request."""
        rid = self.submit_notify(file_id, constants.WATCH_TREE if watch_tree else 0, filter, output_len)
        return Request(self, rid, lambda r: [Change(a, n) for a, n in r["changes"]])

    def notify(self, file_id: bytes, *, timeout: Optional[float] = None, **kwargs) -> List[Change]:
        """Wait for changes on a directory handle. Returns [] on timeout, after cancelling the request.
        Raises NotifyOverflow if the server's buffer overflowed (re-list the directory)."""
        req = self.notify_async(file_id, **kwargs)
        if req.wait(timeout):
            return req.result()
        req.cancel()
        req.wait(5)                       # let the CANCELLED reply arrive so the id is released
        try:
            req.result(0)
        except SMBError as e:
            if e.nt_status != constants.STATUS_CANCELLED:
                raise
        return []

    # ------------------------------------------------------------------ ioctl
    def ioctl_async(self, file_id: bytes, ctl_code: int, data: bytes = b"", *, max_output: int = 0,
                    fsctl: bool = True) -> Request:
        """Queue an IOCTL/FSCTL. max_output=0 lets libsmb2 choose; it never sends exactly 0 (see README)."""
        rid = self.submit_ioctl(file_id, ctl_code, bytes(data), max_output, constants.IOCTL_IS_FSCTL if fsctl else 0)
        return Request(self, rid, lambda r: r["output"])

    def ioctl(self, file_id: bytes, ctl_code: int, data: bytes = b"", *, timeout: Optional[float] = None, **kw) -> bytes:
        """Blocking IOCTL. Returns the output buffer."""
        return self.ioctl_async(file_id, ctl_code, data, **kw).result(timeout)

    def request_resiliency(self, file_id: bytes, timeout_ms: int = 30000) -> None:
        """FSCTL_LMR_REQUEST_RESILIENCY: ask the server to keep the handle for timeout_ms after a network drop.
        Samba does not implement this FSCTL (it answers INVALID_DEVICE_REQUEST); Windows does."""
        self.ioctl(file_id, constants.FSCTL_LMR_REQUEST_RESILIENCY, _struct.pack("<II", timeout_ms, 0))

    # ------------------------------------------------------------------ lock
    def lock_async(self, file_id: bytes, locks: Iterable[Tuple[int, int, int]], *, sequence_number: int = 0,
                   sequence_index: int = 0) -> Request:
        """Queue LOCK. locks is [(offset, length, flags)]; flags are LOCKFLAG_* (shared or exclusive, optionally
        FAIL_IMMEDIATELY; UNLOCK must not be mixed with the others)."""
        return Request(self, self.submit_lock(file_id, list(locks), sequence_number, sequence_index), lambda r: None)

    def lock(self, file_id: bytes, locks: Iterable[Tuple[int, int, int]], *, timeout: Optional[float] = None, **kw) -> None:
        self.lock_async(file_id, locks, **kw).result(timeout)

    def unlock(self, file_id: bytes, ranges: Iterable[Tuple[int, int]], *, timeout: Optional[float] = None) -> None:
        """Release byte ranges given as [(offset, length)]."""
        self.lock(file_id, [(o, n, constants.LOCKFLAG_UNLOCK) for o, n in ranges], timeout=timeout)

    # ------------------------------------------------------------------ misc
    def echo(self, timeout: Optional[float] = None) -> None:
        """Round trip to the server (keep-alive)."""
        Request(self, self.submit_echo(), lambda r: None).result(timeout)
