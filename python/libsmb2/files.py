"""File-like objects on top of Session handle reads and writes."""
import errno
import io
from typing import Optional

from . import constants as C


def parse_mode(mode: str):
    """Validate a builtin-style mode string. Returns (kind, readable, writable, binary)."""
    if set(mode) - set("rwaxbt+") or len(set(mode)) != len(mode):
        raise ValueError(f"invalid mode: {mode!r}")
    kinds = [c for c in mode if c in "rwax"]
    if len(kinds) != 1:
        raise ValueError("mode must have exactly one of 'r', 'w', 'a' or 'x'")
    if "b" in mode and "t" in mode:
        raise ValueError("can't have text and binary mode at once")
    plus = "+" in mode
    kind = kinds[0]
    return kind, kind == "r" or plus, kind in "wax" or plus, "b" in mode


def access_for(readable: bool, writable: bool) -> int:
    access = C.FILE_READ_ATTRIBUTES
    if readable:
        access |= C.FILE_READ_DATA
    if writable:
        access |= C.FILE_WRITE_DATA | C.FILE_APPEND_DATA | C.FILE_WRITE_ATTRIBUTES
    return access


DISPOSITION = {"r": C.FILE_OPEN, "w": C.FILE_OVERWRITE_IF, "a": C.FILE_OPEN_IF, "x": C.FILE_CREATE}


class SMBFile(io.RawIOBase):
    """An open file on the server. Use Session.open() rather than building one directly.

    Reads and writes are split into pipelined requests. Seeking relative to the end asks the server for
    the current size. In append mode every write goes to the current end of the file.
    """

    def __init__(self, session, file_id: bytes, *, name: str, mode: str, readable: bool, writable: bool,
                 append: bool = False):
        super().__init__()
        self._s = session
        self._fid = file_id
        self.name = name
        self.mode = mode
        self._readable = readable
        self._writable = writable
        self._append = append
        self._pos = 0
        self._closed_handle = False
        if append:
            self._pos = self._size()

    # -- capabilities
    def readable(self) -> bool:
        return self._readable

    def writable(self) -> bool:
        return self._writable

    def seekable(self) -> bool:
        return True

    @property
    def file_id(self) -> bytes:
        """The raw 16-byte handle, for use with the Session's raw requests."""
        return self._fid

    def _size(self) -> int:
        return self._s.query_info(self._fid, C.FILE_STANDARD_INFORMATION)["end_of_file"]

    def _check(self, need_read=False, need_write=False):
        if self.closed:
            raise ValueError("I/O operation on closed file")
        if need_read and not self._readable:
            raise io.UnsupportedOperation("not readable")
        if need_write and not self._writable:
            raise io.UnsupportedOperation("not writable")

    # -- reading
    def readinto(self, b) -> int:
        self._check(need_read=True)
        view = memoryview(b).cast("B")
        if len(view) == 0:
            return 0
        data = self._s.read_range(self._fid, self._pos, len(view))
        view[:len(data)] = data
        self._pos += len(data)
        return len(data)

    def readall(self) -> bytes:
        self._check(need_read=True)
        block = 8 << 20
        parts = []
        while True:
            data = self._s.read_range(self._fid, self._pos, block)
            if not data:
                break
            self._pos += len(data)
            parts.append(data)
            if len(data) < block:        # read_range only comes back short at end of file
                break
        return b"".join(parts)

    # -- writing
    def write(self, b) -> int:
        self._check(need_write=True)
        data = bytes(b)
        if not data:
            return 0
        if self._append:
            self._pos = self._size()
        self._s.write_range(self._fid, self._pos, data)
        self._pos += len(data)
        return len(data)

    def truncate(self, size: Optional[int] = None) -> int:
        self._check(need_write=True)
        if size is None:
            size = self._pos
        if size < 0:
            raise ValueError("negative size")
        self._s.set_end_of_file(self._fid, size)
        return size

    def flush(self) -> None:
        if not self.closed and self._writable:
            self._s.flush(self._fid)

    # -- position
    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        self._check()
        if whence == io.SEEK_SET:
            pos = offset
        elif whence == io.SEEK_CUR:
            pos = self._pos + offset
        elif whence == io.SEEK_END:
            pos = self._size() + offset
        else:
            raise ValueError(f"invalid whence ({whence}, should be 0, 1 or 2)")
        if pos < 0:
            raise ValueError("negative seek position")
        self._pos = pos
        return pos

    def tell(self) -> int:
        self._check()
        return self._pos

    # -- lifecycle
    def close(self) -> None:
        if self.closed:
            return
        try:
            super().close()                          # flushes
        finally:
            if not self._closed_handle:
                self._closed_handle = True
                try:
                    self._s.close(self._fid)
                except OSError as e:
                    if e.errno not in (errno.ENOTCONN, errno.ECONNRESET):
                        raise
