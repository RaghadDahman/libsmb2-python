"""Decoder for QUERY_DIRECTORY reply buffers ([MS-FSCC] 2.4).

libsmb2 hands the buffer back as raw bytes; this turns it into DirEntry tuples.
Times are raw FILETIME values (see libsmb2.unix_from_filetime).
"""
import struct
from collections import namedtuple
from typing import List

from . import constants as C

DirEntry = namedtuple(
    "DirEntry",
    "name file_attributes end_of_file allocation_size creation_time last_access_time last_write_time "
    "change_time file_index file_id ea_size short_name",
)

# class -> (offset of FileNameLength, offset of FileName)
_LAYOUT = {
    C.FILE_DIRECTORY_INFORMATION: (60, 64),
    C.FILE_FULL_DIRECTORY_INFORMATION: (60, 68),
    C.FILE_ID_BOTH_DIRECTORY_INFORMATION: (60, 104),
    C.FILE_ID_FULL_DIRECTORY_INFORMATION: (60, 80),
    C.FILE_NAMES_INFORMATION: (8, 12),
}


def decode_directory_buffer(buf: bytes, info_class: int = C.FILE_ID_BOTH_DIRECTORY_INFORMATION) -> List[DirEntry]:
    """Parse a QUERY_DIRECTORY reply buffer. Raises ValueError if it is malformed."""
    if info_class not in _LAYOUT:
        raise ValueError(f"unsupported directory information class 0x{info_class:02x}")
    len_off, name_off = _LAYOUT[info_class]
    buf = bytes(buf)
    entries: List[DirEntry] = []
    pos = 0
    while pos < len(buf):
        if len(buf) - pos < name_off:
            raise ValueError("truncated directory entry")
        nxt = struct.unpack_from("<I", buf, pos)[0]
        name_len = struct.unpack_from("<I", buf, pos + len_off)[0]
        if name_len % 2 or pos + name_off + name_len > len(buf):
            raise ValueError("directory entry name outside the buffer")
        name = buf[pos + name_off:pos + name_off + name_len].decode("utf-16-le")
        file_index = struct.unpack_from("<I", buf, pos + 4)[0]
        if info_class == C.FILE_NAMES_INFORMATION:
            entries.append(DirEntry(name, None, None, None, None, None, None, None, file_index, None, None, None))
        else:
            ct, at, wt, cht, eof, alloc, attrs = struct.unpack_from("<QQQQQQI", buf, pos + 8)
            ea = file_id = short = None
            if info_class == C.FILE_ID_BOTH_DIRECTORY_INFORMATION:
                ea = struct.unpack_from("<I", buf, pos + 64)[0]
                short_len = buf[pos + 68]
                short = buf[pos + 70:pos + 70 + min(short_len, 24)].decode("utf-16-le", "replace")
                file_id = struct.unpack_from("<Q", buf, pos + 96)[0]
            elif info_class == C.FILE_ID_FULL_DIRECTORY_INFORMATION:
                ea = struct.unpack_from("<I", buf, pos + 64)[0]
                file_id = struct.unpack_from("<Q", buf, pos + 72)[0]
            elif info_class == C.FILE_FULL_DIRECTORY_INFORMATION:
                ea = struct.unpack_from("<I", buf, pos + 64)[0]
            entries.append(DirEntry(name, attrs, eof, alloc, ct, at, wt, cht, file_index, file_id, ea, short))
        if nxt == 0:
            break
        if nxt < name_off or nxt % 4 or pos + nxt > len(buf):
            raise ValueError("invalid NextEntryOffset")
        pos += nxt
    return entries
