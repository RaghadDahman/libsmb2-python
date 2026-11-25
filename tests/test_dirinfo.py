"""QUERY_DIRECTORY buffer decoder and FILETIME helpers. Offline: no server needed."""
import struct

import pytest

import libsmb2
from libsmb2 import constants as C
from libsmb2.dirinfo import decode_directory_buffer


def _entry(cls, name, *, nxt=0, attrs=0x20, eof=5, alloc=4096, file_id=7, short="", ea=0):
    n = name.encode("utf-16-le")
    common = struct.pack("<IIQQQQQQI", nxt, 3, 1, 2, 3, 4, eof, alloc, attrs)
    if cls == C.FILE_NAMES_INFORMATION:
        return struct.pack("<III", nxt, 3, len(n)) + n
    if cls == C.FILE_DIRECTORY_INFORMATION:
        return common + struct.pack("<I", len(n)) + n
    if cls == C.FILE_FULL_DIRECTORY_INFORMATION:
        return common + struct.pack("<II", len(n), ea) + n
    if cls == C.FILE_ID_FULL_DIRECTORY_INFORMATION:
        return common + struct.pack("<IIIQ", len(n), ea, 0, file_id) + n
    sn = short.encode("utf-16-le")
    return (common + struct.pack("<IIBB", len(n), ea, len(sn), 0) + sn.ljust(24, b"\0")
            + b"\0\0" + struct.pack("<Q", file_id) + n)


def _chain(cls, names):
    out = b""
    for i, name in enumerate(names):
        e = _entry(cls, name, file_id=100 + i, short=name[:8], ea=9)
        e += b"\0" * (-len(e) % 8)
        if i < len(names) - 1:
            e = struct.pack("<I", len(e)) + e[4:]
        out += e
    return out


@pytest.mark.parametrize("cls", [C.FILE_DIRECTORY_INFORMATION, C.FILE_FULL_DIRECTORY_INFORMATION,
                                 C.FILE_ID_BOTH_DIRECTORY_INFORMATION, C.FILE_ID_FULL_DIRECTORY_INFORMATION,
                                 C.FILE_NAMES_INFORMATION])
def test_decode_each_class(cls):
    got = decode_directory_buffer(_chain(cls, [".", "a.txt", "ünï.txt"]), cls)
    assert [e.name for e in got] == [".", "a.txt", "ünï.txt"]
    if cls != C.FILE_NAMES_INFORMATION:
        assert (got[1].file_attributes, got[1].end_of_file, got[1].allocation_size) == (0x20, 5, 4096)
        assert (got[1].creation_time, got[1].last_write_time) == (1, 3)
    if cls in (C.FILE_ID_BOTH_DIRECTORY_INFORMATION, C.FILE_ID_FULL_DIRECTORY_INFORMATION):
        assert [e.file_id for e in got] == [100, 101, 102]
    if cls == C.FILE_ID_BOTH_DIRECTORY_INFORMATION:
        assert got[1].short_name == "a.txt"


def test_empty_buffer_and_errors():
    assert decode_directory_buffer(b"") == []
    with pytest.raises(ValueError):
        decode_directory_buffer(b"\0" * 10)                                    # truncated
    with pytest.raises(ValueError):
        decode_directory_buffer(_chain(C.FILE_ID_BOTH_DIRECTORY_INFORMATION, ["abc"])[:108])   # name cut off
    with pytest.raises(ValueError):
        decode_directory_buffer(b"\0" * 200, 0x55)                              # unknown class
    bad_next = bytearray(_chain(C.FILE_ID_BOTH_DIRECTORY_INFORMATION, ["a", "b"]))
    struct.pack_into("<I", bad_next, 0, 10_000)
    with pytest.raises(ValueError):
        decode_directory_buffer(bytes(bad_next))


def test_filetime_roundtrip():
    assert libsmb2.filetime_from_unix(0) == 116444736000000000
    assert libsmb2.filetime_from_unix(1600000000.0) == 132444736000000000
    assert libsmb2.unix_from_filetime(132444736000000000) == 1600000000.0
    t = 1700000000.123456
    assert abs(libsmb2.unix_from_filetime(libsmb2.filetime_from_unix(t)) - t) < 1e-6


def test_unsupported_query_info_class_is_rejected_offline():
    s = libsmb2.Session()
    with pytest.raises(OSError):          # not connected: refused before anything is queued
        s.query_info(bytes(16), C.FILE_ALL_INFORMATION)
