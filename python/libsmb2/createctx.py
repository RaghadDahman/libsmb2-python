"""Create-context encoder and decoder ([MS-SMB2] 2.2.13.2).

Upstream libsmb2 takes and returns create contexts as raw bytes. This module builds
those bytes and parses them. It is pure Python and needs no server.

    ctx = (ContextBuilder()
           .lease(key, LEASE_READ_CACHING | LEASE_HANDLE_CACHING)
           .durable_v2(guid, timeout_ms=60000, persistent=False)
           .maximal_access()
           .build())
    result = session.create("file.txt", contexts=ctx)
    for name, data in parse_contexts(result.contexts):
        ...
"""
import struct
from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple

from .constants import LEASE_FLAG_PARENT_LEASE_KEY_SET

# Context names (the 4-byte tag).
LEASE = b"RqLs"
DURABLE_V1_REQUEST = b"DHnQ"
DURABLE_V1_RECONNECT = b"DHnC"
DURABLE_V2_REQUEST = b"DH2Q"
DURABLE_V2_RECONNECT = b"DH2C"
MAXIMAL_ACCESS = b"MxAc"
QUERY_ON_DISK_ID = b"QFid"
ALLOCATION_SIZE = b"AlSi"
TIMEWARP = b"TWrp"
SECURITY_DESCRIPTOR = b"SecD"

DURABLE_FLAG_PERSISTENT = 0x00000002

_HEADER = struct.Struct("<IHHHHI")   # Next, NameOffset, NameLength, Reserved, DataOffset, DataLength
_NAME_OFFSET = 16
_DATA_OFFSET = 24                    # header (16) + 4-byte name padded to 8


def _pad8(n: int) -> int:
    return (n + 7) & ~7


def _check(name: str, value: bytes, size: int) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != size:
        raise ValueError(f"{name} must be exactly {size} bytes")
    return bytes(value)


class ContextBuilder:
    """Collects create contexts and encodes them as one chain."""

    def __init__(self) -> None:
        self._items: List[Tuple[bytes, bytes]] = []

    def add(self, name: bytes, data: bytes = b"") -> "ContextBuilder":
        """Add any context from its 4-byte name and an already-encoded payload."""
        if len(name) != 4:
            raise ValueError("context name must be 4 bytes")
        self._items.append((bytes(name), bytes(data)))
        return self

    def lease(self, key: bytes, state: int, flags: int = 0, duration: int = 0,
              parent_key: Optional[bytes] = None, epoch: int = 0, version: int = 2) -> "ContextBuilder":
        """Request a lease (RqLs). version=1 is 32 bytes, version=2 adds parent key and epoch (52 bytes)."""
        key = _check("lease key", key, 16)
        if version == 1:
            return self.add(LEASE, struct.pack("<16sIIQ", key, state, flags, duration))
        if version != 2:
            raise ValueError("lease version must be 1 or 2")
        if parent_key is None:
            parent_key = bytes(16)
        else:
            flags |= LEASE_FLAG_PARENT_LEASE_KEY_SET
        return self.add(LEASE, struct.pack("<16sIIQ16sHH", key, state, flags, duration,
                                           _check("parent key", parent_key, 16), epoch, 0))

    def durable_v2(self, create_guid: bytes, timeout_ms: int = 0, persistent: bool = False) -> "ContextBuilder":
        """Request a durable handle (DH2Q)."""
        flags = DURABLE_FLAG_PERSISTENT if persistent else 0
        return self.add(DURABLE_V2_REQUEST, struct.pack("<IIQ16s", timeout_ms, flags, 0,
                                                       _check("create guid", create_guid, 16)))

    def durable_v2_reconnect(self, file_id: bytes, create_guid: bytes, persistent: bool = False) -> "ContextBuilder":
        """Reconnect a durable handle (DH2C)."""
        flags = DURABLE_FLAG_PERSISTENT if persistent else 0
        return self.add(DURABLE_V2_RECONNECT, struct.pack("<16s16sI", _check("file id", file_id, 16),
                                                         _check("create guid", create_guid, 16), flags))

    def durable_v1(self) -> "ContextBuilder":
        """Request a durable handle, original form (DHnQ)."""
        return self.add(DURABLE_V1_REQUEST, bytes(16))

    def durable_v1_reconnect(self, file_id: bytes) -> "ContextBuilder":
        """Reconnect a durable handle, original form (DHnC)."""
        return self.add(DURABLE_V1_RECONNECT, _check("file id", file_id, 16))

    def maximal_access(self, timestamp: Optional[int] = None) -> "ContextBuilder":
        """Ask for the caller's maximal access (MxAc). The optional timestamp is a FILETIME."""
        return self.add(MAXIMAL_ACCESS, b"" if timestamp is None else struct.pack("<Q", timestamp))

    def query_on_disk_id(self) -> "ContextBuilder":
        """Ask for the on-disk file id (QFid)."""
        return self.add(QUERY_ON_DISK_ID)

    def allocation_size(self, size: int) -> "ContextBuilder":
        """Set the initial allocation size (AlSi)."""
        return self.add(ALLOCATION_SIZE, struct.pack("<Q", size))

    def timewarp(self, filetime: int) -> "ContextBuilder":
        """Open a previous version of the file (TWrp). filetime is a 64-bit FILETIME."""
        return self.add(TIMEWARP, struct.pack("<Q", filetime))

    def security_descriptor(self, descriptor: bytes) -> "ContextBuilder":
        """Set the security descriptor (SecD) from an already-encoded SECURITY_DESCRIPTOR."""
        return self.add(SECURITY_DESCRIPTOR, descriptor)

    def build(self) -> bytes:
        """Encode the chain. Returns b'' if nothing was added."""
        out = bytearray()
        last = len(self._items) - 1
        for i, (name, data) in enumerate(self._items):
            size = _DATA_OFFSET + _pad8(len(data))
            # DataOffset is 0 when there is no payload.
            hdr = _HEADER.pack(0 if i == last else size, _NAME_OFFSET, 4, 0,
                               _DATA_OFFSET if data else 0, len(data))
            out += hdr + name + bytes(4) + data + bytes(_pad8(len(data)) - len(data))
        return bytes(out)


def parse_contexts(buf: bytes) -> List[Tuple[bytes, bytes]]:
    """Split an encoded chain into [(name, data), ...]. Raises ValueError if malformed."""
    buf = bytes(buf)
    out: List[Tuple[bytes, bytes]] = []
    pos = 0
    while pos < len(buf):
        if len(buf) - pos < _HEADER.size:
            raise ValueError("truncated create context header")
        nxt, name_off, name_len, _res, data_off, data_len = _HEADER.unpack_from(buf, pos)
        end = pos + nxt if nxt else len(buf)
        if nxt and (nxt < _HEADER.size or nxt % 8 or end > len(buf)):
            raise ValueError("invalid create context Next offset")
        if name_len == 0 or name_off < _HEADER.size or name_off + name_len > end - pos:
            raise ValueError("create context name outside the context")
        name = buf[pos + name_off:pos + name_off + name_len]
        data = b""
        if data_len:
            if data_off < _HEADER.size or data_off + data_len > end - pos:
                raise ValueError("create context data outside the context")
            data = buf[pos + data_off:pos + data_off + data_len]
        out.append((name, data))
        if not nxt:
            break
        pos = end
    return out


def find_context(contexts: Iterable[Tuple[bytes, bytes]], name: bytes) -> Optional[bytes]:
    """Return the payload of the first context called `name`, or None."""
    for n, d in contexts:
        if n == name:
            return d
    return None


@dataclass
class Lease:
    key: bytes
    state: int
    flags: int
    duration: int
    parent_key: Optional[bytes]
    epoch: int
    version: int


def decode_lease(data: bytes) -> Lease:
    """Decode an RqLs reply payload (version 1: 32 bytes, version 2: 52 bytes)."""
    if len(data) == 32:
        key, state, flags, duration = struct.unpack("<16sIIQ", data)
        return Lease(key, state, flags, duration, None, 0, 1)
    if len(data) == 52:
        key, state, flags, duration, parent, epoch, _ = struct.unpack("<16sIIQ16sHH", data)
        return Lease(key, state, flags, duration, parent, epoch, 2)
    raise ValueError(f"lease payload must be 32 or 52 bytes, got {len(data)}")


def decode_maximal_access(data: bytes) -> Tuple[int, int]:
    """Decode an MxAc reply into (query_status, maximal_access)."""
    if len(data) != 8:
        raise ValueError("MxAc reply must be 8 bytes")
    return struct.unpack("<II", data)


def decode_query_on_disk_id(data: bytes) -> Tuple[int, int]:
    """Decode a QFid reply into (disk_file_id, volume_id)."""
    if len(data) != 32:
        raise ValueError("QFid reply must be 32 bytes")
    disk, volume = struct.unpack_from("<QQ", data)
    return disk, volume


def decode_durable_v2(data: bytes) -> Tuple[int, int]:
    """Decode a DH2Q reply into (timeout_ms, flags)."""
    if len(data) != 8:
        raise ValueError("DH2Q reply must be 8 bytes")
    return struct.unpack("<II", data)
