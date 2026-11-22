"""Create-context codec tests. Pure Python: no server needed."""
import struct

import pytest

from libsmb2 import createctx as X
from libsmb2 import constants as C

KEY = bytes(range(16))


def test_empty_payload_context_exact_bytes():
    # MxAc request without a timestamp: 16-byte header, name padded to 8, no data.
    expected = bytes.fromhex(
        "00000000"      # Next = 0 (last)
        "1000" "0400"   # NameOffset 16, NameLength 4
        "0000" "0000"   # Reserved, DataOffset 0 (no data)
        "00000000"      # DataLength 0
    ) + b"MxAc" + bytes(4)
    assert X.ContextBuilder().maximal_access().build() == expected


def test_durable_v2_exact_bytes():
    expected = bytes.fromhex(
        "00000000" "1000" "0400" "0000" "1800" "20000000"   # header: data at 24, 32 bytes
    ) + b"DH2Q" + bytes(4) + bytes.fromhex(
        "60ea0000"                          # Timeout 60000 ms
        "00000000"                          # Flags (not persistent)
        "0000000000000000"                  # Reserved
        "000102030405060708090a0b0c0d0e0f"  # CreateGuid
    )
    assert X.ContextBuilder().durable_v2(KEY, 60000).build() == expected


def test_chain_links_and_alignment():
    buf = (X.ContextBuilder()
           .lease(KEY, C.LEASE_READ_CACHING | C.LEASE_HANDLE_CACHING)   # 52-byte payload -> padded to 56
           .durable_v2(KEY, 1000)
           .maximal_access()
           .build())
    assert len(buf) % 8 == 0
    assert struct.unpack_from("<I", buf, 0)[0] == 24 + 56         # first Next
    assert struct.unpack_from("<I", buf, 80)[0] == 24 + 32        # second Next
    assert struct.unpack_from("<I", buf, 80 + 56)[0] == 0         # last Next is 0
    names = [n for n, _ in X.parse_contexts(buf)]
    assert names == [X.LEASE, X.DURABLE_V2_REQUEST, X.MAXIMAL_ACCESS]


def test_empty_builder_is_empty_bytes():
    assert X.ContextBuilder().build() == b""
    assert X.parse_contexts(b"") == []


def test_lease_v2_roundtrip_and_parent_flag():
    parent = bytes(range(16, 32))
    buf = X.ContextBuilder().lease(KEY, 7, flags=0, duration=5, parent_key=parent, epoch=9).build()
    (name, data), = X.parse_contexts(buf)
    assert name == X.LEASE and len(data) == 52
    lease = X.decode_lease(data)
    assert (lease.key, lease.state, lease.duration, lease.parent_key, lease.epoch, lease.version) == \
        (KEY, 7, 5, parent, 9, 2)
    assert lease.flags & C.LEASE_FLAG_PARENT_LEASE_KEY_SET


def test_lease_v1_roundtrip():
    (name, data), = X.parse_contexts(X.ContextBuilder().lease(KEY, 3, version=1).build())
    assert len(data) == 32
    lease = X.decode_lease(data)
    assert lease.version == 1 and lease.parent_key is None and lease.state == 3


def test_other_encoders_payload_sizes():
    b = X.ContextBuilder()
    b.durable_v2_reconnect(KEY, KEY, persistent=True)
    b.durable_v1()
    b.durable_v1_reconnect(KEY)
    b.query_on_disk_id()
    b.allocation_size(4096)
    b.timewarp(132000000000000000)
    b.security_descriptor(b"\x01\x00\x04\x80" + bytes(16))
    got = dict(X.parse_contexts(b.build()))
    assert len(got[X.DURABLE_V2_RECONNECT]) == 36
    assert struct.unpack_from("<I", got[X.DURABLE_V2_RECONNECT], 32)[0] == X.DURABLE_FLAG_PERSISTENT
    assert got[X.DURABLE_V1_REQUEST] == bytes(16)
    assert got[X.DURABLE_V1_RECONNECT] == KEY
    assert got[X.QUERY_ON_DISK_ID] == b""
    assert struct.unpack("<Q", got[X.ALLOCATION_SIZE]) == (4096,)
    assert struct.unpack("<Q", got[X.TIMEWARP]) == (132000000000000000,)
    assert len(got[X.SECURITY_DESCRIPTOR]) == 20


def test_reply_decoders():
    assert X.decode_maximal_access(struct.pack("<II", 0, 0x1f01ff)) == (0, 0x1f01ff)
    assert X.decode_query_on_disk_id(struct.pack("<QQ16x", 11, 22)) == (11, 22)
    assert X.decode_durable_v2(struct.pack("<II", 60000, 2)) == (60000, 2)
    for fn, bad in ((X.decode_maximal_access, b"\0" * 7), (X.decode_query_on_disk_id, b"\0" * 31),
                    (X.decode_durable_v2, b""), (X.decode_lease, b"\0" * 40)):
        with pytest.raises(ValueError):
            fn(bad)


def test_find_context():
    ctxs = X.parse_contexts(X.ContextBuilder().maximal_access().allocation_size(1).build())
    assert X.find_context(ctxs, X.ALLOCATION_SIZE) == struct.pack("<Q", 1)
    assert X.find_context(ctxs, X.LEASE) is None


@pytest.mark.parametrize("bad", [
    b"\0" * 10,                                                   # shorter than a header
    struct.pack("<IHHHHI", 12, 16, 4, 0, 0, 0) + b"MxAc" + bytes(4),   # Next below header size
    struct.pack("<IHHHHI", 20, 16, 4, 0, 0, 0) + b"MxAc" + bytes(4),   # Next not 8-aligned
    struct.pack("<IHHHHI", 64, 16, 4, 0, 0, 0) + b"MxAc" + bytes(4),   # Next past the buffer
    struct.pack("<IHHHHI", 0, 16, 40, 0, 0, 0) + b"MxAc" + bytes(4),   # name runs past the context
    struct.pack("<IHHHHI", 0, 16, 4, 0, 24, 99) + b"DH2Q" + bytes(4),  # data runs past the context
    struct.pack("<IHHHHI", 0, 16, 0, 0, 0, 0) + bytes(8),              # empty name
])
def test_parse_rejects_malformed(bad):
    with pytest.raises(ValueError):
        X.parse_contexts(bad)


def test_builder_validation():
    with pytest.raises(ValueError):
        X.ContextBuilder().add(b"abc")
    with pytest.raises(ValueError):
        X.ContextBuilder().lease(b"short", 1)
    with pytest.raises(ValueError):
        X.ContextBuilder().lease(KEY, 1, version=3)
    with pytest.raises(ValueError):
        X.ContextBuilder().durable_v2(b"x" * 15)
