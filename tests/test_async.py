"""Raw-request tests against a real SMB server (Samba or Windows). Configure with:

    SMB_SERVER=<host> SMB_SHARE=<share> SMB_USER=<user> SMB_PASSWORD=<password> pytest

Tests skip when the server is unreachable, or when it does not implement a feature.
"""
import os
import struct
import uuid

import pytest

import libsmb2
from libsmb2 import Session, SMBError, constants as C, createctx as X

SERVER = os.environ.get("SMB_SERVER")
SHARE = os.environ.get("SMB_SHARE", "")
USER = os.environ.get("SMB_USER", "")
PASSWORD = os.environ.get("SMB_PASSWORD", "")

FSCTL_SRV_REQUEST_RESUME_KEY = 0x00140078
STATUS_LOCK_CONFLICT = (0xC0000054, 0xC0000055)   # FILE_LOCK_CONFLICT, LOCK_NOT_GRANTED


@pytest.fixture
def smb():
    if not SERVER:
        pytest.skip("set SMB_SERVER, SMB_SHARE, SMB_USER and SMB_PASSWORD to run the live tests")
    with Session() as s:
        try:
            s.connect(SERVER, SHARE, USER, PASSWORD, timeout=10)
        except OSError as e:
            pytest.skip(f"no SMB server available: {e}")
        yield s


@pytest.fixture
def new_file(smb):
    """Create an empty file, yield its name, delete it afterwards."""
    name = f"a_{uuid.uuid4().hex}.txt"
    smb.write_file(name, b"x" * 4096)
    yield name
    try:
        smb.unlink(name)
    except OSError:
        pass


def open_file(smb, name, **kw):
    kw.setdefault("desired_access", C.GENERIC_READ | C.GENERIC_WRITE)
    kw.setdefault("disposition", C.FILE_OPEN)
    return smb.create(name, timeout=10, **kw)


def test_echo(smb):
    smb.echo(timeout=10)


def test_create_close_and_error_mapping(smb, new_file):
    h = open_file(smb, new_file)
    assert len(h.file_id) == 16 and h.end_of_file == 4096 and h.create_action == C.FILE_OPENED
    smb.close(h.file_id, timeout=10)
    with pytest.raises(FileNotFoundError) as ei:
        smb.create(f"missing_{uuid.uuid4().hex}", timeout=10)
    assert ei.value.nt_status in (0xC0000034, 0xC000003A)   # OBJECT_NAME_NOT_FOUND, OBJECT_PATH_NOT_FOUND
    assert smb.pending_count() == 0


def test_create_contexts_roundtrip(smb, new_file):
    ctx = X.ContextBuilder().maximal_access().query_on_disk_id()
    h = open_file(smb, new_file, contexts=ctx)
    try:
        got = dict(h.parse_contexts())
        if X.MAXIMAL_ACCESS not in got:
            pytest.skip("server returned no MxAc context")
        status, access = X.decode_maximal_access(got[X.MAXIMAL_ACCESS])
        assert status == 0 and access != 0
        if X.QUERY_ON_DISK_ID in got:
            disk_id, volume_id = X.decode_query_on_disk_id(got[X.QUERY_ON_DISK_ID])
            assert disk_id or volume_id
    finally:
        smb.close(h.file_id, timeout=10)


def test_lease_request(smb, new_file):
    key = uuid.uuid4().bytes
    want = C.LEASE_READ_CACHING | C.LEASE_HANDLE_CACHING
    h = open_file(smb, new_file, oplock=C.OPLOCK_LEASE, contexts=X.ContextBuilder().lease(key, want))
    try:
        data = X.find_context(h.parse_contexts(), X.LEASE)
        if data is None:
            pytest.skip("server granted no lease")
        lease = X.decode_lease(data)
        assert lease.key == key and (lease.state & ~want) == 0
    finally:
        smb.close(h.file_id, timeout=10)


def test_ioctl_returns_output(smb, new_file):
    h = open_file(smb, new_file)
    try:
        try:
            key = smb.ioctl(h.file_id, FSCTL_SRV_REQUEST_RESUME_KEY, max_output=32, timeout=10)
        except SMBError as e:
            pytest.skip(f"server does not support resume keys: {e}")
        assert len(key) >= 24
    finally:
        smb.close(h.file_id, timeout=10)


def test_resiliency_request(smb, new_file):
    h = open_file(smb, new_file)
    try:
        try:
            smb.request_resiliency(h.file_id, 30000)
        except SMBError as e:
            pytest.skip(f"server did not accept FSCTL_LMR_REQUEST_RESILIENCY: {e}")
    finally:
        smb.close(h.file_id, timeout=10)


def test_lock_conflict_and_unlock(smb, new_file):
    a, b = open_file(smb, new_file), open_file(smb, new_file)
    try:
        rng = [(0, 100, C.LOCKFLAG_EXCLUSIVE | C.LOCKFLAG_FAIL_IMMEDIATELY)]
        smb.lock(a.file_id, rng, timeout=10)
        with pytest.raises(SMBError) as ei:
            smb.lock(b.file_id, rng, timeout=10)
        assert ei.value.nt_status in STATUS_LOCK_CONFLICT
        smb.unlock(a.file_id, [(0, 100)], timeout=10)
        smb.lock(b.file_id, rng, timeout=10)            # free now
        smb.unlock(b.file_id, [(0, 100)], timeout=10)
    finally:
        smb.close(a.file_id, timeout=10)
        smb.close(b.file_id, timeout=10)


def test_notify_sees_new_file(smb):
    d = smb.open_directory("")
    name = f"n_{uuid.uuid4().hex}.txt"
    try:
        req = smb.notify_async(d.file_id, filter=C.NOTIFY_CHANGE_FILE_NAME)
        assert not req.wait(0.3)                         # nothing happened yet
        smb.write_file(name, b"hello")                   # the sync helper also services the pending notify
        changes = req.result(timeout=10)
        assert any(c.name == name and c.action == C.ACTION_ADDED for c in changes), changes
    finally:
        try:
            smb.unlink(name)
        except OSError:
            pass
        smb.close(d.file_id, timeout=10)


def test_notify_timeout_returns_empty(smb):
    d = smb.open_directory("")
    try:
        assert smb.notify(d.file_id, timeout=0.5) == []
        assert smb.pending_count() == 0                  # the cancelled request was released
        smb.echo(timeout=10)                             # session still healthy
    finally:
        smb.close(d.file_id, timeout=10)


def test_cancel_pending_notify(smb):
    d = smb.open_directory("")
    try:
        req = smb.notify_async(d.file_id)
        req.wait(0.2)
        req.cancel()
        with pytest.raises(SMBError) as ei:
            req.result(timeout=10)
        assert ei.value.nt_status == C.STATUS_CANCELLED
    finally:
        smb.close(d.file_id, timeout=10)


def test_cancel_request_is_released(smb):
    rid = smb.submit_echo()
    smb.submit_cancel(rid)                 # cancelled before it was even sent
    smb.wait(rid, 10000)
    assert smb.take(rid)["status"] in (0, C.STATUS_CANCELLED)
    assert smb.pending_count() == 0        # the CANCEL record itself must not linger
    smb.echo(timeout=10)


def test_poll_and_fileno(smb):
    assert smb.fileno() >= 0
    rid = smb.submit_echo()
    done = []
    for _ in range(100):
        done = smb.poll(100)
        if done:
            break
    assert done == [rid]
    assert smb.take(rid)["status"] == 0
