"""Durable handle reconnect against a live server.

Open a file with a durable-handle create context, drop the TCP connection without logging off, connect again
with the same client GUID and reclaim the handle. Skips when the server does not grant durable handles.
(Samba needs: durable handles = yes, kernel oplocks = no, kernel share modes = no, posix locking = no.)
"""
import os
import uuid

import pytest

from libsmb2 import Session, SMBError, constants as C, createctx as X

SERVER = os.environ.get("SMB_SERVER")
SHARE = os.environ.get("SMB_SHARE", "")
USER = os.environ.get("SMB_USER", "")
PASSWORD = os.environ.get("SMB_PASSWORD", "")

pytestmark = pytest.mark.skipif(not SERVER, reason="SMB_SERVER not set")


def _session(guid):
    s = Session()
    s.client_guid = guid
    try:
        s.connect(SERVER, SHARE, USER, PASSWORD, timeout=10)
    except OSError as e:
        pytest.skip(f"no SMB server available: {e}")
    return s


def test_client_guid_roundtrip():
    s = Session()
    guid = os.urandom(16)
    s.client_guid = guid
    assert s.client_guid == guid
    with pytest.raises(ValueError):
        s.client_guid = b"short"


@pytest.mark.parametrize("version", [1, 2])
def test_durable_reconnect(version):
    guid = os.urandom(16)
    create_guid = os.urandom(16)
    name = f"durable_{uuid.uuid4().hex}.txt"
    first = _session(guid)
    second = None
    try:
        if version == 1:
            ctx, reply_name = X.ContextBuilder().durable_v1(), X.DURABLE_V1_REQUEST
        else:
            ctx, reply_name = X.ContextBuilder().durable_v2(create_guid, timeout_ms=60000), X.DURABLE_V2_REQUEST
        h = first.create(name, desired_access=C.GENERIC_READ | C.GENERIC_WRITE, disposition=C.FILE_OPEN_IF,
                         oplock=C.OPLOCK_BATCH, contexts=ctx, timeout=10)
        if X.find_context(X.parse_contexts(h.contexts), reply_name) is None:
            first.close(h.file_id, timeout=10)
            first.unlink(name)
            pytest.skip("server did not grant a durable handle")
        first.write(h.file_id, 0, b"durable data", timeout=10)
        first.abort()                                   # network failure: no logoff, no close

        second = _session(guid)
        rc = (X.ContextBuilder().durable_v1_reconnect(h.file_id) if version == 1
              else X.ContextBuilder().durable_v2_reconnect(h.file_id, create_guid))
        h2 = second.create(name, desired_access=C.GENERIC_READ | C.GENERIC_WRITE, disposition=C.FILE_OPEN,
                           oplock=h.oplock_level, contexts=rc, timeout=10)
        assert h2.file_id[:8] == h.file_id[:8]          # the same open, not a new one
        assert second.read(h2.file_id, 0, 12, timeout=10) == b"durable data"
        second.close(h2.file_id, timeout=10)
    finally:
        for s in (first, second):
            if s is not None:
                try:
                    s.disconnect()
                except OSError:
                    pass
        cleanup = _session(os.urandom(16))
        try:
            cleanup.unlink(name)
        except OSError:
            pass
        cleanup.disconnect()


def test_abort_makes_session_unusable():
    s = _session(os.urandom(16))
    s.abort()
    with pytest.raises(OSError):
        s.echo(timeout=5)
    s.disconnect()                                      # no error after abort
