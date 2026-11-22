"""Integration tests. They need an SMB server, configured with environment variables:

    SMB_SERVER=<host> SMB_SHARE=<share> SMB_USER=<user> SMB_PASSWORD=<password> pytest
"""
import os
import uuid

import pytest

from libsmb2 import Session

SERVER = os.environ.get("SMB_SERVER")
SHARE = os.environ.get("SMB_SHARE", "")
USER = os.environ.get("SMB_USER", "")
PASSWORD = os.environ.get("SMB_PASSWORD", "")


@pytest.fixture
def smb():
    if not SERVER:
        pytest.skip("set SMB_SERVER, SMB_SHARE, SMB_USER and SMB_PASSWORD to run the live tests")
    with Session() as s:
        try:
            s.connect(SERVER, SHARE, USER, PASSWORD, timeout=5)
        except OSError as e:
            pytest.skip(f"no SMB server available: {e}")
        yield s


def test_not_connected_raises():
    with pytest.raises(OSError):
        Session().read_file("x")


def test_write_read_roundtrip(smb):
    name = f"t_{uuid.uuid4().hex}.txt"
    data = b"hello " * 100000          # larger than one read/write chunk
    smb.write_file(name, data)
    try:
        assert smb.stat(name)["size"] == len(data)
        assert smb.read_file(name) == data
        assert name in smb.listdir("")
    finally:
        smb.unlink(name)
    assert name not in smb.listdir("")


def test_missing_file_is_filenotfound(smb):
    with pytest.raises(FileNotFoundError):
        smb.read_file(f"missing_{uuid.uuid4().hex}")


def test_mkdir_rename_rmdir(smb):
    a, b = f"d_{uuid.uuid4().hex}", f"d_{uuid.uuid4().hex}"
    smb.mkdir(a)
    smb.rename(a, b)
    assert smb.stat(b)["type"] == "directory"
    smb.rmdir(b)
