"""Python bindings for libsmb2."""
from ._libsmb2 import Session as _Session


class Session(_Session):
    """An SMB2/3 session on one share. Use as a context manager:

        with Session() as s:
            s.connect("127.0.0.1", "testshare", "smb_user", "123456")
            s.write_file("hello.txt", b"hi")

    A Session is not thread safe: use one per thread.
    """

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.disconnect()
        return False


__all__ = ["Session"]
