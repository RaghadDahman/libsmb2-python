# libsmb2-python

Python bindings for [libsmb2](https://github.com/sahlberg/libsmb2), built from upstream libsmb2 (git submodule), no patches.

```python
from libsmb2 import Session

with Session() as s:
    s.connect("127.0.0.1", "testshare", "smb_user", "123456")
    s.write_file("hello.txt", b"hi")
    print(s.read_file("hello.txt"), s.stat("hello.txt"), s.listdir(""))
```

Errors are `OSError` (or a subclass such as `FileNotFoundError`). One `Session` per thread.

## Build

    git clone --recursive https://github.com/<you>/libsmb2-python
    cd libsmb2-python
    pip install .
    SMB_SERVER=127.0.0.1 SMB_SHARE=testshare SMB_USER=smb_user SMB_PASSWORD=123456 pytest
