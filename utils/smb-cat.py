#!/usr/bin/env python3
"""Write the contents of one or more SMB files to standard output.

Usage:  smb-cat.py smb://[user@]server/share/dir/file ...

Credentials: the user from the URL or SMB_USER, the password from SMB_PASSWORD or a prompt.

Example: smb-cat.py smb://alice@127.0.0.1/share/hello.txt
"""
import argparse
import sys

import _common

CHUNK_SIZE = 1024 * 1024  # 1 MiB


def cat(url, out):
    session, path = _common.connect(url)
    with session.open(path, "rb") as remote_file:
        while True:
            data = remote_file.read(CHUNK_SIZE)
            if not data:
                break
            out.write(data)

def main():
    ap = argparse.ArgumentParser(description="Print SMB files.")
    ap.add_argument("urls", nargs="+", metavar="url", help="smb://[user@]server/share/dir/file")
    args = ap.parse_args()

    out = sys.stdout.buffer
    for url in args.urls:
        cat(url, out)
    out.flush()


if __name__ == "__main__":
    sys.exit(_common.run(main))
