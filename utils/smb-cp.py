#!/usr/bin/env python3
"""Copy a file to, from or between SMB shares.

Usage:  smb-cp.py SOURCE DEST

Either side is a local path or an smb://[user@]server/share/dir/file URL (at least one must be
a URL). If DEST is an existing directory the file keeps its name.

Credentials: the user from the URL or SMB_USER, the password from SMB_PASSWORD or a prompt.

Examples:
    smb-cp.py notes.txt smb://127.0.0.1/share/docs/          upload
    smb-cp.py smb://127.0.0.1/share/docs/notes.txt .         download
    smb-cp.py smb://a/share/x smb://b/backup/x               share to share
"""
import argparse
import os
import sys

import _common

CHUNK_SIZE = 1024 * 1024


def copy_stream(source_file, dest_file):
    """Copy source_file to dest_file in chunks; return the number of bytes copied."""
    total = 0
    while True:
        data = source_file.read(CHUNK_SIZE)
        if not data:
            return total
        remaining = memoryview(data)
        while remaining:
            written = dest_file.write(remaining)
            if not written:
                raise OSError("write made no progress")
            remaining = remaining[written:]
        total += len(data)

class Local:
    def __init__(self, path):
        self.path = path

    def is_dir(self):
        return os.path.isdir(self.path)

    def child(self, name):
        return Local(os.path.join(self.path, name))

    def name(self):
        return os.path.basename(self.path)

    def open(self, mode):
        return open(self.path, mode)

class Remote:
    def __init__(self, url):
        self.url = url

    def is_dir(self):
        smb, path = _common.connect(self.url)
        if self.url.endswith("/") or not path:
            return True             # names a directory, or the share root
        try:
            return smb.stat(path)["type"] == "directory"
        except FileNotFoundError:
            return False            # a new file

    def child(self, name):
        return Remote(self.url.rstrip("/") + "/" + name)

    def name(self):
        return _common.parse_url(self.url)[3].rpartition("/")[2]

    def open(self, mode):
        smb, path = _common.connect(self.url)
        return smb.open(path, mode)

def endpoint(arg):
    return Remote(arg) if _common.is_url(arg) else Local(arg)


def main():
    ap = argparse.ArgumentParser(description="Copy a file to or from SMB.")
    ap.add_argument("source")
    ap.add_argument("dest")
    args = ap.parse_args()
    if not (_common.is_url(args.source) or _common.is_url(args.dest)):
        ap.error("one of SOURCE and DEST must be an smb:// URL")

    src, dst = endpoint(args.source), endpoint(args.dest)
    if dst.is_dir():
        dst = dst.child(src.name())

    with src.open("rb") as source_file, dst.open("wb") as dest_file:
        total = copy_stream(source_file, dest_file)
    print("%d bytes copied" % total, file=sys.stderr)


if __name__ == "__main__":
    sys.exit(_common.run(main))
