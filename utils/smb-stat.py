#!/usr/bin/env python3
"""Show information about SMB files and directories.

Usage:  smb-stat.py smb://[user@]server/share/path ...

Credentials: the user from the URL or SMB_USER, the password from SMB_PASSWORD or a prompt.

Example: smb-stat.py smb://127.0.0.1/share/hello.txt
"""
import argparse
import sys
import time

import _common


def when(seconds):
    return time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(seconds))

def main():
    ap = argparse.ArgumentParser(description="Show SMB file information.")
    ap.add_argument("urls", nargs="+", metavar="url", help="smb://[user@]server/share/path")
    args = ap.parse_args()

    for url in args.urls:
        smb, path = _common.connect(url)
        st = smb.stat(path)
        print("  File: %s" % (path or "(share root)"))
        print("  Type: %s" % st["type"])
        print("  Size: %d" % st["size"])
        print(" Links: %d" % st["nlink"])
        print(" Inode: %d" % st["inode"])
        print("Access: %s" % when(st["atime"]))
        print("Modify: %s" % when(st["mtime"]))
        print("Change: %s" % when(st["ctime"]))
        print(" Birth: %s" % when(st["btime"]))


if __name__ == "__main__":
    sys.exit(_common.run(main))
