#!/usr/bin/env python3
"""List the contents of an SMB directory.

Usage:  smb-ls.py [-a] [-l] smb://[user@]server/share[/dir]

Credentials: the user from the URL or SMB_USER, the password from SMB_PASSWORD or a prompt.

Example: smb-ls.py -l smb://127.0.0.1/share/docs
"""
import argparse
import sys
import time

import _common


def main():
    ap = argparse.ArgumentParser(description="List an SMB directory.")
    ap.add_argument("url", help="smb://[user@]server/share[/dir]")
    ap.add_argument("-a", "--all", action="store_true", help="include names starting with a dot")
    ap.add_argument("-l", "--long", action="store_true", help="show type, size and modification time")
    args = ap.parse_args()

    smb, path = _common.connect(args.url)
    for name in sorted(smb.listdir(path)):
        if name.startswith(".") and not args.all:
            continue
        if not args.long:
            print(name)
            continue
        st = smb.stat(_common.join(path, name))
        type_char = {"directory": "d", "link": "l"}.get(st["type"], "-")
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(st["mtime"]))
        print("%s %12d %s %s" % (type_char, st["size"], when, name))


if __name__ == "__main__":
    sys.exit(_common.run(main))
