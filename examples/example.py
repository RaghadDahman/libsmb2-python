#!/usr/bin/env python3
"""Walk through the common SMB operations with libsmb2's Session.

Usage:  SMB_SERVER=<host> SMB_SHARE=<share> SMB_USER=<user> [SMB_PASSWORD=<password>] python3 example.py

The same variables as the live tests. Without SMB_PASSWORD the password is prompted for.

Everything happens inside a scratch directory with a unique name, created at the start and
removed at the end. Each step prints PASS/FAIL, or SKIP when the server does not implement the
feature; the run continues after a failure and the exit status is non-zero if anything failed.
"""
import getpass
import os
import sys
import time
import traceback
import uuid

from libsmb2 import Session, SMBError
from libsmb2 import constants as C

SERVER = os.environ.get("SMB_SERVER")
SHARE = os.environ.get("SMB_SHARE", "")
USER = os.environ.get("SMB_USER", "")

results = {"PASS": 0, "FAIL": 0, "SKIP": 0}

# NT statuses a server sends for a request it does not implement. Only steps that pass skip=FEATURE_MISSING
# turn these into SKIP; everywhere else they are failures.
FEATURE_MISSING = {
    0xC0000002: "STATUS_NOT_IMPLEMENTED",
    0xC0000003: "STATUS_INVALID_INFO_CLASS",
    0xC0000010: "STATUS_INVALID_DEVICE_REQUEST",
    0xC00000BB: "STATUS_NOT_SUPPORTED",
}


def check(name, fn, skip=None):
    try:
        detail = fn()
        results["PASS"] += 1
        print("PASS  %-32s %s" % (name, detail if detail else ""))
    except SMBError as e:
        if skip and e.nt_status in skip:
            results["SKIP"] += 1
            print("SKIP  %-32s server does not support it (%s)" % (name, skip[e.nt_status]))
        else:
            results["FAIL"] += 1
            print("FAIL  %s" % name)
            traceback.print_exc()
    except Exception:
        results["FAIL"] += 1
        print("FAIL  %s" % name)
        traceback.print_exc()

def _assert(cond, msg="check failed"):
    if not cond:
        raise AssertionError(msg)

def rmtree(session, path):
    for name in session.listdir(path):
        child = path + "/" + name
        if session.stat(child)["type"] == "directory":
            rmtree(session, child)
        else:
            session.unlink(child)
    session.rmdir(path)

def run_with_temp_dir(session):
    print("Connected to //%s/%s, dialect 0x%04x" % (SERVER, SHARE, session.dialect()))
    temp_dir = "libsmb2-example-%s" % uuid.uuid4().hex
    session.mkdir(temp_dir)
    try:
        run_smb_ops(session, temp_dir)
    finally:
        # Runs even when a step fails, so no scratch files are left on the share.
        check("cleanup (recursive remove)", lambda: rmtree(session, temp_dir))
        check("scratch directory is gone", lambda: _assert(temp_dir not in session.listdir("")))

def run_smb_ops(session, work_dir):
    file_path = work_dir + "/hello.txt"
    data = b"hello over SMB\n" * 10000      # larger than one read/write request

    # ---- whole-file helpers: one call opens, transfers and closes ----
    check("write_file", lambda: session.write_file(file_path, data) or "%d bytes" % len(data))
    check("read_file", lambda: _assert(session.read_file(file_path) == data, "data mismatch"))
    check("listdir", lambda: _assert(session.listdir(work_dir) == ["hello.txt"], "unexpected listing"))

    # ---- file information ----
    def stat_file():
        st = session.stat(file_path)
        _assert(st["type"] == "file" and st["size"] == len(data), st)
        return "size=%d mtime=%s" % (st["size"], time.strftime("%Y-%m-%d %H:%M", time.localtime(st["mtime"])))
    check("stat file", stat_file)
    check("stat directory", lambda: _assert(session.stat(work_dir)["type"] == "directory"))

    def stat_missing():
        try:
            session.stat(work_dir + "/missing")
        except FileNotFoundError:
            return "FileNotFoundError"
        raise AssertionError("no error for a missing file")
    check("stat missing -> FileNotFoundError", stat_missing)

    # ---- file objects: Session.open() behaves like the builtin open() ----
    text_file_path = work_dir + "/notes.txt"

    def text_append():
        with session.open(text_file_path, "w", encoding="utf-8") as f:
            f.write("first\n")
        with session.open(text_file_path, "a", encoding="utf-8") as f:
            f.write("second\n")
        with session.open(text_file_path, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
        _assert(lines == ["first", "second"], lines)
    check("open() text write/append/read", text_append)

    def binary_seek():
        with session.open(file_path, "rb") as f:
            f.seek(-6, os.SEEK_END)        # SEEK_END asks the server for the current size
            _assert(f.read() == b"r SMB\n")
    check("open() binary seek/read", binary_seek)

    # ---- names: mkdir, rename, unlink, rmdir ----
    def rename_into_subdir():
        session.mkdir(work_dir + "/sub")
        session.rename(text_file_path, work_dir + "/sub/renamed.txt")
        _assert(session.listdir(work_dir + "/sub") == ["renamed.txt"])
        _assert("notes.txt" not in session.listdir(work_dir))
    check("mkdir + rename across dirs", rename_into_subdir)

    def unlink_rmdir():
        session.unlink(work_dir + "/sub/renamed.txt")
        session.rmdir(work_dir + "/sub")
        _assert("sub" not in session.listdir(work_dir))
    check("unlink + rmdir", unlink_rmdir)

    # ---- byte-range locks on one open handle ----
    file_id = None

    def open_for_locking():
        nonlocal file_id
        h = session.create(file_path, desired_access=C.GENERIC_READ | C.GENERIC_WRITE,
                           disposition=C.FILE_OPEN, timeout=10)
        file_id = h.file_id
        return "file_id=%s" % h.file_id.hex()
    check("create (handle for locks)", open_for_locking)

    def lock_unlock(lock_type):
        fid = file_id
        # FAIL_IMMEDIATELY: report a conflict at once instead of waiting until the range is free.
        session.lock(fid, [(0, 100, lock_type | C.LOCKFLAG_FAIL_IMMEDIATELY)], timeout=10)
        try:
            # The lock holder can still read the range through the same handle.
            _assert(session.read(fid, 0, 15, timeout=10) == data[:15], "read under lock")
        finally:
            session.unlock(fid, [(0, 100)], timeout=10)

    if file_id is not None:
        try:
            check("exclusive lock + unlock", lambda: lock_unlock(C.LOCKFLAG_EXCLUSIVE))
            check("shared lock + unlock", lambda: lock_unlock(C.LOCKFLAG_SHARED))
        finally:
            check("close lock handle", lambda: session.close(file_id, timeout=10))

    # ---- hard links: a second name for the same file ----
    def hard_link():
        source, link = work_dir + "/link-source.txt", work_dir + "/link-name.txt"
        session.write_file(source, data)
        # link_handle() works on an open handle; the new name is relative to the share root.
        source_handle = session.create(source, desired_access=C.GENERIC_READ | C.GENERIC_WRITE, disposition=C.FILE_OPEN,
                           timeout=10)
        try:
            session.link_handle(source_handle.file_id, link, timeout=10)
        finally:
            session.close(source_handle.file_id, timeout=10)
        _assert(session.read_file(link) == data, "link reads different data")
        _assert(session.read_file(source) == data, "source reads different data")
        nlink = session.stat(source)["nlink"]
        session.unlink(link)
        _assert("link-name.txt" not in session.listdir(work_dir), "link still listed")
        _assert(session.read_file(source) == data, "source unreadable after removing the link")
        return "nlink=%d while linked" % nlink
    check("link_handle (hard link)", hard_link, skip=FEATURE_MISSING)

    # ---- change notify: watch the directory, then change it on the same session ----
    def change_notify():
        new_name = "notify-%s.txt" % uuid.uuid4().hex
        dir = session.open_directory(work_dir)
        try:
            req = session.notify_async(dir.file_id, filter=C.NOTIFY_CHANGE_FILE_NAME)
            try:
                # A notify only reports changes made after the server has registered it, so it must reach
                # the server before the file is created. notify_async() just queues it; the echo goes out
                # after it on the same connection, so its reply means the server already has the notify.
                session.echo(timeout=10)
                if req.done:
                    req.result(0)              # raises if the server rejected it, e.g. not supported
                    raise AssertionError("notify completed before anything changed")
                # The notify stays outstanding while this session sends the CREATE; FILE_CREATE fails if
                # the name exists, so the ADDED event can only come from this file.
                new_file = session.create(work_dir + "/" + new_name, disposition=C.FILE_CREATE, timeout=10)
                session.close(new_file.file_id, timeout=10)
                changes = req.result(timeout=10)
                _assert(any(c.name == new_name and c.action == C.ACTION_ADDED for c in changes), changes)
                return "%d change(s), saw %s" % (len(changes), new_name)
            finally:
                if not req.done:
                    # Timed out or failed early: cancel so no request is left pending on the session.
                    req.cancel()
                    req.wait(5)
                    try:
                        req.result(0)
                    except (SMBError, TimeoutError):
                        pass
        finally:
            session.close(dir.file_id, timeout=10)
    check("change notify (same session)", change_notify, skip=FEATURE_MISSING)


def main():
    if not SERVER:
        sys.exit(__doc__.split("\n\n")[1])
    password = os.environ.get("SMB_PASSWORD")
    if password is None:
        password = getpass.getpass("Password for %s@%s: " % (USER or "(anonymous)", SERVER))

    # Leaving the with block disconnects (tree disconnect + logoff) even if a step raised.
    with Session() as session:
        try:
            session.connect(SERVER, SHARE, USER, password, timeout=30)
            run_with_temp_dir(session)
        except OSError as e:          # connect or creating the scratch directory failed
            sys.exit("%s: %s" % (os.path.basename(sys.argv[0]), e))

    print("\n%(PASS)d passed, %(FAIL)d failed, %(SKIP)d skipped" % results)
    return 1 if results["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
