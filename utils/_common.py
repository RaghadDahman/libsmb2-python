"""Helpers shared by the smb-* command-line tools.

Remote files are named with URLs:  smb://[user@]server/share/path/to/file

The user comes from the URL or SMB_USER. The password comes from SMB_PASSWORD, or is
prompted for (once per user and server). It is never read from the URL, which would
leave it in the shell history and in the process list.
"""
import getpass
import os
import sys
from urllib.parse import unquote, urlsplit

try:
    from libsmb2 import Session
except ImportError as e:
    sys.exit("cannot import libsmb2 (%s): run 'source .venv/bin/activate' or 'pip install .' first" % e)

_passwords = {}     # (user, server) -> password, so a prompt is answered only once
_sessions = {}      # (server, share, user) -> connected Session, closed by run()
TIMEOUT = 30        # seconds, for every request


def is_url(arg):
    return arg.startswith("smb://")

def parse_url(url):
    """smb://[user@]server/share/a/b -> (server, share, user, 'a/b'). '' is the share root."""
    parts = urlsplit(url)
    if parts.scheme != "smb" or not parts.hostname:
        raise ValueError("not an smb:// URL: %s" % url)
    if parts.password is not None:
        raise ValueError("put the password in SMB_PASSWORD, not in the URL")
    share, _, path = unquote(parts.path).lstrip("/").partition("/")
    if not share:
        raise ValueError("no share in URL: %s" % url)
    server = parts.netloc.rpartition("@")[2]      # host, host:port or [v6]:port; libsmb2 parses it
    user = unquote(parts.username) if parts.username else os.environ.get("SMB_USER", "")

    # Return a share-relative path. An empty path means the share root.
    return server, share, user, path.strip("/")

def password_for(user, server):
    if "SMB_PASSWORD" in os.environ:      # an empty value is a valid (guest) password
        return os.environ["SMB_PASSWORD"]
    key = (user, server)
    if key not in _passwords:
        _passwords[key] = getpass.getpass("Password for %s@%s: " % (user or "(anonymous)", server))
    return _passwords[key]

def connect(url):
    """Return (Session, path) for a URL, reusing the connection to the same share."""
    server, share, user, path = parse_url(url)
    key = (server, share, user)
    if key not in _sessions:
        s = Session()
        s.connect(server, share, user, password_for(user, server), timeout=TIMEOUT)
        _sessions[key] = s
    return _sessions[key], path

def join(directory, name):
    return directory + "/" + name if directory else name

def run(main):
    """Run main(); report errors like a shell tool instead of a traceback, and log off cleanly."""
    prog = os.path.basename(sys.argv[0])
    try:
        return main() or 0
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 1
    except (OSError, ValueError) as e:
        print("%s: %s" % (prog, e), file=sys.stderr)
        return 1
    finally:
        # Close cached SMB connections when the command finishes or exits early.
        for session in _sessions.values():
            session.disconnect()
        _sessions.clear()
