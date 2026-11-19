#!/usr/bin/env python3
"""Set up, build and test libsmb2-python.

  python3 install.py            # checks, submodules, .venv, build, smoke test
  python3 install.py --test     # also run pytest (uses SMB_* env vars)
  python3 install.py --clean    # remove .venv, build dirs, caches first
"""
import argparse, os, shutil, subprocess, sys, sysconfig, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"


def run(cmd, **kw):
    print("+", " ".join(map(str, cmd)))
    subprocess.run(cmd, check=True, **kw)


def need(tool, hint):
    if shutil.which(tool) is None:
        sys.exit(f"missing '{tool}'. Install it: {hint}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true", help="run pytest after install")
    ap.add_argument("--clean", action="store_true", help="remove build artefacts first")
    args = ap.parse_args()
    os.chdir(ROOT)

    if sys.version_info < (3, 9):
        sys.exit("Python 3.9+ required")

    # 1. system prerequisites
    need("git", "sudo apt install git")
    need("cmake", "sudo apt install cmake")
    need("g++", "sudo apt install build-essential")
    if not (Path(sysconfig.get_paths()["include"]) / "Python.h").exists():
        ver = f"{sys.version_info.major}.{sys.version_info.minor}"
        sys.exit(f"Python.h not found. Install: sudo apt install python{ver}-dev")

    # 2. clean
    if args.clean:
        for d in (VENV, ROOT / "build", ROOT / "dist"):
            shutil.rmtree(d, ignore_errors=True)
        for p in ROOT.glob("*.egg-info"):
            shutil.rmtree(p, ignore_errors=True)

    # 3. submodules (libsmb2 + pybind11)
    if (ROOT / ".git").exists():
        run(["git", "submodule", "update", "--init", "--recursive"])
    if not (ROOT / "third_party/libsmb2/CMakeLists.txt").exists():
        sys.exit("third_party/libsmb2 is empty; run: git submodule update --init --recursive")

    # 4. virtualenv
    if not VENV.exists():
        run([sys.executable, "-m", "venv", str(VENV)])
    py = str(VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))

    # 5. build and install
    run([py, "-m", "pip", "install", "-U", "pip", "pytest"])
    run([py, "-m", "pip", "install", "."])

    # 6. smoke test from a neutral directory
    with tempfile.TemporaryDirectory() as tmp:
        run([py, "-c",
             "import libsmb2; print('OK', libsmb2.__file__); libsmb2.Session()"],
            cwd=tmp)

    # 7. optional tests against a real server
    if args.test:
        env = dict(os.environ)
        env.setdefault("SMB_SERVER", "127.0.0.1")
        env.setdefault("SMB_SHARE", "testshare")
        env.setdefault("SMB_USER", "smbuser")
        env.setdefault("SMB_PASSWORD", "123456")
        run([py, "-m", "pytest", "-v"], env=env)

    print("\nDone. Activate with:  source .venv/bin/activate")


if __name__ == "__main__":
    main()
