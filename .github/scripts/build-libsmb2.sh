#!/usr/bin/env bash
# Build and install libsmb2 as a shared library (libsmb2.so) from the bundled sources.
# cibuildwheel runs this once per container (before-all); the wheel build then links against it and
# auditwheel copies libsmb2.so into the wheel. Usage: build-libsmb2.sh [prefix]   (default /usr/local)
set -euo pipefail

PREFIX="${1:-/usr/local}"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/third_party/libsmb2"
BUILD="${TMPDIR:-/tmp}/libsmb2-build"

[ -f "$SRC/CMakeLists.txt" ] || { echo "third_party/libsmb2 is missing: clone with --recursive" >&2; exit 1; }

# The manylinux images ship cmake; fall back to the PyPI one if it is not there.
command -v cmake >/dev/null || python3 -m pip install cmake

rm -rf "$BUILD"
cmake -S "$SRC" -B "$BUILD" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$PREFIX" \
  -DCMAKE_INSTALL_LIBDIR=lib \
  -DBUILD_SHARED_LIBS=ON \
  -DENABLE_EXAMPLES=OFF -DENABLE_UTILS=OFF -DENABLE_LIBDCERPC=OFF -DENABLE_LIBQUIC=OFF \
  -DENABLE_RDMA=OFF -DENABLE_LIBKRB5=OFF -DENABLE_GSSAPI=OFF
cmake --build "$BUILD" --target smb2 -j"$(nproc)"
cmake --install "$BUILD"
echo "libsmb2 installed to $PREFIX"
ls -l "$PREFIX"/lib/libsmb2* "$PREFIX"/include/smb2/libsmb2.h
