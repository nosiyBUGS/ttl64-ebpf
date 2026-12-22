#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ZIG=${ZIG:-zig}
PYTHON=${PYTHON:-python3}

"$PYTHON" "$ROOT/src/make_ttl64_bpf.py" "$ROOT/src/ttl64.o"
"$ZIG" cc -target aarch64-linux-musl -static -Os -s \
    -o "$ROOT/module/ttl64_loader" "$ROOT/src/ttl64_loader.c"

echo "Build OK"
sha256sum "$ROOT/src/ttl64.o" "$ROOT/module/ttl64_loader" 2>/dev/null || true
