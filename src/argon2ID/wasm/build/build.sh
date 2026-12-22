#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
SRC=../source/phc-winner-argon2-20190702
WASM=../source/wasm
CC=${CC:-wasi-sdk-20.0/bin/clang}
"$CC" -Os -flto -msimd128 -DARGON2_NO_THREADS \
  -I "$SRC/include" -I "$SRC/src" -I "$WASM" \
  -nostdlib -mbulk-memory -Wl,--no-entry -Wl,--strip-all \
  -Wl,--export=derive -Wl,--export=__heap_base -Wl,-z,stack-size=65536 \
  "$SRC/src/argon2.c" "$WASM/core_wasm.c" "$SRC/src/encoding.c" \
  "$SRC/src/blake2/blake2b.c" "$WASM/opt_wasm.c" "$WASM/derive.c" "$WASM/memory.c" \
  -o simd-Os.wasm
node embed.mjs
