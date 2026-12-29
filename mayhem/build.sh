#!/usr/bin/env bash
#
# mayhem/build.sh — build the cargo-fuzz targets (sanitized libFuzzer binaries, ASan via
# RUSTFLAGS) and pre-build the crate's own unit tests (normal flags) for mayhem/test.sh.
#
# Runs in the commit image as `mayhem` in /mayhem. The cargo registry lives at the pinned
# $CARGO_HOME=/opt/toolchains/rust/cargo; the first (online) build fills it and the air-gapped
# PATCH re-run resolves from it (CARGO_NET_OFFLINE=true is exported by the runtime — no --offline here).
# The C-oriented $SANITIZER_FLAGS (clang) do not apply to rustc; ASan is enabled via RUSTFLAGS below.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
export CARGO_BUILD_JOBS="$MAYHEM_JOBS"

cd "$SRC"

# DWARF < 4 debug info on the fuzz binaries (SPEC §6.2 item 10).
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -Zdwarf-version=3}"
# C/C++ objects built by cargo build scripts (libFuzzer's runtime) must not default to DWARF 5.
export CFLAGS="${CFLAGS:-} -gdwarf-3" CXXFLAGS="${CXXFLAGS:-} -gdwarf-3"

# Disable LeakSanitizer at build time: a tiny C TU linked into every fuzz binary.
clang ${SANITIZER_FLAGS:-} -gdwarf-3 -c mayhem/lsan_off.c -o /mayhem/lsan_off.o
FUZZ_RUSTFLAGS="--cfg fuzzing -Zsanitizer=address -Cforce-frame-pointers $RUST_DEBUG_FLAGS -Clinker=$SRC/mayhem/cc-wrapper.sh"

FUZZ_DIR="mayhem/fuzz"
TRIPLE="x86_64-unknown-linux-gnu"

FUZZ_TARGETS=()
for f in "$FUZZ_DIR"/fuzz_targets/*.rs; do
  FUZZ_TARGETS+=("$(basename "${f%.*}")")
done
[ "${#FUZZ_TARGETS[@]}" -gt 0 ] || { echo "ERROR: no fuzz targets under $FUZZ_DIR/fuzz_targets/" >&2; exit 1; }

echo "=== cargo fuzz build ==="
echo "RUSTFLAGS=$FUZZ_RUSTFLAGS"
echo "targets: ${FUZZ_TARGETS[*]}"
for t in "${FUZZ_TARGETS[@]}"; do
  echo "--- building fuzz target: $t ---"
  RUSTFLAGS="$FUZZ_RUSTFLAGS" cargo fuzz build --fuzz-dir "$FUZZ_DIR" -O --debug-assertions "$t"
  bin="$SRC/$FUZZ_DIR/target/$TRIPLE/release/$t"
  [ -x "$bin" ] || { echo "ERROR: expected fuzz binary not found at $bin" >&2; exit 1; }
  cp "$bin" "/mayhem/$t"
  echo "built /mayhem/$t"
done

# The project's own unit tests, NORMAL flags (no sanitizer), so test.sh only RUNS them.
echo "=== cargo test --no-run (oracle build, normal flags) ==="
env -u RUSTFLAGS cargo test --lib --no-run
echo "build.sh complete"
