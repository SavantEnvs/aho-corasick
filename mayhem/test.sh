#!/usr/bin/env bash
#
# mayhem/test.sh — RUN aho-corasick's own unit tests (src/tests.rs, util/*, nfa/*, dfa/*, packed/*:
# known-answer match/search/replace/stream tests), pre-built by mayhem/build.sh with normal flags.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"
# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Runs the pre-built test binary only (--no-run was done by build.sh; cargo will not rebuild
# an up-to-date target). CARGO_NET_OFFLINE keeps a re-run from touching the network.
export CARGO_NET_OFFLINE=true
out="$(env -u RUSTFLAGS cargo test --lib 2>&1)"
rc=$?
echo "$out" | tail -n 15
res="$(echo "$out" | grep -E '^test result:' | tail -n 1)"
if [ -z "$res" ]; then
  echo "test runner produced no result line (rc=$rc)" >&2
  emit_ctrf "cargo-test" 0 1 0
  exit $?
fi
passed="$(echo "$res" | sed -E 's/.* ([0-9]+) passed.*/\1/')"
failed="$(echo "$res" | sed -E 's/.* ([0-9]+) failed.*/\1/')"
ignored="$(echo "$res" | sed -E 's/.* ([0-9]+) ignored.*/\1/')"
[ "$rc" -eq 0 ] || [ "$failed" -gt 0 ] || failed=1
[ "$passed" -gt 0 ] || { echo "no tests ran" >&2; failed=$((failed + 1)); }
emit_ctrf "cargo-test" "$passed" "$failed" "$ignored"
