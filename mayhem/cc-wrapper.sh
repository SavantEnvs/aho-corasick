#!/usr/bin/env bash
# Linker wrapper for the fuzz builds: PREPENDS the DWARF-3 C object (lsan_off.o, which also carries the
# __lsan_is_turned_off hook) so its CU lands first in .debug_info; the sanitizer runtime that rustc
# links in is DWARF 5 and would otherwise come first (SPEC §6.2 item 10, the gate reads the first CU).
exec clang /mayhem/lsan_off.o "$@"
