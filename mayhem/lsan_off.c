/* Leak detection off for every ASan target, at build time (SPEC §6.2 item 15); ASan/UBSan stay on.
   Linked into each fuzz binary by build.sh through a rustc link-arg. */
int __mayhem_dwarf3_anchor;
int __lsan_is_turned_off(void) { return 1; }
