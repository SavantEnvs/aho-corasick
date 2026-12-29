#![no_main]
//! Overlapping search (MatchKind::Standard) on every engine, driven through the
//! stateful `try_find_overlapping` API; every reported match must be a real occurrence.

use aho_corasick::{
    automaton::OverlappingState, AhoCorasick, AhoCorasickKind, Input, MatchKind,
};
use libfuzzer_sys::{arbitrary, fuzz_target};

#[derive(arbitrary::Arbitrary, Debug)]
struct Inputs {
    patterns: Vec<Vec<u8>>,
    haystack: Vec<u8>,
    kind: u8,
    ascii_case_insensitive: bool,
    prefilter: bool,
    byte_classes: bool,
    dense_depth: Option<u8>,
}

fuzz_target!(|i: Inputs| {
    let mut b = AhoCorasick::builder();
    b.match_kind(MatchKind::Standard)
        .ascii_case_insensitive(i.ascii_case_insensitive)
        .prefilter(i.prefilter)
        .byte_classes(i.byte_classes);
    if let Some(d) = i.dense_depth {
        b.dense_depth(d as usize);
    }
    match i.kind % 4 {
        0 => b.kind(None),
        1 => b.kind(Some(AhoCorasickKind::NoncontiguousNFA)),
        2 => b.kind(Some(AhoCorasickKind::ContiguousNFA)),
        _ => b.kind(Some(AhoCorasickKind::DFA)),
    };
    let ac = match b.build(&i.patterns) {
        Ok(ac) => ac,
        Err(_) => return,
    };
    let mut state = OverlappingState::start();
    let mut count = 0usize;
    loop {
        ac.try_find_overlapping(Input::new(&i.haystack), &mut state)
            .expect("Standard match kind supports overlapping search");
        let m = match state.get_match() {
            None => break,
            Some(m) => m,
        };
        let pat = &i.patterns[m.pattern().as_usize()];
        let hay = &i.haystack[m.start()..m.end()];
        if i.ascii_case_insensitive {
            assert!(hay.eq_ignore_ascii_case(pat));
        } else {
            assert_eq!(hay, &pat[..]);
        }
        count += 1;
    }
    // The iterator form must agree on the number of matches.
    assert_eq!(count, ac.find_overlapping_iter(&i.haystack).count());
});
