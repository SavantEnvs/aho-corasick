#![no_main]
//! The engine builders used directly (noncontiguous NFA, contiguous NFA, DFA) and the
//! `Automaton` trait's search methods; all engines built with the same options must agree.

use aho_corasick::{
    automaton::Automaton,
    dfa::DFA,
    nfa::{contiguous, noncontiguous},
    Input, MatchKind,
};
use libfuzzer_sys::{arbitrary, fuzz_target, Corpus};

#[derive(arbitrary::Arbitrary, Debug)]
struct Inputs {
    patterns: Vec<Vec<u8>>,
    haystack: Vec<u8>,
    start: u8,
    end: u8,
    match_kind: u8,
    ascii_case_insensitive: bool,
    prefilter: bool,
    byte_classes: bool,
    dense_depth: u8,
    replacements: Vec<Vec<u8>>,
}

fn spans<A: Automaton>(a: &A, h: &[u8], s: usize, e: usize) -> Vec<(usize, usize, usize)> {
    let input = Input::new(h).span(s..e);
    a.try_find_iter(input)
        .expect("unanchored search is supported by every engine")
        .map(|m| (m.pattern().as_usize(), m.start(), m.end()))
        .collect()
}

fuzz_target!(|i: Inputs| -> Corpus {
    let (s, e) = (i.start as usize, i.end as usize);
    // Input::span panics unless start <= end <= haystack.len() (documented).
    if !(s <= e && e <= i.haystack.len()) {
        return Corpus::Reject;
    }
    let mk = match i.match_kind % 3 {
        0 => MatchKind::Standard,
        1 => MatchKind::LeftmostFirst,
        _ => MatchKind::LeftmostLongest,
    };
    let depth = i.dense_depth as usize % 6;

    let nc = match noncontiguous::Builder::new()
        .match_kind(mk)
        .ascii_case_insensitive(i.ascii_case_insensitive)
        .prefilter(i.prefilter)
        .dense_depth(depth)
        .build(&i.patterns)
    {
        Ok(a) => a,
        Err(_) => return Corpus::Reject,
    };
    let c = contiguous::Builder::new()
        .match_kind(mk)
        .ascii_case_insensitive(i.ascii_case_insensitive)
        .prefilter(i.prefilter)
        .dense_depth(depth)
        .byte_classes(i.byte_classes)
        .build(&i.patterns)
        .expect("noncontiguous build succeeded");
    let c2 = contiguous::Builder::new()
        .byte_classes(i.byte_classes)
        .build_from_noncontiguous(&nc)
        .expect("noncontiguous build succeeded");
    let d = DFA::builder()
        .match_kind(mk)
        .ascii_case_insensitive(i.ascii_case_insensitive)
        .prefilter(i.prefilter)
        .byte_classes(i.byte_classes)
        .build(&i.patterns)
        .expect("noncontiguous build succeeded");

    let want = spans(&nc, &i.haystack, s, e);
    assert_eq!(want, spans(&c, &i.haystack, s, e));
    assert_eq!(want, spans(&c2, &i.haystack, s, e));
    assert_eq!(want, spans(&d, &i.haystack, s, e));
    for (_, st, en) in &want {
        assert!(s <= *st && *st <= *en && *en <= e);
    }

    if mk == MatchKind::Standard {
        let ov = |a: &dyn Fn() -> Vec<(usize, usize, usize)>| a();
        let o_nc = ov(&|| {
            nc.try_find_overlapping_iter(Input::new(&i.haystack).span(s..e))
                .unwrap()
                .map(|m| (m.pattern().as_usize(), m.start(), m.end()))
                .collect()
        });
        let o_d = ov(&|| {
            d.try_find_overlapping_iter(Input::new(&i.haystack).span(s..e))
                .unwrap()
                .map(|m| (m.pattern().as_usize(), m.start(), m.end()))
                .collect()
        });
        assert_eq!(o_nc, o_d);
    }

    if i.replacements.len() == i.patterns.len() {
        let a = nc.try_replace_all_bytes(&i.haystack, &i.replacements).unwrap();
        let b = d.try_replace_all_bytes(&i.haystack, &i.replacements).unwrap();
        assert_eq!(a, b);
    }
    Corpus::Keep
});
