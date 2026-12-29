#![no_main]
//! `try_find` / `try_find_iter` with `Input` spans, anchored modes and `earliest`.

use aho_corasick::{
    Anchored, AhoCorasick, AhoCorasickKind, Input, MatchKind, StartKind,
};
use libfuzzer_sys::{arbitrary, fuzz_target, Corpus};

#[derive(arbitrary::Arbitrary, Debug)]
struct Inputs {
    patterns: Vec<Vec<u8>>,
    haystack: Vec<u8>,
    start: u8,
    end: u8,
    anchored: u8,
    kind: u8,
    match_kind: u8,
    start_kind: u8,
    earliest: bool,
}

fuzz_target!(|i: Inputs| -> Corpus {
    let (s, e) = (i.start as usize, i.end as usize);
    // Input::span panics unless start <= end <= haystack.len() (documented).
    if !(s <= e && e <= i.haystack.len()) {
        return Corpus::Reject;
    }
    let mut b = AhoCorasick::builder();
    match i.kind % 4 {
        0 => b.kind(None),
        1 => b.kind(Some(AhoCorasickKind::NoncontiguousNFA)),
        2 => b.kind(Some(AhoCorasickKind::ContiguousNFA)),
        _ => b.kind(Some(AhoCorasickKind::DFA)),
    };
    match i.match_kind % 3 {
        0 => b.match_kind(MatchKind::Standard),
        1 => b.match_kind(MatchKind::LeftmostFirst),
        _ => b.match_kind(MatchKind::LeftmostLongest),
    };
    match i.start_kind % 3 {
        0 => b.start_kind(StartKind::Unanchored),
        1 => b.start_kind(StartKind::Anchored),
        _ => b.start_kind(StartKind::Both),
    };
    let ac = match b.build(&i.patterns) {
        Ok(ac) => ac,
        Err(_) => return Corpus::Reject,
    };
    let mode = if i.anchored % 2 == 0 { Anchored::No } else { Anchored::Yes };
    let input = Input::new(&i.haystack).span(s..e).anchored(mode).earliest(i.earliest);
    // Unsupported combinations return Err; that is the documented behavior.
    if let Ok(Some(m)) = ac.try_find(input.clone()) {
        assert!(s <= m.start() && m.start() <= m.end() && m.end() <= e);
        if mode != Anchored::No {
            assert_eq!(m.start(), s);
        }
    }
    if let Ok(it) = ac.try_find_iter(input.clone()) {
        let mut last = s;
        for m in it {
            assert!(m.start() >= last && m.end() <= e);
            last = m.end();
        }
    }
    if let Ok(it) = ac.try_find_overlapping_iter(input) {
        for m in it {
            assert!(m.start() >= s && m.end() <= e);
        }
    }
    Corpus::Keep
});
