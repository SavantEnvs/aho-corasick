#![no_main]
//! Differential oracle: every engine (NFA noncontiguous / contiguous / DFA / auto) with the
//! prefilter on and off must report identical matches, and (for non-empty patterns) those
//! must equal a brute-force search.

use aho_corasick::{AhoCorasick, AhoCorasickKind, Match, MatchKind};
use libfuzzer_sys::{arbitrary, fuzz_target};

#[derive(arbitrary::Arbitrary, Debug)]
struct Inputs {
    patterns: Vec<Vec<u8>>,
    haystack: Vec<u8>,
    ascii_case_insensitive: bool,
}

type M = (usize, usize, usize);

fn triple(m: Match) -> M {
    (m.pattern().as_usize(), m.start(), m.end())
}

fn occurs(p: &[u8], h: &[u8], s: usize, ci: bool) -> bool {
    s + p.len() <= h.len()
        && if ci { h[s..s + p.len()].eq_ignore_ascii_case(p) } else { &h[s..s + p.len()] == p }
}

/// Brute-force non-overlapping leftmost search. Non-empty patterns only.
fn naive_leftmost(pats: &[Vec<u8>], h: &[u8], ci: bool, longest: bool) -> Vec<M> {
    let mut out = vec![];
    let mut pos = 0;
    while pos < h.len() {
        let mut found = None;
        'outer: for s in pos..h.len() {
            let mut best: Option<(usize, usize)> = None;
            for (id, p) in pats.iter().enumerate() {
                if occurs(p, h, s, ci) {
                    match best {
                        None => best = Some((id, p.len())),
                        Some((_, l)) if longest && p.len() > l => best = Some((id, p.len())),
                        _ => {}
                    }
                    if !longest {
                        break;
                    }
                }
            }
            if let Some((id, l)) = best {
                found = Some((id, s, s + l));
                break 'outer;
            }
        }
        match found {
            Some(m) => {
                pos = m.2;
                out.push(m);
            }
            None => break,
        }
    }
    out
}

fn naive_all(pats: &[Vec<u8>], h: &[u8], ci: bool) -> Vec<M> {
    let mut out = vec![];
    for (id, p) in pats.iter().enumerate() {
        for s in 0..h.len() {
            if occurs(p, h, s, ci) {
                out.push((id, s, s + p.len()));
            }
        }
    }
    out.sort();
    out
}

fuzz_target!(|i: Inputs| {
    let all_nonempty = i.patterns.iter().all(|p| !p.is_empty());
    let kinds = [
        None,
        Some(AhoCorasickKind::NoncontiguousNFA),
        Some(AhoCorasickKind::ContiguousNFA),
        Some(AhoCorasickKind::DFA),
    ];
    for mk in [MatchKind::Standard, MatchKind::LeftmostFirst, MatchKind::LeftmostLongest] {
        let mut reference: Option<Vec<M>> = None;
        for kind in kinds {
            for prefilter in [true, false] {
                let ac = match AhoCorasick::builder()
                    .match_kind(mk)
                    .kind(kind)
                    .prefilter(prefilter)
                    .ascii_case_insensitive(i.ascii_case_insensitive)
                    .build(&i.patterns)
                {
                    Ok(ac) => ac,
                    Err(_) => continue,
                };
                let got: Vec<M> = ac.find_iter(&i.haystack).map(triple).collect();
                match &reference {
                    None => reference = Some(got.clone()),
                    Some(r) => assert_eq!(r, &got, "engines disagree: {:?} prefilter={}", kind, prefilter),
                }
                if all_nonempty {
                    match mk {
                        MatchKind::Standard => {
                            let mut ov: Vec<M> =
                                ac.find_overlapping_iter(&i.haystack).map(triple).collect();
                            ov.sort();
                            assert_eq!(ov, naive_all(&i.patterns, &i.haystack, i.ascii_case_insensitive));
                            for m in &got {
                                assert!(occurs(&i.patterns[m.0], &i.haystack, m.1, i.ascii_case_insensitive));
                            }
                        }
                        _ => {
                            let want = naive_leftmost(
                                &i.patterns,
                                &i.haystack,
                                i.ascii_case_insensitive,
                                mk == MatchKind::LeftmostLongest,
                            );
                            assert_eq!(got, want);
                        }
                    }
                }
            }
        }
    }
});
