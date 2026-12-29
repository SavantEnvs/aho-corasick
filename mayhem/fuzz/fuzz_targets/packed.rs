#![no_main]
//! The packed (Teddy / Rabin-Karp) searcher, built directly; compared to a naive search.

use aho_corasick::packed::{Config, MatchKind};
use aho_corasick::Span;
use libfuzzer_sys::{arbitrary, fuzz_target, Corpus};

#[derive(arbitrary::Arbitrary, Debug)]
struct Inputs {
    patterns: Vec<Vec<u8>>,
    haystack: Vec<u8>,
    longest: bool,
    only_teddy: bool,
    only_rabin_karp: bool,
    heuristic_limits: bool,
    start: u8,
    end: u8,
}

fn naive(
    pats: &[Vec<u8>],
    hay: &[u8],
    from: usize,
    to: usize,
    longest: bool,
) -> Option<(usize, usize, usize)> {
    for s in from..=to {
        let mut best: Option<(usize, usize)> = None;
        for (id, p) in pats.iter().enumerate() {
            if s + p.len() <= to && &hay[s..s + p.len()] == &p[..] {
                match best {
                    None => best = Some((id, p.len())),
                    Some((_, l)) if longest && p.len() > l => best = Some((id, p.len())),
                    _ => {}
                }
            }
        }
        if let Some((id, l)) = best {
            return Some((id, s, s + l));
        }
    }
    None
}

fuzz_target!(|i: Inputs| -> Corpus {
    let mut cfg = Config::new();
    cfg.match_kind(if i.longest { MatchKind::LeftmostLongest } else { MatchKind::LeftmostFirst })
        .only_teddy(i.only_teddy)
        .only_rabin_karp(i.only_rabin_karp)
        .heuristic_pattern_limits(i.heuristic_limits);
    let mut b = cfg.builder();
    b.extend(&i.patterns);
    // `Builder::build` returns None when packed searching is unavailable for these
    // patterns (documented); that is not a finding.
    let searcher = match b.build() {
        Some(s) => s,
        None => return Corpus::Reject,
    };
    // Empty patterns make `build` return None per its docs, so all patterns are non-empty here.
    let got = searcher.find(&i.haystack).map(|m| (m.pattern().as_usize(), m.start(), m.end()));
    let want = naive(&i.patterns, &i.haystack, 0, i.haystack.len(), i.longest);
    assert_eq!(got, want);

    // Span search; Searcher::find_in panics unless start <= end <= len (documented).
    let (s, e) = (i.start as usize, i.end as usize);
    if s <= e && e <= i.haystack.len() {
        let got = searcher
            .find_in(&i.haystack, Span::from(s..e))
            .map(|m| (m.pattern().as_usize(), m.start(), m.end()));
        let want = naive(&i.patterns, &i.haystack, s, e, i.longest);
        assert_eq!(got, want);
    }
    let n = searcher.find_iter(&i.haystack).count();
    assert!(n <= i.haystack.len() + 1);
    Corpus::Keep
});
