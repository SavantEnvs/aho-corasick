#![no_main]
//! Streaming search / stream replace over an `io::Read` that yields tiny, variable
//! chunks; the result must equal the in-memory search.

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use libfuzzer_sys::{arbitrary, fuzz_target};
use std::io::Read;

#[derive(arbitrary::Arbitrary, Debug)]
struct Inputs {
    patterns: Vec<Vec<u8>>,
    haystack: Vec<u8>,
    chunks: Vec<u8>,
    kind: u8,
    match_kind: u8,
    ascii_case_insensitive: bool,
    replacements: Vec<Vec<u8>>,
}

/// Reader returning at most `chunks[n] % 17 + 1` bytes per call (cycled).
struct Chunky<'a> {
    data: &'a [u8],
    chunks: &'a [u8],
    n: usize,
}

impl<'a> Read for Chunky<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let step = if self.chunks.is_empty() {
            buf.len()
        } else {
            self.chunks[self.n % self.chunks.len()] as usize % 17 + 1
        };
        self.n += 1;
        let k = step.min(buf.len()).min(self.data.len());
        buf[..k].copy_from_slice(&self.data[..k]);
        self.data = &self.data[k..];
        Ok(k)
    }
}

fuzz_target!(|i: Inputs| {
    let mut b = AhoCorasick::builder();
    b.ascii_case_insensitive(i.ascii_case_insensitive);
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
    let ac = match b.build(&i.patterns) {
        Ok(ac) => ac,
        Err(_) => return,
    };
    let rdr = Chunky { data: &i.haystack, chunks: &i.chunks, n: 0 };
    // Streaming search documents an Err (MatchErrorKind::UnsupportedEmpty) for automata
    // with empty patterns; that is not a finding.
    let it = match ac.try_stream_find_iter(rdr) {
        Ok(it) => it,
        Err(_) => return,
    };
    let streamed: Vec<_> = it
        .map(|r| r.expect("in-memory reader cannot fail"))
        .map(|m| (m.pattern(), m.start(), m.end()))
        .collect();
    let direct: Vec<_> = ac
        .find_iter(&i.haystack)
        .map(|m| (m.pattern(), m.start(), m.end()))
        .collect();
    assert_eq!(streamed, direct);

    if i.replacements.len() == i.patterns.len() {
        let rdr = Chunky { data: &i.haystack, chunks: &i.chunks, n: 0 };
        let mut out = vec![];
        ac.try_stream_replace_all(rdr, &mut out, &i.replacements)
            .expect("find_iter stream succeeded, so replace must too");
        assert_eq!(out, ac.replace_all_bytes(&i.haystack, &i.replacements));
    }
});
