#![no_main]
//! Closure-based replace APIs (`replace_all_with`, `replace_all_with_bytes`,
//! `try_stream_replace_all_with`), compared with a manual splice over `find_iter`.

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use libfuzzer_sys::{arbitrary, fuzz_target, Corpus};
use std::io::{Read, Write};

#[derive(arbitrary::Arbitrary, Debug)]
struct Inputs {
    patterns: Vec<Vec<u8>>,
    haystack: Vec<u8>,
    replacements: Vec<Vec<u8>>,
    chunk: u8,
    stop_after: u8,
    kind: u8,
    match_kind: u8,
    ascii_case_insensitive: bool,
}

struct Chunky<'a> {
    data: &'a [u8],
    step: usize,
}

impl<'a> Read for Chunky<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let k = self.step.min(buf.len()).min(self.data.len());
        buf[..k].copy_from_slice(&self.data[..k]);
        self.data = &self.data[k..];
        Ok(k)
    }
}

fuzz_target!(|i: Inputs| -> Corpus {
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
        Err(_) => return Corpus::Reject,
    };
    let rep = |p: usize| -> &[u8] {
        if i.replacements.is_empty() {
            &[]
        } else {
            &i.replacements[p % i.replacements.len()]
        }
    };
    let limit = i.stop_after as usize % 8; // 0 => never stop early
    let h = &i.haystack;

    // Manual splice, mirroring the documented semantics (stop after the closure says so).
    let mut want = vec![];
    let mut last = 0;
    let mut n = 0;
    for m in ac.find_iter(h) {
        want.extend_from_slice(&h[last..m.start()]);
        last = m.end();
        want.extend_from_slice(rep(m.pattern().as_usize()));
        n += 1;
        if limit != 0 && n >= limit {
            break;
        }
    }
    want.extend_from_slice(&h[last..]);

    let mut got = vec![];
    let mut calls = 0;
    ac.replace_all_with_bytes(h, &mut got, |m, text, dst| {
        assert_eq!(text, &h[m.start()..m.end()]);
        dst.extend_from_slice(rep(m.pattern().as_usize()));
        calls += 1;
        !(limit != 0 && calls >= limit)
    });
    assert_eq!(got, want);

    // `&str` variant: the haystack must be valid UTF-8 by the API's type.
    if let (Ok(hs), true) = (std::str::from_utf8(h), limit == 0) {
        let mut out = String::new();
        ac.replace_all_with(hs, &mut out, |_, _, dst| {
            dst.push('#');
            true
        });
        assert!(out.len() >= hs.len().min(1) || hs.is_empty());
    }

    // Streaming variant; empty patterns are documented as unsupported there (Err).
    let rdr = Chunky { data: h, step: i.chunk as usize % 13 + 1 };
    let mut sout = vec![];
    let mut calls = 0;
    let res = ac.try_stream_replace_all_with(rdr, &mut sout, |m, _, w| {
        calls += 1;
        let _ = m;
        w.write_all(rep(m.pattern().as_usize()))
    });
    if res.is_ok() {
        let mut full = vec![];
        let mut last = 0;
        for m in ac.find_iter(h) {
            full.extend_from_slice(&h[last..m.start()]);
            last = m.end();
            full.extend_from_slice(rep(m.pattern().as_usize()));
        }
        full.extend_from_slice(&h[last..]);
        assert_eq!(sout, full);
    }
    Corpus::Keep
});
