//! Fingerprints (M3c-1, provisional; `docs/DESIGN.md`, *Fingerprints*):
//! whether anything that could change what a function does has changed
//! since a record about it was written. A proofs entry (M3c) and an
//! encoding's version (M4a) are honoured only while their fingerprint is
//! unchanged.
//!
//! Three parts, each a pure function, none involving rustc:
//!
//! - **The item digest** ([`item_digest`]): an item's own source text as
//!   tokens, from a lexer that follows Rust's lexical grammar ([`tokens`]),
//!   with whitespace, comments (doc comments included), `#[doc]`,
//!   `#[warrant(...)]` and lint-level attributes dropped, and a comma just
//!   before `]` or `}`, or before `)` in a group with another top-level
//!   comma, dropped too (rustfmt adds those when it splits a line; `(T,)`
//!   keeps its comma). Every other token is kept as written, so renaming a
//!   local moves the digest: telling a rename from a change of meaning is
//!   analysis this does not do. The digest is SHA-256 of the tokens, one per
//!   line, written as 16 hex digits ([`Digest`]).
//! - **The item's text** ([`Lexed::item_text`]): the span the lint gives,
//!   extended backwards over the outer attributes in front of it, found by
//!   scanning tokens, so the text is the same whether or not a rustc's
//!   item span covers its attributes.
//! - **The closure** ([`Scope::closure`]): a root's fingerprint, the digest
//!   of a canonical text of sorted lines over the root and everything it
//!   reaches within one unit, from the records the lint writes in the facts
//!   ([`Item`], the `call` and `uses` edges, [`End`]):
//!   - `item <crate> <path> <kind> <digest>` for each member;
//!   - `end <crate> <path>` for each end written in a member's own tokens
//!     (or in a local macro): an item outside the unit, by its crate and
//!     printed path;
//!   - `open <crate> <path>` for each open end: a call that resolves to no
//!     one function (`dyn Trait`, a function pointer, a generic parameter);
//!   - `package <name> <version> <source>` for each package outside the
//!     workspace an end is in, and `open <crate>` for a crate outside the
//!     workspace and the toolchain with nothing that identifies its code (a
//!     path dependency).
//!
//!   An end a macro from outside the unit or a desugaring produced (std's
//!   derives, `format_args!`, `?`) is listed in the [`Closure`], not
//!   hashed: those expansions belong to std and change between nightlies.
//!
//! [`Scope`] is the unit (M3c's crate scope): an item of another crate,
//! workspace members included, is an end. [`Joined`] is Milestone 4's
//! workspace scope (M4a): every unit's records joined by hash, so a member
//! may be an item of any workspace crate, an open end at a workspace
//! trait method reaches the impls of it in every unit, and an open end at
//! a trait outside the workspace reaches the impls of it that any unit
//! hands to generic code (`given` records, #103).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Range;

use crate::facts::{DefHash, Facts};

/// A 64-bit digest: the first 8 bytes of a SHA-256, written as 16 lowercase
/// hex digits. Ample to detect a change; not a security boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(pub u64);

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

impl Digest {
    /// The digest of `text`'s bytes.
    pub fn of(text: &str) -> Digest {
        let hash = sha256(text.as_bytes());
        let mut first = [0u8; 8];
        first.copy_from_slice(&hash[..8]);
        Digest(u64::from_be_bytes(first))
    }

    /// Reads 16 hex digits.
    pub fn parse(text: &str) -> Option<Digest> {
        if text.len() != 16 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(text, 16).ok().map(Digest)
    }
}

/// SHA-256 (FIPS 180-4) of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bits.to_be_bytes());
    for chunk in message.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for (word, add) in h.iter_mut().zip(v) {
            *word = word.wrapping_add(add);
        }
    }
    let mut out = [0u8; 32];
    for (bytes, word) in out.chunks_exact_mut(4).zip(h) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Whether `c` is whitespace to Rust's lexer (`Pattern_White_Space`).
fn is_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\u{0B}'
            | '\u{0C}'
            | '\r'
            | ' '
            | '\u{85}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// Whether `c` can start an identifier (`XID_Start` or `_`, approximated by
/// Unicode's alphabetic property).
fn is_ident_start(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}

/// Whether `c` can continue an identifier (`XID_Continue`, approximated).
fn is_ident_continue(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

/// Punctuation of more than one character, longest first, as Rust's
/// tokens are glued: `a && b` and `a & &b` lex apart. `<-`, which means
/// nothing, is left as `<` and `-`, as the parser reads it.
const PUNCTUATION: [&str; 22] = [
    "<<=", ">>=", "...", "..=", "::", "->", "=>", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=",
    "*=", "/=", "%=", "^=", "&=", "|=", "<<",
];

/// `>>` and `..`, the two-character tokens not in [`PUNCTUATION`] because
/// a longer one starts with them.
const PUNCTUATION_2: [&str; 2] = [">>", ".."];

/// A cursor over source text.
struct Cursor<'a> {
    src: &'a str,
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<char> {
        self.src[self.at..].chars().next()
    }

    fn peek_nth(&self, n: usize) -> Option<char> {
        self.src[self.at..].chars().nth(n)
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.at += c.len_utf8();
        Some(c)
    }

    fn rest(&self) -> &str {
        &self.src[self.at..]
    }

    fn eat_while(&mut self, keep: impl Fn(char) -> bool) {
        while self.peek().is_some_and(&keep) {
            self.bump();
        }
    }

    /// Past a `//` comment, to the end of its line.
    fn line_comment(&mut self) {
        self.eat_while(|c| c != '\n');
    }

    /// Past a `/* */` comment, nested ones included.
    fn block_comment(&mut self) {
        let mut depth = 0usize;
        while !self.rest().is_empty() {
            if self.rest().starts_with("/*") {
                depth += 1;
                self.at += 2;
            } else if self.rest().starts_with("*/") {
                self.at += 2;
                depth -= 1;
                if depth == 0 {
                    return;
                }
            } else {
                self.bump();
            }
        }
    }

    /// Past a quoted string's body and closing quote, after the opening
    /// quote, escapes included.
    fn quoted(&mut self) {
        while let Some(c) = self.bump() {
            match c {
                '\\' => {
                    self.bump();
                }
                '"' => return,
                _ => {}
            }
        }
    }

    /// Past a raw string after its `r`: `#`s, the quote, the body, and the
    /// closing quote with as many `#`s. `false` if what follows is not a raw
    /// string (`r#ident`), with the cursor where it was.
    fn raw_string(&mut self) -> bool {
        let start = self.at;
        let mut hashes = 0;
        while self.peek() == Some('#') {
            hashes += 1;
            self.bump();
        }
        if self.peek() != Some('"') {
            self.at = start;
            return false;
        }
        self.bump();
        let close: String = std::iter::once('"')
            .chain(std::iter::repeat_n('#', hashes))
            .collect();
        match self.rest().find(&close) {
            Some(end) => self.at += end + close.len(),
            None => self.at = self.src.len(),
        }
        true
    }

    /// Past a character literal or a lifetime, at its opening `'`.
    fn quote(&mut self) {
        self.bump();
        if self.peek() == Some('\\') {
            self.bump();
            self.bump();
            self.eat_while(|c| c != '\'' && c != '\n');
            if self.peek() == Some('\'') {
                self.bump();
            }
            self.suffix();
            return;
        }
        if self.peek().is_some() && self.peek_nth(1) == Some('\'') {
            self.bump();
            self.bump();
            self.suffix();
            return;
        }
        // A lifetime or a label, raw ones (`'r#a`) included.
        if self.rest().starts_with("r#") && self.peek_nth(2).is_some_and(is_ident_start) {
            self.at += 2;
        }
        self.eat_while(is_ident_continue);
    }

    /// Past a literal's suffix (`u32`, `f64`, `_ms`).
    fn suffix(&mut self) {
        if self.peek().is_some_and(is_ident_start) {
            self.eat_while(is_ident_continue);
        }
    }

    /// Past a number literal, at its first digit.
    fn number(&mut self) {
        let radix = self.rest().starts_with("0x")
            || self.rest().starts_with("0o")
            || self.rest().starts_with("0b");
        if radix {
            self.at += 2;
            self.eat_while(|c| c.is_ascii_alphanumeric() || c == '_');
            return;
        }
        self.eat_while(|c| c.is_ascii_digit() || c == '_');
        // A fraction: `.` then a digit, so `1..2` and `1.max(2)` are not.
        if self.peek() == Some('.') && self.peek_nth(1).is_some_and(|c| c.is_ascii_digit()) {
            self.bump();
            self.eat_while(|c| c.is_ascii_digit() || c == '_');
        }
        let exponent = matches!(self.peek(), Some('e' | 'E'))
            && match self.peek_nth(1) {
                Some('+' | '-') => self.peek_nth(2).is_some_and(|c| c.is_ascii_digit()),
                Some(c) => c.is_ascii_digit(),
                None => false,
            };
        if exponent {
            self.bump();
            if matches!(self.peek(), Some('+' | '-')) {
                self.bump();
            }
            self.eat_while(|c| c.is_ascii_digit() || c == '_');
        }
        self.suffix();
    }
}

/// The byte ranges of `src`'s tokens, in order, following Rust's lexical
/// grammar: whitespace and comments (doc comments included) are not tokens;
/// block comments nest; strings, raw strings (`r#"..."#`), byte and C
/// strings, character literals and lifetimes (`'x'` a character, `'a` a
/// lifetime), numbers with their suffixes and multi-character punctuation
/// are one token each. Text that is not Rust gives tokens too, one per
/// character it can't read otherwise.
pub fn tokens(src: &str) -> Vec<Range<usize>> {
    let mut cursor = Cursor { src, at: 0 };
    let mut out = Vec::new();
    while let Some(c) = cursor.peek() {
        let start = cursor.at;
        if is_whitespace(c) {
            cursor.bump();
            continue;
        }
        if cursor.rest().starts_with("//") {
            cursor.line_comment();
            continue;
        }
        if cursor.rest().starts_with("/*") {
            cursor.block_comment();
            continue;
        }
        let rest = &src[start..];
        // Literals with a prefix: `b"..."`, `c"..."`, `b'x'`, and the raw
        // strings `r"..."`, `br#"..."#`, `cr"..."`.
        let raw_prefix = if rest.starts_with("br") || rest.starts_with("cr") {
            Some(2)
        } else if rest.starts_with('r') {
            Some(1)
        } else {
            None
        };
        if let Some(prefix) = raw_prefix {
            cursor.at += prefix;
            if cursor.raw_string() {
                cursor.suffix();
                out.push(start..cursor.at);
                continue;
            }
            cursor.at = start;
        }
        if rest.starts_with("b\"") || rest.starts_with("c\"") {
            cursor.at += 2;
            cursor.quoted();
            cursor.suffix();
            out.push(start..cursor.at);
            continue;
        }
        if rest.starts_with("b'") {
            cursor.at += 1;
            cursor.quote();
            out.push(start..cursor.at);
            continue;
        }
        if rest.starts_with("r#") && cursor.peek_nth(2).is_some_and(is_ident_start) {
            cursor.at += 2;
            cursor.eat_while(is_ident_continue);
            out.push(start..cursor.at);
            continue;
        }
        if is_ident_start(c) {
            cursor.eat_while(is_ident_continue);
            out.push(start..cursor.at);
            continue;
        }
        if c.is_ascii_digit() {
            cursor.number();
            out.push(start..cursor.at);
            continue;
        }
        if c == '"' {
            cursor.bump();
            cursor.quoted();
            cursor.suffix();
            out.push(start..cursor.at);
            continue;
        }
        if c == '\'' {
            cursor.quote();
            out.push(start..cursor.at);
            continue;
        }
        let glued = PUNCTUATION
            .iter()
            .chain(&PUNCTUATION_2)
            .filter(|punct| rest.starts_with(**punct))
            .map(|punct| punct.len())
            .max();
        match glued {
            Some(len) => cursor.at += len,
            None => {
                cursor.bump();
            }
        }
        out.push(start..cursor.at);
    }
    out
}

/// Attributes whose tokens are dropped from a digest: documentation, the
/// claims (covered by the claims snapshot), and lint levels.
const DROPPED_ATTRIBUTES: [&str; 7] = [
    "doc", "warrant", "allow", "warn", "deny", "forbid", "expect",
];

/// Whether an attribute whose path is `path` (its tokens before any `(`,
/// `=` or `[`, joined) is dropped: one of [`DROPPED_ATTRIBUTES`], or a path
/// ending in `::warrant`.
fn dropped_path(path: &str) -> bool {
    DROPPED_ATTRIBUTES.contains(&path) || path.ends_with("::warrant")
}

/// The index just past the bracket group opening at `open`, or the end.
fn group_end(tokens: &[&str], open: usize) -> usize {
    let mut depth = 0usize;
    for (i, token) in tokens.iter().enumerate().skip(open) {
        match *token {
            "[" | "(" | "{" => depth += 1,
            "]" | ")" | "}" => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    tokens.len()
}

/// Splits `tokens` at commas outside any group.
fn top_level_parts<'t, 'a>(tokens: &'t [&'a str]) -> Vec<&'t [&'a str]> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, token) in tokens.iter().enumerate() {
        match *token {
            "[" | "(" | "{" => depth += 1,
            "]" | ")" | "}" => depth = depth.saturating_sub(1),
            "," if depth == 0 => {
                parts.push(&tokens[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&tokens[start..]);
    parts
}

/// Whether the attribute whose tokens inside its brackets are `inner` is
/// dropped: see [`dropped_path`]; a `cfg_attr(predicate, ...)` is dropped
/// when every attribute it applies is.
fn dropped_attribute(inner: &[&str]) -> bool {
    let path_len = inner
        .iter()
        .position(|token| matches!(*token, "(" | "=" | "[" | "{"))
        .unwrap_or(inner.len());
    let path = inner[..path_len].concat();
    if dropped_path(&path) {
        return true;
    }
    if path != "cfg_attr" || inner.get(path_len) != Some(&"(") {
        return false;
    }
    let end = group_end(inner, path_len);
    let arguments = &inner[path_len + 1..end.saturating_sub(1)];
    let parts = top_level_parts(arguments);
    parts.len() > 1
        && parts[1..]
            .iter()
            .all(|part| part.is_empty() || dropped_attribute(part))
}

/// `tokens` without the dropped attributes (outer and inner) and without
/// the trailing commas rustfmt adds: a `,` just before `]` or `}`, or
/// before `)` when its group holds another top-level comma.
pub fn normalise<'a>(tokens: &[&'a str]) -> Vec<&'a str> {
    let mut kept: Vec<&'a str> = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "#" {
            let open = if tokens.get(i + 1) == Some(&"!") {
                i + 2
            } else {
                i + 1
            };
            if tokens.get(open) == Some(&"[") {
                let end = group_end(tokens, open);
                if dropped_attribute(&tokens[open + 1..end.saturating_sub(1)]) {
                    i = end;
                    continue;
                }
            }
        }
        kept.push(tokens[i]);
        i += 1;
    }
    let mut keep = vec![true; kept.len()];
    // For each open group: its top-level commas so far.
    let mut stack: Vec<usize> = Vec::new();
    for (i, token) in kept.iter().enumerate() {
        match *token {
            "(" | "[" | "{" => stack.push(0),
            "," => {
                if let Some(commas) = stack.last_mut() {
                    *commas += 1;
                }
            }
            ")" | "]" | "}" => {
                let commas = stack.pop().unwrap_or(0);
                if i > 0 && kept[i - 1] == "," && (*token != ")" || commas >= 2) {
                    keep[i - 1] = false;
                }
            }
            _ => {}
        }
    }
    kept.into_iter()
        .zip(keep)
        .filter_map(|(token, keep)| keep.then_some(token))
        .collect()
}

/// The digest of an item's source text: its tokens ([`tokens`]),
/// normalised ([`normalise`]), one per line.
pub fn item_digest(text: &str) -> Digest {
    read_item(text).0
}

/// [`item_digest`], and whether the tokens it is of hold a `cfg`
/// ([`holds_cfg`], #124).
pub fn read_item(text: &str) -> (Digest, bool) {
    let all: Vec<&str> = tokens(text).into_iter().map(|range| &text[range]).collect();
    let kept = normalise(&all);
    let mut lines = String::with_capacity(text.len());
    for token in &kept {
        lines.push_str(token);
        lines.push('\n');
    }
    (Digest::of(&lines), holds_cfg(&kept))
}

/// Whether an item's tokens hold a `cfg`, which may leave some of them out
/// of a build, though the digest is of them all (#124): a `#[cfg(...)]` or
/// `#[cfg_attr(...)]` attribute, outer or inner, or a call of the macro
/// `cfg!` or `cfg_select!`. A variable of that name (`cfg.port`,
/// `cfg != old`) is none, nor is one in a comment or a string, which the
/// lexer tells apart.
pub fn holds_cfg(tokens: &[&str]) -> bool {
    (0..tokens.len()).any(|i| {
        matches!(
            &tokens[i..],
            ["#", "[", "cfg" | "cfg_attr", "(", ..]
                | ["#", "!", "[", "cfg" | "cfg_attr", "(", ..]
                | ["cfg" | "cfg_select", "!", "(" | "[" | "{", ..]
        )
    })
}

/// A source file and its tokens, lexed once, to take many items' texts
/// from.
pub struct Lexed<'a> {
    src: &'a str,
    tokens: Vec<Range<usize>>,
}

impl<'a> Lexed<'a> {
    /// Lexes `src`.
    pub fn new(src: &'a str) -> Lexed<'a> {
        Lexed {
            src,
            tokens: tokens(src),
        }
    }

    /// The text of the item whose span is `lo..hi` (byte offsets into the
    /// file), extended backwards over the outer attributes (`#[...]`, not
    /// `#![...]`) in front of it, with whatever comments lie between them.
    /// Offsets out of range or off a character boundary give the text from
    /// `lo` as far as it can.
    pub fn item_text(&self, lo: usize, hi: usize) -> &'a str {
        let hi = hi.min(self.src.len());
        let lo = lo.min(hi);
        let mut k = self.tokens.partition_point(|token| token.start < lo);
        let text = |range: &Range<usize>| &self.src[range.clone()];
        while k > 0 && text(&self.tokens[k - 1]) == "]" {
            // Back to the `[` that opens it.
            let mut depth = 0usize;
            let mut j = k - 1;
            loop {
                match text(&self.tokens[j]) {
                    "]" | ")" | "}" => depth += 1,
                    "[" | "(" | "{" => depth = depth.saturating_sub(1),
                    _ => {}
                }
                if depth == 0 || j == 0 {
                    break;
                }
                j -= 1;
            }
            if depth == 0
                && text(&self.tokens[j]) == "["
                && j > 0
                && text(&self.tokens[j - 1]) == "#"
            {
                k = j - 1;
                continue;
            }
            break;
        }
        let start = self.tokens.get(k).map_or(lo, |token| token.start.min(lo));
        self.src.get(start..hi).unwrap_or_default()
    }

    /// The text of token `k`.
    fn text(&self, k: usize) -> &'a str {
        &self.src[self.tokens[k].clone()]
    }

    /// The index of the token that closes the bracket token `k` opens.
    fn closing(&self, k: usize) -> Option<usize> {
        let mut depth = 0usize;
        for j in k..self.tokens.len() {
            match self.text(j) {
                "[" | "(" | "{" => depth += 1,
                "]" | ")" | "}" => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(j);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// The index of the token that opens the bracket token `k` closes.
    fn opening(&self, k: usize) -> Option<usize> {
        let mut depth = 0usize;
        for j in (0..=k).rev() {
            match self.text(j) {
                "]" | ")" | "}" => depth += 1,
                "[" | "(" | "{" => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(j);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// The tokens inside the brackets `open..=close`.
    fn inside(&self, open: usize, close: usize) -> Vec<&'a str> {
        (open + 1..close).map(|j| self.text(j)).collect()
    }

    /// The outer attributes (`#[...]`) written right before `lo`, a byte
    /// offset into the file, each as the tokens between its brackets, in
    /// the order written: for `#[a] #[b(x)] fn f` with `lo` at `fn`, `a`
    /// and `b ( x )`. The run ends at anything else, an inner attribute
    /// included. What [`Lexed::item_text`] extends an item's text over.
    pub fn outer_attributes(&self, lo: usize) -> Vec<Vec<&'a str>> {
        let mut k = self.tokens.partition_point(|token| token.start < lo);
        let mut found = Vec::new();
        while k > 0 && self.text(k - 1) == "]" {
            let Some(open) = self.opening(k - 1) else {
                break;
            };
            if self.text(open) != "[" || open == 0 || self.text(open - 1) != "#" {
                break;
            }
            found.push(self.inside(open, k - 1));
            k = open - 1;
        }
        found.reverse();
        found
    }

    /// The inner attributes (`#![...]`) that start at `pos`, a byte offset
    /// into the file: from the first token at or after it (past a `{`
    /// there, so `pos` may be a block's start), each as the tokens between
    /// its brackets, in the order written.
    pub fn inner_attributes_after(&self, pos: usize) -> Vec<Vec<&'a str>> {
        let mut k = self.tokens.partition_point(|token| token.start < pos);
        if k < self.tokens.len() && self.text(k) == "{" {
            k += 1;
        }
        let mut found = Vec::new();
        while k + 2 < self.tokens.len()
            && self.text(k) == "#"
            && self.text(k + 1) == "!"
            && self.text(k + 2) == "["
        {
            let Some(close) = self.closing(k + 2) else {
                break;
            };
            found.push(self.inside(k + 2, close));
            k = close + 1;
        }
        found
    }

    /// The inner attributes (`#![...]`) of the block that ends right
    /// before `hi`, a byte offset into the file (an item's end, its `}`),
    /// each as the tokens between its brackets, in the order written; none
    /// if the text before `hi` ends in no block.
    pub fn block_inner_attributes(&self, hi: usize) -> Vec<Vec<&'a str>> {
        let k = self.tokens.partition_point(|token| token.start < hi);
        if k == 0 || self.text(k - 1) != "}" {
            return Vec::new();
        }
        match self.opening(k - 1) {
            Some(open) => self.inner_attributes_after(self.tokens[open].start),
            None => Vec::new(),
        }
    }

    /// The tokens of the text `lo..hi`, byte offsets into the file.
    pub fn tokens_in(&self, lo: usize, hi: usize) -> Vec<&'a str> {
        let start = self.tokens.partition_point(|token| token.start < lo);
        let end = self.tokens.partition_point(|token| token.start < hi);
        (start..end.max(start)).map(|k| self.text(k)).collect()
    }
}

/// What an item is, as its `item` record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A function or method, a trait method's declaration included.
    Fn,
    /// A struct, enum, union, type alias or associated type.
    Type,
    /// A constant or associated constant.
    Const,
    /// A static.
    Static,
    /// A `macro_rules!` macro.
    Macro,
}

impl Kind {
    /// The word for it.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Fn => "fn",
            Kind::Type => "type",
            Kind::Const => "const",
            Kind::Static => "static",
            Kind::Macro => "macro",
        }
    }

    /// Reads [`Kind::as_str`].
    pub fn parse(text: &str) -> Option<Kind> {
        Some(match text {
            "fn" => Kind::Fn,
            "type" => Kind::Type,
            "const" => Kind::Const,
            "static" => Kind::Static,
            "macro" => Kind::Macro,
            _ => return None,
        })
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An item of the unit, with its own digest (facts v8's `item` record).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Item {
    /// Its `DefPathHash`.
    pub hash: DefHash,
    /// Its path, as the claims snapshot prints a function's.
    pub path: String,
    /// What it is.
    pub kind: Kind,
    /// Its own digest ([`item_digest`] of its text).
    pub digest: Digest,
    /// Whether its text holds a `cfg` ([`holds_cfg`], #124).
    pub cfg: bool,
}

/// How an item reaches an end, as its `end` record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EndKind {
    /// Named in the item's own tokens, or in a local macro's: hashed.
    Written,
    /// Produced by a macro from outside the unit or by a desugaring: listed,
    /// not hashed.
    Expanded,
    /// A call that resolves to no one function: through `dyn Trait`, a
    /// function value, or a generic parameter whose type is not known where
    /// it is called. Named by the trait method, or, for a function value,
    /// by its type.
    Open,
}

impl EndKind {
    /// The word for it.
    pub fn as_str(self) -> &'static str {
        match self {
            EndKind::Written => "written",
            EndKind::Expanded => "expanded",
            EndKind::Open => "open",
        }
    }

    /// Reads [`EndKind::as_str`].
    pub fn parse(text: &str) -> Option<EndKind> {
        Some(match text {
            "written" => EndKind::Written,
            "expanded" => EndKind::Expanded,
            "open" => EndKind::Open,
            _ => return None,
        })
    }
}

impl fmt::Display for EndKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What an item of the unit reaches outside it (facts v8's `end` record).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct End {
    /// The item of the unit.
    pub from: DefHash,
    /// The crate of what it reaches; [`NO_CRATE`] for a function value of a
    /// type that belongs to no crate (`fn(u32) -> u32`).
    pub crate_name: String,
    /// Its path as rustc prints it, with no re-exports (`core::num::<impl
    /// u32>::to_le_bytes`), or, for a function value, its type.
    pub path: String,
    /// How it is reached.
    pub kind: EndKind,
}

/// [`End::crate_name`] for an open end of no crate.
pub const NO_CRATE: &str = "-";

/// The crates that come with the toolchain: no `package` line, and part of
/// the trusted base, by the pinned toolchain.
pub const TOOLCHAIN_CRATES: [&str; 4] = ["alloc", "core", "proc_macro", "std"];

/// A package outside the workspace, as `cargo metadata` names it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Package {
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// Where it comes from: `registry`, or `git <commit>`.
    pub source: String,
}

/// What the crates outside the unit are, for [`Scope::closure`]: the
/// workspace's members, and the packages outside it by crate name. A crate
/// in neither and not of the toolchain is open: nothing identifies its
/// code.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Origins {
    /// The crate names of the workspace's targets.
    pub workspace: BTreeSet<String>,
    /// For each crate name of a package outside the workspace, the
    /// packages that have it (more than one when two versions of a package
    /// are in the graph: each gets a line).
    pub packages: BTreeMap<String, BTreeSet<Package>>,
}

/// A root's fingerprint, and what it is computed from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Closure {
    /// The root and every item of the unit it reaches: `(path, kind,
    /// digest)`, sorted.
    pub members: BTreeSet<(String, Kind, Digest)>,
    /// The written ends: `(crate, path)`.
    pub ends: BTreeSet<(String, String)>,
    /// The ends macros from outside the unit or desugarings produced,
    /// listed and not hashed: `(crate, path)`.
    pub expanded: BTreeSet<(String, String)>,
    /// The open ends: `(crate, path)`.
    pub open: BTreeSet<(String, String)>,
    /// The packages outside the workspace the ends are in.
    pub packages: BTreeSet<Package>,
    /// The crates outside the workspace and the toolchain with no package:
    /// open.
    pub unidentified: BTreeSet<String>,
    /// The digest of [`Closure::text`].
    pub fingerprint: Digest,
}

impl Closure {
    /// The canonical text the fingerprint is the digest of: one line per
    /// member, written end, open end, package and unidentified crate,
    /// sorted, each ending in a newline.
    pub fn text(&self, crate_name: &str) -> String {
        let mut lines: Vec<String> = Vec::new();
        for (path, kind, digest) in &self.members {
            lines.push(format!("item {crate_name} {path} {kind} {digest}"));
        }
        for (krate, path) in &self.ends {
            lines.push(format!("end {krate} {path}"));
        }
        for (krate, path) in &self.open {
            lines.push(format!("open {krate} {path}"));
        }
        for package in &self.packages {
            lines.push(format!(
                "package {} {} {}",
                package.name, package.version, package.source
            ));
        }
        for krate in &self.unidentified {
            lines.push(format!("open {krate}"));
        }
        lines.sort();
        lines.dedup();
        let mut text = String::new();
        for line in lines {
            text.push_str(&line);
            text.push('\n');
        }
        text
    }
}

/// One unit's records, indexed for closures: its items by hash, what each
/// reaches in the unit (`call` and `uses` edges), and its ends.
#[derive(Clone, Debug, Default)]
pub struct Scope<'a> {
    crate_name: &'a str,
    items: BTreeMap<DefHash, &'a Item>,
    edges: BTreeMap<DefHash, BTreeSet<DefHash>>,
    ends: BTreeMap<DefHash, Vec<&'a End>>,
}

impl<'a> Scope<'a> {
    /// The scope of one unit: `crate_name`, its items, its edges (`(from,
    /// to)`; one to a hash with no item here leaves the unit and is left
    /// out, its end standing for it) and its ends.
    pub fn new(
        crate_name: &'a str,
        items: &'a [Item],
        edges: impl IntoIterator<Item = (DefHash, DefHash)>,
        ends: &'a [End],
    ) -> Scope<'a> {
        let items: BTreeMap<DefHash, &Item> = items.iter().map(|item| (item.hash, item)).collect();
        let mut by_from: BTreeMap<DefHash, BTreeSet<DefHash>> = BTreeMap::new();
        for (from, to) in edges {
            if items.contains_key(&to) {
                by_from.entry(from).or_default().insert(to);
            }
        }
        let mut by_item: BTreeMap<DefHash, Vec<&End>> = BTreeMap::new();
        for end in ends {
            by_item.entry(end.from).or_default().push(end);
        }
        Scope {
            crate_name,
            items,
            edges: by_from,
            ends: by_item,
        }
    }

    /// The scope of a unit's facts: its items, `call` and `uses` edges and
    /// ends.
    pub fn of(facts: &'a Facts) -> Scope<'a> {
        Scope::new(
            &facts.crate_name,
            &facts.items,
            facts.calls.iter().chain(&facts.uses).copied(),
            &facts.ends,
        )
    }

    /// The unit's items, by hash.
    pub fn items(&self) -> impl Iterator<Item = &'a Item> + '_ {
        self.items.values().copied()
    }

    /// The fingerprint of `root` and everything it reaches in the unit,
    /// with `origins` saying what the crates of its ends are; `None` if
    /// `root` is not an item of the unit.
    pub fn closure(&self, root: DefHash, origins: &Origins) -> Option<Closure> {
        self.items.get(&root)?;
        let mut seen: BTreeSet<DefHash> = BTreeSet::new();
        let mut work = vec![root];
        while let Some(hash) = work.pop() {
            if !seen.insert(hash) {
                continue;
            }
            if let Some(next) = self.edges.get(&hash) {
                work.extend(next.iter().filter(|to| !seen.contains(to)));
            }
        }
        let mut closure = Closure {
            members: BTreeSet::new(),
            ends: BTreeSet::new(),
            expanded: BTreeSet::new(),
            open: BTreeSet::new(),
            packages: BTreeSet::new(),
            unidentified: BTreeSet::new(),
            fingerprint: Digest(0),
        };
        for hash in &seen {
            let item = self.items[hash];
            closure
                .members
                .insert((item.path.clone(), item.kind, item.digest));
            for end in self.ends.get(hash).into_iter().flatten() {
                let key = (end.crate_name.clone(), end.path.clone());
                match end.kind {
                    EndKind::Written => closure.ends.insert(key),
                    EndKind::Expanded => closure.expanded.insert(key),
                    EndKind::Open => closure.open.insert(key),
                };
                let krate = end.crate_name.as_str();
                if krate == NO_CRATE
                    || krate == self.crate_name
                    || TOOLCHAIN_CRATES.contains(&krate)
                    || origins.workspace.contains(krate)
                {
                    continue;
                }
                match origins.packages.get(krate) {
                    Some(packages) => closure.packages.extend(packages.iter().cloned()),
                    None => {
                        closure.unidentified.insert(krate.to_owned());
                    }
                }
            }
        }
        closure.fingerprint = Digest::of(&closure.text(self.crate_name));
        Some(closure)
    }
}

/// A member of a [`WideClosure`]: an item of a workspace crate.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Member {
    /// Its crate.
    pub crate_name: String,
    /// Its path in its crate, as its `item` record has it.
    pub path: String,
    /// What it is.
    pub kind: Kind,
    /// Its own digest.
    pub digest: Digest,
    /// Whether its text holds a `cfg` (#124). Not hashed.
    pub cfg: bool,
}

/// The fingerprint of a set of roots in the workspace scope (M4a), and what
/// it is computed from: [`Closure`]'s parts, with each member's crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WideClosure {
    /// The roots and every item of the workspace they reach.
    pub members: BTreeSet<Member>,
    /// The written ends: `(crate, path)`.
    pub ends: BTreeSet<(String, String)>,
    /// The ends macros from outside the workspace or desugarings produced,
    /// listed and not hashed: `(crate, path)`.
    pub expanded: BTreeSet<(String, String)>,
    /// The open ends: `(crate, path)`.
    pub open: BTreeSet<(String, String)>,
    /// For each open end, the members whose records have it, by crate and
    /// path (`codec::encode_log`): the functions whose generic parameter or
    /// `dyn` value left it unresolved (#108). Not hashed: the members
    /// already are.
    pub open_in: BTreeMap<(String, String), BTreeSet<String>>,
    /// The packages outside the workspace the ends are in.
    pub packages: BTreeSet<Package>,
    /// The crates outside the workspace and the toolchain with no package:
    /// open.
    pub unidentified: BTreeSet<String>,
    /// The digest of [`WideClosure::text`].
    pub fingerprint: Digest,
}

impl WideClosure {
    /// The canonical text the fingerprint is the digest of, as
    /// [`Closure::text`] writes it, each member with its own crate.
    pub fn text(&self) -> String {
        let mut lines: Vec<String> = Vec::new();
        for member in &self.members {
            lines.push(format!(
                "item {} {} {} {}",
                member.crate_name, member.path, member.kind, member.digest
            ));
        }
        for (krate, path) in &self.ends {
            lines.push(format!("end {krate} {path}"));
        }
        for (krate, path) in &self.open {
            lines.push(format!("open {krate} {path}"));
        }
        for package in &self.packages {
            lines.push(format!(
                "package {} {} {}",
                package.name, package.version, package.source
            ));
        }
        for krate in &self.unidentified {
            lines.push(format!("open {krate}"));
        }
        lines.sort();
        lines.dedup();
        let mut text = String::new();
        for line in lines {
            text.push_str(&line);
            text.push('\n');
        }
        text
    }
}

/// Every unit's records joined by hash: the workspace scope (M4a,
/// `docs/DESIGN.md`, *Fingerprints*). A unit's facts name items of other
/// workspace crates by hash in their `call` and `uses` edges, and as ends
/// by crate and path; here an edge reaches the item in its own unit, and
/// an end into a crate whose unit is joined stands for that edge, so it is
/// not an end. An open end at a trait method of a joined crate reaches
/// every impl of it the units' `impl` records name, whichever unit it is
/// in. An open end at a trait outside the workspace, or at one of its
/// methods, reaches every impl method of it the units' `given` records
/// name (#103): the impls the workspace hands to generic code, which a
/// unit's own records reach only where its crate can see them.
#[derive(Clone, Debug, Default)]
pub struct Joined<'a> {
    /// Each item, with its unit's crate.
    items: BTreeMap<DefHash, (&'a str, &'a Item)>,
    /// `call` and `uses` edges, by the item they are from.
    edges: BTreeMap<DefHash, BTreeSet<DefHash>>,
    /// Each item's ends.
    ends: BTreeMap<DefHash, Vec<&'a End>>,
    /// Each trait method of the workspace to the impl methods of it.
    impls: BTreeMap<DefHash, BTreeSet<DefHash>>,
    /// Each item by crate and path, to find the trait method an open end
    /// names.
    by_path: BTreeMap<(&'a str, &'a str), DefHash>,
    /// Each trait outside the workspace, by crate and path, to the impl
    /// methods of it the units hand to generic code.
    given: BTreeMap<(&'a str, &'a str), BTreeSet<DefHash>>,
    /// The crates whose units are joined.
    crates: BTreeSet<&'a str>,
}

impl<'a> Joined<'a> {
    /// Joins `units`. An item two units share a hash for (a proc-macro
    /// crate checked and built) is taken from the first.
    pub fn new(units: &'a [Facts]) -> Joined<'a> {
        let mut joined = Joined::default();
        for unit in units {
            joined.crates.insert(unit.crate_name.as_str());
            for item in &unit.items {
                joined
                    .items
                    .entry(item.hash)
                    .or_insert((unit.crate_name.as_str(), item));
                joined
                    .by_path
                    .entry((unit.crate_name.as_str(), item.path.as_str()))
                    .or_insert(item.hash);
            }
            for &(from, to) in unit.calls.iter().chain(&unit.uses) {
                joined.edges.entry(from).or_default().insert(to);
            }
            for end in &unit.ends {
                joined.ends.entry(end.from).or_default().push(end);
            }
            for relation in &unit.impls {
                joined
                    .impls
                    .entry(relation.trait_fn)
                    .or_default()
                    .insert(relation.impl_fn);
            }
            for given in &unit.given {
                joined
                    .given
                    .entry((given.crate_name.as_str(), given.trait_path.as_str()))
                    .or_default()
                    .insert(given.impl_fn);
            }
        }
        joined
    }

    /// The impl methods the units hand to generic code (`given` records)
    /// that an open end at `(krate, path)`, a trait outside the workspace
    /// or one of its methods, may run.
    fn given(&self, krate: &'a str, path: &'a str) -> impl Iterator<Item = DefHash> + '_ {
        let of_trait = path
            .rsplit_once("::")
            .and_then(|(trait_path, _)| self.given.get(&(krate, trait_path)));
        self.given
            .get(&(krate, path))
            .into_iter()
            .chain(of_trait)
            .flatten()
            .copied()
    }

    /// The crate and item of `hash`, if a joined unit has it.
    pub fn item(&self, hash: DefHash) -> Option<(&'a str, &'a Item)> {
        self.items.get(&hash).copied()
    }

    /// Whether the unit of crate `name` is joined.
    pub fn has_crate(&self, name: &str) -> bool {
        self.crates.contains(name)
    }

    /// The item an end at `(krate, path)` names, if its crate's unit is
    /// joined and has it: an end's path starts with its crate, an item's in
    /// its own unit does not.
    fn named(&self, krate: &str, path: &str) -> Option<DefHash> {
        let path = path.strip_prefix(krate)?.strip_prefix("::")?;
        self.by_path.get(&(krate, path)).copied()
    }

    /// The fingerprint of `roots` and every item of the workspace they
    /// reach, never through or including an item of `excluded` (a wire
    /// group's version constant, which is not a member: bumping it is the
    /// point), with `origins` saying what the crates of its ends are.
    /// Roots that are no joined unit's items are left out.
    pub fn closure(
        &self,
        roots: &[DefHash],
        excluded: &BTreeSet<DefHash>,
        origins: &Origins,
    ) -> WideClosure {
        let mut seen: BTreeSet<DefHash> = BTreeSet::new();
        let mut work: Vec<DefHash> = roots.to_vec();
        while let Some(hash) = work.pop() {
            if excluded.contains(&hash) || !self.items.contains_key(&hash) || !seen.insert(hash) {
                continue;
            }
            if let Some(next) = self.edges.get(&hash) {
                work.extend(next.iter().copied());
            }
            for end in self.ends.get(&hash).into_iter().flatten() {
                if end.kind != EndKind::Open {
                    continue;
                }
                if let Some(trait_fn) = self.named(&end.crate_name, &end.path) {
                    work.extend(self.impls.get(&trait_fn).into_iter().flatten().copied());
                } else if !self.crates.contains(end.crate_name.as_str()) {
                    work.extend(self.given(&end.crate_name, &end.path));
                }
            }
        }
        let mut closure = WideClosure {
            members: BTreeSet::new(),
            ends: BTreeSet::new(),
            expanded: BTreeSet::new(),
            open: BTreeSet::new(),
            open_in: BTreeMap::new(),
            packages: BTreeSet::new(),
            unidentified: BTreeSet::new(),
            fingerprint: Digest(0),
        };
        for hash in &seen {
            let (krate, item) = self.items[hash];
            closure.members.insert(Member {
                crate_name: krate.to_owned(),
                path: item.path.clone(),
                kind: item.kind,
                digest: item.digest,
                cfg: item.cfg,
            });
            for end in self.ends.get(hash).into_iter().flatten() {
                let end_crate = end.crate_name.as_str();
                // An end into a joined crate is the edge beside it.
                if end.kind != EndKind::Open && self.crates.contains(end_crate) {
                    continue;
                }
                let key = (end.crate_name.clone(), end.path.clone());
                if end.kind == EndKind::Open {
                    closure
                        .open_in
                        .entry(key.clone())
                        .or_default()
                        .insert(format!("{krate}::{}", item.path));
                }
                match end.kind {
                    EndKind::Written => closure.ends.insert(key),
                    EndKind::Expanded => closure.expanded.insert(key),
                    EndKind::Open => closure.open.insert(key),
                };
                if end_crate == NO_CRATE
                    || TOOLCHAIN_CRATES.contains(&end_crate)
                    || self.crates.contains(end_crate)
                    || origins.workspace.contains(end_crate)
                {
                    continue;
                }
                match origins.packages.get(end_crate) {
                    Some(packages) => closure.packages.extend(packages.iter().cloned()),
                    None => {
                        closure.unidentified.insert(end_crate.to_owned());
                    }
                }
            }
        }
        closure.fingerprint = Digest::of(&closure.text());
        closure
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha256_test_vectors() {
        // FIPS 180-4's examples, and the empty message.
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
        assert_eq!(
            hex(&sha256(&vec![b'a'; 1_000_000])),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        // Lengths around the padding boundary: 55, 56 and 64 bytes.
        assert_eq!(
            hex(&sha256(&[b'a'; 55])),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        assert_eq!(
            hex(&sha256(&[b'a'; 56])),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
        );
        assert_eq!(
            hex(&sha256(&[b'a'; 64])),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
        assert_eq!(Digest::of("abc").to_string(), "ba7816bf8f01cfea");
        assert_eq!(Digest::parse("ba7816bf8f01cfea"), Some(Digest::of("abc")));
        assert_eq!(Digest::parse("ba7816bf8f01cfe"), None);
        assert_eq!(Digest::parse("ba7816bf8f01cfeg"), None);
    }

    fn texts(src: &str) -> Vec<&str> {
        tokens(src).into_iter().map(|range| &src[range]).collect()
    }

    /// What counts as a `cfg` in an item's text (#124): the tokens decide,
    /// not the letters.
    #[test]
    fn cfg_in_an_item() {
        for text in [
            "fn f() { #[cfg(feature = \"extra\")] out.push(1); }",
            "#[cfg(unix)] fn f() {}",
            "struct S { #[cfg(unix)] a: u8 }",
            "#[cfg_attr(flux, flux::trusted)] fn f() {}",
            "fn f() { #![cfg_attr(a, b)] }",
            "fn f() -> bool { cfg!(windows) }",
            "fn f() -> bool { core::cfg ! { windows } }",
            "fn f() -> u8 { cfg_select! { unix => 1, _ => 2 } }",
        ] {
            assert!(read_item(text).1, "{text}");
        }
        for text in [
            "fn f() { out.push(1); }",
            "// #[cfg(unix)]\nfn f() { /* cfg!(windows) */ }",
            "fn f() -> &'static str { \"#[cfg(unix)] cfg!(windows)\" }",
            "/// `#[cfg(unix)]`\nfn f(cfg: Config) -> bool { cfg != OLD && !cfg.on }",
            // Dropped from the digest, so it moves nothing.
            "#[cfg_attr(lint, allow(dead_code))] fn f() {}",
        ] {
            assert!(!read_item(text).1, "{text}");
        }
    }

    #[test]
    fn lexer() {
        assert_eq!(
            texts("fn f<'a>(x: &'a u8) -> char { 'x' }"),
            [
                "fn", "f", "<", "'a", ">", "(", "x", ":", "&", "'a", "u8", ")", "->", "char", "{",
                "'x'", "}"
            ]
        );
        // Comments, nested, and `//` in a string.
        assert_eq!(
            texts("a /* b /* c */ d */ e // f\n\"g // h\" /// doc\n//! inner\ni"),
            ["a", "e", "\"g // h\"", "i"]
        );
        // Raw strings with `#`, byte and C strings, escapes.
        assert_eq!(
            texts(r####"r#"a " b"# br"x" cr##"y"#z"## b"q\"" c"w" "\\" r#type"####),
            [
                r##"r#"a " b"#"##,
                r#"br"x""#,
                r###"cr##"y"#z"##"###,
                r#"b"q\"""#,
                r#"c"w""#,
                r#""\\""#,
                "r#type"
            ]
        );
        // Characters, bytes, lifetimes and labels.
        assert_eq!(
            texts(r"'\'' '\n' '\u{1F600}' b'x' 'é' 'static 'outer: 'r#a"),
            [
                r"'\''",
                r"'\n'",
                r"'\u{1F600}'",
                "b'x'",
                "'é'",
                "'static",
                "'outer",
                ":",
                "'r#a"
            ]
        );
        // Numbers: suffixes, fractions, exponents, ranges, tuple fields.
        assert_eq!(
            texts("1_000u32 0x1e-3 1.5e-3f64 1..2 1.max(2) t.0.1 2E+5 1e3"),
            [
                "1_000u32",
                "0x1e",
                "-",
                "3",
                "1.5e-3f64",
                "1",
                "..",
                "2",
                "1",
                ".",
                "max",
                "(",
                "2",
                ")",
                "t",
                ".",
                "0.1",
                "2E+5",
                "1e3"
            ]
        );
        // Punctuation is glued as Rust's tokens are.
        assert_eq!(texts("a&&b"), ["a", "&&", "b"]);
        assert_eq!(texts("a & &b"), ["a", "&", "&", "b"]);
        assert_eq!(
            texts("x<<=1..=2...3::y"),
            ["x", "<<=", "1", "..=", "2", "...", "3", "::", "y"]
        );
        assert_eq!(texts("x<-1"), ["x", "<", "-", "1"]);
        // Unicode whitespace and identifiers.
        assert_eq!(texts("a\u{2028}b\u{85}名前"), ["a", "b", "名前"]);
        // An unterminated comment or string ends the text.
        assert_eq!(texts("a /* b"), ["a"]);
        assert_eq!(texts("a \"b"), ["a", "\"b"]);
    }

    /// The spike's lexer cases (F7).
    #[test]
    fn digests_f7() {
        let d = item_digest;
        assert_ne!(d("type A = (u32,);"), d("type A = (u32);"));
        assert_eq!(d("f(a, b,)"), d("f(a, b)"));
        assert_eq!(d("enum E { A, B, }"), d("enum E { A, B }"));
        assert_eq!(d("[1, 2,]"), d("[1, 2]"));
        assert_eq!(
            d("let s = \"a // not a comment\";"),
            d("let s = \"a // not a comment\"; // c")
        );
        assert_ne!(d("let s = \"a  b\";"), d("let s = \"a b\";"));
        assert_eq!(
            d("fn f<'a>(x: &'a u8) -> char { 'x' }"),
            d("fn f<'a>(x:&'a u8)->char{'x'}")
        );
        assert_eq!(
            d("let s = r#\"a \" b\"#;"),
            d("let s = r#\"a \" b\"#; /* /* nested */ */")
        );
        assert_ne!(d("fn f() -> char { 'x' }"), d("fn f() -> char { 'y' }"));
        assert_ne!(d("a && b"), d("a & &b"));
    }

    #[test]
    fn attributes() {
        let d = item_digest;
        let plain = d("fn f() {}");
        for with in [
            "#[doc = \"x\"] #[warrant(pure)] #[allow(dead_code)] fn f() {}",
            "#[warrant_macros::warrant(pure)] fn f() {}",
            "#[warn(clippy::all)] #[deny(x)] #[forbid(y)] #[expect(z, reason = \"r\")] fn f() {}",
            "#[doc(hidden)] fn f() {}",
            "#[cfg_attr(dylint_lib = \"warrant_lint\", allow(warrant_effects))] fn f() {}",
            "#[cfg_attr(a, allow(x), doc = \"y\")] fn f() {}",
            "fn f() { #![allow(unused)] }",
        ] {
            assert_eq!(d(with), plain, "{with}");
        }
        for with in [
            "#[inline] fn f() {}",
            "#[cfg(test)] fn f() {}",
            "#[cfg_attr(a, inline)] fn f() {}",
            "#[cfg_attr(a, allow(x), inline)] fn f() {}",
            "#[must_use] fn f() {}",
        ] {
            assert_ne!(d(with), plain, "{with}");
        }
        assert_ne!(d("#[repr(u8)] enum E { A }"), d("enum E { A }"));
        assert_ne!(
            d("#[derive(Clone)] struct S;"),
            d("#[derive(Clone, Copy)] struct S;")
        );
        // A `#` that is not an attribute, in a macro's body.
        assert_ne!(
            d("macro_rules! m { ($(#[$a:meta])*) => {} }"),
            d("macro_rules! m { () => {} }")
        );
    }

    /// The spike's codec (`docs/DESIGN.md`, *Fingerprints*, F1), item by
    /// item: what moves an item's own digest and what does not.
    #[test]
    fn digests_f1() {
        let d = item_digest;
        // Whitespace, and the trailing comma rustfmt adds when it splits.
        assert_eq!(
            d("pub enum Dir { North = 0, East, South, West }"),
            d("pub enum Dir {\n    North = 0,\n    East,\n    South,\n\n    West,\n}")
        );
        let encode = "pub fn encode(buf: &mut Vec<u8>) {\n    buf.push(TAG_JOIN);\n}";
        // Comments and doc comments.
        assert_eq!(
            d(encode),
            d(
                "/// Encodes a frame.\n///\n/// Little-endian.\npub fn encode(buf: &mut Vec<u8>) {\n    \
               // the tag first\n    buf.push(TAG_JOIN); /* then the id */\n}"
            )
        );
        // `#[doc]` and `#[allow]`.
        assert_eq!(
            d(encode),
            d(
                "#[doc = \"Encodes.\"]\n#[allow(clippy::all)]\npub fn encode(buf: &mut Vec<u8>) {\n    \
               buf.push(TAG_JOIN);\n}"
            )
        );
        // Field order, variant order, a discriminant, a const's value, an
        // alias's type, a derive, `#[inline]`, a renamed local, a macro's
        // body.
        for (before, after) in [
            (
                "pub struct Join { pub id: PlayerId, pub name_len: u8 }",
                "pub struct Join { pub name_len: u8, pub id: PlayerId }",
            ),
            (
                "pub enum Frame { Join(Join), Move { id: PlayerId } }",
                "pub enum Frame { Move { id: PlayerId }, Join(Join) }",
            ),
            (
                "pub enum Dir { North = 0, East, South, West }",
                "pub enum Dir { North = 0, East = 5, South, West }",
            ),
            ("const TAG_MOVE: u8 = 2;", "const TAG_MOVE: u8 = 3;"),
            ("pub type PlayerId = u32;", "pub type PlayerId = u64;"),
            ("pub type PlayerId = u32;", "pub type PlayerId = (u32,);"),
            (
                "#[derive(Debug, Clone, PartialEq)]\npub struct Join { pub id: u32 }",
                "#[derive(Debug, Clone, PartialEq, Eq)]\npub struct Join { pub id: u32 }",
            ),
            (
                "pub fn put_u32(buf: &mut Vec<u8>, v: u32) { buf.extend_from_slice(&v.to_le_bytes()); }",
                "#[inline]\npub fn put_u32(buf: &mut Vec<u8>, v: u32) { buf.extend_from_slice(&v.to_le_bytes()); }",
            ),
            (
                "fn f(rest: &[u8]) -> u32 { let id = get_u32(rest)?; id }",
                "fn f(rest: &[u8]) -> u32 { let ident = get_u32(rest)?; ident }",
            ),
            (
                "macro_rules! put { ($buf:expr, $v:expr) => { $buf.extend_from_slice(&$v.to_le_bytes()) }; }",
                "macro_rules! put { ($buf:expr, $v:expr) => { $buf.extend_from_slice(&$v.to_be_bytes()) }; }",
            ),
        ] {
            assert_ne!(d(before), d(after), "{before}\n{after}");
        }
    }

    #[test]
    fn item_text_takes_outer_attributes() {
        let src = "#![allow(x)]\nuse a::b;\n/// Doc.\n#[derive(Clone)] // why\n#[repr(u8)]\npub enum E { A }\nlet v = [1];\nfn g() {}\n";
        let lexed = Lexed::new(src);
        let lo = src.find("pub enum").unwrap();
        let hi = src.find("}\n").unwrap() + 1;
        assert_eq!(
            lexed.item_text(lo, hi),
            "#[derive(Clone)] // why\n#[repr(u8)]\npub enum E { A }"
        );
        // A span that already covers them gives the same text.
        let attrs = src.find("#[derive").unwrap();
        assert_eq!(lexed.item_text(attrs, hi), lexed.item_text(lo, hi));
        // A `]` that closes no attribute, and an inner attribute, are not
        // taken.
        let g = src.find("fn g").unwrap();
        assert_eq!(lexed.item_text(g, src.len() - 1), "fn g() {}");
        let u = src.find("use a").unwrap();
        assert_eq!(lexed.item_text(u, u + 9), "use a::b;");
        // Out of range.
        assert_eq!(lexed.item_text(src.len() + 5, src.len() + 9), "");
    }

    fn h(n: u128) -> DefHash {
        DefHash(n)
    }

    fn item(n: u128, path: &str, kind: Kind, text: &str) -> Item {
        Item {
            hash: h(n),
            path: path.to_owned(),
            kind,
            digest: item_digest(text),
            cfg: read_item(text).1,
        }
    }

    fn end(from: u128, krate: &str, path: &str, kind: EndKind) -> End {
        End {
            from: h(from),
            crate_name: krate.to_owned(),
            path: path.to_owned(),
            kind,
        }
    }

    /// The spike's codec as records: `encode` calls `le::put_u32` (or,
    /// with `use be::put_u32`, `be::put_u32`) and the local macro `put`,
    /// and uses `Frame`, which uses `Join`.
    fn codec(retargeted: bool) -> (Vec<Item>, Vec<(DefHash, DefHash)>, Vec<End>) {
        let items = vec![
            item(
                1,
                "encode",
                Kind::Fn,
                "fn encode(f: &Frame) { put_u32(1); put!(2); }",
            ),
            item(
                2,
                "le::put_u32",
                Kind::Fn,
                "fn put_u32(v: u32) { v.to_le_bytes(); }",
            ),
            item(
                3,
                "be::put_u32",
                Kind::Fn,
                "fn put_u32(v: u32) { v.to_be_bytes(); }",
            ),
            item(
                4,
                "put",
                Kind::Macro,
                "macro_rules! put { ($v:expr) => { $v.to_le_bytes() } }",
            ),
            item(5, "Frame", Kind::Type, "enum Frame { Join(Join) }"),
            item(6, "Join", Kind::Type, "struct Join { id: u32 }"),
            item(7, "unrelated", Kind::Fn, "fn unrelated() {}"),
        ];
        let put = if retargeted { h(3) } else { h(2) };
        let edges = vec![
            (h(1), put),
            (h(1), h(4)),
            (h(1), h(5)),
            (h(5), h(6)),
            (h(1), h(99)),
        ];
        let ends = vec![
            end(
                2,
                "core",
                "core::num::<impl u32>::to_le_bytes",
                EndKind::Written,
            ),
            end(
                3,
                "core",
                "core::num::<impl u32>::to_be_bytes",
                EndKind::Written,
            ),
            end(
                4,
                "core",
                "core::num::<impl u32>::to_le_bytes",
                EndKind::Written,
            ),
            end(
                5,
                "core",
                "<Frame as core::fmt::Debug>::fmt",
                EndKind::Expanded,
            ),
            end(1, "store", "store::save", EndKind::Written),
        ];
        (items, edges, ends)
    }

    fn fingerprint(items: &[Item], edges: &[(DefHash, DefHash)], ends: &[End]) -> Closure {
        Scope::new("codec", items, edges.iter().copied(), ends)
            .closure(h(1), &Origins::default())
            .unwrap()
    }

    #[test]
    fn closure() {
        let (items, edges, ends) = codec(false);
        let closure = fingerprint(&items, &edges, &ends);
        let text = closure.text("codec");
        assert_eq!(
            text,
            format!(
                "end core core::num::<impl u32>::to_le_bytes\n\
                 end store store::save\n\
                 item codec Frame type {}\n\
                 item codec Join type {}\n\
                 item codec encode fn {}\n\
                 item codec le::put_u32 fn {}\n\
                 item codec put macro {}\n\
                 open store\n",
                items[4].digest, items[5].digest, items[0].digest, items[1].digest, items[3].digest
            )
        );
        assert_eq!(closure.fingerprint, Digest::of(&text));
        // Expanded ends are listed, not hashed.
        assert_eq!(
            closure.expanded,
            BTreeSet::from([(
                "core".to_owned(),
                "<Frame as core::fmt::Debug>::fmt".to_owned()
            )])
        );
        // A crate of the workspace is an end and nothing more; a package
        // has a line.
        let mut origins = Origins::default();
        origins.workspace.insert("store".to_owned());
        let scope = Scope::new("codec", &items, edges.iter().copied(), &ends);
        let in_workspace = scope.closure(h(1), &origins).unwrap();
        assert!(!in_workspace.text("codec").contains("open store"));
        origins.workspace.clear();
        origins.packages.insert(
            "store".to_owned(),
            BTreeSet::from([Package {
                name: "store".to_owned(),
                version: "1.2.3".to_owned(),
                source: "registry".to_owned(),
            }]),
        );
        let packaged = scope.closure(h(1), &origins).unwrap();
        assert!(
            packaged
                .text("codec")
                .contains("package store 1.2.3 registry\n")
        );
        assert_ne!(packaged.fingerprint, in_workspace.fingerprint);
        // Not an item of the unit.
        assert_eq!(scope.closure(h(99), &origins), None);

        // A `use` pointed from `le::put_u32` to `be::put_u32` moves it,
        // though no member's tokens changed (F1).
        let (items, edges, ends) = codec(true);
        assert_ne!(
            fingerprint(&items, &edges, &ends).fingerprint,
            closure.fingerprint
        );

        // So does a member's digest, and an end written or open; an
        // unrelated item does not, nor an expanded end.
        let (mut items, edges, mut ends) = codec(false);
        items[6].digest = item_digest("fn unrelated() { changed(); }");
        ends.push(end(
            5,
            "core",
            "core::fmt::Formatter::write_str",
            EndKind::Expanded,
        ));
        assert_eq!(
            fingerprint(&items, &edges, &ends).fingerprint,
            closure.fingerprint
        );
        items[5].digest = item_digest("struct Join { name_len: u8, id: u32 }");
        assert_ne!(
            fingerprint(&items, &edges, &ends).fingerprint,
            closure.fingerprint
        );
        let (items, edges, mut ends) = codec(false);
        ends.push(end(6, "codec", "codec::Sink::write", EndKind::Open));
        let open = fingerprint(&items, &edges, &ends);
        assert_ne!(open.fingerprint, closure.fingerprint);
        assert!(
            open.text("codec")
                .contains("open codec codec::Sink::write\n")
        );
    }

    /// Two units of a workspace (M4a): `types`, with a type, a helper and
    /// an impl of its trait `Sink`, and `codec`, whose `encode` names them
    /// by hash and as ends, writes through `dyn Sink`, and names the
    /// version constant `VERSION`.
    fn workspace() -> Vec<Facts> {
        let types = Facts {
            crate_name: "types".to_owned(),
            kind: "lib".to_owned(),
            items: vec![
                item(10, "Join", Kind::Type, "pub struct Join { pub id: u32 }"),
                item(11, "put_u32", Kind::Fn, "pub fn put_u32(v: u32) {}"),
                item(
                    12,
                    "Sink::write",
                    Kind::Fn,
                    "fn write(&mut self, b: &[u8]);",
                ),
                item(13, "<Vec<u8> as Sink>::write", Kind::Fn, "fn write() {}"),
                item(14, "unrelated", Kind::Fn, "fn unrelated() {}"),
            ],
            ends: vec![end(
                11,
                "core",
                "core::num::<impl u32>::to_le_bytes",
                EndKind::Written,
            )],
            impls: vec![crate::facts::ImplOf {
                impl_fn: h(13),
                trait_fn: h(12),
                inherits: false,
            }],
            ..Facts::default()
        };
        let codec = Facts {
            crate_name: "codec".to_owned(),
            kind: "lib".to_owned(),
            items: vec![
                item(1, "encode", Kind::Fn, "fn encode() {}"),
                item(2, "VERSION", Kind::Const, "pub const VERSION: u16 = 3;"),
                item(3, "TAG", Kind::Const, "const TAG: u8 = 1;"),
            ],
            calls: vec![(h(1), h(11))],
            uses: vec![(h(1), h(10)), (h(1), h(2)), (h(1), h(3))],
            ends: vec![
                end(1, "types", "types::put_u32", EndKind::Written),
                end(1, "types", "types::Join", EndKind::Written),
                end(1, "types", "types::Sink::write", EndKind::Open),
                end(1, "adler2", "adler2::adler32_slice", EndKind::Written),
                end(1, "le", "le::put", EndKind::Written),
                end(
                    1,
                    "alloc",
                    "alloc::vec::Vec::<T, A>::push",
                    EndKind::Expanded,
                ),
            ],
            ..Facts::default()
        };
        vec![types, codec]
    }

    #[test]
    fn joined_closure() {
        let units = workspace();
        let joined = Joined::new(&units);
        let mut origins = Origins::default();
        origins
            .workspace
            .extend(["types".to_owned(), "codec".to_owned()]);
        origins.packages.insert(
            "adler2".to_owned(),
            BTreeSet::from([Package {
                name: "adler2".to_owned(),
                version: "2.0.1".to_owned(),
                source: "registry".to_owned(),
            }]),
        );
        let excluded = BTreeSet::from([h(2)]);
        let closure = joined.closure(&[h(1)], &excluded, &origins);
        let digest = |n: usize, i: usize| units[n].items[i].digest;
        // Members of both crates; the impl of the open end's trait method
        // in the other unit; not the version constant, nor the unrelated
        // item; ends into a joined crate are its items, not ends.
        assert_eq!(
            closure.text(),
            format!(
                "end adler2 adler2::adler32_slice\n\
                 end core core::num::<impl u32>::to_le_bytes\n\
                 end le le::put\n\
                 item codec TAG const {}\n\
                 item codec encode fn {}\n\
                 item types <Vec<u8> as Sink>::write fn {}\n\
                 item types Join type {}\n\
                 item types put_u32 fn {}\n\
                 open le\n\
                 open types types::Sink::write\n\
                 package adler2 2.0.1 registry\n",
                digest(1, 2),
                digest(1, 0),
                digest(0, 3),
                digest(0, 0),
                digest(0, 1),
            )
        );
        assert_eq!(closure.fingerprint, Digest::of(&closure.text()));
        assert_eq!(closure.expanded.len(), 1);

        // A helper in the other crate changed moves it; the constant's
        // value, or an item nothing reaches, does not.
        let mut changed = workspace();
        changed[0].items[1].digest = item_digest("pub fn put_u32(v: u32) { x(); }");
        let moved = Joined::new(&changed).closure(&[h(1)], &excluded, &origins);
        assert_ne!(moved.fingerprint, closure.fingerprint);
        let mut changed = workspace();
        changed[1].items[1].digest = item_digest("pub const VERSION: u16 = 4;");
        changed[0].items[4].digest = item_digest("fn unrelated() { y(); }");
        let same = Joined::new(&changed).closure(&[h(1)], &excluded, &origins);
        assert_eq!(same.fingerprint, closure.fingerprint);

        // Without `types`'s unit, its items are written ends again.
        let alone = &units[1..];
        let partial = Joined::new(alone).closure(&[h(1)], &excluded, &origins);
        assert!(partial.text().contains("end types types::put_u32\n"));
        assert!(!partial.text().contains("open types\n"));

        // Roots that reach each other count once, in any order.
        let both = joined.closure(&[h(11), h(1), h(1)], &excluded, &origins);
        assert_eq!(both, closure);
    }

    /// An open end at a trait outside the workspace (#103) reaches the
    /// impls of it the units hand to generic code (`given` records), from
    /// an open end at one of its methods or at the trait itself, and only
    /// those of that trait.
    #[test]
    fn joined_closure_follows_given_impls() {
        let types = Facts {
            crate_name: "types".to_owned(),
            kind: "lib".to_owned(),
            items: vec![
                item(
                    10,
                    "<Log as std::io::Write>::write",
                    Kind::Fn,
                    "fn write() {}",
                ),
                item(
                    11,
                    "<Log as std::io::Write>::flush",
                    Kind::Fn,
                    "fn flush() {}",
                ),
                item(
                    12,
                    "<Id as std::clone::Clone>::clone",
                    Kind::Fn,
                    "fn clone() {}",
                ),
            ],
            given: vec![
                crate::facts::Given {
                    impl_fn: h(10),
                    crate_name: "core".to_owned(),
                    trait_path: "core::io::write::Write".to_owned(),
                },
                crate::facts::Given {
                    impl_fn: h(11),
                    crate_name: "core".to_owned(),
                    trait_path: "core::io::write::Write".to_owned(),
                },
                crate::facts::Given {
                    impl_fn: h(12),
                    crate_name: "core".to_owned(),
                    trait_path: "core::clone::Clone".to_owned(),
                },
            ],
            ..Facts::default()
        };
        let codec = |open: &str| Facts {
            crate_name: "codec".to_owned(),
            kind: "lib".to_owned(),
            items: vec![item(1, "encode", Kind::Fn, "fn encode() {}")],
            ends: vec![end(1, "core", open, EndKind::Open)],
            ..Facts::default()
        };
        let origins = Origins::default();
        let excluded = BTreeSet::new();
        for open in [
            "core::io::write::Write::write_all",
            "core::io::write::Write",
        ] {
            let units = vec![types.clone(), codec(open)];
            let closure = Joined::new(&units).closure(&[h(1)], &excluded, &origins);
            let members: Vec<&str> = closure
                .members
                .iter()
                .map(|member| member.path.as_str())
                .collect();
            assert_eq!(
                members,
                [
                    "encode",
                    "<Log as std::io::Write>::flush",
                    "<Log as std::io::Write>::write",
                ],
                "{open}"
            );
            assert!(closure.text().contains(&format!("open core {open}\n")));
        }
        // A written end at the trait method follows nothing.
        let mut units = vec![types.clone(), codec("core::io::write::Write::write_all")];
        units[1].ends[0].kind = EndKind::Written;
        let closure = Joined::new(&units).closure(&[h(1)], &excluded, &origins);
        assert_eq!(closure.members.len(), 1);
    }

    /// The same records in any order give the same fingerprint: nothing
    /// depends on the order they come in, nor on a hash map's.
    #[test]
    fn deterministic() {
        let (items, edges, ends) = codec(false);
        let expected = fingerprint(&items, &edges, &ends);
        let (mut items, mut edges, mut ends) = codec(false);
        items.reverse();
        edges.reverse();
        ends.reverse();
        edges.extend(edges.clone());
        assert_eq!(fingerprint(&items, &edges, &ends), expected);
        // And the digest of a text is the same every time.
        let text = "pub fn encode(buf: &mut Vec<u8>) { buf.push(1); }";
        let first = item_digest(text);
        for _ in 0..10 {
            assert_eq!(item_digest(text), first);
        }
        assert_eq!(item_digest(text).to_string(), first.to_string());
    }
}
