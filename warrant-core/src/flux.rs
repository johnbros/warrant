//! Flux's attributes in the source (#102, provisional; `docs/DESIGN.md`,
//! *As built: `cargo warrant prove`*): the ones that change what Flux's
//! verdict on a function means, read from the tokens of the function and
//! of every item around it, so that `cargo warrant prove` records no more
//! than Flux checked under the settings a proofs file's header states.
//!
//! The attributes are usually written behind `cfg_attr(flux, ...)`, which
//! only Flux's driver sets, so neither rustc nor the lint sees them; or
//! with `flux_rs`'s attribute macros, which remove them from the item
//! outside Flux. Both leave them in the source, where the lint reads them
//! ([`attributes`]) with the fingerprint's lexer, for the function itself
//! and each item Flux walks up from it (its impl or trait, its modules, the
//! crate root, an enclosing function), and writes each in the facts
//! (`flux` records, facts v11). [`Marks::of`] reads them as Flux does:
//!
//! - `trusted` and `ignore` (with `yes`, `no` or a `reason`): the nearest
//!   says;
//! - `opts(key = value, ...)`: for each key, the nearest; a key Flux's
//!   settings flags also set overrides the flag for everything under it;
//! - `should_fail`, `proven_externally` and `no_panic_if(...)`: on the
//!   function itself;
//! - `specs { ... }` (detached specs): only whether it holds a
//!   `no_panic_if`, which this takes to apply to every function under it.
//!
//! What it can't read errs towards recording less: an attribute behind a
//! `cfg_attr` predicate is taken to apply whatever the predicate, a value
//! it can't read weakens, an `ignore` it can't read ignores, a `trusted` it
//! can't read does not trust, and a function whose attributes may come from
//! a macro the lint can't see into (`(unread: ...)`) gets no proof.

use std::collections::BTreeMap;

/// The Flux attributes read: those that change what Flux's verdict covers.
/// The others (specs, `no_panic`, ...) either are the proof's subject or
/// only strengthen it.
pub const READ: [&str; 7] = [
    "ignore",
    "no_panic_if",
    "opts",
    "proven_externally",
    "should_fail",
    "specs",
    "trusted",
];

/// The tools Flux's attributes are written under: `flux::` and
/// `flux_tool::` as Flux's driver reads them, `flux_rs::` (and
/// `flux_rs::attrs::`) for the attribute macros that expand to them.
const TOOLS: [&str; 3] = ["flux", "flux_tool", "flux_rs"];

/// What an attribute's text starts with when the lint could not read the
/// attributes of an item around the function (a macro generated it).
pub const UNREAD: &str = "(unread";

/// The `opts` keys that change only what Flux can prove or which solver
/// proves it, never what it assumes: any value keeps a proof a proof.
const HARMLESS_OPTS: [&str; 4] = [
    "allow_uninterpreted_cast",
    "scrape_quals",
    "solver",
    "uif_ops",
];

/// The `opts` keys whose value `cargo warrant prove` sets for the whole
/// crate with Flux's flags, with the value it sets: the same value here
/// changes nothing, and any other weakens the proof (`check_overflow =
/// "lazy"` checks less than `"strict"`), since this does not rank them.
pub const PINNED_OPTS: [(&str, &str); 2] =
    [("allow_raw_deref", "none"), ("check_overflow", "strict")];

/// One Flux attribute on a function or on an item around it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Attribute {
    /// How far out it is: 0 on the function, 1 on the item it is in, and
    /// so on out to the crate root.
    pub depth: u32,
    /// What it is on: `fn` (the function), `impl`, `trait`, `mod <path>`,
    /// `crate` (the crate root), `fn <path>` (an enclosing function), or
    /// `item <path>`.
    pub scope: String,
    /// The attribute as [`attributes`] writes it (`trusted`, `opts(check_overflow
    /// = "none")`), or `(unread: <why>)`.
    pub text: String,
}

impl Attribute {
    /// Where it is, completing "... in `#[flux::opts]` ...".
    pub fn place(&self) -> String {
        describe(&self.scope)
    }
}

/// `scope` as a phrase: "on the function", "on module `table`".
fn describe(scope: &str) -> String {
    match scope.split_once(' ') {
        None => match scope {
            "fn" => "on the function".to_owned(),
            "impl" => "on its impl".to_owned(),
            "trait" => "on its trait".to_owned(),
            "crate" => "on the crate root".to_owned(),
            other => format!("on `{other}`"),
        },
        Some(("mod", path)) => format!("on module `{path}`"),
        Some(("fn", path)) => format!("on the enclosing function `{path}`"),
        Some((_, path)) => format!("on `{path}`"),
    }
}

/// `scope` as the subject of a sentence: "it", "module `table`".
fn subject(scope: &str) -> String {
    match scope.split_once(' ') {
        None => match scope {
            "fn" => "it".to_owned(),
            "impl" => "its impl".to_owned(),
            "trait" => "its trait".to_owned(),
            "crate" => "the crate root".to_owned(),
            other => format!("`{other}`"),
        },
        Some(("mod", path)) => format!("module `{path}`"),
        Some(("fn", path)) => format!("the enclosing function `{path}`"),
        Some((_, path)) => format!("`{path}`"),
    }
}

/// The Flux attributes one attribute applies, from its tokens (between
/// `#[` and `]`, or `#![` and `]`), each written `name`, or `name(...)`
/// with the tokens of its arguments separated by one space: through
/// `cfg_attr(<predicate>, ...)` whatever the predicate, a path `flux::name`,
/// `flux_tool::name`, `flux_rs::name` or `flux_rs::attrs::name`, or `name`
/// alone (as `use flux_rs::attrs::*` lets one write it), for a name in
/// [`READ`]. A `specs` attribute is written `specs(no_panic_if)` when it
/// holds a `no_panic_if`, and left out otherwise.
pub fn attributes(tokens: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    read_attribute(tokens, &mut found);
    found
}

fn read_attribute(tokens: &[&str], found: &mut Vec<String>) {
    let path_end = tokens
        .iter()
        .position(|token| matches!(*token, "(" | "[" | "{" | "="))
        .unwrap_or(tokens.len());
    let path: Vec<&str> = tokens[..path_end]
        .iter()
        .copied()
        .filter(|token| *token != "::")
        .collect();
    let rest = &tokens[path_end..];
    if path == ["cfg_attr"] {
        if let Some(inner) = delimited(rest) {
            for (i, part) in split_commas(inner).into_iter().enumerate() {
                if i > 0 && !part.is_empty() {
                    read_attribute(part, found);
                }
            }
        }
        return;
    }
    let name = match path.as_slice() {
        [tool, name] if TOOLS.contains(tool) => *name,
        ["flux_rs", "attrs", name] => *name,
        [name] => *name,
        _ => return,
    };
    if !READ.contains(&name) {
        return;
    }
    if name == "specs" {
        if rest.contains(&"no_panic_if") {
            found.push("specs(no_panic_if)".to_owned());
        }
        return;
    }
    match delimited(rest) {
        Some(args) if rest.len() == args.len() + 2 => {
            found.push(format!("{name}({})", join(args)));
        }
        _ if rest.is_empty() => found.push(name.to_owned()),
        // `name = ...`, or anything after the arguments: kept as written,
        // and read as an attribute whose arguments can't be read.
        _ => found.push(format!("{name} {}", join(rest))),
    }
}

/// The tokens inside the bracket group `tokens` starts with, if it does.
fn delimited<'t, 'a>(tokens: &'t [&'a str]) -> Option<&'t [&'a str]> {
    let close = match *tokens.first()? {
        "(" => ")",
        "[" => "]",
        "{" => "}",
        _ => return None,
    };
    let mut depth = 0usize;
    for (i, token) in tokens.iter().enumerate() {
        match *token {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return (*token == close).then(|| &tokens[1..i]);
                }
            }
            _ => {}
        }
    }
    None
}

/// `tokens` split at its top-level commas.
fn split_commas<'t, 'a>(tokens: &'t [&'a str]) -> Vec<&'t [&'a str]> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, token) in tokens.iter().enumerate() {
        match *token {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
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

/// Tokens separated by one space, any whitespace inside one (a string
/// literal's) turned into a space, so that the text fits on one line of
/// the facts.
fn join(tokens: &[&str]) -> String {
    tokens
        .iter()
        .map(|token| token.replace(char::is_whitespace, " "))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether `tokens` (a macro's definition) mention a Flux attribute: a
/// tool's name, or a name in [`READ`]. A function such a macro generates
/// may carry attributes the lint can't read.
pub fn mentions(tokens: &[&str]) -> bool {
    tokens
        .iter()
        .any(|token| TOOLS.contains(token) || READ.contains(token))
}

/// What a `trusted` or `ignore` attribute says: `Some(true)` for none or
/// `yes`, or a `reason` alone; `Some(false)` for `no`; `None` for what this
/// can't read.
fn yes_or_no(text: &str, name: &str) -> Option<Option<bool>> {
    let rest = text.strip_prefix(name)?;
    if rest.is_empty() {
        return Some(Some(true));
    }
    if !rest.starts_with([' ', '(']) {
        return None;
    }
    let Some(args) = rest
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
    else {
        return Some(None);
    };
    let first = args.split(',').next().unwrap_or_default().trim();
    Some(match first {
        "yes" => Some(true),
        "no" => Some(false),
        _ if first.starts_with("reason ") || first.starts_with("reason=") => Some(true),
        _ => None,
    })
}

/// What Flux's attributes say of one function, read as Flux reads them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    /// The nearest `trusted`: what it says (`None`: can't be read), and
    /// where.
    pub trusted: Option<(Option<bool>, String)>,
    /// The nearest `ignore`: what it says, and where.
    pub ignored: Option<(Option<bool>, String)>,
    /// Each `opts` key, with the nearest value and where (the value as
    /// written, a string's quotes taken off).
    pub opts: BTreeMap<String, (String, String)>,
    /// Where an `opts` this could not read is.
    pub unread_opts: Vec<String>,
    /// `should_fail` on the function: Flux reports it only if it verifies.
    pub should_fail: bool,
    /// `proven_externally` on the function: its proof is left to Lean.
    pub proven_externally: bool,
    /// Where a `no_panic_if` that applies is: the function is proven not to
    /// panic only when its condition holds.
    pub no_panic_if: Option<String>,
    /// The items around it (or itself) whose attributes could not be read,
    /// by scope, each with where they may come from.
    pub unread: Vec<(String, String)>,
}

impl Marks {
    /// Reads one function's attributes, in any order.
    pub fn of(attributes: &[Attribute]) -> Marks {
        let mut sorted: Vec<&Attribute> = attributes.iter().collect();
        sorted.sort_by_key(|attribute| attribute.depth);
        let mut marks = Marks::default();
        for attribute in sorted {
            let text = attribute.text.as_str();
            let place = attribute.place();
            let own = attribute.depth == 0;
            if text.starts_with(UNREAD) {
                let from = text
                    .strip_prefix(UNREAD)
                    .and_then(|rest| rest.strip_prefix(": "))
                    .and_then(|rest| rest.strip_suffix(')'))
                    .unwrap_or("a macro");
                marks
                    .unread
                    .push((attribute.scope.clone(), from.to_owned()));
            } else if let Some(said) = yes_or_no(text, "trusted") {
                if marks.trusted.is_none() {
                    marks.trusted = Some((said, place));
                }
            } else if let Some(said) = yes_or_no(text, "ignore") {
                if marks.ignored.is_none() {
                    marks.ignored = Some((said, place));
                }
            } else if text.starts_with("opts") {
                match read_opts(text) {
                    Some(pairs) => {
                        for (key, value) in pairs {
                            marks.opts.entry(key).or_insert((value, place.clone()));
                        }
                    }
                    None => marks.unread_opts.push(place),
                }
            } else if (own && text.starts_with("no_panic_if")) || text == "specs(no_panic_if)" {
                if marks.no_panic_if.is_none() {
                    marks.no_panic_if = Some(place);
                }
            } else if text == "should_fail" && own {
                marks.should_fail = true;
            } else if text == "proven_externally" || text.starts_with("proven_externally(") {
                marks.proven_externally |= own;
            }
        }
        marks
    }

    /// Whether Flux takes the function on trust: its nearest `trusted`
    /// says so. A `trusted` that can't be read does not trust.
    pub fn trusted(&self) -> bool {
        matches!(self.trusted, Some((Some(true), _)))
    }

    /// Whether Flux ignores the function: its nearest `ignore` says so, or
    /// there is none and Flux ignores items by default (`default`). An
    /// `ignore` that can't be read ignores.
    pub fn ignored(&self, default: bool) -> bool {
        match &self.ignored {
            Some((said, _)) => said.unwrap_or(true),
            None => default,
        }
    }

    /// Why a proof Flux made of the function is not one under `cargo
    /// warrant prove`'s settings, each completing "Flux's proof of it is not
    /// recorded: ...": an `opts` value weaker than the flags'
    /// ([`PINNED_OPTS`]), or a key this does not know; `should_fail`;
    /// `proven_externally`; attributes that can't be read. Empty if it is
    /// one.
    pub fn withheld(&self) -> Vec<String> {
        let mut reasons = Vec::new();
        for (key, (value, place)) in &self.opts {
            if HARMLESS_OPTS.contains(&key.as_str()) {
                continue;
            }
            match PINNED_OPTS.iter().find(|(pinned, _)| pinned == key) {
                Some((_, pinned)) if pinned == value => {}
                Some((_, pinned)) => reasons.push(format!(
                    "`{key} = \"{value}\"` in `#[flux::opts]` {place} overrides the `{key} = \
                     \"{pinned}\"` the proofs file's settings state"
                )),
                None => reasons.push(format!(
                    "`#[flux::opts]` {place} sets `{key}`, which warrant does not know to leave \
                     a proof as strong"
                )),
            }
        }
        for place in &self.unread_opts {
            reasons.push(format!(
                "warrant can't read the `#[flux::opts]` {place}, so it may weaken the settings"
            ));
        }
        if self.should_fail {
            reasons.push(
                "it is marked `#[flux::should_fail]`, so Flux reports it only if it verifies"
                    .to_owned(),
            );
        }
        if self.proven_externally {
            reasons.push(
                "it is marked `#[flux::proven_externally]`, so its proof is left to Lean"
                    .to_owned(),
            );
        }
        for (scope, from) in &self.unread {
            reasons.push(format!(
                "{} comes from {from}, which may give it Flux attributes warrant can't read",
                subject(scope)
            ));
        }
        reasons
    }
}

/// The `key = value` pairs of an `opts(...)` attribute's text, a string
/// value's quotes taken off; `None` if it can't be read.
fn read_opts(text: &str) -> Option<Vec<(String, String)>> {
    let args = text.strip_prefix("opts(")?.strip_suffix(')')?;
    let mut pairs = Vec::new();
    // No value Flux reads holds a comma or a quote.
    for part in args.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (key, value) = part.split_once('=')?;
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        let value = match value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            Some(string) if !string.contains('"') => string,
            Some(_) => return None,
            None if !value.contains(' ') && !value.is_empty() => value,
            None => return None,
        };
        pairs.push((key.to_owned(), value.to_owned()));
    }
    Some(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::Lexed;

    fn read(src: &str) -> Vec<String> {
        let lexed = Lexed::new(src);
        let at = src.rfind("fn f").unwrap();
        lexed
            .outer_attributes(at)
            .iter()
            .flat_map(|tokens| attributes(tokens))
            .collect()
    }

    #[test]
    fn attributes_from_tokens() {
        assert_eq!(
            read(
                "/// Doc.\n#[warrant(pure)]\n#[cfg_attr(flux, flux::trusted)]\n\
                 #[cfg_attr(flux, flux::spec(fn(x: i64) -> i64), flux::opts(check_overflow = \
                 \"none\"))]\nfn f() {}"
            ),
            ["trusted", "opts(check_overflow = \"none\")"]
        );
        assert_eq!(
            read(
                "#[flux_rs::ignore(no)] #[flux_tool::should_fail] #[flux_rs::attrs::trusted(reason = \"ffi\")] fn f() {}"
            ),
            ["ignore(no)", "should_fail", "trusted(reason = \"ffi\")"]
        );
        // Bare names, as `use flux_rs::attrs::*` allows, and a nested
        // `cfg_attr` whatever its predicate.
        assert_eq!(
            read(
                "#[cfg_attr(not(flux), cfg_attr(all(), opts(solver = \"cvc5\")))] #[ignore] fn f() {}"
            ),
            ["opts(solver = \"cvc5\")", "ignore"]
        );
        // Other attributes, and other tools' attributes of the same name.
        assert_eq!(
            read(
                "#[inline] #[flux::spec(fn() -> i32)] #[other::trusted] #[flux::no_panic] fn f() {}"
            ),
            Vec::<String>::new()
        );
        assert_eq!(
            read(
                "#[flux::specs { #[no_panic_if(x > 0)] fn g(x: i32) -> i32; }] #[flux::specs { fn h(); }] fn f() {}"
            ),
            ["specs(no_panic_if)"]
        );
        assert_eq!(
            read("#[flux::trusted = \"yes\"] fn f() {}"),
            ["trusted = \"yes\""]
        );
    }

    #[test]
    fn inner_attributes() {
        let src = "#![cfg_attr(flux, flux::opts(check_overflow = \"lazy\"))]\n#![allow(x)]\n\
                   //! Doc.\nmod m {\n    #![flux::trusted]\n    fn f() {}\n}\n\
                   impl S {\n    #![flux::ignore]\n    #[inline]\n    fn g() {}\n}\n";
        let lexed = Lexed::new(src);
        let read = |groups: Vec<Vec<&str>>| -> Vec<String> {
            groups
                .iter()
                .flat_map(|tokens| attributes(tokens))
                .collect()
        };
        assert_eq!(
            read(lexed.inner_attributes_after(0)),
            ["opts(check_overflow = \"lazy\")"]
        );
        let block = src.find("{\n    #![flux::trusted]").unwrap();
        assert_eq!(read(lexed.inner_attributes_after(block)), ["trusted"]);
        let g = src.find("#[inline]").unwrap();
        let impl_end = src.rfind('}').unwrap() + 1;
        assert_eq!(read(lexed.block_inner_attributes(impl_end)), ["ignore"]);
        assert_eq!(read(lexed.block_inner_attributes(g)), Vec::<String>::new());
        assert_eq!(
            read(lexed.outer_attributes(src.find("fn g").unwrap())),
            Vec::<String>::new()
        );
        assert_eq!(
            lexed.outer_attributes(src.find("fn g").unwrap()),
            [vec!["inline"]]
        );
        assert!(mentions(&lexed.tokens_in(block, g)));
        assert!(!mentions(&["fn", "f", "(", ")"]));
    }

    fn attribute(depth: u32, scope: &str, text: &str) -> Attribute {
        Attribute {
            depth,
            scope: scope.to_owned(),
            text: text.to_owned(),
        }
    }

    #[test]
    fn marks_as_flux_reads_them() {
        // The nearest wins, per key for `opts`.
        let marks = Marks::of(&[
            attribute(
                2,
                "crate",
                "opts(check_overflow = \"none\" , solver = \"cvc5\")",
            ),
            attribute(1, "mod loose", "trusted"),
            attribute(1, "mod loose", "opts(check_overflow = \"strict\")"),
            attribute(0, "fn", "trusted(no)"),
            attribute(2, "crate", "ignore(no , reason = \"x\")"),
        ]);
        assert!(!marks.trusted());
        assert!(!marks.ignored(true));
        assert_eq!(marks.withheld(), Vec::<String>::new());
        assert_eq!(
            marks.opts["check_overflow"],
            ("strict".to_owned(), "on module `loose`".to_owned())
        );

        let marks = Marks::of(&[
            attribute(3, "crate", "opts(check_overflow = \"none\")"),
            attribute(1, "impl", "opts(allow_raw_deref = \"ok\" , lean = true)"),
            attribute(0, "fn", "should_fail"),
            attribute(0, "fn", "proven_externally"),
            attribute(2, "mod m", "(unread: the macro `gen`)"),
            attribute(1, "impl", "opts(check_overflow = what ever)"),
        ]);
        assert_eq!(
            marks.withheld(),
            [
                "`allow_raw_deref = \"ok\"` in `#[flux::opts]` on its impl overrides the \
                 `allow_raw_deref = \"none\"` the proofs file's settings state",
                "`check_overflow = \"none\"` in `#[flux::opts]` on the crate root overrides the \
                 `check_overflow = \"strict\"` the proofs file's settings state",
                "`#[flux::opts]` on its impl sets `lean`, which warrant does not know to leave a \
                 proof as strong",
                "warrant can't read the `#[flux::opts]` on its impl, so it may weaken the settings",
                "it is marked `#[flux::should_fail]`, so Flux reports it only if it verifies",
                "it is marked `#[flux::proven_externally]`, so its proof is left to Lean",
                "module `m` comes from the macro `gen`, which may give it Flux attributes warrant \
                 can't read",
            ]
        );

        // `ignore` and `trusted` from around it; an `ignore` that can't be
        // read ignores, a `trusted` that can't be read does not trust.
        let marks = Marks::of(&[
            attribute(1, "mod m", "ignore"),
            attribute(2, "crate", "trusted"),
        ]);
        assert!(marks.ignored(false) && marks.trusted());
        let marks = Marks::of(&[
            attribute(0, "fn", "ignore(maybe)"),
            attribute(0, "fn", "trusted(maybe)"),
        ]);
        assert!(marks.ignored(false) && !marks.trusted());
        assert!(Marks::of(&[]).ignored(true) && !Marks::of(&[]).ignored(false));

        // `no_panic_if` on the function, or in detached specs around it;
        // `should_fail` only on the function.
        let marks = Marks::of(&[
            attribute(0, "fn", "no_panic_if(x > 0)"),
            attribute(1, "impl", "should_fail"),
        ]);
        assert_eq!(marks.no_panic_if.as_deref(), Some("on the function"));
        assert!(!marks.should_fail);
        let marks = Marks::of(&[attribute(2, "mod m", "specs(no_panic_if)")]);
        assert_eq!(marks.no_panic_if.as_deref(), Some("on module `m`"));
        let marks = Marks::of(&[attribute(1, "fn outer", "no_panic_if(x > 0)")]);
        assert_eq!(marks.no_panic_if, None);
    }
}
