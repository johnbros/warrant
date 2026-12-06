// Ordinary standard-library code. Every call is covered by the built-in
// claims table, so the lint is silent.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};
use std::io::{Read, Write as _};
use std::num::ParseIntError;

use warrant_macros::warrant;

#[derive(Clone, Debug, PartialEq)]
struct Item {
    name: String,
    qty: u32,
}

// Collections, strings, iterators with inline closures.
#[warrant(pure)]
fn summary(items: &[Item]) -> String {
    let mut names: Vec<String> = items
        .iter()
        .filter(|item| item.qty > 0)
        .map(|item| item.name.trim().to_lowercase())
        .collect();
    names.sort();
    names.dedup();
    let total: u32 = items.iter().map(|item| item.qty).sum();
    let mut out = String::with_capacity(64);
    out.push_str(&names.join(", "));
    out.push(';');
    out.push_str(&total.to_string());
    out
}

// Formatting to a `String`: `format!`, and `write!` with `?`.
#[warrant(pure)]
fn label(item: &Item) -> String {
    format!(
        "{:<10}{:>4} {:?}",
        item.name,
        item.qty,
        item.name.chars().rev().collect::<String>()
    )
}

#[warrant(pure)]
fn table(items: &[Item]) -> Result<String, fmt::Error> {
    let mut out = String::new();
    for (i, item) in items.iter().enumerate() {
        writeln!(out, "{i}: {}", label(item))?;
    }
    Ok(out)
}

// Option and Result combinators, `?`, parsing.
#[warrant(pure)]
fn parse_qty(text: &str) -> Result<u32, ParseIntError> {
    let digits = text.strip_prefix('#').unwrap_or(text);
    let qty: u32 = digits.trim().parse()?;
    Ok(qty.saturating_mul(2).min(1000))
}

#[warrant(pure)]
fn first_word(text: &str) -> Option<String> {
    text.split_whitespace()
        .next()
        .filter(|word| !word.is_empty())
        .map(str::to_uppercase)
        .or_else(|| Some(String::from("?")))
}

// Maps and sets, a `for` loop, entries, `vec!`.
#[warrant(pure)]
fn counts(words: &[&str]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    for word in words {
        *map.entry(word.to_string()).or_insert(0) += 1;
    }
    let seen: BTreeSet<&str> = words.iter().copied().collect();
    let mut queue = VecDeque::from(vec![seen.len()]);
    queue.push_back(map.len());
    map.insert("<distinct>".to_owned(), queue.iter().sum());
    map
}

// A function passed by name is checked like a call.
#[warrant(pure)]
fn double(n: &u32) -> u32 {
    n * 2
}

#[warrant(pure)]
fn doubled(ns: &[u32]) -> Vec<u32> {
    ns.iter().map(double).filter(|n| n % 3 != 0).collect()
}

// `may_panic` covers explicit panics: the `panic!` family and
// `unwrap`/`expect`.
#[warrant(effects(may_panic))]
fn must_parse(text: &str) -> u32 {
    assert!(!text.is_empty(), "empty input");
    debug_assert_eq!(text, text.trim());
    let qty = text.parse::<u32>().expect("a number");
    if qty == 0 {
        unreachable!("zero quantities are filtered out earlier");
    }
    let first = text.chars().next().unwrap();
    if first == '-' {
        panic!("negative: {text}");
    }
    qty
}

// Files and sockets have their effects.
#[warrant(effects(fs))]
fn load(path: &str) -> std::io::Result<String> {
    let mut text = std::fs::read_to_string(path)?;
    let mut file = std::fs::File::open(path)?;
    file.read_to_string(&mut text)?;
    for entry in std::fs::read_dir(path)? {
        text.push_str(&entry?.path().display().to_string());
    }
    Ok(text)
}

#[warrant(effects(network))]
fn ping(addr: &str) -> std::io::Result<()> {
    let mut stream = std::net::TcpStream::connect(addr)?;
    stream.write_all(b"ping")?;
    Ok(())
}

// `idempotent` may call anything `pure` from the table.
#[warrant(idempotent, effects(may_panic))]
fn normalized(items: &[Item]) -> Vec<Item> {
    let mut items = items.to_vec();
    items.sort_by(|a, b| a.name.cmp(&b.name));
    items.retain(|item| item.qty > 0);
    let _ = must_parse("1");
    items
}

// Operators on std types are calls to `std::ops` traits, which the table
// covers: indexing type by type, arithmetic on the trait.
#[warrant(pure)]
fn operators(
    v: &mut Vec<u32>,
    map: &BTreeMap<String, u32>,
    text: &String,
    queue: &VecDeque<u32>,
    shared: std::rc::Rc<u32>,
    a: &BTreeSet<u32>,
    b: &BTreeSet<u32>,
) -> (u32, std::time::Duration, String) {
    v[0] = map["a"] + queue[0] + *shared;
    let mut s = text[1..].to_owned();
    s += &text[..1];
    s = s + "!";
    let both = a | b;
    let arr = [1u32, 2, 3];
    let d = std::time::Duration::from_secs(1) + std::time::Duration::from_millis(v[0] as u64);
    (arr[1..][0] + both.len() as u32, d * 2, s)
}

fn main() {
    let items = vec![Item {
        name: " A ".into(),
        qty: 2,
    }];
    let _ = summary(&items);
    let _ = table(&items);
    let _ = parse_qty("#3");
    let _ = first_word("hi there");
    let _ = counts(&["a", "b", "a"]);
    let _ = doubled(&[1, 2, 3]);
    let _ = load("Cargo.toml");
    let _ = ping("127.0.0.1:9");
    let _ = normalized(&items);
    let _ = operators(
        &mut vec![1],
        &BTreeMap::from([("a".to_owned(), 1)]),
        &"ab".to_owned(),
        &VecDeque::from([1]),
        std::rc::Rc::new(1),
        &BTreeSet::new(),
        &BTreeSet::new(),
    );
}
