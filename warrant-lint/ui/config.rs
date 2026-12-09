// Claims from the project's own table (`config.dylint.toml`, which the test
// passes as the workspace's `dylint.toml`).

use std::collections::HashMap;
use std::io::{self, Write};
use std::process::{Command, Stdio};

use warrant_macros::warrant;

// The project accepts `HashMap`'s per-process random seed and overrides the
// built-in table, which leaves `HashMap::new` unknown.
#[warrant(pure)]
fn index(words: &[&str]) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for (i, word) in words.iter().enumerate() {
        map.insert(word.to_string(), i);
    }
    map
}

// Third-party code: `serde_json::*` is declared `pure`.
#[warrant(pure)]
fn to_json(name: &str, qty: u32) -> String {
    serde_json::to_string(&(name, qty)).unwrap_or_default()
}

// A more specific entry wins: `serde_json::to_writer` is declared as writing
// files, and the note names the `dylint.toml` entry.
#[warrant(pure)]
fn pure_but_writes_json(out: &mut Vec<u8>, qty: u32) {
    let _ = serde_json::to_writer(out, &qty);
}

// The project says reading a file is `idempotent`, replacing the built-in
// entry. Writing still comes from the built-in `std::fs::*`.
#[warrant(idempotent, effects(fs))]
fn reload(path: &str) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let _ = std::fs::write(path, &text);
    text
}

// The project says `HashMap::get` is `deterministic` (a lookup does not
// depend on the map's order).
#[warrant(pure, deterministic)]
fn price_of(prices: &HashMap<String, u32>, name: &str) -> u32 {
    prices.get(name).copied().unwrap_or(0)
}

// `serde_json::*` is only `pure` in the project's table, which does not make
// it `deterministic`; the help gives the line that would.
#[warrant(pure, deterministic)]
fn to_json_strictly(qty: u32) -> String {
    serde_json::to_string(&qty).unwrap_or_default()
}

// `"serde_json::Error::*"` says `deterministic`, the built-in
// `Error::source` only `pure`. Neither names `source` on `Error`, so the
// call keeps to both, whichever table each came from (#17); the help gives
// the exact entry that would decide alone.
#[warrant(pure, deterministic)]
fn has_cause(error: &serde_json::Error) -> bool {
    std::error::Error::source(error).is_some()
}

// Both say `deterministic` for `to_string` on a `Value` (formatting is, since
// the #22 follow-up), and so does `Value`'s `Display` impl, which the call
// reaches through `ToString`'s `T: Display` bound: no error.
#[warrant(pure, deterministic)]
fn render(value: &serde_json::Value) -> String {
    value.to_string()
}

// Table entries don't apply to functions written in the crate being checked
// (#22): one written by hand should carry a `#[warrant]`, and so should one
// from the crate's own `macro_rules!`, where the claim can be written. Both
// have entries in `config.dylint.toml` that say `pure`. Neither entry is
// used: both have no claims, so they are followed into their bodies (#66),
// which print, with a note saying why the entry does not apply. (A function
// a macro from another crate generates can be covered by an entry:
// `fixtures/shop` has one.)
fn hand_written(x: u32) -> u32 {
    println!("{x}");
    x
}

macro_rules! make_helper {
    () => {
        fn generated_here(x: u32) -> u32 {
            eprintln!("{x}");
            x
        }
    };
}

make_helper!();

#[warrant(pure)]
fn uses_local_helpers(x: u32) -> u32 {
    hand_written(x) + generated_here(x)
}

// The project says its pipes lead to child processes (#78), so making one,
// writing to it, handing its reading end to a `Command` (the conversion to
// `Stdio` and the drop `Command::stdin` may run) and closing the writing end
// are `process`, from `dylint.toml`.
#[warrant(effects(process))]
fn feeds_a_child(cmd: &mut Command) -> io::Result<()> {
    let (reader, mut writer) = io::pipe()?;
    cmd.stdin(reader);
    writer.write_all(b"x")
}

// The `dylint.toml` entry for one impl's method is the claim it is checked
// against: `process`, which `pure` does not allow.
#[warrant(pure)]
fn pipe_to_stdio(reader: io::PipeReader) -> Stdio {
    Stdio::from(reader)
}

// Closing the writing end is `process`, from the exact `::drop` entry.
#[warrant(pure)]
fn closes_a_pipe(writer: io::PipeWriter) -> bool {
    let _ = &writer;
    true
}

fn main() {
    let _ = index(&["a"]);
    let _ = to_json("a", 1);
    pure_but_writes_json(&mut Vec::new(), 1);
    let _ = reload("x");
    let _ = price_of(&HashMap::new(), "a");
    let _ = to_json_strictly(1);
    let _ = render(&serde_json::Value::Null);
    if let Err(error) = serde_json::from_str::<u32>("x") {
        let _ = has_cause(&error);
    }
    let _ = uses_local_helpers(1);
    let _ = feeds_a_child(&mut Command::new("true"));
    if let Ok((reader, writer)) = io::pipe() {
        let _ = pipe_to_stdio(reader);
        let _ = closes_a_pipe(writer);
    }
}
