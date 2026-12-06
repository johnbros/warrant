// Claims from the project's own table (`config.dylint.toml`, which the test
// passes as the workspace's `dylint.toml`).

use std::collections::HashMap;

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

fn main() {
    let _ = index(&["a"]);
    let _ = to_json("a", 1);
    pure_but_writes_json(&mut Vec::new(), 1);
    let _ = reload("x");
}
