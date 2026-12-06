// Standard-library calls that break a claim, and ones that are still unknown.

use std::io::Write as _;

use warrant_macros::warrant;

// The built-in table says `std::fs::*` touches the filesystem.
#[warrant(pure)]
fn pure_but_reads_a_file(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_default()
}

// A trait method called on a `std::fs` type is looked up under that type.
#[warrant(pure)]
fn pure_but_reads_through_a_trait(file: &mut std::fs::File, out: &mut String) {
    let _ = std::io::Read::read_to_string(file, out);
}

// `unwrap` and `expect` may panic.
#[warrant(pure)]
fn pure_but_unwraps(text: &str) -> u32 {
    text.parse().unwrap()
}

// So do the `panic!` family of macros. The call they expand to is reported
// at the macro.
#[warrant(pure)]
fn pure_but_asserts(n: u32) -> u32 {
    assert!(n > 0, "n must be positive");
    assert_eq!(n % 2, 0);
    if n > 100 {
        panic!("too big: {n}");
    }
    if n == 42 {
        todo!()
    }
    n
}

// `may_panic` must be declared like any other effect.
#[warrant(effects(fs))]
fn reads_and_expects(path: &str) -> String {
    std::fs::read_to_string(path).expect("readable")
}

// A table entry's effects are checked against `idempotent` too.
#[warrant(idempotent, effects(fs))]
fn idempotent_but_appends(path: &str) {
    let _ = std::fs::OpenOptions::new().append(true).open(path);
}

#[warrant(effects(db_write))]
fn save_user(id: &u32) {
    let _ = id;
}

fn undeclared(id: &u32) -> u32 {
    *id
}

// A function passed by name to a std function is checked as a call: the
// table vouches for `for_each` itself, not for what it is given.
#[warrant(pure)]
fn pure_but_passes_a_writer(ids: &[u32]) {
    ids.iter().for_each(save_user);
}

#[warrant(pure)]
fn pure_but_passes_an_undeclared_function(ids: &[u32]) -> Vec<u32> {
    ids.iter().map(undeclared).collect()
}

// A function value the lint can't see into is unknown.
#[warrant(pure)]
fn passes_a_pointer(ids: &[u32], f: fn(&u32)) {
    ids.iter().for_each(f);
}

#[warrant(pure)]
fn passes_a_generic<F: Fn(&u32)>(ids: &[u32], f: F) {
    ids.iter().for_each(f);
}

// Effects the vocabulary can't name are left out of the table, so they stay
// unknown: environment, stdout, clocks.
#[warrant(pure)]
fn reads_the_environment() -> Option<String> {
    std::env::var("HOME").ok()
}

#[warrant(pure)]
fn prints(n: u32) {
    println!("{n}");
}

#[warrant(pure)]
fn flushes(out: &mut std::io::Stdout) {
    let _ = out.flush();
}

fn main() {
    let _ = pure_but_reads_a_file("x");
    let _ = pure_but_unwraps("1");
    let _ = pure_but_asserts(2);
    let _ = reads_and_expects("x");
    idempotent_but_appends("x");
    pure_but_passes_a_writer(&[1]);
    let _ = pure_but_passes_an_undeclared_function(&[1]);
    passes_a_pointer(&[1], |_| {});
    passes_a_generic(&[1], |_| {});
    let _ = reads_the_environment();
    prints(1);
    flushes(&mut std::io::stdout());
    if let Ok(mut file) = std::fs::File::open("x") {
        pure_but_reads_through_a_trait(&mut file, &mut String::new());
    }
}
