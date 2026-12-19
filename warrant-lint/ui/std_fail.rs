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

// No claims: followed into its body where it is passed (#66).
fn undeclared(id: &u32) -> u32 {
    println!("{id}");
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

// A function value the lint can't see into is unknown: here, ones read from
// a struct field. (A function handed to the caller as a parameter and passed
// on is the caller's caller's to answer for: see `callbacks_pass.rs`.)
struct Visit {
    each: fn(&u32),
    boxed: Box<dyn Fn(&u32)>,
}

#[warrant(pure)]
fn passes_a_pointer(ids: &[u32], visit: &Visit) {
    ids.iter().for_each(visit.each);
}

#[warrant(pure)]
fn passes_a_boxed(ids: &[u32], visit: &Visit) {
    ids.iter().for_each(&visit.boxed);
}

// Under `effects(...)` alone the same call is a warning naming that claim.
#[warrant(effects(db_write))]
fn writer_passes_a_pointer(ids: &[u32], visit: &Visit) {
    ids.iter().for_each(visit.each);
}

// Ambient effects: the environment, the console and the clock each have a
// name, so a `pure` function that uses them is an error naming the effect.
#[warrant(pure)]
fn reads_the_environment() -> Option<String> {
    std::env::var("HOME").ok()
}

#[warrant(pure)]
fn prints(n: u32) {
    println!("{n}");
}

// One macro call is one diagnostic per problem: `writeln!` calls both
// `stderr` (its argument) and `Stderr::write_fmt`, both `console`, and is
// reported once, at the macro call, naming the other in a note.
#[warrant(pure)]
fn writes_to_stderr_twice(n: u32) {
    let _ = writeln!(std::io::stderr(), "{n}");
    let _ = writeln!(std::io::stderr(), "{}", n + 1);
}

#[warrant(pure)]
fn flushes(out: &mut std::io::Stdout) {
    let _ = out.flush();
}

#[warrant(pure)]
fn reads_the_clock() -> std::time::Instant {
    std::time::Instant::now()
}

// A thread is not an effect, but the closure it runs is checked here.
#[warrant(pure)]
fn prints_from_a_thread(n: u32) {
    let _ = std::thread::spawn(move || println!("{n}"));
}

// Spawning a process may do it again on a retry.
#[warrant(idempotent, effects(process))]
fn idempotent_but_spawns(program: &str) -> bool {
    std::process::Command::new(program)
        .status()
        .is_ok_and(|status| status.success())
}

// Locks and `RefCell` borrows have documented panics; atomics do not count.
#[warrant(pure)]
fn pure_but_locks(
    ids: &std::sync::Mutex<Vec<u32>>,
    cache: &std::cell::RefCell<u32>,
    counter: &std::sync::atomic::AtomicU32,
) {
    if let Ok(mut ids) = ids.lock() {
        ids.push(*cache.borrow_mut());
    }
    let _ = counter.load(std::sync::atomic::Ordering::Relaxed);
}

// A poisoned `Once` panics in `call_once` and `wait` (#81), and
// `PoisonError::new` panics in a std built with `panic = "abort"`.
// Forcing a `LazyLock` runs an initialiser the lint can't see: unknown.
#[warrant(pure)]
fn pure_but_waits(once: &std::sync::Once, lazy: &std::sync::LazyLock<u32>) -> u32 {
    once.call_once(|| ());
    once.wait();
    let err = std::sync::PoisonError::new(1u32);
    err.into_inner() + *std::sync::LazyLock::force(lazy)
}

// Still unknown: a hasher seeded from per-process randomness.
#[warrant(pure)]
fn builds_a_hash_map() -> std::collections::HashMap<u32, u32> {
    std::collections::HashMap::new()
}

// Each unknown callee is explained once per function; the first report also
// says one prefix entry would cover both, since they share the parent path
// `std::collections::HashMap`.
#[warrant(pure)]
fn builds_two_hash_maps() -> usize {
    let a: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
    let b: std::collections::HashMap<u32, u32> = std::collections::HashMap::with_capacity(4);
    a.len() + b.len()
}

// A trait method with no table entry, on a type with none: the help offers
// a key for the trait method and one for this type's.
#[warrant(pure)]
fn type_of_a_pipe(pipe: &std::io::PipeReader) -> std::any::TypeId {
    use std::any::Any;
    pipe.type_id()
}

// A `DefaultHasher`'s `finish` is not `deterministic` (#22 follow-up): the
// type can't tell `DefaultHasher::new`'s fixed keys from the random ones
// `RandomState` gives it. Feeding it is.
#[warrant(pure, deterministic)]
fn hashes(a: &[u8], b: &[u8]) -> u64 {
    use std::hash::Hasher as _;
    let mut hasher = std::hash::DefaultHasher::new();
    hasher.write(a);
    hasher.write(b);
    hasher.finish()
}

// Reading a line through a `BufReader` reads its inner stream, a file
// (#22 follow-up; see `io_fail.rs`). Declaring `effects(fs)` would pass.
#[warrant(pure)]
fn reads_a_line(file: std::fs::File) -> String {
    let mut line = String::new();
    let _ = std::io::BufRead::read_line(&mut std::io::BufReader::new(file), &mut line);
    line
}

// The same leaf as `save_snapshot` in `std_pass.rs`, but declared
// `idempotent` rather than asserting it, so the write is checked and fails.
#[warrant(idempotent, effects(fs))]
fn save_snapshot_unasserted(path: &str, text: &str) {
    let _ = std::fs::write(path, text);
}

// An assertion covers idempotency only: the connection is still an
// undeclared effect.
#[warrant(assert(idempotent), effects(fs))]
fn asserted_but_connects(path: &str) {
    let _ = std::fs::write(path, "snapshot");
    let _ = std::net::TcpStream::connect("127.0.0.1:9");
}

// A Unix domain socket is `network` (#60): connecting to one by its path
// looks the path up, so it is `fs` too, and writing to it is `network`.
#[cfg(unix)]
#[warrant(effects(network))]
fn local_connect(path: &str) -> Option<std::os::unix::net::UnixStream> {
    std::os::unix::net::UnixStream::connect(path).ok()
}

#[cfg(unix)]
#[warrant(pure)]
fn local_send(stream: &mut std::os::unix::net::UnixStream) {
    let _ = stream.write_all(b"x");
}

// `Ord::clamp` panics if `min > max`, and its entry says so. Called on an
// integer, the call is keyed both `i64::clamp` and `std::cmp::Ord::clamp`.
// Neither entry names `clamp` on `i64` exactly, so the call keeps to both:
// `"i64::*"` does not hide the trait's `may_panic` (#17), whether the call
// is written as a method or through the trait.
#[warrant(pure, deterministic)]
fn clamp_method(x: i64, lo: i64, hi: i64) -> i64 {
    x.clamp(lo, hi)
}

#[warrant(pure, deterministic)]
fn clamp_trait(x: i64, lo: i64, hi: i64) -> i64 {
    Ord::clamp(x, lo, hi)
}

// The control: an inherent integer method with an entry of its own.
#[warrant(pure, deterministic)]
fn isqrt_method(x: i64) -> i64 {
    x.isqrt()
}
// Constant bounds that break `clamp`'s precondition, or a bound that is
// not a constant, keep its `may_panic`, and the note says which. So do
// constant expressions that are reversed or fail to evaluate (#27).
const ONE: i64 = 1 << 16;
const END: i64 = 40;

#[warrant(pure)]
fn clamp_reversed(x: i64, f: f64, lo: f64) -> f64 {
    let n = x.clamp(10, -10);
    let nan = f.clamp(f64::NAN, 1.0);
    let open = f.clamp(lo, 1.0);
    n as f64 + nan + open
}

// rustc rejects the division by zero itself, unless allowed.
#[allow(unconditional_panic)]
#[warrant(pure)]
fn clamp_expressions(v: i64, hi: i64) -> i64 {
    let runtime = v.clamp(0, hi);
    let reversed = v.clamp(4 * ONE, -4 * ONE);
    let by_zero = v.clamp(0, ONE / (END - 40));
    runtime + reversed + by_zero
}

// `swap` keeps its `may_panic` unless the receiver is an array and both
// indices are constants below its length (#28): not on a slice or a `Vec`,
// not with a runtime index, not with an index out of range.
#[warrant(pure)]
fn swap_unchecked(x: i64, i: usize, s: &mut [i64], v: &mut Vec<i64>) -> i64 {
    let mut a = [x, 2, 3];
    a.swap(0, i);
    a.swap(0, 3);
    s.swap(0, 1);
    v.swap(0, 1);
    a[0]
}

// Nor with an index `x % N` or `x & M` that may reach the length (#32): a
// remainder by 0 or by more than the length, a mask that is the length,
// an index type's own `%`. With a generic length nothing is known, and
// the note is not given.
const SHORT: usize = 3;

struct Ring(usize);

impl std::ops::Rem<usize> for Ring {
    type Output = usize;
    fn rem(self, _: usize) -> usize {
        self.0
    }
}

#[allow(unconditional_panic)]
#[warrant(pure)]
fn swap_wrapping<const N: usize>(a: &mut [i64; SHORT], g: &mut [i64; N], x: usize) -> i64 {
    a.swap(x % 0, x % (SHORT + 1));
    a.swap(x & SHORT, 1);
    a.swap(Ring(x) % SHORT, x.min(2));
    g.swap(x % N, 0);
    a[0]
}

// `copy_from_slice` keeps its `may_panic` unless both sides are arrays of
// one known length (#30): not from a slice, a range of an array or a
// `Vec`, not between arrays of different lengths, not with a generic
// length.
#[warrant(pure)]
fn copy_unchecked<const N: usize>(
    dst: &mut [u8; 4],
    bytes: &[u8],
    v: &Vec<u8>,
    short: &[u8; 3],
    g: &mut [u8; N],
    h: &[u8; N],
) {
    dst.copy_from_slice(bytes);
    dst.copy_from_slice(&bytes[..4]);
    dst.copy_from_slice(v);
    dst.copy_from_slice(short);
    g.copy_from_slice(h);
    v.clone().as_mut_slice().copy_from_slice(&[0; 2]);
}

// `clone_from_slice` between arrays of one length can't panic itself, but
// it clones each element through `Clone`, and an impl that may panic is
// charged where the call reaches it (#16's rule 4).
struct Checked(u8);

impl Clone for Checked {
    #[warrant(effects(may_panic))]
    fn clone(&self) -> Self {
        assert!(self.0 < 9);
        Checked(self.0)
    }
}

#[warrant(pure)]
fn clone_checked(dst: &mut [Checked; 2], src: &[Checked; 2]) {
    dst.clone_from_slice(src);
}

// Bounds converted with `From` or `Into` are constants only between integer
// types (#39): not through `TryFrom` and a call on its result, not to a
// float, not from a runtime value. The note says which bound, and that
// calls are not followed.
#[warrant(pure)]
fn clamp_conversions(v: i64, f: f64, n: u8) -> f64 {
    let fallible = v.clamp(0, i64::try_from(u64::MAX).unwrap_or(i64::MAX));
    let runtime = v.clamp(i64::from(n), 100);
    let float = f.clamp(f64::from(1u8), 2.0);
    let calls = v.clamp(i64::min(1, 2), i64::max(3, 4));
    let one = v.clamp(n.into(), i64::max(3, 4));
    (fallible + runtime + calls + one) as f64 + float
}

// Nor does a trait's entry drop a type's effect, or the type's `"::*"` the
// trait's: `step_by` on `std::env::Args` is `env` from `"std::env::*"` and
// `may_panic` (a zero step) from `Iterator::step_by`.
#[warrant(effects(env))]
fn every_other_argument(step: usize) -> Vec<String> {
    std::env::args().step_by(step).collect()
}

fn main() {
    let _ = pure_but_waits(&std::sync::Once::new(), &std::sync::LazyLock::new(|| 1));
    let _ = clamp_reversed(1, 0.5, 0.0);
    let _ = clamp_expressions(1, 2);
    let _ = swap_unchecked(1, 0, &mut [1, 2], &mut vec![1, 2]);
    let _ = swap_wrapping(&mut [1, 2, 3], &mut [1, 2], 0);
    copy_unchecked(
        &mut [0; 4],
        &[0; 4],
        &vec![0; 4],
        &[0; 3],
        &mut [0; 2],
        &[0; 2],
    );
    clone_checked(&mut [Checked(1), Checked(2)], &[Checked(3), Checked(4)]);
    let _ = clamp_conversions(1, 0.5, 2);
    let _ = clamp_method(1, 0, 2);
    let _ = clamp_trait(1, 0, 2);
    let _ = isqrt_method(4);
    let _ = every_other_argument(2);
    let _ = pure_but_reads_a_file("x");
    let _ = pure_but_unwraps("1");
    let _ = pure_but_asserts(2);
    let _ = reads_and_expects("x");
    idempotent_but_appends("x");
    save_snapshot_unasserted("x", "y");
    asserted_but_connects("x");
    #[cfg(unix)]
    if let Some(mut stream) = local_connect("x.sock") {
        local_send(&mut stream);
    }
    pure_but_passes_a_writer(&[1]);
    let _ = pure_but_passes_an_undeclared_function(&[1]);
    let visit = Visit {
        each: |_| {},
        boxed: Box::new(|_| {}),
    };
    passes_a_pointer(&[1], &visit);
    passes_a_boxed(&[1], &visit);
    writer_passes_a_pointer(&[1], &visit);
    let _ = reads_the_environment();
    prints(1);
    writes_to_stderr_twice(1);
    flushes(&mut std::io::stdout());
    let _ = reads_the_clock();
    prints_from_a_thread(1);
    let _ = idempotent_but_spawns("true");
    pure_but_locks(
        &std::sync::Mutex::new(Vec::new()),
        &std::cell::RefCell::new(0),
        &std::sync::atomic::AtomicU32::new(0),
    );
    let _ = builds_a_hash_map();
    let _ = builds_two_hash_maps();
    if let Ok((pipe, _)) = std::io::pipe() {
        let _ = type_of_a_pipe(&pipe);
    }
    let _ = hashes(b"a", b"b");
    if let Ok(mut file) = std::fs::File::open("x") {
        pure_but_reads_through_a_trait(&mut file, &mut String::new());
    }
    if let Ok(file) = std::fs::File::open("x") {
        let _ = reads_a_line(file);
    }
}
