// `deterministic` code that keeps to its claim: integer and fixed-point
// maths, `BTreeMap`, `Vec`, `Option`, closures, `?` and `for`, a leaf that
// asserts `deterministic` over a `HashMap`, and traits; and (#15) floats,
// cells, `Rc`, hash-map lookups, `collect`, unstable sorts, Unicode string
// methods, operator impls and derived impls on structs of std types; and
// (#22 follow-up) hashing; and (#28) built-in indexing and arithmetic, and
// `swap` on an array with constant indices (and, #32, indices `x % N` and
// `x & M`); and (#30) `copy_from_slice` between arrays of one length; and
// (#72) casts whose result depends on the pointer width, with
// `pointer_widths` unset. The lint is silent.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::num::Wrapping;
use std::ops::Add;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use warrant_macros::warrant;

/// A fixed-point number with 16 fractional bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Fixed(i64);

impl Fixed {
    #[warrant(pure, deterministic)]
    fn from_int(n: i32) -> Fixed {
        Fixed(i64::from(n) << 16)
    }

    #[warrant(pure, deterministic)]
    fn mul(self, other: Fixed) -> Fixed {
        Fixed(self.0.wrapping_mul(other.0) >> 16)
    }

    #[warrant(pure, deterministic)]
    fn add(self, other: Fixed) -> Fixed {
        Fixed(self.0.saturating_add(other.0))
    }

    // `checked_*` and `?`.
    #[warrant(pure, deterministic)]
    fn checked_scale(self, by: i64) -> Option<Fixed> {
        let scaled = self.0.checked_mul(by)?;
        Some(Fixed(scaled.checked_add(1)?))
    }
}

// Integer maths, a `BTreeMap` (ordered, so iteration is the same on every
// run), a `for` loop, closures and iterator adapters.
#[warrant(pure, deterministic)]
fn totals(events: &[(u32, i32)]) -> BTreeMap<u32, Fixed> {
    let mut totals = BTreeMap::new();
    for &(id, amount) in events {
        let entry = totals.entry(id).or_insert(Fixed(0));
        *entry = entry.add(Fixed::from_int(amount));
    }
    let doubled: Vec<i64> = totals
        .values()
        .map(|total: &Fixed| total.0.wrapping_mul(2))
        .filter(|v| *v > 0)
        .collect();
    let _sum: i64 = doubled.iter().sum();
    totals
}

// A leaf that uses a `HashMap` but returns its keys sorted, so the result
// does not depend on the map's order. Nothing can check that, so it is
// asserted; `pure` is still checked.
#[warrant(pure, assert(deterministic))]
fn sorted_ids(by_id: &HashMap<u32, i64>) -> Vec<u32> {
    let mut ids: Vec<u32> = by_id.keys().copied().collect();
    ids.sort();
    ids
}

// ... and a `deterministic` function may call it.
#[warrant(pure, deterministic)]
fn first_id(by_id: &HashMap<u32, i64>) -> Option<u32> {
    sorted_ids(by_id).first().copied()
}

// A panic on the same input happens on every run: `may_panic` is allowed,
// and `unwrap` is listed as `deterministic`.
#[warrant(deterministic, effects(may_panic))]
fn parse_amount(text: &str) -> i64 {
    text.parse::<i64>().unwrap()
}

// `idempotent` may call `deterministic`: its only possible effect,
// `may_panic`, is safe to retry.
#[warrant(idempotent, effects(may_panic))]
fn reparse(text: &str) -> i64 {
    parse_amount(text)
}

// Sorting, ranges and comparisons on integers.
#[warrant(pure, deterministic)]
fn median(mut values: Vec<i64>) -> Option<i64> {
    values.sort_by_key(|v| std::cmp::Reverse(*v));
    let middle = values.len() / 2;
    if (0..values.len()).contains(&middle) {
        values.get(middle).copied().map(|v| v.max(0))
    } else {
        None
    }
}

// Derived `Clone`, `PartialEq` and `PartialOrd` are held to the table's
// `deterministic` for those traits, and pass: their bodies clone and compare
// each field, including a float, exactly.
#[derive(Clone, PartialEq, PartialOrd)]
struct Body {
    mass: f64,
    tags: Vec<u32>,
    name: String,
}

#[warrant(pure, deterministic)]
fn same_body(a: &Body) -> bool {
    let copy = a.clone();
    copy == *a && copy.partial_cmp(a).is_some()
}

trait Physics {
    #[warrant(pure, deterministic)]
    fn step(&self, position: Fixed) -> Fixed;
}

struct Gravity;
struct Drag;
struct Lookup(HashMap<u32, i64>);

// Declared, conforming.
impl Physics for Gravity {
    #[warrant(pure, deterministic)]
    fn step(&self, position: Fixed) -> Fixed {
        position.add(Fixed::from_int(-10))
    }
}

// No claim of its own: held to `pure, deterministic`, and its body keeps
// to it.
impl Physics for Drag {
    fn step(&self, position: Fixed) -> Fixed {
        position.mul(Fixed(65_000))
    }
}

// An asserted `deterministic` conforms too.
impl Physics for Lookup {
    #[warrant(pure, assert(deterministic))]
    fn step(&self, position: Fixed) -> Fixed {
        let total: i64 = self.0.values().sum();
        position.add(Fixed(total))
    }
}

// Calls through a generic and `dyn` are checked against the trait method.
#[warrant(pure, deterministic)]
fn simulate<P: Physics>(physics: &P, others: &[&dyn Physics], start: Fixed) -> Fixed {
    let mut position = physics.step(start);
    for other in others {
        position = other.step(position);
    }
    position
}

// Floats: built-in arithmetic is not a call, and the methods std specifies
// exactly are `deterministic`: `sqrt`, rounding, `mul_add`, `abs`, the bit
// conversions, `total_cmp`, parsing and printing.
#[warrant(pure, deterministic)]
fn distance(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (dx, dy) = (a.0 - b.0, a.1 - b.1);
    dx.mul_add(dx, dy * dy).sqrt().floor().abs()
}

#[warrant(pure, deterministic)]
fn float_bits(x: f32, text: &str) -> Option<(u64, String)> {
    let parsed = text.parse::<f64>().ok()?;
    let wide = f64::from(x) + parsed;
    let order = wide.total_cmp(&1.0);
    let rounded = if wide < 0.0 { 0.0 } else { wide.round() };
    Some((rounded.to_bits() ^ order as u64, rounded.to_string()))
}

// Cells and `Rc` are single-threaded: what they hold follows from the
// program's own steps. `RefCell::borrow_mut` may panic, so says so.
#[warrant(deterministic, effects(may_panic))]
fn bump(counter: &Cell<u32>, log: &Rc<RefCell<Vec<u32>>>) -> usize {
    counter.set(counter.get().wrapping_add(1));
    let shared = Rc::clone(log);
    shared.borrow_mut().push(counter.get());
    if Rc::ptr_eq(&shared, log) {
        Rc::strong_count(log)
    } else {
        0
    }
}

// `HashMap` lookups, inserts and comparisons do not depend on the map's
// order, and collecting into one does not either; iterating does not
// happen here.
#[warrant(pure, deterministic)]
fn tally(names: &[&str], seen: &HashMap<String, u32>) -> (usize, bool) {
    let mut counts: HashMap<String, u32> =
        names.iter().map(|n| (n.trim().to_lowercase(), 0)).collect();
    for name in names {
        *counts.entry(name.to_string()).or_insert(0) += 1;
    }
    counts.insert(String::from("total"), 0);
    let known = counts.contains_key("total") && counts.get("x").is_none();
    (counts.len(), known && counts == *seen)
}

// `sort_unstable` and `binary_search` are unspecified among equal elements
// but the same on every run of the same std; `collect` and `extend` into a
// `Vec` or `String`.
#[warrant(pure, deterministic)]
fn sorted_search(mut xs: Vec<i64>, words: &[&str]) -> (Result<usize, usize>, String) {
    xs.sort_unstable();
    let mut joined: String = words.iter().copied().collect();
    joined.extend(['!', '?']);
    (xs.binary_search(&3), joined)
}

// Operator impls: the `std::ops` traits are `deterministic`, so an
// unannotated `impl Add` is held to it, and `a + b` on the type is
// checkable. `Wrapping` arithmetic too.
impl Add for Fixed {
    type Output = Fixed;

    fn add(self, other: Fixed) -> Fixed {
        Fixed(self.0.wrapping_add(other.0))
    }
}

#[warrant(pure, deterministic)]
fn advance(position: Fixed, velocity: Fixed, seed: Wrapping<u32>) -> (Fixed, Wrapping<u32>) {
    (
        position + velocity,
        seed * Wrapping(1_103_515_245) + Wrapping(12_345),
    )
}

// Derived impls on a struct of common std types keep to the `Clone`,
// `PartialEq`, `Default` and `Debug` entries, `Default` and `From` included.
#[allow(dead_code)]
#[derive(Clone, Debug, Default)]
struct World {
    tick: u64,
    gravity: f64,
    step: Duration,
    names: HashMap<u32, String>,
    counter: Rc<Cell<u32>>,
    log: Rc<RefCell<Vec<u32>>>,
    shared: Arc<Mutex<u32>>,
    hits: Arc<AtomicU32>,
    save_to: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Snapshot {
    tick: u64,
    gravity: f64,
    step: Duration,
    names: HashMap<u32, String>,
    counter: Cell<u32>,
    log: Rc<RefCell<Vec<u32>>>,
    save_to: Option<PathBuf>,
}

// A derived `PartialEq` on an enum whose variants hold data compares the
// variants, then the fields, and marks the mismatched arm unreachable.
#[derive(Clone, Debug, PartialEq)]
enum Event {
    Spawn(u32, f64),
    Despawn(u32),
    Fail(std::io::ErrorKind),
}

#[warrant(pure, deterministic)]
fn same_event(a: &Event, b: &Event) -> bool {
    a.clone() == *b
}

impl From<&World> for Snapshot {
    fn from(world: &World) -> Snapshot {
        Snapshot {
            tick: world.tick,
            gravity: world.gravity,
            ..Snapshot::default()
        }
    }
}

#[warrant(pure, deterministic)]
fn snapshot(world: &World) -> (Snapshot, bool) {
    let copy = world.clone();
    let snap = Snapshot::from(&copy);
    let same = snap == Snapshot::from(world);
    (snap, same)
}

// An integer's `clamp` is `Ord::clamp`: `deterministic`, with a `may_panic`
// to declare (#17). Integers, addresses and error kinds print the same text
// on every machine: their `to_string` has an exact entry, which decides
// alone over `"i64::*"` and `ToString::to_string`'s `pure`.
#[warrant(deterministic, effects(may_panic))]
fn clamped_label(x: i64, addr: std::net::Ipv4Addr) -> String {
    let n = x.clamp(-10, 10);
    n.to_string() + &addr.to_string() + &std::io::ErrorKind::NotFound.to_string()
}

// Arrays (#19): `std::array::from_fn` calls its closure for `0..N` in order;
// `iter` and `len` are slice methods reached by auto-deref.
#[warrant(pure, deterministic)]
fn lookup_table() -> [u8; 4] {
    std::array::from_fn(|i| (i * 3) as u8)
}

#[warrant(pure, deterministic)]
fn arrays(mut grid: [u32; 3], one: &u32, other: &mut u32) -> u32 {
    let copies: [String; 2] = std::array::repeat(String::from("x"));
    std::array::from_mut(other)[0] += 1;
    for cell in grid.each_mut() {
        *cell += 1;
    }
    let sum: u32 = grid.each_ref().iter().map(|cell| **cell).sum();
    let shifted = grid.map(|cell| cell + 1);
    sum + shifted.as_slice().len() as u32
        + grid.as_mut_slice().len() as u32
        + std::array::from_ref(one).len() as u32
        + copies.len() as u32
}

// Byte and string conversions a real project needed (#22). Whether an
// `OsStr` is empty or valid Unicode depends only on what it holds.
#[warrant(pure, deterministic)]
fn bytes_and_names(bytes: &[u8], name: &std::ffi::OsStr) -> Option<usize> {
    let (head, _) = bytes.split_at_checked(2)?;
    let rest = bytes.strip_prefix(b"ab")?;
    let text = str::from_utf8(rest).ok()?;
    let other = std::str::from_utf8(head).ok()?;
    if name.is_empty() {
        return None;
    }
    Some(text.len() + other.len() + name.to_str()?.len())
}

// In-memory I/O is listed by type (#22): writing to a `Vec<u8>`, a
// `&mut [u8]` or a `Cursor`, and reading from a `&[u8]` or a `Cursor`, is
// `deterministic`; `consume` on a slice may panic.
#[warrant(deterministic, effects(may_panic))]
fn in_memory_io(
    input: &[u8],
    slices: &[std::io::IoSlice<'_>],
    slices_mut: &mut [std::io::IoSliceMut<'_>],
) -> Vec<u8> {
    use std::io::{BufRead, Read, Seek, SeekFrom, Write};
    let mut out: Vec<u8> = Vec::new();
    let _ = out.write(b"a");
    let _ = out.write_all(b"b");
    let _ = out.write_vectored(slices);
    let _ = out.flush();

    let mut buf = [0u8; 4];
    let mut target: &mut [u8] = &mut buf;
    let _ = target.write(b"x");
    let _ = target.write_all(b"y");
    let _ = target.write_vectored(slices);
    let _ = target.flush();

    let mut reader: &[u8] = input;
    let mut byte = [0u8; 1];
    let mut line = String::new();
    let mut bytes = Vec::new();
    let _ = reader.read(&mut byte);
    let _ = reader.read_exact(&mut byte);
    let _ = reader.read_vectored(slices_mut);
    let _ = reader.read_line(&mut line);
    let _ = reader.read_until(b'\n', &mut bytes);
    let _ = reader.skip_until(b'\n');
    let _ = reader.fill_buf();
    reader.consume(0);
    let _ = reader.read_to_end(&mut bytes);
    let _ = reader.read_to_string(&mut line);

    let mut cursor = std::io::Cursor::new(Vec::new());
    let _ = cursor.write(b"a");
    let _ = cursor.write_all(b"b\n");
    let _ = cursor.write_vectored(slices);
    let _ = cursor.flush();
    cursor.set_position(0);
    let _ = cursor.position();
    let _ = cursor.seek(SeekFrom::Start(0));
    let _ = cursor.stream_position();
    let _ = cursor.rewind();
    let _ = cursor.read(&mut byte);
    let _ = cursor.read_exact(&mut byte);
    let _ = cursor.read_vectored(slices_mut);
    let _ = cursor.read_line(&mut line);
    let _ = cursor.read_until(b'\n', &mut bytes);
    let _ = cursor.skip_until(b'\n');
    let _ = cursor.fill_buf();
    cursor.consume(0);
    let _ = cursor.read_to_end(&mut bytes);
    let _ = cursor.read_to_string(&mut line);
    let _ = cursor.get_ref();
    let _ = cursor.get_mut();
    bytes.extend(cursor.into_inner());
    bytes
}

// Hashing (#22 follow-up). `Hash::hash` and the `Hasher` methods are
// `deterministic` apart from the hasher and the value: an FNV-1a hasher of
// the project's own that keeps to the entries, unannotated, and derived
// `Hash` on integers, `String`, `Vec`, `Option`, arrays, tuples, a nested
// user type and an enum.
#[derive(Default)]
struct Fnv(u64);

impl std::hash::Hasher for Fnv {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Kind {
    Rock,
    Ship(u8),
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    id: u32,
    name: String,
    path: Vec<u8>,
    tag: Option<i64>,
    cells: [u8; 4],
    pair: (u16, char),
    kind: Kind,
    size: Fixed,
}

// A generic hasher is the caller's to answer for, like a stream.
#[warrant(pure, deterministic)]
fn digest<T: std::hash::Hash, H: std::hash::Hasher>(value: &T, hasher: &mut H) -> u64 {
    value.hash(hasher);
    hasher.finish()
}

#[warrant(pure, deterministic)]
fn fingerprint(key: &Key) -> (u64, u64, u64) {
    use std::hash::{BuildHasher, Hash, Hasher};
    let mut fnv = Fnv(0xcbf2_9ce4_8422_2325);
    key.hash(&mut fnv);
    fnv.write_u32(7);
    let by_build = std::hash::BuildHasherDefault::<Fnv>::default().hash_one(key);
    (fnv.finish(), digest(key, &mut Fnv::default()), by_build)
}

// A map keyed by a derived `Hash`, with the project's hasher: inserts reach
// `Key`'s impl and `Fnv`'s through their bounds, and both keep to the
// entries.
#[warrant(pure, deterministic)]
fn index(keys: &[Key]) -> usize {
    let mut map: HashMap<Key, usize, std::hash::BuildHasherDefault<Fnv>> = HashMap::default();
    for (i, key) in keys.iter().enumerate() {
        map.insert(key.clone(), i);
    }
    map.len()
}

// A `DefaultHasher` is fine in `pure` code; only `finish` is not
// `deterministic`. Feeding one is.
#[warrant(pure)]
fn std_digest(key: &Key) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    key.hash(&mut hasher);
    hasher.finish()
}
// A float's `clamp` with constant non-zero bounds in order is
// `deterministic` (#22 gaps follow-up): it can't panic, and std says its only
// nondeterminism is a zero's sign, which takes a zero bound.
#[warrant(pure, deterministic)]
fn bounded_gain(gain: f64) -> f64 {
    gain.clamp(0.25, 4.0)
}

// `write` is `DefaultHasher`'s own; a default method such as `write_u64`
// reaches its whole `Hasher` impl, `finish` included (see `det_fail.rs`).
#[warrant(pure, deterministic)]
fn feed(hasher: &mut std::hash::DefaultHasher, key: &Key) {
    use std::hash::Hasher;
    hasher.write(&key.path);
}

// Built-in indexing and integer arithmetic are not charged `may_panic`
// (#28): an index out of range, an overflow or a division by zero is an
// implicit panic, out of scope for the effect. Indexing an array or a slice
// with a `usize` is built in; a `Vec` goes through `Index`, whose entry for
// `Vec` says `pure, deterministic`.
#[warrant(pure, deterministic)]
fn built_in_operators(a: [i64; 4], s: &[i64], v: &[i64], i: usize, n: u32) -> i64 {
    let owned: Vec<i64> = v.to_vec();
    let mut x = a[i] + s[i] * owned[i] - s[..i].len() as i64;
    x /= a[0];
    x %= s[1];
    (x << n) + (x >> n) + -x
}

// `swap` on an array with constant indices below its length can't panic
// (#28), through a local array or a `&mut [T; N]`.
#[warrant(pure, deterministic)]
fn swapped(x: i64, b: &mut [i64; 3]) -> i64 {
    const LAST: usize = 2;
    let mut a = [x, 2, 3];
    a.swap(1, 2);
    b.swap(0, LAST);
    a[0] + a[1] + b[LAST - 1]
}

// So does `swap` with an index `x % N` with a constant `N` from 1 to the
// length, or `x & M` with a constant `M` below it, on `usize` (#32): the
// ring buffer's wrap-around. Indices converted with `From` from a smaller
// integer are constants (#39).
const RING: usize = 8;

#[warrant(pure, deterministic)]
fn swapped_wrapping(a: &mut [u8; RING], x: usize, y: usize) -> u8 {
    a.swap(x % RING, 0);
    a.swap(y & (RING - 1), x % 3);
    a.swap(7 & y, (x >> 1) % (RING / 2));
    a.swap(usize::from(3u8), usize::from(true));
    a[0]
}

// `copy_from_slice` and `clone_from_slice` between two arrays of one known
// length can't panic (#30), whether the arrays are behind references or
// not. `clone_from_slice` clones through `Clone::clone_from`, here std's
// and a derived impl, both `pure, deterministic`.
#[derive(Clone)]
struct Sample(u8, i64);

#[warrant(pure, deterministic)]
fn copied(dst: &mut [u8; 4], src: &[u8; 4], names: &mut [String; 2], from: &[String; 2]) -> u8 {
    dst.copy_from_slice(src);
    let mut local = [0u8; 4];
    local.copy_from_slice(dst);
    <[u8]>::copy_from_slice(&mut local, &[1, 2, 3, 4]);
    names.clone_from_slice(from);
    let mut cells = [Sample(0, 0), Sample(1, 1)];
    cells.clone_from_slice(&[Sample(2, 2), Sample(3, 3)]);
    local[0] + cells[0].0
}

// With `pointer_widths` unset (#72), `deterministic` covers machines of
// the width of the target being checked, so no cast is checked for one
// whose result depends on the width.
#[warrant(pure, deterministic)]
fn width_casts(hash: u64, len: usize, delta: isize) -> (usize, usize, isize, usize) {
    (
        hash as usize % len,
        hash as usize,
        len as isize,
        delta as usize,
    )
}

fn main() {
    let _ = width_casts(1, 2, 3);
    let _ = bounded_gain(1.0);
    let _ = built_in_operators([1; 4], &[1, 2], &[1], 0, 1);
    let _ = swapped(1, &mut [1, 2, 3]);
    let _ = swapped_wrapping(&mut [0; RING], 1, 2);
    let _ = copied(
        &mut [0; 4],
        &[1; 4],
        &mut [String::new(), String::new()],
        &[String::new(), String::new()],
    );
    let key = Key {
        id: 1,
        name: String::from("a"),
        path: vec![1],
        tag: None,
        cells: [0; 4],
        pair: (1, 'a'),
        kind: Kind::Ship(2),
        size: Fixed(3),
    };
    let _ = (fingerprint(&key), index(&[key.clone()]), std_digest(&key));
    let _ = Kind::Rock;
    feed(&mut std::hash::DefaultHasher::new(), &key);
    let _ = in_memory_io(b"a\nb", &[], &mut []);
    let by_id = HashMap::from([(2, 20), (1, 10)]);
    let _ = totals(&[(1, 2), (1, 3)]);
    let _ = first_id(&by_id);
    let _ = reparse("7");
    let _ = median(vec![3, 1, 2]);
    let _ = Fixed(1).checked_scale(3);
    let _ = same_body(&Body {
        mass: 1.5,
        tags: vec![1],
        name: String::new(),
    });
    let _ = simulate(&Gravity, &[&Drag, &Lookup(by_id.clone())], Fixed(0));
    let _ = distance((0.0, 0.0), (3.0, 4.0));
    let _ = float_bits(1.5, "2.25");
    let _ = bump(&Cell::new(0), &Rc::new(RefCell::new(Vec::new())));
    let _ = tally(&["a", "b"], &HashMap::new());
    let _ = sorted_search(vec![3, 1, 2], &["a", "b"]);
    let _ = advance(Fixed(1), Fixed(2), Wrapping(7));
    let _ = snapshot(&World::default());
    let _ = same_event(&Event::Spawn(1, 0.5), &Event::Despawn(1));
    let _ = Event::Fail(std::io::ErrorKind::Other);
    let _ = clamped_label(3, std::net::Ipv4Addr::LOCALHOST);
    let _ = lookup_table();
    let _ = arrays([1, 2, 3], &4, &mut 5);
    let _ = bytes_and_names(b"abc", std::ffi::OsStr::new("x"));
}
