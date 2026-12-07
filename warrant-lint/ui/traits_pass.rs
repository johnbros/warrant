// Trait impls that keep to the claims on the trait methods they implement,
// and calls through traits that keep to the caller's claim. The lint is
// silent.

use std::collections::BTreeMap;
use std::fmt;
use std::num::ParseIntError;
use std::ops::{Add, Deref, Index};
use std::str::FromStr;

use warrant_macros::warrant;

#[warrant(effects(db_read))]
fn load(id: u32) -> u32 {
    id
}

#[warrant(idempotent, effects(db_write))]
fn upsert(id: u32) {
    let _ = id;
}

#[warrant(pure)]
fn double(x: u32) -> u32 {
    x * 2
}

trait Store {
    #[warrant(effects(db_read))]
    fn get(&self, id: u32) -> u32;

    #[warrant(idempotent, effects(db_write))]
    fn put(&self, id: u32);

    // A default body is checked against the claim like any function.
    #[warrant(effects(db_read))]
    fn get_twice(&self, id: u32) -> u32 {
        self.get(id) + self.get(id)
    }

    // A trait method with no claim imposes nothing on impls.
    fn describe(&self) -> String;
}

struct Db;

// Claims within the trait method's, including narrower ones.
impl Store for Db {
    #[warrant(effects(db_read))]
    fn get(&self, id: u32) -> u32 {
        load(id)
    }

    #[warrant(idempotent, effects(db_write))]
    fn put(&self, id: u32) {
        upsert(id);
    }

    fn describe(&self) -> String {
        String::from("db")
    }
}

struct Memory;

// An impl may promise more than the trait method: `pure` fits anywhere.
impl Store for Memory {
    #[warrant(pure)]
    fn get(&self, id: u32) -> u32 {
        double(id)
    }

    // Without a claim, the body is checked against `Store::put`'s.
    fn put(&self, id: u32) {
        upsert(double(id));
    }

    // `Store::describe` has no claim, so this body is not checked at all.
    fn describe(&self) -> String {
        undeclared()
    }
}

fn undeclared() -> String {
    String::from("memory")
}

// Calls through `dyn`, a generic, `impl Trait` and a default method.
#[warrant(effects(db_read))]
fn through_dyn(store: &dyn Store) -> u32 {
    store.get(1) + store.get_twice(2)
}

#[warrant(idempotent, effects(db_read, db_write))]
fn through_generic<T: Store>(store: &T) {
    store.put(store.get(1));
}

#[warrant(idempotent, effects(db_write))]
fn through_impl(store: &impl Store) {
    store.put(1);
}

// A call through a generic bound is known when the trait method has a claim
// (`Clone::clone` and `Add::add` are `pure` in the built-in table), so it
// passes under `pure`, where an unknown call would be an error.
#[warrant(pure)]
fn sum_generic<T: Add<Output = T> + Clone>(a: &T, b: &T) -> T {
    a.clone() + b.clone()
}

// A call that resolves to a known impl is checked against that impl's own
// claim when it has one: `<Memory as Store>::get` is `pure`, even though
// `Store::get` reads.
#[warrant(pure)]
fn through_known_impl(memory: &Memory) -> u32 {
    memory.get(1) + Store::get(memory, 2)
}

// Unannotated impls of traits the built-in table declares `pure` are held to
// `pure`, and these keep to it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Kind {
    #[default]
    Plain,
    Fancy,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Order {
    id: u32,
    kind: Kind,
    lines: Vec<String>,
    tags: BTreeMap<String, u32>,
}

impl fmt::Display for Order {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "#{} ({:?}, {} lines)",
            self.id,
            self.kind,
            self.lines.len()
        )
    }
}

#[derive(Debug)]
enum OrderError {
    BadId(ParseIntError),
}

impl From<ParseIntError> for OrderError {
    fn from(error: ParseIntError) -> Self {
        OrderError::BadId(error)
    }
}

impl FromStr for Order {
    type Err = OrderError;

    fn from_str(text: &str) -> Result<Self, OrderError> {
        let id = text.trim().parse::<u32>()?;
        Ok(Order {
            id,
            ..Order::default()
        })
    }
}

struct Countdown(u32);

impl Iterator for Countdown {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        self.0 = self.0.checked_sub(1)?;
        Some(self.0)
    }
}

// Operators and `Deref` on the project's own types.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Money(u32);

impl Add for Money {
    type Output = Money;

    fn add(self, other: Money) -> Money {
        Money(self.0 + other.0)
    }
}

struct Ledger(Vec<Money>);

impl Index<usize> for Ledger {
    type Output = Money;

    // `Index` has no table entry (see `std.toml`), so the impl says what it
    // does.
    #[warrant(pure)]
    fn index(&self, i: usize) -> &Money {
        &self.0[i]
    }
}

impl Deref for Ledger {
    type Target = [Money];

    fn deref(&self) -> &[Money] {
        &self.0
    }
}

#[warrant(pure)]
fn values(order: &Order, ledger: &Ledger) -> (String, Order, Money, usize) {
    let copy = order.clone();
    let same = copy == *order && Kind::Plain < Kind::Fancy;
    let text = format!("{order} {same}");
    let sum = ledger[0] + ledger[1];
    let total: u32 = Countdown(3).sum();
    (text, copy, sum, ledger.len() + total as usize)
}

#[warrant(pure)]
fn parse(text: &str) -> Result<Order, OrderError> {
    let order: Order = text.parse()?;
    Ok(order)
}

// Assertions and traits (#11).
#[warrant(effects(db_write))]
fn insert(id: u32) {
    let _ = id;
}

struct Journal;

// An impl that asserts `idempotent` keeps to a trait method declared
// `idempotent`: callers through the trait see the same claim.
impl Store for Journal {
    #[warrant(pure)]
    fn get(&self, id: u32) -> u32 {
        id
    }

    #[warrant(assert(idempotent), effects(db_write))]
    fn put(&self, id: u32) {
        insert(id);
    }

    fn describe(&self) -> String {
        String::from("journal")
    }
}

trait Snapshot {
    // A trait method may assert `idempotent` for its own default body.
    #[warrant(assert(idempotent), effects(fs))]
    fn save(&self, path: &str) {
        let _ = std::fs::write(path, "snapshot");
    }
}

struct Disk;

// Uses the default body.
impl Snapshot for Disk {}

struct Backup;

// An impl with a body of its own asserts it too.
impl Snapshot for Backup {
    #[warrant(assert(idempotent), effects(fs))]
    fn save(&self, path: &str) {
        let _ = std::fs::write(path, "backup");
    }
}

// Callers see an asserted trait method as `idempotent`.
#[warrant(idempotent, effects(db_write, fs))]
fn save_all<T: Snapshot>(snapshot: &T, store: &dyn Store) {
    snapshot.save("snapshot.txt");
    store.put(1);
}

fn main() {
    let _ = through_dyn(&Db);
    through_generic(&Db);
    through_impl(&Memory);
    let _ = through_known_impl(&Memory);
    let _ = sum_generic(&1, &2);
    let _ = Memory.describe();
    let ledger = Ledger(vec![Money(1), Money(2)]);
    let _ = values(&Order::default(), &ledger);
    let _ = parse("1");
    save_all(&Disk, &Journal);
    save_all(&Backup, &Journal);
}
