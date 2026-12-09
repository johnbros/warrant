// Trait impls that break the claim on the trait method they implement, and
// calls through traits that break the caller's claim.

use std::fmt;
use std::num::ParseIntError;
use std::ops::{Add, Index};

use warrant_macros::warrant;

#[warrant(effects(db_write))]
fn save(id: u32) {
    let _ = id;
}

#[warrant(effects(network))]
fn send(id: u32) {
    let _ = id;
}

// Foreign, so unknown: a local function with no claims would be followed
// into its body (#66).
unsafe extern "C" {
    #[link_name = "htonl"]
    safe fn undeclared(id: u32) -> u32;
}

trait Store {
    #[warrant(effects(db_read))]
    fn get(&self, id: u32) -> u32;

    #[warrant(idempotent, effects(db_write))]
    fn put(&self, id: u32);

    #[warrant(pure)]
    fn name(&self) -> String;
}

struct Db;

// An impl with its own claim must claim no more than the trait method: here
// it adds an effect, is not `idempotent` where the trait method is, and has an
// effect where the trait method is `pure`.
impl Store for Db {
    #[warrant(effects(db_read, network))]
    fn get(&self, id: u32) -> u32 {
        send(id);
        id
    }

    #[warrant(effects(db_write))]
    fn put(&self, id: u32) {
        save(id);
    }

    #[warrant(effects(db_read))]
    fn name(&self) -> String {
        String::from("db")
    }
}

struct Cache;

// An impl without a claim is held to the trait method's: its body is checked
// as if the attribute were written on it.
impl Store for Cache {
    fn get(&self, id: u32) -> u32 {
        save(id);
        id
    }

    fn put(&self, id: u32) {
        send(id);
    }

    fn name(&self) -> String {
        undeclared(1).to_string()
    }
}

struct Memo;

// An unknown callee in an impl without a claim is judged by the claim it
// inherits: under `pure` (`Cache::name` above) or `idempotent` it is an
// error, under `effects(db_read)` a warning.
impl Store for Memo {
    fn get(&self, id: u32) -> u32 {
        undeclared(id)
    }

    fn put(&self, id: u32) {
        undeclared(id);
    }

    fn name(&self) -> String {
        String::from("memo")
    }
}

// Traits whose claims come from the built-in table (`Clone`, `Display`,
// `Iterator` and `From` are all `pure` there) do not bind impls the same
// way (#16): an unannotated impl that does more than the table's claims is
// not an error, but gets one `warrant_impl_exceeds_default` warning, and
// code with a claim that reaches it is told its claims are unknown (see
// `traits_table_fail.rs`). `main` reaches these and claims nothing.
struct Order {
    id: u32,
}

impl Clone for Order {
    fn clone(&self) -> Self {
        save(self.id);
        Order { id: self.id }
    }
}

impl fmt::Display for Order {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = std::fs::read("orders.log");
        write!(f, "order {}", self.id)
    }
}

struct Ticks(u32);

impl Iterator for Ticks {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        send(self.0);
        self.0 += 1;
        Some(self.0)
    }
}

#[derive(Debug)]
struct ParseError;

// `?` converts errors through `From::from`.
impl From<ParseIntError> for ParseError {
    fn from(_: ParseIntError) -> Self {
        save(0);
        ParseError
    }
}

// An impl with its own claim may claim more than a table entry: no error
// here, and a call that resolves to it is checked against its claim
// (`total`, below).
struct Money(u32);

impl Add for Money {
    type Output = Money;

    #[warrant(effects(db_read))]
    fn add(self, other: Money) -> Money {
        Money(self.0 + other.0)
    }
}

// Indexing calls `Index::index`. The table lists std's impls type by type,
// not the trait, so a project's impl may panic on a missing key if it says so,
// and if it says nothing, its body is checked against the caller's claims
// like any function of the crate with none (#66): `Plain`'s keeps to `pure`.
struct Registry(Vec<u32>);

impl Index<u32> for Registry {
    type Output = u32;

    #[warrant(effects(may_panic))]
    fn index(&self, id: u32) -> &u32 {
        self.0.iter().find(|x| **x == id).expect("unknown id")
    }
}

struct Plain(Vec<u32>);

impl Index<usize> for Plain {
    type Output = u32;

    fn index(&self, i: usize) -> &u32 {
        &self.0[i]
    }
}

#[warrant(pure)]
fn lookups(registry: &Registry, plain: &Plain, list: &[u32]) -> u32 {
    registry[1] + plain[0] + list[1..][0]
}

// `?` calls `FromResidual::from_residual`, and std calls `From::from` inside
// it. The call is not visible here, but `ParseError` is one of the types
// `from_residual` is instantiated with, and its `From` impl, which has no
// claim and does more than the table's, is reached through std's
// `F: From<E>` bound: the call's claims are unknown.
#[warrant(pure)]
fn parse(text: &str) -> Result<u32, ParseError> {
    Ok(text.parse::<u32>()?)
}

// An operator on a type that overloads it calls the trait method; here the
// impl is known, and its own claim says `db_read`.
#[warrant(pure)]
fn total(a: Money, b: Money) -> Money {
    a + b
}

// Calls through a trait object, a generic and `impl Trait` are checked
// against the trait method's claim.
#[warrant(pure)]
fn through_dyn(store: &dyn Store) -> u32 {
    store.get(1)
}

#[warrant(pure)]
fn through_generic<T: Store>(store: &T) {
    store.put(1);
}

#[warrant(idempotent, effects(db_read))]
fn through_impl(store: &impl Store) -> u32 {
    store.put(1);
    store.get(1)
}

// A call that resolves to a known impl uses that impl's own claim when it has
// one, here `effects(db_write)` on `<Db as Store>::put`.
#[warrant(idempotent, effects(db_write))]
fn through_known_impl(db: &Db) {
    db.put(1);
    Store::put(db, 2);
}

// A trait method with no claim, called on a type whose impl is known and has
// none either, is followed into the impl's body (#66); either can be given a
// claim instead.
trait Named {
    fn label(&self) -> String;
}

impl Named for Db {
    fn label(&self) -> String {
        println!("labelling");
        String::from("db")
    }
}

#[warrant(pure)]
fn label_of(db: &Db) -> String {
    db.label()
}

// An assertion on a trait method covers its default body only (#11).
trait Snapshot {
    #[warrant(assert(idempotent), effects(fs))]
    fn save(&self, path: &str) {
        let _ = std::fs::write(path, "snapshot");
    }
}

struct Scratch;

// An impl without a claim inherits a plain, checked `idempotent`, not the
// assertion, so its write is reported.
impl Snapshot for Scratch {
    fn save(&self, path: &str) {
        let _ = std::fs::write(path, "scratch");
    }
}

struct Appender;

// An impl with its own claim must still be `idempotent`.
impl Snapshot for Appender {
    #[warrant(effects(fs))]
    fn save(&self, path: &str) {
        let _ = std::fs::OpenOptions::new().append(true).open(path);
    }
}

fn main() {
    let _ = through_dyn(&Db);
    through_generic(&Cache);
    through_generic(&Memo);
    let _ = through_impl(&Db);
    through_known_impl(&Db);
    let _ = Order { id: 1 }.clone().to_string();
    let _ = Ticks(0).next();
    let _ = parse("1");
    let _ = total(Money(1), Money(2));
    let _ = Store::name(&Db);
    let _ = label_of(&Db);
    let _ = lookups(&Registry(vec![1]), &Plain(vec![1]), &[1, 2]);
    Scratch.save("x");
    Appender.save("x");
}
