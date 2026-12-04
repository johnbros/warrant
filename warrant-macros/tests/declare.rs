//! The macro must leave code compiling cleanly on stable, wherever a claim
//! can be written.

#![deny(warnings)]

use warrant_macros::warrant;

/// Adds two numbers.
#[warrant(pure)]
#[inline]
fn add(a: u32, b: u32) -> u32 {
    a + b
}

struct Store;

impl Store {
    #[warrant(idempotent, effects(db_write))]
    fn put(&self, value: u32) -> u32 {
        value
    }
}

trait Fetch {
    #[warrant(effects(network))]
    fn fetch(&self) -> u32;
}

impl Fetch for Store {
    #[warrant(effects(network))]
    fn fetch(&self) -> u32 {
        7
    }
}

#[test]
fn annotated_items_behave_as_written() {
    assert_eq!(add(1, 2), 3);
    assert_eq!(Store.put(4), 4);
    assert_eq!(Store.fetch(), 7);
}
