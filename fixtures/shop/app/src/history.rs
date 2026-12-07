//! Order history, read through `store`'s order log, whose iterator declares
//! in `store` that its `next` reads a file (#16).

use store::log::LogLines;
use warrant_macros::warrant;

/// How much the log holds. Declares the `fs` that `store::log::LogLines`'s
/// `next` declares, so it may iterate it, through a `for` loop and through
/// std's adapters: the claim on the impl is read from `store`'s metadata.
#[warrant(effects(fs))]
pub fn log_size(path: &str) -> usize {
    let mut total = 0;
    for line in LogLines::open(path) {
        total += line.len();
    }
    total + LogLines::open(path).filter(|line| !line.is_empty()).count()
}

/// The longest entry in the log.
///
/// VIOLATION (cross-crate impl claim): declared `pure`, but its `for` loop
/// calls `LogLines`'s `next`, which declares `fs` in `store`.
#[warrant(pure)]
pub fn longest_entry(path: &str) -> usize {
    let mut longest = 0;
    for line in LogLines::open(path) {
        longest = longest.max(line.len());
    }
    longest
}

/// How many entries the log holds.
///
/// VIOLATION (cross-crate, through generic code): declared `pure`, but
/// std's `count` calls `next` on the `LogLines` it is given.
#[warrant(pure)]
pub fn entry_count(path: &str) -> usize {
    LogLines::open(path).count()
}
