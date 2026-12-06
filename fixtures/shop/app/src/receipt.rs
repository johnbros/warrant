//! Receipts, which should only compute from what is already known.

use crate::audit;
use store::{db, pricing};
use warrant_macros::warrant;

/// Total printed on a receipt.
///
/// VIOLATION (cross-crate): declared `pure`, but writes to the database
/// through a function whose claim is declared in the `store` crate.
#[warrant(pure)]
pub fn receipt_total(item: u32) -> u32 {
    db::save_order(item, 0);
    item
}

/// One line of a receipt.
///
/// VIOLATION (in-crate, across modules): declared `pure`, but writes to the
/// audit log in `crate::audit`.
#[warrant(pure)]
pub fn receipt_line(price: u32) -> u32 {
    audit::append(price);
    pricing::apply_discount(price, 10)
}
