//! Price arithmetic.

use crate::db;
use warrant_macros::warrant;

/// Takes `percent` off `price`.
#[warrant(pure)]
pub fn apply_discount(price: u32, percent: u32) -> u32 {
    price - price / 100 * percent
}

/// Discounted price of an item. Reads the database through another module,
/// and says so.
#[warrant(effects(db_read))]
pub fn quote(item: u32) -> u32 {
    apply_discount(db::load_price(item), 10)
}

/// A price in cents, written as dollars.
#[warrant(pure)]
pub fn format_price(cents: u32) -> String {
    format!("${}.{:02}", cents / 100, cents % 100)
}

/// Sales tax on a price, in cents. Has no claim yet, and none in
/// `dylint.toml`, so to `app` it is an unknown callee.
pub fn sales_tax(cents: u32) -> u32 {
    cents / 20
}
