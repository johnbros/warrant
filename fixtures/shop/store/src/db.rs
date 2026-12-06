//! Stand-ins for database access. The bodies do nothing; the claims are what
//! the lint reads.

use warrant_macros::warrant;

/// Looks up the price of an item.
#[warrant(effects(db_read))]
pub fn load_price(item: u32) -> u32 {
    item
}

/// Records an order.
#[warrant(effects(db_write))]
pub fn save_order(item: u32, total: u32) {
    let _ = (item, total);
}

/// Sets the price of an item. Setting the same price twice leaves the same
/// row, so this is `idempotent` by assertion: nothing below it can prove it.
#[warrant(idempotent, effects(db_write))]
pub fn set_price(item: u32, price: u32) {
    let _ = (item, price);
}
