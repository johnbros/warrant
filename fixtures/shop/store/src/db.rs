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
