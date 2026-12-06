//! The binary half of the shop fixture. Most claims it relies on are declared
//! in `store`, so these checks only work if claims cross the crate boundary.

mod audit;
mod receipt;

use store::cart::Cart;
use store::{db, orders, pricing};
use warrant_macros::warrant;

/// Places an order. Declares everything `store::orders::place_order` does.
#[warrant(effects(db_read, db_write))]
fn checkout(item: u32) -> u32 {
    orders::place_order(item)
}

/// Quotes an item and logs it.
#[warrant(effects(db_read, fs))]
fn quote_and_log(item: u32) -> u32 {
    let price = pricing::quote(item);
    audit::append(price);
    price
}

/// Re-records an order. The `db_write` is deliberate and acknowledged, so
/// the lint is allowed at this one call site.
#[warrant(effects(db_read))]
fn replay(item: u32) {
    let total = db::load_price(item);
    #[cfg_attr(dylint_lib = "warrant_lint", allow(warrant_effects))]
    db::save_order(item, total);
}

/// Totals a cart using `store`'s pure methods.
#[warrant(pure)]
fn cart_total(first: u32, second: u32) -> u32 {
    let mut cart = Cart::new();
    cart.add(first);
    cart.add(second);
    cart.total
}

fn main() {
    let _ = checkout(1);
    let _ = quote_and_log(1);
    replay(1);
    let _ = cart_total(1, 2);
    let _ = receipt::receipt_total(1);
    let _ = receipt::receipt_line(1);
}
