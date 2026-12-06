//! Placing orders: reads prices, writes orders. Every call here is allowed.

use crate::cart::Cart;
use crate::{db, pricing};
use warrant_macros::warrant;

/// Prices an item and records the order.
#[warrant(effects(db_read, db_write))]
pub fn place_order(item: u32) -> u32 {
    let mut cart = Cart::new();
    cart.add(pricing::apply_discount(db::load_price(item), 10));
    db::save_order(item, cart.total);
    cart.total
}

/// Tells someone about an order. Implemented in `app`.
pub trait Notifier {
    /// Sends the notification.
    #[warrant(effects(network))]
    fn notify(&self, item: u32);
}
