//! A `Notifier` from `store`, implemented here. The claim on the trait method
//! is read from `store`'s metadata, and the impl is held to it.

use store::db;
use store::orders::Notifier;

/// Mails a confirmation.
pub struct Mailer;

impl Notifier for Mailer {
    /// VIOLATION (cross-crate trait): no `#[warrant]` of its own, so it is held
    /// to `Notifier::notify`'s `effects(network)`, but it writes an order.
    fn notify(&self, item: u32) {
        db::save_order(item, 0);
    }
}
