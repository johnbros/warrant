//! Receipts, which should only compute from what is already known.

use crate::audit;
use store::cart::Cart;
use store::{db, legacy, pricing};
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

/// Every line of a receipt for a cart, using the standard library.
#[warrant(pure)]
pub fn receipt_lines(cart: &Cart) -> Vec<String> {
    let mut lines: Vec<String> = cart
        .prices
        .iter()
        .enumerate()
        .map(|(i, price)| format!("{:>2}. {}", i + 1, pricing::format_price(*price)))
        .collect();
    if let Some(top) = cart.priciest() {
        lines.push(format!("top: {}", pricing::format_price(top)));
    }
    lines
}

/// The SKU printed on a receipt.
///
/// VIOLATION (claim from `dylint.toml`): declared `pure`, but
/// `store::legacy::sku` is declared `effects(db_read)` in the workspace's
/// `dylint.toml`.
#[warrant(pure)]
pub fn receipt_sku(item: u32) -> String {
    legacy::sku(item)
}

/// Tax printed on a receipt.
///
/// VIOLATION (unknown callee under `pure`): `store::pricing::sales_tax` has
/// no claim, so `receipt_tax` can't be shown `pure`. That is an error, not a
/// warning (#12).
#[warrant(pure)]
pub fn receipt_tax(price: u32) -> u32 {
    pricing::sales_tax(price)
}

/// A receipt's heading. `labels`'s derive writes its `label` method.
#[derive(labels::Label)]
pub struct Heading;

/// The heading's text. `Heading::label` was generated in this crate by a
/// macro from another crate, so it can't carry a `#[warrant]`; the entry
/// for it in `dylint.toml` applies, which it would not to a function
/// written here by hand (#22). Nothing checks that entry against the
/// generated code.
#[warrant(pure)]
pub fn heading_text(heading: &Heading) -> &'static str {
    heading.label()
}
