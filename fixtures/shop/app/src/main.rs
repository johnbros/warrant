//! The binary half of the shop fixture. Most claims it relies on are declared
//! in `store`, so these checks only work if claims cross the crate boundary.

mod audit;
mod game;
mod history;
mod mailer;
mod receipt;

use store::cart::Cart;
use store::orders::Notifier;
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
/// the lint is allowed at this one call site, and the snapshot's line says
/// `allow(warrant_effects)` (#41).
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

/// Looks up an item's SKU, which reads the database: the claim on
/// `store::legacy::sku` comes from `dylint.toml`.
#[warrant(effects(db_read))]
fn sku_for(item: u32) -> String {
    store::legacy::sku(item)
}

/// Quotes an item with tax. `store::pricing::sales_tax` has no claim, so
/// this only leaves `effects(db_read)` not fully checked: a warning
/// (`warrant_unknown_callee`), not an error.
#[warrant(effects(db_read))]
fn quote_with_tax(item: u32) -> u32 {
    let price = pricing::quote(item);
    price + pricing::sales_tax(price)
}

/// Re-applies a discount. Safe to retry: it reads, and its one write is
/// declared `idempotent` in `store`.
#[warrant(idempotent, effects(db_read, db_write))]
fn reprice(item: u32) {
    let price = pricing::quote(item);
    db::set_price(item, price);
}

/// Publishes the current price of an item. Safe to retry: it reads, and its
/// one write goes through `store::db::export_prices`, whose `idempotent` is
/// asserted in `store`.
#[warrant(idempotent, effects(db_read, fs))]
fn publish_price(item: u32) {
    let price = pricing::quote(item);
    db::export_prices("prices.txt", &[price]);
}

/// Retries a checkout.
///
/// VIOLATION (cross-crate): declared `idempotent`, but records the order
/// through `store::db::save_order`, which is not, so a retry orders twice.
#[warrant(idempotent, effects(db_read, db_write))]
fn retry_checkout(item: u32) {
    let total = db::load_price(item);
    db::save_order(item, total);
}

/// Totals order lines the same way on every machine. The `deterministic`
/// claim on `store::pricing::line_price` is read from `store`'s metadata.
#[warrant(pure, deterministic)]
fn lines_total(lines: &[(u32, u32)]) -> u32 {
    lines
        .iter()
        .map(|&(cents, quantity)| pricing::line_price(cents, quantity))
        .fold(0, u32::saturating_add)
}

/// Totals order lines through `store`'s callback helper, with a closure
/// that is checked here, where it is written.
#[warrant(pure, deterministic)]
fn lines_sum(lines: &[(u32, u32)]) -> u32 {
    let mut total = 0;
    pricing::each_line_price(lines, |price| total += price);
    total
}

/// Logs each line's price.
///
/// VIOLATION (cross-crate callback): `store::pricing::each_line_price` is
/// `pure`, but `audit::append`, passed to it by name, writes a file. The
/// caller answers for what it passes.
#[warrant(pure)]
fn audit_lines(lines: &[(u32, u32)]) {
    pricing::each_line_price(lines, audit::append);
}

/// Notes a price with its tax, under a `pure` claim that does not hold: it
/// writes the audit log and calls `store::pricing::sales_tax`, which has no
/// claim. Both are accepted with `expect`, so the build passes and the
/// snapshot's line says `expect(warrant_effects, warrant_unverified)` (#41).
#[warrant(pure)]
#[cfg_attr(
    dylint_lib = "warrant_lint",
    expect(warrant_effects, warrant_unverified)
)]
fn taxed_note(price: u32) -> u32 {
    audit::append(price);
    price + pricing::sales_tax(price)
}

fn main() {
    let _ = checkout(1);
    let _ = quote_and_log(1);
    replay(1);
    let _ = cart_total(1, 2);
    let _ = lines_total(&[(100, 2)]);
    let _ = lines_sum(&[(100, 2)]);
    audit_lines(&[(100, 2)]);
    reprice(1);
    publish_price(1);
    retry_checkout(1);
    let _ = receipt::receipt_total(1);
    let _ = receipt::receipt_line(1);
    let _ = receipt::receipt_lines(&Cart::new());
    let _ = receipt::receipt_sku(1);
    let _ = sku_for(1);
    let _ = quote_with_tax(1);
    let _ = first_listed();
    let _ = taxed_note(1);
    let _ = receipt::receipt_tax(1);
    let _ = receipt::heading_text(&receipt::Heading);
    mailer::Mailer.notify(1);
    mailer::Pager.notify(1);
    mailer::Beeper.notify(1);
    mailer::Buzzer.notify(1);
    let _ = history::log_size("orders.log");
    let _ = history::longest_entry("orders.log");
    let _ = history::entry_count("orders.log");
    let _ = game::replay_run(1);
    game::narrate(1);
    let _ = game::camera(0.5);
    let _ = sim::Rule::apply(&game::Gravity, sim::Pos(1));
    let _ = sim::Rule::apply(&game::Wind, sim::Pos(1));
    game::position_hash(sim::Pos(1), &mut Default::default());
}

/// The price list, quoted the first time it is read.
static PRICE_LIST: std::sync::LazyLock<Vec<u32>> =
    std::sync::LazyLock::new(|| vec![pricing::quote(1), pricing::quote(2)]);

/// The first price on the list. Reading `PRICE_LIST` forces it, which runs
/// its initialiser the first time: the closure is checked against this
/// claim, and what it calls counts as called here (#85).
#[warrant(effects(db_read))]
fn first_listed() -> u32 {
    PRICE_LIST.first().copied().unwrap_or(0)
}
