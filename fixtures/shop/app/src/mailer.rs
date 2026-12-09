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

/// Pages someone, and prints that it did.
pub struct Pager;

impl Notifier for Pager {
    /// Claims `console` beyond `Notifier::notify`'s `effects(network)`, which
    /// callers through the trait don't see: a conformance error, accepted
    /// with `allow`, so the impl's line in the snapshot says
    /// `allow(warrant_effects)` (#41).
    #[warrant_macros::warrant(effects(console, network))]
    #[cfg_attr(dylint_lib = "warrant_lint", allow(warrant_effects))]
    fn notify(&self, item: u32) {
        println!("paged about {item}");
    }
}

/// Beeps, and prints that it did.
pub struct Beeper;

impl Notifier for Beeper {
    /// No `#[warrant]` of its own, so it is held to `Notifier::notify`'s
    /// `effects(network)`, and the trait method's line in `store`'s snapshot
    /// stands for it. But it prints, accepted with `allow`, so it gets a line
    /// of its own with the claims it is held to, marked
    /// `allow(warrant_effects)` (#45).
    #[cfg_attr(dylint_lib = "warrant_lint", allow(warrant_effects))]
    fn notify(&self, item: u32) {
        println!("beeped about {item}");
    }
}

/// Buzzes, and prints that it did.
pub struct Buzzer;

impl Notifier for Buzzer {
    /// No `#[warrant]` of its own, so it is held to `Notifier::notify`'s
    /// `effects(network)`. It prints, and `warrant_effects` is lowered to
    /// warn here, so the build passes with a warning: like `Beeper`'s, it
    /// gets a line of its own with the claims it is held to, marked
    /// `warn(warrant_effects)` (#45, #61).
    #[cfg_attr(dylint_lib = "warrant_lint", warn(warrant_effects))]
    fn notify(&self, item: u32) {
        println!("buzzed about {item}");
    }
}
