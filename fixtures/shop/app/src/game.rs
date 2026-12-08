//! Calls into `sim`, a crate whose functions mostly have no `#[warrant]`:
//! `dylint.toml` gives them a default claim (#23), which `app` sees, from
//! the same `dylint.toml`, without reading `sim`'s bodies.

use sim::{Pos, Rule};
use warrant_macros::warrant;

/// Replays a run the same way on every machine. `sim::advance` and
/// `sim::step` have no `#[warrant]`; the default for `sim` makes them
/// `pure, deterministic`, which they were checked against when `sim` was
/// linted. Without the default, both calls are unknown, and this is an
/// error.
#[warrant(pure, deterministic)]
pub fn replay_run(start: i64) -> i64 {
    let end = sim::advance(Pos(start), 2, 10);
    sim::step(end, -1).0
}

/// VIOLATION (an exception in a covered crate): `sim::trace` has its own
/// `#[warrant(effects(console))]`, which callers see.
#[warrant(pure)]
pub fn narrate(start: i64) {
    sim::trace(Pos(start));
}

/// VIOLATION (a weaker default): `sim::render` is only `pure` by its own
/// default, and the error names that default.
#[warrant(pure, deterministic)]
pub fn camera(t: f64) -> f64 {
    sim::render::sway(t)
}

/// A rule written in `app`.
pub struct Gravity;

impl Rule for Gravity {
    /// VIOLATION (a trait contract from a default): `sim::Rule::apply` has
    /// no `#[warrant]`, but the default for `sim` is its contract, so this
    /// impl, with none of its own, is held to `pure, deterministic`.
    fn apply(&self, pos: Pos) -> Pos {
        println!("falling from {:p}", self);
        Pos(pos.0 - 1)
    }
}

/// VIOLATION (a derive in a covered crate): `sim::Pos`'s derived `Hash` is
/// not covered by the default, in `sim` or here; it keeps to `Hash::hash`'s
/// table entry. But the hasher is a `DefaultHasher`, whose `finish` is not
/// `deterministic` (its keys may be `RandomState`'s), and the call reaches
/// its `Hasher` impl. A generic `H: Hasher` would pass.
#[warrant(pure, deterministic)]
pub fn position_hash(pos: Pos, hasher: &mut std::collections::hash_map::DefaultHasher) {
    use std::hash::Hash;
    pos.hash(hasher);
}

/// A rule that reports where it pushes.
pub struct Wind;

impl Rule for Wind {
    /// Held to `sim::Rule::apply`'s default contract, like `Gravity`'s, but
    /// the call to `sim::trace` is accepted with `expect`, so the impl gets a
    /// line with the claims it is held to, marked `expect(...)` (#45).
    #[cfg_attr(dylint_lib = "warrant_lint", expect(warrant_effects))]
    fn apply(&self, pos: Pos) -> Pos {
        sim::trace(pos);
        Pos(pos.0 + 1)
    }
}
