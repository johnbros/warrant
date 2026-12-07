//! A game simulation that must give the same result on every machine. It
//! has almost no `#[warrant]` attributes: `dylint.toml` says every function
//! in the crate without one is `pure, deterministic` (#23), so each is
//! checked against that when `sim` is linted, and `app` sees it with that
//! claim. A function with its own `#[warrant]` is an exception, and is the
//! only kind of line in `warrant/sim.lib.claims` besides the defaults.

pub mod render;

use warrant_macros::warrant;

/// A position, in fixed-point units. Derived impls keep today's rules: they
/// are checked quietly against the table's entries, which these keep to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pos(pub i64);

/// One tick of movement.
pub fn step(pos: Pos, velocity: i64) -> Pos {
    Pos(pos.0.wrapping_add(velocity))
}

/// Several ticks. Calls `step`, which the default covers too.
pub fn advance(pos: Pos, velocity: i64, ticks: u32) -> Pos {
    let mut pos = pos;
    for _ in 0..ticks {
        pos = step(pos, velocity);
    }
    pos
}

/// A rule the game applies each tick. It has no `#[warrant]`, so the
/// default is its contract: every impl, here or in `app`, is held to `pure,
/// deterministic`.
pub trait Rule {
    fn apply(&self, pos: Pos) -> Pos;
}

/// An exception: prints, so it says so, and has a line in the snapshot.
#[warrant(effects(console))]
pub fn trace(pos: Pos) {
    println!("{pos:?}");
}
