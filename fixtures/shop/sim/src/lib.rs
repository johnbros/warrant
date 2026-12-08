//! A game simulation that must give the same result on every machine. It
//! has almost no `#[warrant]` attributes: `dylint.toml` says every function
//! in the crate without one is `pure, deterministic` (#23), so each is
//! checked against that when `sim` is linted, and `app` sees it with that
//! claim. A function with its own `#[warrant]` is an exception, and its line
//! in `warrant/sim.lib.claims` has no default mark.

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

/// Counts a tick. `unwrap` may panic, which the default's `pure` does not
/// allow; the author accepts that with `allow`, which passes the build, so
/// the snapshot says so on the line: ``tick = deterministic, pure  # default
/// `sim`, allow(warrant_effects)`` (#41).
#[cfg_attr(dylint_lib = "warrant_lint", allow(warrant_effects))]
pub fn tick(count: u8) -> u8 {
    count.checked_add(1).unwrap()
}

/// Sways every time given. `render::sway` is only `pure`, so calling it
/// breaks this function's `deterministic`; an `expect` on one statement in
/// a closure accepts it, and the line says `expect(warrant_deterministic)`.
pub fn sway_all(times: &[f64]) -> Vec<f64> {
    times
        .iter()
        .map(|&t| {
            #[cfg_attr(dylint_lib = "warrant_lint", expect(warrant_deterministic))]
            let swayed = render::sway(t);
            swayed
        })
        .collect()
}

/// Reads one byte of a saved game. The default holds apart from the stream
/// it is handed: whoever passes a `File` answers for the read. So its line
/// says ``apart from `r` `` (#36).
pub fn read_byte(r: &mut impl std::io::Read) -> u8 {
    let mut byte = [0u8; 1];
    let _ = r.read_exact(&mut byte);
    byte[0]
}

/// Reads a position, handing its stream on to `read_byte`, which counts
/// as using it.
pub fn read_pos(source: &mut impl std::io::Read) -> Pos {
    let high = read_byte(source);
    let low = read_byte(source);
    Pos(i64::from(high) << 8 | i64::from(low))
}

/// A stream in a `mut` parameter, which a `Box<dyn Read>` needs to be read.
pub fn read_boxed(mut input: Box<dyn std::io::Read>) -> u8 {
    read_byte(&mut input)
}

/// Applies `rule`, then `settle`, to a position. The default holds apart
/// from both, since whoever passes them answers for them; `_unused` is
/// never called, so it adds nothing: ``apart from `rule`, `settle` ``.
pub fn apply_with<F: Fn(Pos) -> Pos>(
    pos: Pos,
    rule: F,
    _unused: &dyn Fn(),
    settle: fn(Pos) -> Pos,
) -> Pos {
    settle(rule(pos))
}

/// A score.
pub struct Score(pub u32);

/// A hand-written `Display`, covered by the default. The `Formatter` it
/// writes to is not a stream it is handed, so its line has no `apart from`.
impl std::fmt::Display for Score {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} points", self.0)
    }
}

/// Nor is the `Hasher` a hand-written `Hash` is given.
impl std::hash::Hash for Score {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u32(self.0);
    }
}
