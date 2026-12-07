use warrant_macros::warrant;

#[warrant(deterministic, effects(fs, may_panic))]
fn reads_a_file() {}

#[warrant(effects(clock), assert(deterministic))]
fn reads_the_clock() {}

fn main() {}
