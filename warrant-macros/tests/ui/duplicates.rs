use warrant_macros::warrant;

#[warrant(pure, pure)]
fn same_property() {}

#[warrant(effects(fs, network, fs))]
fn same_effect() {}

#[warrant(effects(fs), idempotent, effects(network))]
fn effects_twice() {}

fn main() {}
