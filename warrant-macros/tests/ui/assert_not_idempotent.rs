use warrant_macros::warrant;

#[warrant(assert(pure))]
fn asserts_pure() {}

#[warrant(assert(effects(fs)))]
fn asserts_effects() {}

#[warrant(assert(fs))]
fn asserts_an_effect() {}

#[warrant(assert(fast))]
fn asserts_unknown() {}

#[warrant(assert())]
fn asserts_nothing() {}

fn main() {}
