// Built with `--cap-lints=warn`, as `cargo warrant prove` builds a crate
// whose denied findings would stop cargo before the units that depend on it
// (#110): run with `capped_fail.dylint.toml`, which turns on the claims
// snapshot in `ui/capped`. rustc reports the finding as a warning, and the
// lint writes no snapshot, whose `warn(..)` marks would say the finding was
// only warned about: the test checks that `ui/capped` stays empty.

use warrant_macros::warrant;

#[warrant(pure)]
fn first(v: &[u32]) -> u32 {
    v[0]
}

fn main() {
    let _ = first(&[1]);
}
