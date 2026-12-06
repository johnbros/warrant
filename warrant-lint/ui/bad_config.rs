// A `dylint.toml` with mistakes in it (see `bad_config.dylint.toml`). Each
// bad entry is an error that names it; the good entries still apply, so the
// call below is checked against `"std::env::var" = "pure"`.

use warrant_macros::warrant;

#[warrant(pure)]
fn home() -> Option<String> {
    std::env::var("HOME").ok()
}

fn main() {
    let _ = home();
}
