// A crate with no claims at all (#34): no `#[warrant]`, no dependency on
// `warrant-macros`, and no default for it in `dylint.toml`. Its impls of
// trait methods with a table entry are still checked quietly against the
// entry, and one that does more gets `warrant_impl_exceeds_default`: crates
// with claims that use its types never check the impl's body and assume the
// entry's claims for it, so this warning is the only place that shows. The
// help says how to silence it in such a crate, without depending on Warrant.

use std::net::{Shutdown, TcpStream};
use std::time::Instant;

// A `Drop` that closes a socket does more than `Drop::drop`'s entry,
// `pure, deterministic`.
pub struct Conn(pub TcpStream);

impl Drop for Conn {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

// An iterator that reads the clock does more than `Iterator::next`'s.
pub struct Ticks;

impl Iterator for Ticks {
    type Item = Instant;
    fn next(&mut self) -> Option<Instant> {
        Some(Instant::now())
    }
}

// The `allow` the help suggests, here on one module rather than the crate
// root, silences it; with `unknown_lints` beside it, plain `cargo check`,
// which does not know the lint, is quiet too.
#[allow(unknown_lints, warrant_impl_exceeds_default)]
mod quiet {
    pub struct Stamp;

    impl Iterator for Stamp {
        type Item = std::time::SystemTime;
        fn next(&mut self) -> Option<std::time::SystemTime> {
            Some(std::time::SystemTime::now())
        }
    }
}

fn main() {
    let _ = Ticks.next();
    let _ = quiet::Stamp.next();
}
