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

// --- Local helpers with no claims (#54) ---------------------------------------

// The quiet check of an impl follows a call into a local function with no
// claims of its own, walking its body against the same entry, and what the
// helper does counts as done at the call, with the chain that leads to it.

// The issue's example: `Settings::new` only builds a struct, so `default`
// keeps to `Default::default`'s entry, and nothing is said.
pub struct Settings {
    pub level: u8,
}

impl Settings {
    pub fn new(level: u8) -> Self {
        Settings { level }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings::new(2)
    }
}

// A `Drop` that closes a socket through a local helper: warned, at the call
// to the helper, with the chain to the effect.
pub struct Link(pub TcpStream);

fn halt(stream: &TcpStream) {
    let _ = stream.shutdown(Shutdown::Both);
}

impl Drop for Link {
    fn drop(&mut self) {
        halt(&self.0);
    }
}

// A `Default` whose helper reads an environment variable, two calls down.
pub struct Profile {
    pub name: String,
}

fn profile_name() -> String {
    lookup("PROFILE").unwrap_or_default()
}

fn lookup(key: &str) -> Option<String> {
    std::env::var(key).ok()
}

impl Default for Profile {
    fn default() -> Self {
        Profile {
            name: profile_name(),
        }
    }
}

// Helpers that call each other. A call back into a helper whose walk is
// under way adds nothing there: the walk under way finds what that helper
// does itself. `even` and `odd` do nothing more than the entry, so
// `Parity`'s `clone` keeps to it; `wait_even` reaches the clock only
// through `wait_odd`, and `Waiting`'s `next` is warned once, with the chain.
pub struct Parity(pub u32);

fn even(n: u32) -> bool {
    if n == 0 { true } else { odd(n - 1) }
}

fn odd(n: u32) -> bool {
    if n == 0 { false } else { even(n - 1) }
}

impl Clone for Parity {
    fn clone(&self) -> Self {
        Parity(u32::from(even(self.0)))
    }
}

pub struct Waiting(pub u32);

fn wait_even(n: u32) -> Option<Instant> {
    if n == 0 { None } else { wait_odd(n - 1) }
}

fn wait_odd(n: u32) -> Option<Instant> {
    if n == 0 {
        Some(Instant::now())
    } else {
        wait_even(n - 1)
    }
}

impl Iterator for Waiting {
    type Item = Instant;
    fn next(&mut self) -> Option<Instant> {
        wait_even(self.0)
    }
}

// An impl all of whose findings are calls whose claims are unknown may keep
// to the entry or not, and the warning says it may do more, naming them: a
// function value read from a field, here directly and there in a helper.
pub struct Hook(pub fn());

impl Drop for Hook {
    fn drop(&mut self) {
        (self.0)();
    }
}

pub struct Alarm(pub fn());

fn fire(alarm: &Alarm) {
    (alarm.0)();
}

impl Drop for Alarm {
    fn drop(&mut self) {
        fire(self);
    }
}

fn main() {
    let _ = Ticks.next();
    let _ = quiet::Stamp.next();
    let _ = Settings::default();
    let _ = Profile::default();
    let _ = Parity(1).clone();
    let _ = Waiting(1).next();
}
