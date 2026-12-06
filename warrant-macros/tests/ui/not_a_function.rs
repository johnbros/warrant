use warrant_macros::warrant;

#[warrant(pure)]
pub struct User {
    callback: fn(),
}

#[warrant(pure)]
enum Kind {
    A,
}

#[warrant(pure)]
mod billing {
    fn charge() {}
}

#[warrant(pure)]
impl User {
    fn new() -> Self {
        User { callback: || {} }
    }
}

#[warrant(pure)]
trait Fetch {
    fn fetch(&self);
}

#[warrant(pure)]
const CALLBACK: fn() = || {};

#[warrant(pure)]
type Callback = fn();

#[warrant(pure)]
unsafe extern "C" {
    fn abs(x: i32) -> i32;
}

fn main() {}
