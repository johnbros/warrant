// Calls the lint can see into, so it is silent: closures written in the
// function, constructors, functions named through a local, macros, a foreign
// function with a claim, and `async` code.

use warrant_macros::warrant;

#[warrant(pure)]
fn double(x: u32) -> u32 {
    x * 2
}

struct Meters(u32);

impl Meters {
    #[warrant(pure)]
    fn doubled(&self) -> Self {
        Self(double(self.0))
    }
}

// A closure written here, called here or handed on: its body is checked as
// part of this function.
#[warrant(pure)]
fn closures(ids: &[u32]) -> u32 {
    let add = |a: u32, b: u32| a + double(b);
    let immediately = (|| double(1))();
    let total = ids.iter().fold(0, |acc, id| add(acc, *id));
    let mut nested = || add(total, immediately);
    nested()
}

// Constructors are not calls, even through a local.
#[warrant(pure)]
fn constructors(x: u32) -> (Option<u32>, Meters, Option<u32>) {
    let wrap = Some;
    (Some(x), Meters(x).doubled(), wrap(double(x)))
}

// A local bound to a named function is a call to that function.
#[warrant(pure)]
fn named_through_a_local(x: u32) -> u32 {
    let f = double;
    f(x)
}

macro_rules! twice {
    ($x:expr) => {
        double(double($x))
    };
}

#[warrant(pure)]
fn local_macro(x: u32) -> Vec<u32> {
    vec![twice!(x)]
}

// A foreign function can carry a claim like any other.
unsafe extern "C" {
    #[warrant(pure)]
    safe fn labs(x: i64) -> i64;
}

#[warrant(pure)]
fn magnitude(x: i64) -> i64 {
    labs(x)
}

// `async` bodies are checked like any other; awaiting a declared `async fn`
// is a call to it.
#[warrant(pure)]
async fn doubled_later(x: u32) -> u32 {
    double(x)
}

#[warrant(pure)]
async fn quadrupled_later(x: u32) -> u32 {
    let once = doubled_later(x).await;
    let inner = async { double(once) };
    inner.await
}

fn main() {
    let _ = closures(&[1, 2]);
    let _ = constructors(1);
    let _ = named_through_a_local(1);
    let _ = local_macro(1);
    let _ = magnitude(-1);
    let _ = quadrupled_later(1);
}
