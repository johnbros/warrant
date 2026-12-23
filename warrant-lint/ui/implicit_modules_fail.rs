// `implicit_panics` per module (#113): run with
// `implicit_modules_fail.dylint.toml`. Each function is charged by its own
// module's value: `overflow` and `calls` in `wide` and the modules in it,
// not at the crate root or in `narrow`, which `default` covers; and
// nothing in `wide::lax`, whose key is longer than `wide`'s. The division
// help of a cast (#79) follows the function's module too.

use warrant_macros::warrant;

mod narrow {
    use super::warrant;

    // `default` charges no `overflow`, so `+` passes.
    #[warrant(pure)]
    pub fn add(a: u32, b: u32) -> u32 {
        a + b
    }

    // Nor `calls`, so `i32::pow` keeps the built-in table's entry.
    #[warrant(pure)]
    pub fn square(x: i32) -> i32 {
        x.pow(2)
    }

    // But it charges `bounds`.
    #[warrant(pure)]
    pub fn first(xs: &[u32]) -> u32 {
        xs[0]
    }

    // And `division`: the cast's help leads with `checked_rem`.
    #[warrant(pure, deterministic)]
    pub fn slot(hash: u64, len: usize) -> usize {
        hash as usize % len
    }
}

mod wide {
    use super::warrant;

    // `overflow` is charged here.
    #[warrant(pure)]
    pub fn add(a: u32, b: u32) -> u32 {
        a + b
    }

    // And `calls`: `i32::pow` is `may_panic`.
    #[warrant(pure)]
    pub fn square(x: i32) -> i32 {
        x.pow(2)
    }

    pub mod inner {
        use super::super::warrant;

        // A module in `wide`, with no key of its own: `wide`'s.
        #[warrant(pure)]
        pub fn mul(a: u32, b: u32) -> u32 {
            a * b
        }
    }

    pub mod lax {
        use super::super::warrant;

        // The longest key, `"ignore"`: nothing is charged.
        #[warrant(pure)]
        pub fn first(xs: &[u32]) -> u32 {
            xs[0] + 1
        }

        // And the cast's help reduces with `%`.
        #[warrant(pure, deterministic)]
        pub fn slot(hash: u64, len: usize) -> usize {
            hash as usize % len
        }
    }
}

// The crate root: `default`.
#[warrant(pure)]
fn sub(a: u32, b: u32) -> u32 {
    a - b
}

fn main() {
    let _ = narrow::add(1, 2);
    let _ = narrow::square(3);
    let _ = narrow::first(&[1]);
    let _ = narrow::slot(1, 2);
    let _ = wide::add(1, 2);
    let _ = wide::square(3);
    let _ = wide::inner::mul(2, 3);
    let _ = wide::lax::first(&[1]);
    let _ = wide::lax::slot(1, 2);
    let _ = sub(3, 1);
}
