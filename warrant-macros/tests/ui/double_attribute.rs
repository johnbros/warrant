use warrant_macros::warrant;

#[warrant(pure)]
#[warrant(effects(db_write))]
fn adjacent() {}

/// Docs and other attributes in between change nothing.
#[warrant_macros::warrant(effects(db_write))]
#[inline]
/// More docs.
#[warrant(idempotent)]
fn separated() {}

mod renamed {
    use warrant_macros::warrant as claim;

    #[claim(pure)]
    #[warrant_macros::warrant(pure)]
    fn f() {}
}

fn main() {}
