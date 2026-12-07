//! Types whose snapshot lines show the path rule (#21): a type with a
//! lifetime parameter, a trait implemented for two instantiations of one
//! type, a generic trait implemented twice for one type, and a blanket impl.
//! Lifetimes are never printed, and type arguments only where they tell
//! impls apart, so adding a lifetime, or writing `'_` for one, changes no
//! line.

use warrant_macros::warrant;

/// Prices read from a slice someone else owns.
pub struct Prices<'a> {
    items: &'a [u64],
    at: usize,
}

impl<'a> Prices<'a> {
    /// `units::Prices::over` in the snapshot.
    #[warrant(pure, deterministic)]
    pub fn over(items: &'a [u64]) -> Prices<'a> {
        Prices { items, at: 0 }
    }
}

impl Prices<'_> {
    /// `units::Prices::remaining`: how the lifetime is written does
    /// not matter.
    #[warrant(pure, deterministic)]
    pub fn remaining(&self) -> usize {
        self.items.len().saturating_sub(self.at)
    }
}

impl<'a> Iterator for Prices<'a> {
    type Item = u64;

    /// `<units::Prices as std::iter::Iterator>::next`.
    #[warrant(pure, deterministic)]
    fn next(&mut self) -> Option<u64> {
        let price = self.items.get(self.at).copied();
        self.at = self.at.saturating_add(1);
        price
    }
}

/// An amount of money in cents.
pub struct Cents(pub u64);

/// Two impls of one generic trait: the trait's argument tells them apart.
impl From<u32> for Cents {
    #[warrant(pure, deterministic)]
    fn from(cents: u32) -> Cents {
        Cents(u64::from(cents))
    }
}

impl From<u64> for Cents {
    #[warrant(pure, deterministic)]
    fn from(cents: u64) -> Cents {
        Cents(cents)
    }
}

/// Something that can say what unit it is in.
pub trait Unit {
    #[warrant(pure, deterministic)]
    fn unit(&self) -> &'static str;
}

/// A quantity in some unit.
pub struct Qty<T>(pub T);

impl<T> Qty<T> {
    /// `units::Qty::get`: its only argument is the impl's own parameter.
    #[warrant(pure, deterministic)]
    pub fn get(&self) -> &T {
        &self.0
    }
}

impl Qty<u8> {
    /// `units::Qty::<u8>::small`: a concrete argument is printed, since
    /// `impl Qty<u16>` could have a `small` of its own.
    #[warrant(pure, deterministic)]
    pub fn small(&self) -> u8 {
        self.0
    }
}

/// One trait for two instantiations of one type: the type's argument tells
/// them apart.
impl Unit for Qty<u32> {
    #[warrant(pure, deterministic)]
    fn unit(&self) -> &'static str {
        "pieces"
    }
}

impl Unit for Qty<u64> {
    #[warrant(pure, deterministic)]
    fn unit(&self) -> &'static str {
        "grams"
    }
}

/// A blanket impl over a parameter of the impl.
impl<T> Unit for Vec<Qty<T>> {
    #[warrant(pure, deterministic)]
    fn unit(&self) -> &'static str {
        "lots"
    }
}
