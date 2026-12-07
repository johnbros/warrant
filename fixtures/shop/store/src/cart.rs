//! A cart with methods, so method calls are resolved across crates too.

use warrant_macros::warrant;

/// Items on their way to an order.
pub struct Cart {
    /// Running total of the items added.
    pub total: u32,
    /// Price of each item added, in order.
    pub prices: Vec<u32>,
}

impl Cart {
    /// An empty cart.
    #[warrant(pure)]
    pub fn new() -> Cart {
        Cart {
            total: 0,
            prices: Vec::new(),
        }
    }

    /// Adds an item at `price`.
    #[warrant(pure)]
    pub fn add(&mut self, price: u32) {
        self.prices.push(price);
        self.total += price;
    }

    /// The most expensive item, if any. Standard-library calls are covered
    /// by the lint's built-in claims table.
    #[warrant(pure)]
    pub fn priciest(&self) -> Option<u32> {
        self.prices.iter().copied().max()
    }
}

impl Default for Cart {
    /// A trait impl method with a claim of its own: it is listed in the
    /// snapshot under `<cart::Cart as std::default::Default>::default`.
    #[warrant(pure)]
    fn default() -> Cart {
        Cart::new()
    }
}
