//! A cart with methods, so method calls are resolved across crates too.

use warrant_macros::warrant;

/// Items on their way to an order.
pub struct Cart {
    /// Running total of the items added.
    pub total: u32,
}

impl Cart {
    /// An empty cart.
    #[warrant(pure)]
    pub fn new() -> Cart {
        Cart { total: 0 }
    }

    /// Adds an item at `price`.
    #[warrant(pure)]
    pub fn add(&mut self, price: u32) {
        self.total += price;
    }
}

impl Default for Cart {
    fn default() -> Cart {
        Cart::new()
    }
}
