//! Code that can't carry `#[warrant]` attributes (say it is generated). Its
//! claims are declared for it in the workspace's `dylint.toml` instead, which
//! works because it is called from another crate: the table never applies to
//! the crate being checked, whose own functions should be annotated.

/// Looks up an item's SKU.
pub fn sku(item: u32) -> String {
    format!("SKU-{item:05}")
}
