//! The library half of the shop fixture. Declares claims that `app` relies on.
//!
//! This crate has no violations on purpose. Warrant's lints are deny by
//! default, so an error here would stop `cargo` before it checks `app`.

pub mod cart;
pub mod db;
pub mod legacy;
pub mod log;
pub mod orders;
pub mod pricing;
pub mod units;
