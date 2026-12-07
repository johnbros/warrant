//! A derive that generates inherent methods, as third-party derives do
//! (accessors, builders). The methods it writes can't carry a `#[warrant]`,
//! so `fixtures/shop/dylint.toml` gives one of them claims (#22).

use proc_macro::{TokenStream, TokenTree};

/// `#[derive(Label)]` on `struct Name { .. }` writes
/// `impl Name { pub fn label(&self) -> &'static str { "Name" } }`.
#[proc_macro_derive(Label)]
pub fn derive_label(input: TokenStream) -> TokenStream {
    let mut tokens = input.into_iter();
    let name = loop {
        match tokens.next() {
            Some(TokenTree::Ident(ident)) if ident.to_string() == "struct" => {
                match tokens.next() {
                    Some(TokenTree::Ident(name)) => break name.to_string(),
                    _ => panic!("`#[derive(Label)]` needs a named struct"),
                }
            }
            Some(_) => {}
            None => panic!("`#[derive(Label)]` only works on a struct"),
        }
    };
    format!("impl {name} {{ pub fn label(&self) -> &'static str {{ \"{name}\" }} }}")
        .parse()
        .expect("valid Rust")
}
