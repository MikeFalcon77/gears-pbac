//! Derives for the `pbac` crate. See the re-exports there for usage.

#![forbid(unsafe_code)]

use proc_macro::TokenStream;
use syn::{DeriveInput, parse_macro_input};

mod duration;
mod fact;
mod policy;

/// See `pbac::Fact`.
#[proc_macro_derive(Fact, attributes(fact))]
pub fn derive_fact(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    fact::expand(&input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// See `pbac::Policy`.
#[proc_macro_derive(Policy, attributes(policy))]
pub fn derive_policy(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    policy::expand(&input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}
