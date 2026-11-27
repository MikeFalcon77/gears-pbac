use proc_macro2::{Span, TokenStream};
use quote::quote;
use syn::ext::IdentExt;
use syn::spanned::Spanned;
use syn::{Data, DeriveInput, Fields, LitStr, Token, Type};

use crate::duration::parse_millis;

#[derive(Default)]
struct Args {
    source: Option<LitStr>,
    name: Option<LitStr>,
    key: Option<Type>,
    max_staleness_ms: Option<u64>,
    strong: Option<Span>,
}

fn check_name(lit: &LitStr) -> syn::Result<()> {
    let value = lit.value();
    let valid = value.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if valid {
        Ok(())
    } else {
        Err(syn::Error::new(
            lit.span(),
            "must be lower_snake_case, starting with a letter",
        ))
    }
}

pub fn expand(input: &DeriveInput) -> syn::Result<TokenStream> {
    if !input.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &input.generics,
            "generic facts are not supported",
        ));
    }

    let mut args = Args::default();
    for attr in input.attrs.iter().filter(|a| a.path().is_ident("fact")) {
        attr.parse_nested_meta(|meta| {
            let duplicate = || meta.error("this `fact` argument is given twice");
            if meta.path.is_ident("source") {
                let lit: LitStr = meta.value()?.parse()?;
                check_name(&lit)?;
                if args.source.replace(lit).is_some() {
                    return Err(duplicate());
                }
            } else if meta.path.is_ident("name") {
                let lit: LitStr = meta.value()?.parse()?;
                check_name(&lit)?;
                if args.name.replace(lit).is_some() {
                    return Err(duplicate());
                }
            } else if meta.path.is_ident("key") {
                if args.key.replace(meta.value()?.parse()?).is_some() {
                    return Err(duplicate());
                }
            } else if meta.path.is_ident("max_staleness") {
                let lit: LitStr = meta.value()?.parse()?;
                if args.max_staleness_ms.replace(parse_millis(&lit)?).is_some() {
                    return Err(duplicate());
                }
            } else if meta.path.is_ident("strong") {
                if args.strong.replace(meta.path.span()).is_some() {
                    return Err(duplicate());
                }
            } else {
                return Err(meta.error(
                    "unknown `fact` argument; expected `source`, `name`, `key`, `max_staleness` or `strong`",
                ));
            }
            Ok(())
        })?;
    }

    let ident = &input.ident;
    let missing =
        |what: &str| syn::Error::new_spanned(ident, format!("`#[fact(...)]` needs `{what}`"));
    let source = args.source.ok_or_else(|| missing("source = \"...\""))?;
    let name = args.name.ok_or_else(|| missing("name = \"...\""))?;
    let key = args.key.ok_or_else(|| missing("key = KeyType"))?;

    let (default, cached) = match (args.max_staleness_ms, args.strong) {
        (Some(ms), None) => (
            quote!(::pbac::Consistency::BoundedStaleness(::core::time::Duration::from_millis(#ms))),
            quote!(impl ::pbac::CachedFact for #ident {}),
        ),
        (None, Some(_)) => (quote!(::pbac::Consistency::Strong), TokenStream::new()),
        (Some(_), Some(span)) => {
            return Err(syn::Error::new(
                span,
                "`strong` and `max_staleness` are mutually exclusive",
            ));
        }
        (None, None) => {
            return Err(syn::Error::new_spanned(
                ident,
                "a fact must say how fresh it has to be: `max_staleness = \"30s\"` (cacheable) \
                 or `strong` (always read live)",
            ));
        }
    };

    let fields = serialized_fields(input)
        .filter(|names| !names.is_empty())
        .map(|names| quote!(const FIELDS: &'static [&'static str] = &[#(#names),*];));

    Ok(quote! {
        impl ::pbac::Fact for #ident {
            type Key = #key;
            const SOURCE: &'static str = #source;
            const NAME: &'static str = #name;
            const DEFAULT: ::pbac::Consistency = #default;
            #fields
        }
        #cached
    })
}

/// Skips the value of a `serde` argument we do not interpret.
fn skip_value(meta: &syn::meta::ParseNestedMeta<'_>) -> syn::Result<()> {
    if meta.input.peek(Token![=]) {
        let _: syn::Expr = meta.value()?.parse()?;
    } else if meta.input.peek(syn::token::Paren) {
        meta.parse_nested_meta(|inner| skip_value(&inner))?;
    }
    Ok(())
}

/// Serialized top-level field names, or `None` when serde attributes make
/// them unpredictable (container attributes, `flatten`, nested renames).
fn serialized_fields(input: &DeriveInput) -> Option<Vec<String>> {
    if input.attrs.iter().any(|a| a.path().is_ident("serde")) {
        return None;
    }
    let Data::Struct(data) = &input.data else {
        return None;
    };
    let Fields::Named(declared) = &data.fields else {
        return None;
    };
    let mut names = Vec::new();
    for field in &declared.named {
        let mut name = field.ident.as_ref()?.unraw().to_string();
        let mut skipped = false;
        let mut predictable = true;
        for attr in field.attrs.iter().filter(|a| a.path().is_ident("serde")) {
            let parsed = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("rename") {
                    let lit: LitStr = meta.value()?.parse()?;
                    name = lit.value();
                } else if meta.path.is_ident("skip") || meta.path.is_ident("skip_serializing") {
                    skipped = true;
                } else if meta.path.is_ident("default")
                    || meta.path.is_ident("skip_serializing_if")
                    || meta.path.is_ident("with")
                    || meta.path.is_ident("serialize_with")
                    || meta.path.is_ident("deserialize_with")
                    || meta.path.is_ident("alias")
                {
                    skip_value(&meta)?;
                } else {
                    predictable = false;
                    skip_value(&meta)?;
                }
                Ok(())
            });
            if parsed.is_err() || !predictable {
                return None;
            }
        }
        if !skipped {
            names.push(name);
        }
    }
    Some(names)
}
