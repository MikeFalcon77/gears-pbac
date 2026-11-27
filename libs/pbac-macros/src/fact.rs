use proc_macro2::{Span, TokenStream};
use quote::quote;
use syn::spanned::Spanned;
use syn::{DeriveInput, LitStr, Type};

use crate::duration::parse_millis;

/// The GTS id of the fact base type; a fact's id is this plus its own
/// segment and `~`.
pub const FACT_BASE: &str = "gts.cf.pbac._.fact.v1~";

#[derive(Default)]
struct Args {
    id: Option<LitStr>,
    key: Option<Type>,
    max_staleness_ms: Option<u64>,
    strong: Option<Span>,
}

/// One GTS segment: `vendor.package.namespace.type.v<major>`.
pub struct Segment {
    pub package: String,
    pub name: String,
    pub major: String,
}

fn is_token(part: &str) -> bool {
    part.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && part
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Parses a major-only GTS segment such as `cf.accounts._.user_profile.v1`.
pub fn parse_segment(lit: &LitStr, what: &str) -> syn::Result<Segment> {
    let value = lit.value();
    let parts: Vec<&str> = value.split('.').collect();
    let error = |message: String| syn::Error::new(lit.span(), message);
    match parts.as_slice() {
        [vendor, package, namespace, name, version]
            if is_token(vendor)
                && is_token(package)
                && (*namespace == "_" || is_token(namespace))
                && is_token(name) =>
        {
            let major = version
                .strip_prefix('v')
                .filter(|m| !m.is_empty() && m.chars().all(|c| c.is_ascii_digit()))
                .ok_or_else(|| {
                    error(format!(
                        "the {what} id must end with a major version such as `v1`"
                    ))
                })?;
            Ok(Segment {
                package: (*package).to_owned(),
                name: (*name).to_owned(),
                major: format!("v{major}"),
            })
        }
        [_, _, _, _, _, minor] if minor.chars().all(|c| c.is_ascii_digit()) => Err(error(format!(
            "{what} ids are major-only (`…v1`): publish a compatible change as a new revision \
             of the same id, an incompatible one as a new major"
        ))),
        _ => Err(error(format!(
            "expected a GTS segment `vendor.package.namespace.type.v<major>`, \
             e.g. `cf.accounts._.user_profile.v1`, for the {what} id"
        ))),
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
            if meta.path.is_ident("id") {
                if args.id.replace(meta.value()?.parse()?).is_some() {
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
                    "unknown `fact` argument; expected `id`, `key`, `max_staleness` or `strong`",
                ));
            }
            Ok(())
        })?;
    }

    let ident = &input.ident;
    let missing =
        |what: &str| syn::Error::new_spanned(ident, format!("`#[fact(...)]` needs `{what}`"));
    let id = args
        .id
        .ok_or_else(|| missing("id = \"vendor.package._.name.v1\""))?;
    let segment = parse_segment(&id, "fact")?;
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

    let type_id = format!("{FACT_BASE}{}~", id.value());
    let source = &segment.package;
    let name = if segment.major == "v1" {
        segment.name.clone()
    } else {
        format!("{}.{}", segment.name, segment.major)
    };

    Ok(quote! {
        impl ::pbac::Fact for #ident {
            type Key = #key;
            const TYPE_ID: &'static str = #type_id;
            const SOURCE: &'static str = #source;
            const NAME: &'static str = #name;
            const DEFAULT: ::pbac::Consistency = #default;

            fn value_schema() -> ::pbac::__private::Value {
                ::pbac::gts::closed_schema_of::<Self>()
            }

            fn key_schema() -> ::pbac::__private::Value {
                ::pbac::gts::schema_of::<#key>()
            }
        }
        #cached

        ::pbac::__private::toolkit_gts::inventory::submit! {
            ::pbac::__private::toolkit_gts::InventoryTypeSchema {
                type_id: #type_id,
                schema_fn: ::pbac::gts::fact_type_schema_text::<#ident>,
            }
        }
    })
}
