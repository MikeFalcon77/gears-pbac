use syn::LitStr;

/// Parses `"250ms"`, `"30s"`, `"5m"` or `"1h"` into milliseconds.
pub fn parse_millis(lit: &LitStr) -> syn::Result<u64> {
    let text = lit.value();
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: u64 = number
        .parse()
        .map_err(|_| syn::Error::new(lit.span(), "expected a duration such as \"30s\""))?;
    let factor = match unit {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => {
            return Err(syn::Error::new(
                lit.span(),
                "duration unit must be one of `ms`, `s`, `m`, `h`",
            ));
        }
    };
    number
        .checked_mul(factor)
        .ok_or_else(|| syn::Error::new(lit.span(), "duration is too large"))
}
