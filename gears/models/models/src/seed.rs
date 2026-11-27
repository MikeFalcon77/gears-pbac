//! Demo catalog.

use std::collections::BTreeSet;

use models_sdk::{ModelCard, ModelId, ModelLimits, ModelTier};

/// Standard model, open to every member.
pub const LITE: &str = "assistant-lite";
/// Premium model, developers and admins only.
pub const PRO: &str = "assistant-pro";
/// Retired model.
pub const LEGACY: &str = "legacy-v1";

fn roles(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// Every seeded model.
#[must_use]
pub fn catalog() -> Vec<(ModelId, ModelCard)> {
    vec![
        (
            ModelId::from(LITE),
            ModelCard {
                tier: ModelTier::Standard,
                enabled: true,
                allowed_roles: roles(&["member", "developer", "admin"]),
                limits: ModelLimits {
                    max_output_tokens: 1_024,
                },
            },
        ),
        (
            ModelId::from(PRO),
            ModelCard {
                tier: ModelTier::Premium,
                enabled: true,
                allowed_roles: roles(&["developer", "admin"]),
                limits: ModelLimits {
                    max_output_tokens: 8_192,
                },
            },
        ),
        (
            ModelId::from(LEGACY),
            ModelCard {
                tier: ModelTier::Standard,
                enabled: false,
                allowed_roles: roles(&["member"]),
                limits: ModelLimits {
                    max_output_tokens: 512,
                },
            },
        ),
    ]
}
