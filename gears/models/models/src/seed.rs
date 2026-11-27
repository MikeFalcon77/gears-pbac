//! Demo catalog.

use std::collections::BTreeSet;

use accounts_sdk::Role;
use models_sdk::{ModelCard, ModelId, ModelTier};

/// Standard model, open to every member.
pub const LITE: &str = "assistant-lite";
/// Premium model, developers and admins only.
pub const PRO: &str = "assistant-pro";
/// Retired model.
pub const LEGACY: &str = "legacy-v1";

/// Every seeded model.
#[must_use]
pub fn catalog() -> Vec<(ModelId, ModelCard)> {
    vec![
        (
            ModelId::from(LITE),
            ModelCard {
                tier: ModelTier::Standard,
                enabled: true,
                allowed_roles: BTreeSet::from([Role::Member, Role::Developer, Role::Admin]),
                max_output_tokens: 1_024,
            },
        ),
        (
            ModelId::from(PRO),
            ModelCard {
                tier: ModelTier::Premium,
                enabled: true,
                allowed_roles: BTreeSet::from([Role::Developer, Role::Admin]),
                max_output_tokens: 8_192,
            },
        ),
        (
            ModelId::from(LEGACY),
            ModelCard {
                tier: ModelTier::Standard,
                enabled: false,
                allowed_roles: BTreeSet::from([Role::Member]),
                max_output_tokens: 512,
            },
        ),
    ]
}
