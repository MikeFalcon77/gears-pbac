use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use models_sdk::{ModelCard, ModelId};
use pbac::{FactProvider, ProviderError, Requirement, Revision, Versioned};

/// The catalog, read-only in the demo: everything is at revision 1.
#[toolkit::domain_model]
pub struct Catalog {
    cards: HashMap<ModelId, ModelCard>,
    revision: Revision,
}

impl Catalog {
    pub fn new(cards: Vec<(ModelId, ModelCard)>) -> Self {
        Self {
            cards: cards.into_iter().collect(),
            revision: Revision::new(1),
        }
    }

    pub fn snapshot(&self) -> Vec<(ModelId, Versioned<ModelCard>)> {
        self.cards
            .iter()
            .map(|(id, card)| (id.clone(), Versioned::new(card.clone(), self.revision)))
            .collect()
    }
}

/// Serves [`ModelCard`].
#[toolkit::domain_model]
pub struct ModelCardProvider {
    catalog: std::sync::Arc<Catalog>,
    latency: Duration,
}

impl ModelCardProvider {
    pub const fn new(catalog: std::sync::Arc<Catalog>, latency: Duration) -> Self {
        Self { catalog, latency }
    }
}

#[async_trait]
impl FactProvider<ModelCard> for ModelCardProvider {
    async fn fetch(
        &self,
        keys: &[ModelId],
        _requirement: &Requirement,
    ) -> Result<Vec<(ModelId, Versioned<ModelCard>)>, ProviderError> {
        let rows = keys
            .iter()
            .filter_map(|id| {
                self.catalog.cards.get(id).map(|card| {
                    (
                        id.clone(),
                        Versioned::new(card.clone(), self.catalog.revision),
                    )
                })
            })
            .collect();
        tokio::time::sleep(self.latency).await;
        Ok(rows)
    }
}
