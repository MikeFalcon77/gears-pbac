use std::time::Duration;

use serde::Deserialize;

/// `gears.models.config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModelsConfig {
    /// Simulated round trip of a provider read.
    pub provider_latency_ms: u64,
    /// Push the whole catalog into the cache at startup.
    pub warm_cache: bool,
}

impl Default for ModelsConfig {
    fn default() -> Self {
        Self {
            provider_latency_ms: 5,
            warm_cache: true,
        }
    }
}

impl ModelsConfig {
    pub(crate) const fn provider_latency(&self) -> Duration {
        Duration::from_millis(self.provider_latency_ms)
    }
}
