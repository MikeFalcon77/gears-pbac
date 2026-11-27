use std::time::Duration;

use serde::Deserialize;

/// `gears.accounts.config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccountsConfig {
    /// Simulated round trip of a provider read (the "network").
    pub provider_latency_ms: u64,
    /// Simulated delivery delay of change events to the fact cache;
    /// `0` publishes inline, before the write returns.
    pub event_delay_ms: u64,
}

impl Default for AccountsConfig {
    fn default() -> Self {
        Self {
            provider_latency_ms: 5,
            event_delay_ms: 0,
        }
    }
}

impl AccountsConfig {
    pub(crate) const fn provider_latency(&self) -> Duration {
        Duration::from_millis(self.provider_latency_ms)
    }

    pub(crate) const fn event_delay(&self) -> Duration {
        Duration::from_millis(self.event_delay_ms)
    }
}
