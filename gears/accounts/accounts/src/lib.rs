//! Demo gear A: users with roles and a lockout flag.
//!
//! Serves two facts to the policy runtime and keeps them fresh:
//! - `accounts.user_profile`: pulled on demand, cached up to 30s, and invalidated
//!   through a [`pbac::FactSink`] on every change;
//! - `accounts.user_lockout`: `strong`, read live on every check.
//!
//! Every write returns a [`pbac::ConsistencyToken`] for read-your-writes.

#![forbid(unsafe_code)]

mod api;
mod config;
mod domain;
mod gear;
pub mod seed;

pub use accounts_sdk as sdk;
pub use config::AccountsConfig;
pub use gear::AccountsGear;
