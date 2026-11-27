//! Demo gear C: the policy enforcement point.
//!
//! Checks policies owned by other gears (`accounts.open_session`,
//! `models.use_model`) inside its own domain calls, through the in-process
//! [`pbac::PolicyRuntime`]. It depends on their SDKs, never on their gears:
//! that the facts have providers is checked at startup by `pbac-runtime`.

#![forbid(unsafe_code)]

mod api;
mod domain;
mod gear;

pub use chat_sdk as sdk;
pub use gear::ChatGear;
