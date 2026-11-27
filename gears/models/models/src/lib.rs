//! Demo gear B: the model catalog.
//!
//! Serves `models.model_card`. The catalog is small and changes rarely, so
//! besides answering pulls the gear pushes all of it into the cache at
//! startup: the hot path is warm from the first request.

#![forbid(unsafe_code)]

mod config;
mod domain;
mod gear;
pub mod seed;

pub use config::ModelsConfig;
pub use gear::ModelsGear;
pub use models_sdk as sdk;
