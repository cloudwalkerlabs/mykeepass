//! Transport-free M1 dispatcher foundation.
//!
//! This stage implements engine controls and an already-locked vault barrier.
//! Vault, platform and transfer capabilities remain unadvertised until their
//! authoritative workers and cleanup barriers are integrated. No native exports.
//! Owned message buffers and typed strings wipe on drop; serde's internal scratch
//! allocations cannot be promised deterministic wiping. Never log raw traffic.

pub mod model;
pub mod wire;

mod engine;
pub use engine::{Engine, Message, Submit, SyncCommitError};

mod binary;
mod domain;
pub mod platform;
mod response;
pub use binary::BinaryError;
pub use platform::EngineConfig;
