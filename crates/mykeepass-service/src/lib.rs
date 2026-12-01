//! Portable transport-free v1 vault dispatcher (Compose migration M1).
//!
//! One owned runtime and authoritative vault worker implement bounded message
//! routing, session/revision checks, mutation receipts, scoped file operations,
//! keyfile transfers and revocable delivery with lock/shutdown barriers.
//! Native storage and cleanup are injected; this crate exports no native ABI.
//! Owned message buffers and typed strings wipe on drop. Parser/codec scratch
//! and downstream allocator copies retain documented zeroization limitations.
//! Never log raw traffic.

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
