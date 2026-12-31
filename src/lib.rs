//! `ZenPeek` (`zpeek`) library root — zero-scan Parquet/SQLite/Arrow/CSV/JSONL X-ray,
//! first-class data-pipeline hazard detector, schema diff, self-update, and `ZPEEKIDX1` cache.

pub mod agents;
pub mod arrow_ipc;
pub mod auth;
pub mod cache;
pub mod cli;
pub mod diff;
pub mod hazards;
pub mod jsonl;
pub mod parquet;
pub mod render;
pub mod self_update;
pub mod simd;
pub mod sketch;
pub mod sqlite;
pub mod sys;
pub mod tabular;
pub mod telemetry;
pub mod tools;

pub use tools::{InspectError, inspect_target, inspect_target_with_samples};
