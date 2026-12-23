//! Domain-free building blocks for axum services.
//!
//! - [`error`]: one error type that renders as `{"error": message, "code"?: code}`.
//! - [`config`]: reading settings from the environment, with an optional prefix.
//! - [`security`]: constant-time comparison, safe redirect paths, URL origins, dev-mode bind guard.
//! - [`telemetry`]: tracing as text or one JSON object per line.
//! - [`mod@serve`]: serving with draining on SIGTERM, and the health status that goes with it.
//!
//! Nothing here knows about a product: messages people read come from the application.

pub mod config;
pub mod error;
pub mod security;
pub mod serve;
pub mod telemetry;

pub use error::{ApiError, ApiResult};
pub use serve::{Drain, Shutdown, serve};

/// Compiles the examples in README.md as doc tests.
#[cfg(doctest)]
#[doc = include_str!("../../../README.md")]
struct Readme;
