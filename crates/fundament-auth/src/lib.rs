//! Authentication building blocks. Storage stays with the application: the tables differ between services,
//! the formats here don't.
//!
//! - [`password`]: scrypt in two formats (one is what Node's `crypto.scrypt` gives with its defaults), computed only
//!   so many at a time.
//! - [`token`]: random tokens (hex or base64url), their SHA-256 for storage, 6-digit codes bound to a token.
//! - [`totp`]: RFC 6238 (SHA-1, 30 s, 6 digits) with one step of tolerance and replay protection.
//! - [`cookie`]: session cookies with an optional `__Host-` prefix and a fallback to an older name.
//! - [`throttle`]: in-memory limits for failed sign-ins (per subject and per client) and per-key request rates.
//! - [`origin`]: the same-origin check for state-changing requests, and the client address behind proxies.

pub mod cookie;
pub mod origin;
pub mod password;
pub mod throttle;
pub mod token;
pub mod totp;
