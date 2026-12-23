//! Tracing setup: one line per event on stdout, as text or JSON.
//!
//! The filter comes from `RUST_LOG` (default `info`). Events must not carry secrets, mail contents
//! or personal data beyond IDs; that is the caller's duty, this module only formats.

use tracing_subscriber::EnvFilter;

/// Output format of [`init`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// Human-readable, with colours on a terminal.
    Text,
    /// One JSON object per line, for log collectors.
    Json,
}

impl LogFormat {
    /// `json` (any case) is [`LogFormat::Json`], everything else [`LogFormat::Text`].
    pub fn parse(s: &str) -> Self {
        if s.eq_ignore_ascii_case("json") { LogFormat::Json } else { LogFormat::Text }
    }
}

/// Install the global subscriber. Calling it twice is harmless (the second call does nothing).
pub fn init(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_target(false);
    let _ = match format {
        LogFormat::Json => builder.json().try_init(),
        LogFormat::Text => builder.with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout())).try_init(),
    };
}
