//! Mail for fundament services.
//!
//! - [`smtp`]: one mail over SMTP (lettre, rustls), with strict TLS defaults: STARTTLS required
//!   for remote hosts, plaintext by default only to a relay on the same host or compose network. `SMTP_URL` is read as
//!   nodemailer reads it.
//! - [`mailer`]: the [`Mailer`] trait, an SMTP mailer that sends to each recipient separately, a memory
//!   mailer for tests, a development mailbox and a mailer for "not configured".
//! - [`outbox`]: the retry policy of a mail outbox and a single-flight runner. The outbox table stays with
//!   the application, as sessions do in `fundament-auth`.
//!
//! Other ways to send (an HTTP API, a platform's relay) implement [`Mailer`] in the application.

pub mod mailer;
pub mod outbox;
pub mod smtp;

pub use mailer::{DevMailbox, Mail, Mailer, MemoryMailer, SmtpMailer, Unconfigured};

/// A boxed future of a mail operation.
pub type BoxFut<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, MailError>> + Send + 'a>>;

/// A mail operation failed. `Auth`: the login was refused; retrying won't help until someone fixes the
/// credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailError {
    /// The server refused the login.
    Auth(String),
    /// No connection, a timeout, a temporary refusal (4xx).
    Connect(String),
    /// The server refused the message for good (5xx).
    Rejected(String),
    /// The mail could not be built (bad address, no recipient) or nothing is configured.
    Invalid(String),
}

impl MailError {
    /// Is it worth trying again later?
    pub fn is_temporary(&self) -> bool {
        matches!(self, Self::Connect(_))
    }
}

impl std::fmt::Display for MailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auth(m) => write!(f, "login failed: {m}"),
            Self::Connect(m) | Self::Rejected(m) | Self::Invalid(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for MailError {}
