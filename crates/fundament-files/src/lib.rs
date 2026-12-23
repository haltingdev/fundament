//! Files for fundament services.
//!
//! - [`crypto`]: app-side encryption of confidential files (AES-256-GCM, format `KKF1`).
//! - [`store`]: one interface over a local folder, memory (tests) or an S3-compatible bucket, with SSE-C keys
//!   that rotate: writes use the current key, reads try the stored hint, then every known key, then none.
//! - [`upload`]: receiving an upload with a size limit, SHA-256 and a look at the first bytes.
//! - [`clamd`]: virus scanning over clamd's `INSTREAM`.
//!
//! How keys are laid out in the store (by date, by content hash) is the application's choice;
//! [`store::dated_key`] gives a layout by month.

pub mod clamd;
pub mod crypto;
pub mod store;
pub mod upload;

/// A file operation failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The object does not exist.
    #[error("not found")]
    NotFound,
    /// A key or setting is malformed.
    #[error("{0}")]
    Invalid(String),
    /// Decryption failed: wrong key, a missing key, or damaged data.
    #[error("{0}")]
    Crypto(String),
    /// The store refused or failed.
    #[error("storage: {0}")]
    Store(#[from] object_store::Error),
    /// Local I/O.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// `Result` with [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// `Content-Disposition` with non-ASCII names (RFC 6266/5987).
pub fn content_disposition(filename: &str, inline: bool) -> String {
    let ascii: String = filename.chars().map(|c| if (' '..='~').contains(&c) && c != '"' && c != '\\' { c } else { '_' }).collect();
    let kind = if inline { "inline" } else { "attachment" };
    format!("{kind}; filename=\"{ascii}\"; filename*=UTF-8''{}", encode_uri_component(filename))
}

/// JavaScript's `encodeURIComponent`.
fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn disposition_with_umlauts_and_quotes() {
        assert_eq!(
            super::content_disposition("Übersicht \"Mai\" (2027).pdf", true),
            "inline; filename=\"_bersicht _Mai_ (2027).pdf\"; filename*=UTF-8''%C3%9Cbersicht%20%22Mai%22%20(2027).pdf"
        );
        assert_eq!(super::content_disposition("a.txt", false), "attachment; filename=\"a.txt\"; filename*=UTF-8''a.txt");
    }
}
