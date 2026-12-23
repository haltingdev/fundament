//! Random tokens and what gets stored instead of them.
//!
//! A raw token only ever lives in a cookie, a link or a header; the database keeps its SHA-256 ([`hash`]),
//! so a leaked database holds no usable tokens (short codes are weaker, see [`bound_code_hash`]).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};

/// How a token's random bytes are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// Lowercase hex (32 bytes → 64 characters)
    Hex,
    /// base64url without padding (32 bytes → 43 characters), like Node's `toString('base64url')`
    Base64Url,
}

/// A token from 32 random bytes.
pub fn random(encoding: Encoding) -> String {
    random_with_len(encoding, 32)
}

/// A token from `bytes` random bytes.
pub fn random_with_len(encoding: Encoding, bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut b);
    match encoding {
        Encoding::Hex => hex::encode(b),
        Encoding::Base64Url => URL_SAFE_NO_PAD.encode(b),
    }
}

/// SHA-256 of the token's text, lowercase hex: the value to store and look up.
pub fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// A 6-digit code, zero-padded (works with `autocomplete="one-time-code"`).
pub fn random_code() -> String {
    format!("{:06}", rand::rngs::OsRng.gen_range(0..1_000_000u32))
}

/// The stored form of a code that belongs to a link: `sha256("<token hash>:<code>")`. The same code in two
/// mails gives two different hashes, and a code is only valid together with its own link.
///
/// A code has only a million values, so its hash protects less than a token's. Keep codes valid for minutes only,
/// limit the attempts per code, and use each once.
pub fn bound_code_hash(token_hash: &str, code: &str) -> String {
    hash(&format!("{token_hash}:{code}"))
}

/// Whether `code` looks like one of ours (exactly six ASCII digits), to reject garbage before a lookup.
pub fn is_code_shaped(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes() {
        assert_eq!(random(Encoding::Hex).len(), 64);
        assert!(random(Encoding::Hex).bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        let t = random(Encoding::Base64Url);
        assert_eq!(t.len(), 43);
        assert!(t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_ne!(random(Encoding::Base64Url), t);
        let c = random_code();
        assert!(is_code_shaped(&c));
        assert!(!is_code_shaped("12345") && !is_code_shaped("12345a") && !is_code_shaped("１２３４５６"));
    }

    #[test]
    fn hashes_match_node() {
        // Node: createHash('sha256').update('tok').digest('hex'), then the same for `${that}:012345`
        assert_eq!(bound_code_hash(&hash("tok"), "012345"), "bfe628dc35e02077731498d24ef2bd4b108ef3c57ae71c62afaef214b8532f71");
    }
}
