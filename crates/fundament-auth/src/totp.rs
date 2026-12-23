//! TOTP after RFC 6238 (HMAC-SHA1, 30-second steps, 6 digits), which every authenticator app speaks.
//!
//! A code works once: [`verify`] returns the step it matched, the caller stores it, and steps up to the stored
//! one are refused afterwards. Store it with a condition (`… SET last_step = ?1 WHERE last_step < ?1`) and refuse the
//! sign-in if no row changed, or two requests at once can use the same code. Limit attempts, as for passwords.

use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// Length of a step in seconds
pub const STEP_S: i64 = 30;
const DIGITS: u32 = 6;

/// Base32 (RFC 4648) without padding.
pub fn base32_encode(data: &[u8]) -> String {
    let (mut bits, mut value, mut out) = (0u32, 0u32, String::new());
    for &b in data {
        value = (value << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((value >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((value << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Base32 in any case, with or without padding and whitespace; `None` for other characters.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut bits, mut value, mut out) = (0u32, 0u32, Vec::new());
    for c in s.trim_end_matches('=').chars().filter(|c| !c.is_whitespace()) {
        let i = ALPHABET.iter().position(|&x| char::from(x) == c.to_ascii_uppercase())? as u32;
        value = (value << 5) | i;
        bits += 5;
        if bits >= 8 {
            out.push(((value >> (bits - 8)) & 255) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

/// A new secret: 160 random bits, base32.
pub fn new_secret() -> String {
    let mut b = [0u8; 20];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    base32_encode(&b)
}

/// The step that contains the Unix time `now_s`.
pub fn step_at(now_s: i64) -> i64 {
    now_s.div_euclid(STEP_S)
}

/// The code for a raw secret at `step`.
pub fn code(secret: &[u8], step: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(&(step as u64).to_be_bytes());
    let h = mac.finalize().into_bytes();
    let offset = (h[19] & 0x0f) as usize;
    let n = u32::from_be_bytes([h[offset], h[offset + 1], h[offset + 2], h[offset + 3]]) & 0x7fff_ffff;
    format!("{:06}", n % 10u32.pow(DIGITS))
}

/// The shortest secret [`verify`] accepts, in bytes: 80 bits, the shortest that authenticator apps hand out.
/// [`new_secret`] makes 20 bytes.
pub const MIN_SECRET_LEN: usize = 10;

/// Check `code` against a base32 secret at `now_s`, one step either way. Returns the matching step to store,
/// or `None`. Steps up to and including `last_step` are refused, and so is a secret shorter than
/// [`MIN_SECRET_LEN`] bytes.
pub fn verify(secret_b32: &str, code_in: &str, now_s: i64, last_step: Option<i64>) -> Option<i64> {
    let code_in = code_in.trim();
    if !crate::token::is_code_shaped(code_in) {
        return None;
    }
    // With an empty secret anyone could compute the codes, and a short one can be tried out
    let secret = base32_decode(secret_b32).filter(|s| s.len() >= MIN_SECRET_LEN)?;
    let current = step_at(now_s);
    (current - 1..=current + 1)
        .filter(|s| last_step.is_none_or(|l| *s > l))
        .find(|s| bool::from(code(&secret, *s).as_bytes().ct_eq(code_in.as_bytes())))
}

/// `encodeURIComponent` from JavaScript: everything but `A–Z a–z 0–9 - _ . ! ~ * ' ( )` percent-encoded.
fn encode_uri_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The `otpauth://` URI an authenticator app reads from a QR code.
pub fn otpauth_uri(secret_b32: &str, account: &str, issuer: &str) -> String {
    format!(
        "otpauth://totp/{}?secret={secret_b32}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP_S}",
        encode_uri_component(&format!("{issuer}:{account}")),
        encode_uri_component(issuer)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6238_and_node() {
        // RFC 6238 appendix B (SHA-1); the last value was computed in Node
        let secret = base32_encode(b"12345678901234567890");
        assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode(&secret).unwrap(), b"12345678901234567890");
        assert_eq!(base32_decode("gezd gnbv gy3t qojq gezd gnbv gy3t qojq==").unwrap(), b"12345678901234567890");
        assert_eq!(base32_decode("GEZ1"), None);
        assert_eq!(base32_decode("\u{141}"), None, "U+0141 ends in the byte of 'A'");
        assert_eq!(code(b"12345678901234567890", 1), "287082");
        assert_eq!(code(b"12345678901234567890", 37_037_036), "081804");
        assert_eq!(code(b"12345678901234567890", 59_000_000), "561009");
    }

    #[test]
    fn tolerance_and_replay() {
        let secret = base32_encode(b"12345678901234567890");
        assert_eq!(verify(&secret, "287082", 59, None), Some(1));
        assert_eq!(verify(&secret, " 287082 ", 89, None), Some(1));
        assert_eq!(verify(&secret, "287082", 119, None), None);
        assert_eq!(verify(&secret, "287082", 59, Some(1)), None);
        assert_eq!(verify(&secret, "28708", 59, None), None);
        assert_eq!(verify("not base32!", "287082", 59, None), None);
        assert_eq!(verify("", &code(b"", 1), 59, None), None, "an empty secret matches nothing");
        let (short, enough) = (base32_encode(b"123456789"), base32_encode(b"1234567890"));
        assert_eq!(verify(&short, &code(b"123456789", 1), 59, None), None, "nor does a short one");
        assert_eq!(verify(&enough, &code(b"1234567890", 1), 59, None), Some(1));
        assert_eq!(base32_decode(&new_secret()).unwrap().len(), 20);
    }

    #[test]
    fn otpauth_uri_like_node() {
        assert_eq!(
            otpauth_uri("ABC", "ops+test@example.com", "App (Test)!*'"),
            "otpauth://totp/App%20(Test)!*'%3Aops%2Btest%40example.com?secret=ABC&issuer=App%20(Test)!*'&algorithm=SHA1&digits=6&period=30"
        );
    }
}
