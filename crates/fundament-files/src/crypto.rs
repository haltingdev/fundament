//! App-side encryption of confidential files, before they leave the process for the store.
//!
//! Keys: `"k2:<base64 32 bytes>,k1:<…>"`. The first encrypts, all decrypt (rotation: add a new key in front,
//! keep old ones while files use them). Lose the key and the files are lost.
//!
//! Format: `KKF1` | key id length (1 byte) | key id | IV (12) | tag (16) | ciphertext.
//! AES-256-GCM with the key id as additional data. The magic bytes are fixed: existing files carry them.
//!
//! The encryption shows that a file is intact, not which record it belongs to. Where that matters, keep the SHA-256
//! of the content with the record and compare it after decrypting.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;

use crate::{Error, Result};

const MAGIC: &[u8; 4] = b"KKF1";

/// A set of 32-byte keys by id; the first one encrypts.
#[derive(Clone)]
pub struct FileKeys {
    keys: Vec<(String, [u8; 32])>,
}

impl std::fmt::Debug for FileKeys {
    // Never print the keys.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKeys").field("ids", &self.ids().collect::<Vec<_>>()).finish()
    }
}

impl FileKeys {
    /// Parse `id:base64,id2:base64`; each id may appear once. `name` is the setting, for the error message.
    pub fn parse(spec: &str, name: &str) -> Result<Self> {
        let mut keys = Vec::new();
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let bad = || Error::Invalid(format!("{name}: expected \"id:<32 bytes base64>\", several separated by commas"));
            let (id, b64) = part.split_once(':').ok_or_else(bad)?;
            let id_ok = (1..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            let key: [u8; 32] = STANDARD.decode(b64).ok().and_then(|k| k.try_into().ok()).ok_or_else(bad)?;
            if !id_ok {
                return Err(bad());
            }
            if keys.iter().any(|(known, _)| known == id) {
                // Only one of them could ever decrypt, and files of the other would look damaged
                return Err(Error::Invalid(format!("{name}: the key id \"{id}\" appears twice")));
            }
            keys.push((id.to_string(), key));
        }
        if keys.is_empty() {
            return Err(Error::Invalid(format!("{name} is empty")));
        }
        Ok(Self { keys })
    }

    /// A new key in the setting's format.
    pub fn new_spec(id: &str) -> String {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        format!("{id}:{}", STANDARD.encode(key))
    }

    /// The id of the key that encrypts.
    pub fn current_id(&self) -> &str {
        &self.keys[0].0
    }

    /// All ids, the current one first.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.keys.iter().map(|(id, _)| id.as_str())
    }

    /// The key with this id.
    pub fn get(&self, id: &str) -> Option<&[u8; 32]> {
        self.keys.iter().find(|(k, _)| k == id).map(|(_, key)| key)
    }

    /// Encrypt with the current key.
    pub fn encrypt(&self, plain: &[u8]) -> Vec<u8> {
        let (id, key) = &self.keys[0];
        let mut iv = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut iv);
        let sealed = Aes256Gcm::new(key.into())
            .encrypt(Nonce::from_slice(&iv), Payload { msg: plain, aad: id.as_bytes() })
            .expect("AES-GCM encryption does not fail for in-memory data");
        // aes-gcm appends the tag; the format puts it before the ciphertext
        let (ct, tag) = sealed.split_at(sealed.len() - 16);
        let mut out = Vec::with_capacity(MAGIC.len() + 1 + id.len() + 12 + 16 + ct.len());
        out.extend_from_slice(MAGIC);
        out.push(id.len() as u8);
        out.extend_from_slice(id.as_bytes());
        out.extend_from_slice(&iv);
        out.extend_from_slice(tag);
        out.extend_from_slice(ct);
        out
    }

    /// Decrypt with whichever key the blob names.
    pub fn decrypt(&self, blob: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < MAGIC.len() + 1 || &blob[..4] != MAGIC {
            return Err(Error::Crypto("file is not encrypted in the expected format".into()));
        }
        let id_len = blob[4] as usize;
        let rest = &blob[5..];
        if rest.len() < id_len + 12 + 16 {
            return Err(Error::Crypto("encrypted file is truncated".into()));
        }
        let (id, rest) = rest.split_at(id_len);
        let (iv, rest) = rest.split_at(12);
        let (tag, ct) = rest.split_at(16);
        let id = std::str::from_utf8(id).map_err(|_| Error::Crypto("bad key id".into()))?;
        let key = self.get(id).ok_or_else(|| {
            // The id is read from the file, which somebody else may have written: no line breaks into logs
            let shown: String = id.chars().take(64).flat_map(char::escape_default).collect();
            Error::Crypto(format!("file key \"{shown}\" is missing"))
        })?;
        let mut sealed = Vec::with_capacity(ct.len() + 16);
        sealed.extend_from_slice(ct);
        sealed.extend_from_slice(tag);
        Aes256Gcm::new(key.into())
            .decrypt(Nonce::from_slice(iv), Payload { msg: &sealed, aad: id.as_bytes() })
            .map_err(|_| Error::Crypto("file could not be decrypted (wrong key or damaged)".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `k1` = bytes 0..32, `k0` = 32 × 0x07; as in the Node vector below
    fn keys() -> FileKeys {
        let k1 = STANDARD.encode((0u8..32).collect::<Vec<_>>());
        let k0 = STANDARD.encode([7u8; 32]);
        FileKeys::parse(&format!("k1:{k1}, k0:{k0}"), "FILE_ENCRYPTION_KEYS").unwrap()
    }

    #[test]
    fn round_trip_and_rotation() {
        let k = keys();
        assert_eq!(k.current_id(), "k1");
        let blob = k.encrypt(b"hello file");
        assert_eq!(&blob[..4], b"KKF1");
        assert_eq!(k.decrypt(&blob).unwrap(), b"hello file");
        // a set without the key cannot read it
        let other = FileKeys::parse(&FileKeys::new_spec("k9"), "X").unwrap();
        assert!(matches!(other.decrypt(&blob), Err(Error::Crypto(m)) if m.contains("k1")));
        // tampering is detected
        let mut bad = blob.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(k.decrypt(&bad).is_err());
        assert!(k.decrypt(b"plain").is_err());
    }

    #[test]
    fn decrypts_what_node_wrote() {
        // made with Node's `crypto` (aes-256-gcm) and the keys above
        let blob = hex::decode(include_str!("../testdata/node-kkf1.hex").trim()).unwrap();
        assert_eq!(keys().decrypt(&blob).unwrap(), "Grüße from Node".as_bytes());
    }

    #[test]
    fn parsing_rejects_bad_specs() {
        for spec in ["", " , ", "nokey", "k1:abc", "bad id:AAAA", &format!(":{}", STANDARD.encode([0u8; 32]))] {
            assert!(FileKeys::parse(spec, "X").is_err(), "{spec:?}");
        }
        let twice = format!("{},{}", FileKeys::new_spec("k1"), FileKeys::new_spec("k1"));
        assert_eq!(FileKeys::parse(&twice, "X").unwrap_err().to_string(), "X: the key id \"k1\" appears twice");
        assert!(!format!("{:?}", keys()).contains(&STANDARD.encode([7u8; 32])));
    }
}
