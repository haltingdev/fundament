//! Receiving an upload: the content streams to a temporary file while it is hashed and counted, so memory
//! stays flat and the size limit holds before anything reaches the store.

use std::path::{Path, PathBuf};

use bytes::Bytes;
use futures::{Stream, StreamExt};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

/// An upload waiting in a temporary file, removed on drop.
#[derive(Debug)]
pub struct Staged {
    /// The temporary file.
    pub path: PathBuf,
    /// SHA-256, lowercase hex.
    pub sha256: String,
    /// Bytes.
    pub size: u64,
    /// The first bytes (up to 8 KiB), to check the type.
    pub head: Vec<u8>,
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Why an upload was not taken.
#[derive(Debug, thiserror::Error)]
pub enum StageError {
    /// Larger than the limit (HTTP 413).
    #[error("file too large")]
    TooLarge,
    /// Reading the request failed.
    #[error("upload interrupted: {0}")]
    Read(String),
    /// Writing the temporary file failed.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

const HEAD: usize = 8192;

/// Write `body` to a new file in `dir`, at most `max_bytes`. In a container `dir` belongs on the data
/// volume, not the root disk.
pub async fn stage<S, E>(mut body: S, max_bytes: u64, dir: &Path) -> Result<Staged, StageError>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    tokio::fs::create_dir_all(dir).await?;
    let path = dir.join(format!("upload-{}", uuid::Uuid::new_v4()));
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    // Not yet encrypted: only for the service's own user, whatever the umask
    #[cfg(unix)]
    options.mode(0o600);
    let mut out = options.open(&path).await?;
    // owns the path from here, so an early return cleans up
    let mut staged = Staged { path, sha256: String::new(), size: 0, head: Vec::new() };
    let mut hasher = Sha256::new();
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|e| StageError::Read(e.to_string()))?;
        staged.size += chunk.len() as u64;
        if staged.size > max_bytes {
            return Err(StageError::TooLarge);
        }
        if staged.head.len() < HEAD {
            let take = chunk.len().min(HEAD - staged.head.len());
            staged.head.extend_from_slice(&chunk[..take]);
        }
        hasher.update(&chunk);
        out.write_all(&chunk).await?;
    }
    out.flush().await?;
    staged.sha256 = hex::encode(hasher.finalize());
    Ok(staged)
}

/// The type from the first bytes: a known signature, else `text/plain` for UTF-8 without NULs, else
/// `application/octet-stream`. SVG, XML and HTML come out as `text/plain`, so they are never rendered.
pub fn sniff(head: &[u8]) -> String {
    // Text formats are left out: infer also knows HTML and XML, which a browser would run as a page
    if let Some(kind) = infer::get(head).filter(|k| !k.mime_type().starts_with("text/")) {
        return kind.mime_type().to_string();
    }
    if head.is_empty() {
        return "text/plain".into();
    }
    // a UTF-8 sequence may be cut at the end of the sample
    let valid = match std::str::from_utf8(head) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none() && e.valid_up_to() + 4 >= head.len(),
    };
    if valid && !head.contains(&0) { "text/plain".into() } else { "application/octet-stream".into() }
}

/// Does the content fit the declared type? A coarse check, so that HTML does not pass as an image. Office
/// formats: ZIP (OOXML, ODF) or OLE (old), without telling them apart.
///
/// Types it doesn't know (HTML and SVG among them) never fit. Send files with `X-Content-Type-Options: nosniff`.
pub fn content_matches(head: &[u8], content_type: &str) -> bool {
    let starts = |sig: &[u8]| head.starts_with(sig);
    match content_type {
        "image/jpeg" => starts(&[0xff, 0xd8, 0xff]),
        "image/png" => starts(&[0x89, 0x50, 0x4e, 0x47]),
        "image/gif" => starts(&[0x47, 0x49, 0x46, 0x38]),
        "image/webp" => starts(&[0x52, 0x49, 0x46, 0x46]) && head.get(8) == Some(&0x57) && head.get(9) == Some(&0x45),
        "application/pdf" => starts(&[0x25, 0x50, 0x44, 0x46]),
        "text/plain" | "text/csv" => !head[..head.len().min(1024)].contains(&0),
        "image/heic" | "image/heif" => is_heif(head),
        "application/zip" => starts(ZIP),
        t if is_office(t) => starts(ZIP) || starts(&[0xd0, 0xcf, 0x11, 0xe0]),
        _ => false,
    }
}

const ZIP: &[u8] = &[0x50, 0x4b, 0x03, 0x04];

/// An ISO media file (`ftyp` box first) whose main brand is one of HEIF's.
fn is_heif(head: &[u8]) -> bool {
    const BRANDS: [&[u8; 4]; 10] = [b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx", b"hevm", b"hevs", b"mif1", b"msf1"];
    head.get(4..8) == Some(b"ftyp") && head.get(8..12).is_some_and(|brand| BRANDS.iter().any(|b| brand == *b))
}

/// Microsoft Office (old and new) and OpenDocument.
fn is_office(content_type: &str) -> bool {
    matches!(content_type, "application/msword" | "application/vnd.ms-excel" | "application/vnd.ms-powerpoint")
        || content_type.starts_with("application/vnd.openxmlformats-officedocument.")
        || content_type.starts_with("application/vnd.oasis.opendocument.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heic_is_checked_too() {
        let heic = b"\0\0\0\x18ftypheic\0\0\0\0mif1heic";
        assert!(content_matches(heic, "image/heic") && content_matches(b"\0\0\0\x18ftypmif1\0\0\0\0", "image/heif"));
        assert!(!content_matches(b"<html><script>alert(1)</script>", "image/heic"));
        assert!(!content_matches(b"\0\0\0\x18ftypisom\0\0\0\0", "image/heic"), "a video is not a picture");
        assert!(!content_matches(b"", "image/heic"));
    }

    #[test]
    fn sniffing_and_matching() {
        assert_eq!(sniff(b"%PDF-1.7\n..."), "application/pdf");
        assert_eq!(sniff(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0]), "image/png");
        assert_eq!(sniff("Grüße".as_bytes()), "text/plain");
        assert_eq!(sniff(b"<svg><script>x</script></svg>"), "text/plain");
        for page in ["<html><script>x</script>", "<!DOCTYPE html><p>", "  <script>x</script>", "<?xml version='1.0'?><svg/>", "#!/bin/sh"] {
            assert_eq!(sniff(page.as_bytes()), "text/plain", "{page}");
        }
        assert_eq!(sniff(&[0, 1, 2, 255]), "application/octet-stream");
        assert!(content_matches(b"%PDF-1.4", "application/pdf"));
        assert!(!content_matches(b"<html>", "image/png"));
        assert!(content_matches(b"RIFF\0\0\0\0WEBP", "image/webp"));
        assert!(!content_matches(b"a\0b", "text/csv"));
        assert!(content_matches(b"PK\x03\x04", "application/vnd.oasis.opendocument.text"));
        assert!(!content_matches(b"<html>", "application/msword"));
        assert!(content_matches(b"PK\x03\x04", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"));
        assert!(content_matches(&[0xd0, 0xcf, 0x11, 0xe0], "application/vnd.ms-excel"));
        assert!(content_matches(b"PK\x03\x04", "application/zip"));
        for unknown in ["text/html", "image/svg+xml", "application/x-anything", ""] {
            assert!(!content_matches(b"PK\x03\x04<script>", unknown), "{unknown}");
        }
    }

    #[tokio::test]
    async fn stages_with_limit_and_hash() {
        let dir = std::env::temp_dir().join(format!("fundament-stage-{}", uuid::Uuid::new_v4()));
        let chunks = |n: usize| futures::stream::iter((0..n).map(|_| Ok::<_, std::io::Error>(Bytes::from_static(b"abc"))));
        let s = stage(chunks(2), 6, &dir).await.unwrap();
        assert_eq!((s.size, s.head.as_slice()), (6, &b"abcabc"[..]));
        assert_eq!(s.sha256, hex::encode(Sha256::digest(b"abcabc")));
        let path = s.path.clone();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        drop(s);
        assert!(!path.exists(), "removed on drop");
        assert!(matches!(stage(chunks(3), 6, &dir).await, Err(StageError::TooLarge)));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "nothing left behind");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
