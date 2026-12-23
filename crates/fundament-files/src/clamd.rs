//! Virus scanning over clamd (ClamAV), `INSTREAM`: `zINSTREAM\0`, then chunks of a length (4 bytes,
//! big-endian) and that much data, ending with length 0. Answer: `stream: OK` or `stream: <signature> FOUND`.
//!
//! Fail closed: when a scanner is configured and does not answer, do not store the file.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// What the scanner said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scan {
    /// No finding.
    Clean,
    /// A signature matched.
    Infected(String),
}

/// A clamd at `host:port` (usually 3310).
#[derive(Debug, Clone)]
pub struct Clamd {
    /// Host.
    pub host: String,
    /// Port.
    pub port: u16,
    /// For the whole scan; default 30 s.
    pub timeout: Duration,
}

const CHUNK: usize = 64 * 1024;
/// A verdict is one short line; one that goes on is cut off here and then not understood.
const MAX_REPLY: u64 = 4096;

impl Clamd {
    /// A scanner with the default timeout.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self { host: host.into(), port, timeout: Duration::from_secs(30) }
    }

    /// From `CLAMAV_HOST` and `CLAMAV_PORT`; `None` without a host (development, tests: no scanning).
    pub fn from_env() -> Option<Self> {
        let host = std::env::var("CLAMAV_HOST").ok().filter(|h| !h.is_empty())?;
        let port = std::env::var("CLAMAV_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(3310);
        Some(Self::new(host, port))
    }

    /// Scan `bytes`. An error means: no verdict, do not store.
    pub async fn scan(&self, bytes: &[u8]) -> std::io::Result<Scan> {
        let fut = async {
            let mut s = TcpStream::connect((self.host.as_str(), self.port)).await?;
            s.write_all(b"zINSTREAM\0").await?;
            for part in bytes.chunks(CHUNK) {
                s.write_all(&(part.len() as u32).to_be_bytes()).await?;
                s.write_all(part).await?;
            }
            s.write_all(&[0, 0, 0, 0]).await?;
            let mut reply = Vec::new();
            (&mut s).take(MAX_REPLY).read_to_end(&mut reply).await?;
            Ok::<_, std::io::Error>(reply)
        };
        let reply = tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "virus scanner does not answer"))??;
        parse_reply(&reply)
    }
}

fn parse_reply(reply: &[u8]) -> std::io::Result<Scan> {
    let text = String::from_utf8_lossy(reply).replace('\0', "");
    let text = text.trim();
    if text == "stream: OK" {
        return Ok(Scan::Clean);
    }
    if let Some(sig) = text.strip_prefix("stream: ").and_then(|t| t.strip_suffix(" FOUND")) {
        return Ok(Scan::Infected(sig.to_string()));
    }
    let shown: String = if text.is_empty() { "(empty)".into() } else { text.chars().take(200).collect() };
    Err(std::io::Error::other(format!("unexpected answer from the virus scanner: {shown}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake clamd that checks the framing and answers by content.
    async fn fake() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut cmd = [0u8; 10];
                    s.read_exact(&mut cmd).await.unwrap();
                    assert_eq!(&cmd, b"zINSTREAM\0");
                    let mut data = Vec::new();
                    loop {
                        let mut len = [0u8; 4];
                        s.read_exact(&mut len).await.unwrap();
                        let len = u32::from_be_bytes(len) as usize;
                        if len == 0 {
                            break;
                        }
                        assert!(len <= CHUNK);
                        let mut buf = vec![0; len];
                        s.read_exact(&mut buf).await.unwrap();
                        data.extend(buf);
                    }
                    if data == b"endless" {
                        while s.write_all(&[b'x'; 1024]).await.is_ok() {}
                        return;
                    }
                    let reply: &[u8] = if data.windows(5).any(|w| w == b"EICAR") {
                        b"stream: Eicar-Signature FOUND\0"
                    } else if data == b"odd" {
                        b"INSTREAM size limit exceeded\0"
                    } else {
                        b"stream: OK\0"
                    };
                    s.write_all(reply).await.unwrap();
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn scans_over_instream() {
        let c = Clamd::new("127.0.0.1", fake().await);
        assert_eq!(c.scan(&vec![b'a'; 200_000]).await.unwrap(), Scan::Clean);
        assert_eq!(c.scan(b"X5O!P%@AP EICAR test").await.unwrap(), Scan::Infected("Eicar-Signature".into()));
        let err = c.scan(b"endless").await.unwrap_err();
        assert!(err.to_string().starts_with("unexpected answer"), "{err}");
        assert!(c.scan(b"odd").await.unwrap_err().to_string().contains("size limit"));
        // nobody listening: no verdict
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        assert!(Clamd::new("127.0.0.1", closed).scan(b"x").await.is_err());
    }
}
