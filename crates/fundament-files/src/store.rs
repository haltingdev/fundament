//! One interface over the places files live: a local folder (development), memory (tests) or an
//! S3-compatible bucket (production). An object lies at `prefix + key`.
//!
//! **SSE-C**: with customer keys the bucket encrypts every object with the service's key and keeps no copy;
//! without the key it serves nothing, even under a wrong bucket policy. Writes use the current key.
//! Reads try the key the database names for the object, then every known key, then none, so objects from
//! before SSE-C, from before a key change or from a restore stay readable until [`Store::reencrypt`] has
//! rewritten them. With SSE-C there are no presigned links (a browser cannot send the key): the service
//! streams files itself.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use futures::StreamExt;
use futures::stream::BoxStream;
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};

use crate::crypto::FileKeys;
use crate::{Error, Result};

/// Which SSE-C key the database says an object was written with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyHint<'a> {
    /// Nothing recorded: try the current key first.
    #[default]
    Unknown,
    /// Written without SSE-C.
    Plain,
    /// Written with this key.
    Key(&'a str),
}

impl<'a> KeyHint<'a> {
    /// From a nullable database column (`files.sse_key_id`), where null means "without SSE-C".
    pub fn from_column(id: Option<&'a str>) -> Self {
        id.map_or(Self::Plain, Self::Key)
    }
}

/// An S3-compatible bucket.
#[derive(Clone)]
pub struct S3Config {
    /// e.g. `https://s3.example.com`, `http://rustfs:9000`
    pub endpoint: String,
    /// The region the store expects; many S3-compatible stores take `auto`.
    pub region: String,
    /// The bucket, which must exist.
    pub bucket: String,
    /// Access key.
    pub access_key_id: String,
    /// Secret.
    pub secret_access_key: String,
    /// The service's prefix in a shared bucket; empty with one bucket per service.
    pub prefix: String,
    /// SSE-C keys (`S3_SSE_CUSTOMER_KEYS`); the first one writes.
    pub sse: Option<FileKeys>,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config").field("endpoint", &self.endpoint).field("bucket", &self.bucket).field("prefix", &self.prefix).finish()
    }
}

/// What [`Store::reencrypt`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reencrypted {
    /// It already used the current key.
    Current,
    /// It was written again with the current key.
    Rewritten,
}

/// A stream of an object's content.
pub struct FileStream {
    /// The content in chunks.
    pub body: BoxStream<'static, Result<Bytes>>,
    /// Size in bytes.
    pub size: u64,
}

/// Where the files are.
#[derive(Clone)]
pub struct Store {
    kind: &'static str,
    prefix: String,
    /// The first entry writes; `None` = without SSE-C.
    stores: Vec<(Option<String>, Arc<dyn ObjectStore>)>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").field("kind", &self.kind).field("prefix", &self.prefix).finish()
    }
}

/// `app-12` → `app-12/`; empty stays empty. No leading slashes, no `..`.
pub fn normalize_prefix(prefix: &str) -> Result<String> {
    let p = prefix.trim().trim_matches('/');
    if p.is_empty() {
        return Ok(String::new());
    }
    if p.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
        return Err(Error::Invalid(format!("invalid S3 prefix: {prefix}")));
    }
    Ok(format!("{p}/"))
}

/// A new key by month: `YYYY/MM/<uuid>` in UTC.
pub fn dated_key(now: std::time::SystemTime) -> String {
    let secs = now.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (y, m) = year_month(secs.div_euclid(86_400));
    format!("{y:04}/{m:02}/{}", uuid::Uuid::new_v4())
}

/// Civil year and month from days since 1970-01-01 (Howard Hinnant's algorithm).
fn year_month(days: i64) -> (i64, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m)
}

impl Store {
    /// In memory (tests).
    pub fn memory() -> Self {
        Self { kind: "memory", prefix: String::new(), stores: vec![(None, Arc::new(object_store::memory::InMemory::new()))] }
    }

    /// A local folder, created if missing. Files lie at `dir/key`.
    pub fn local(dir: impl AsRef<std::path::Path>) -> Result<Self> {
        std::fs::create_dir_all(dir.as_ref())?;
        let store = object_store::local::LocalFileSystem::new_with_prefix(dir.as_ref().canonicalize()?)?;
        Ok(Self { kind: "local", prefix: String::new(), stores: vec![(None, Arc::new(store))] })
    }

    /// An S3-compatible bucket, path-style (RustFS and most non-AWS stores need it).
    ///
    /// SSE-C sends the key along with every request, so with [`S3Config::sse`] a plain `http://` endpoint is refused,
    /// except on this machine (loopback) or under a name without a dot (a container network).
    pub fn s3(cfg: &S3Config) -> Result<Self> {
        let endpoint = url::Url::parse(&cfg.endpoint).map_err(|e| Error::Invalid(format!("invalid S3 endpoint: {e}")))?;
        let http = endpoint.scheme() == "http";
        if http && cfg.sse.is_some() && !endpoint.host_str().is_some_and(is_local) {
            return Err(Error::Invalid("S3 endpoint: SSE-C keys may only be sent over https://".into()));
        }
        let build = |key: Option<&[u8; 32]>| -> Result<Arc<dyn ObjectStore>> {
            let mut b = object_store::aws::AmazonS3Builder::new()
                .with_bucket_name(&cfg.bucket)
                .with_region(&cfg.region)
                .with_endpoint(&cfg.endpoint)
                .with_allow_http(http)
                .with_virtual_hosted_style_request(false)
                .with_access_key_id(&cfg.access_key_id)
                .with_secret_access_key(&cfg.secret_access_key);
            if let Some(key) = key {
                b = b.with_ssec_encryption(STANDARD.encode(key));
            }
            Ok(Arc::new(b.build()?))
        };
        let mut stores = Vec::new();
        if let Some(keys) = &cfg.sse {
            for id in keys.ids() {
                stores.push((Some(id.to_string()), build(keys.get(id))?));
            }
        }
        stores.push((None, build(None)?));
        Ok(Self { kind: "s3", prefix: normalize_prefix(&cfg.prefix)?, stores })
    }

    /// `s3`, `local` or `memory`, for logs and settings.
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// The SSE-C key writes use (`files.sse_key_id`); `None` without SSE-C.
    pub fn sse_key_id(&self) -> Option<&str> {
        self.stores[0].0.as_deref()
    }

    fn path(&self, key: &str) -> Result<Path> {
        let ok = !key.is_empty()
            && !key.contains('\\')
            && !key.chars().any(char::is_control)
            && key.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..");
        if !ok {
            return Err(Error::Invalid(format!("invalid storage key: {key}")));
        }
        Path::parse(format!("{}{key}", self.prefix)).map_err(|e| Error::Invalid(e.to_string()))
    }

    /// Stores to try for reading, in order.
    fn candidates(&self, hint: KeyHint<'_>) -> Vec<&(Option<String>, Arc<dyn ObjectStore>)> {
        let wanted: Option<Option<&str>> = match hint {
            KeyHint::Unknown => None,
            KeyHint::Plain => Some(None),
            KeyHint::Key(id) => Some(Some(id)),
        };
        let mut out: Vec<_> = self.stores.iter().collect();
        // Recorded as written with a key: never read it without one. Somebody who can write to the bucket could
        // otherwise put an unencrypted object in its place. (Without any key configured there is nothing to lose.)
        if matches!(hint, KeyHint::Key(_)) && out.iter().any(|(id, _)| id.is_some()) {
            out.retain(|(id, _)| id.is_some());
        }
        if let Some(w) = wanted
            && let Some(i) = out.iter().position(|(id, _)| id.as_deref() == w)
        {
            let first = out.remove(i);
            out.insert(0, first);
        }
        out
    }

    /// Try each candidate until the key fits. A missing object is final; any other error moves on
    /// (stores answer a wrong or missing SSE-C key with 400 or 403).
    async fn with_key<T, F, Fut>(&self, hint: KeyHint<'_>, f: F) -> Result<(T, Option<String>)>
    where
        F: Fn(Arc<dyn ObjectStore>) -> Fut,
        Fut: std::future::Future<Output = object_store::Result<T>>,
    {
        let mut last = None;
        for (id, store) in self.candidates(hint) {
            match f(store.clone()).await {
                Ok(v) => return Ok((v, id.clone())),
                Err(object_store::Error::NotFound { .. }) => return Err(Error::NotFound),
                Err(e) => last = Some(e),
            }
        }
        Err(last.map_or(Error::NotFound, Error::Store))
    }

    /// Write an object (with the current SSE-C key).
    pub async fn put(&self, key: &str, body: impl Into<Bytes>) -> Result<()> {
        let path = self.path(key)?;
        self.stores[0].1.put(&path, PutPayload::from_bytes(body.into())).await?;
        Ok(())
    }

    /// The whole content.
    pub async fn get(&self, key: &str, hint: KeyHint<'_>) -> Result<Bytes> {
        let path = self.path(key)?;
        let (bytes, _) = self
            .with_key(hint, |s| {
                let path = path.clone();
                async move { s.get(&path).await?.bytes().await }
            })
            .await?;
        Ok(bytes)
    }

    /// The content as a stream, to send a file without holding it in memory.
    pub async fn get_stream(&self, key: &str, hint: KeyHint<'_>) -> Result<FileStream> {
        let path = self.path(key)?;
        let (res, _) = self
            .with_key(hint, |s| {
                let path = path.clone();
                async move { s.get(&path).await }
            })
            .await?;
        let size = res.meta.size;
        Ok(FileStream { body: res.into_stream().map(|c| c.map_err(Error::Store)).boxed(), size })
    }

    /// Which SSE-C key the object uses (`None`: without), or [`Error::NotFound`].
    pub async fn key_of(&self, key: &str, hint: KeyHint<'_>) -> Result<Option<String>> {
        let path = self.path(key)?;
        let (_, id) = self
            .with_key(hint, |s| {
                let path = path.clone();
                async move { s.head(&path).await }
            })
            .await?;
        Ok(id)
    }

    /// Remove an object; a missing one is fine.
    pub async fn delete(&self, key: &str) -> Result<()> {
        match self.stores[0].1.delete(&self.path(key)?).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Write the object again with the current SSE-C key (after switching SSE-C on, or a key change).
    /// Reads and writes it whole: for files up to a few dozen MB.
    pub async fn reencrypt(&self, key: &str, hint: KeyHint<'_>) -> Result<Reencrypted> {
        let Some(target) = self.sse_key_id().map(str::to_string) else {
            return Err(Error::Invalid("no SSE-C key configured".into()));
        };
        let path = self.path(key)?;
        let (bytes, from) = self
            .with_key(hint, |s| {
                let path = path.clone();
                async move { s.get(&path).await?.bytes().await }
            })
            .await?;
        if from.as_deref() == Some(target.as_str()) {
            return Ok(Reencrypted::Current);
        }
        self.stores[0].1.put(&path, PutPayload::from_bytes(bytes)).await?;
        Ok(Reencrypted::Rewritten)
    }

    /// Does the store hand the object out without a key? (`false` is what SSE-C should give.)
    ///
    /// `false` means: refused without a key and served with one. Anything else (no connection, wrong credentials) is
    /// an error, since nothing was found out.
    pub async fn readable_without_key(&self, key: &str) -> Result<bool> {
        let plain = self.stores.last().expect("a store").1.clone();
        match plain.head(&self.path(key)?).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Err(Error::NotFound),
            // Wrong credentials get the same answer, so see whether it goes with a key
            Err(e) if is_refusal(&e) => Ok(self.key_of(key, KeyHint::Unknown).await?.is_none()),
            Err(e) => Err(e.into()),
        }
    }
}

/// A host on this machine or a container network: `localhost`, a loopback address or a name without a dot.
fn is_local(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => !host.is_empty() && !host.contains(['.', ':']),
    }
}

/// Whether the store answered as it does when the SSE-C key is wrong or missing: 400 or 403.
fn is_refusal(e: &object_store::Error) -> bool {
    let mut next: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(e) = next {
        if let Some(e) = e.downcast_ref::<object_store::RetryError>() {
            return e.status().is_some_and(|s| matches!(s.as_u16(), 400 | 403));
        }
        next = e.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        assert_eq!(normalize_prefix("").unwrap(), "");
        assert_eq!(normalize_prefix("/app-12/").unwrap(), "app-12/");
        assert_eq!(normalize_prefix("a/b").unwrap(), "a/b/");
        for bad in ["a//b", "../x", "a/./b"] {
            assert!(normalize_prefix(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn dated_keys() {
        // 2027-01-20T10:00:00Z, 2024-02-29, 1999-12-31
        for (secs, want) in [(1_800_439_200u64, "2027/01/"), (1_709_164_800, "2024/02/"), (946_684_799, "1999/12/")] {
            let key = dated_key(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs));
            assert!(key.starts_with(want), "{key}");
            assert_eq!(key.len(), 8 + 36);
        }
    }

    #[tokio::test]
    async fn memory_and_local_round_trip() {
        let dir = std::env::temp_dir().join(format!("fundament-files-{}", uuid::Uuid::new_v4()));
        for store in [Store::memory(), Store::local(&dir).unwrap()] {
            store.put("2027/01/a", Bytes::from_static(b"hello")).await.unwrap();
            assert_eq!(store.get("2027/01/a", KeyHint::Unknown).await.unwrap(), Bytes::from_static(b"hello"));
            let s = store.get_stream("2027/01/a", KeyHint::Plain).await.unwrap();
            assert_eq!(s.size, 5);
            assert_eq!(store.key_of("2027/01/a", KeyHint::Unknown).await.unwrap(), None);
            assert!(store.reencrypt("2027/01/a", KeyHint::Unknown).await.is_err(), "no SSE-C configured");
            store.delete("2027/01/a").await.unwrap();
            store.delete("2027/01/a").await.unwrap();
            assert!(matches!(store.get("2027/01/a", KeyHint::Unknown).await, Err(Error::NotFound)));
            assert!(matches!(store.put("../x", Bytes::new()).await, Err(Error::Invalid(_))));
        }
        // the documented layout: dir/key
        Store::local(&dir).unwrap().put("2027/02/b", Bytes::from_static(b"x")).await.unwrap();
        assert_eq!(std::fs::read(dir.join("2027/02/b")).unwrap(), b"x");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A store that answers every request with `with_key` or `without_key`, by whether an SSE-C key came along.
    async fn fake_s3(without_key: u16, with_key: u16) -> Store {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let (mut head, mut byte) = (Vec::new(), [0u8]);
                while !head.ends_with(b"\r\n\r\n") && s.read_exact(&mut byte).await.is_ok() {
                    head.push(byte[0]);
                }
                let has_key = String::from_utf8_lossy(&head).to_lowercase().contains("customer-key:");
                let status = if has_key { with_key } else { without_key };
                let answer = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: 1\r\netag: \"x\"\r\n\
                     last-modified: Wed, 20 Jan 2027 10:00:00 GMT\r\nconnection: close\r\n\r\n"
                );
                let _ = s.write_all(answer.as_bytes()).await;
            }
        });
        Store::s3(&S3Config {
            endpoint,
            region: "auto".into(),
            bucket: "b".into(),
            access_key_id: "a".into(),
            secret_access_key: "s".into(),
            prefix: String::new(),
            sse: Some(FileKeys::parse(&FileKeys::new_spec("k1"), "X").unwrap()),
        })
        .unwrap()
    }

    #[tokio::test]
    async fn a_failed_check_is_not_a_good_one() {
        for refused in [400, 403] {
            assert!(!fake_s3(refused, 200).await.readable_without_key("x").await.unwrap());
            assert!(fake_s3(refused, 403).await.readable_without_key("x").await.is_err(), "wrong credentials");
        }
        assert!(fake_s3(200, 200).await.readable_without_key("x").await.unwrap());
        assert!(fake_s3(405, 200).await.readable_without_key("x").await.is_err(), "says nothing about the key");
        assert!(matches!(fake_s3(404, 404).await.readable_without_key("x").await, Err(Error::NotFound)));
    }

    #[test]
    fn keys_leave_the_machine_only_encrypted() {
        let s3 = |endpoint: &str, sse: bool| {
            Store::s3(&S3Config {
                endpoint: endpoint.into(),
                region: "auto".into(),
                bucket: "b".into(),
                access_key_id: "a".into(),
                secret_access_key: "s".into(),
                prefix: String::new(),
                sse: sse.then(|| FileKeys::parse(&FileKeys::new_spec("k1"), "X").unwrap()),
            })
        };
        for ok in ["https://s3.example.com", "http://127.0.0.1:9000", "http://[::1]:9000", "http://localhost:9000", "http://rustfs:9000"] {
            assert!(s3(ok, true).is_ok(), "{ok}");
        }
        for bad in
            ["http://s3.example.com", "HTTP://s3.example.com", "http://10.0.0.5:9000", "http://rustfs@s3.example.com", "http://134744072"]
        {
            assert!(matches!(s3(bad, true), Err(Error::Invalid(_))), "{bad}");
            assert!(s3(bad, false).is_ok(), "{bad} without SSE-C");
        }
        assert!(matches!(s3("not a url", false), Err(Error::Invalid(_))));
    }

    #[test]
    fn an_object_recorded_with_a_key_is_never_read_without_one() {
        let keys = format!("{},{}", FileKeys::new_spec("k2"), FileKeys::new_spec("k1"));
        let cfg = |sse: Option<&str>| S3Config {
            endpoint: "http://127.0.0.1:9".into(),
            region: "us-east-1".into(),
            bucket: "b".into(),
            access_key_id: "a".into(),
            secret_access_key: "s".into(),
            prefix: String::new(),
            sse: sse.map(|s| FileKeys::parse(s, "KEYS").unwrap()),
        };
        let store = Store::s3(&cfg(Some(&keys))).unwrap();
        let ids = |hint| store.candidates(hint).into_iter().map(|(id, _)| id.as_deref()).collect::<Vec<_>>();
        assert_eq!(ids(KeyHint::Key("k1")), [Some("k1"), Some("k2")]);
        assert_eq!(ids(KeyHint::Key("gone")), [Some("k2"), Some("k1")]);
        assert_eq!(ids(KeyHint::Plain), [None, Some("k2"), Some("k1")]);
        assert_eq!(ids(KeyHint::Unknown), [Some("k2"), Some("k1"), None]);
        // nothing configured: the one store there is
        let plain = Store::s3(&cfg(None)).unwrap();
        assert_eq!(plain.candidates(KeyHint::Key("k1")).len(), 1);
    }

    /// Against a real S3 store with SSE-C: `FUNDAMENT_TEST_S3=http://127.0.0.1:9000` (RustFS or MinIO,
    /// bucket `fundament-test`, credentials from `FUNDAMENT_TEST_S3_KEY` / `FUNDAMENT_TEST_S3_SECRET`).
    #[tokio::test]
    async fn s3_with_rotating_sse_c_keys() {
        let Ok(endpoint) = std::env::var("FUNDAMENT_TEST_S3") else { return };
        let cfg = |sse: Option<&str>| S3Config {
            endpoint: endpoint.clone(),
            region: "us-east-1".into(),
            bucket: "fundament-test".into(),
            access_key_id: std::env::var("FUNDAMENT_TEST_S3_KEY").unwrap(),
            secret_access_key: std::env::var("FUNDAMENT_TEST_S3_SECRET").unwrap(),
            prefix: "t".into(),
            sse: sse.map(|s| FileKeys::parse(s, "S3_SSE_CUSTOMER_KEYS").unwrap()),
        };
        let k1 = FileKeys::new_spec("k1");
        let k2 = FileKeys::new_spec("k2");
        let key = dated_key(std::time::SystemTime::now());

        // before SSE-C
        Store::s3(&cfg(None)).unwrap().put(&key, Bytes::from_static(b"plain")).await.unwrap();
        let one = Store::s3(&cfg(Some(&k1))).unwrap();
        assert_eq!(one.get(&key, KeyHint::Unknown).await.unwrap(), Bytes::from_static(b"plain"));
        assert_eq!(one.reencrypt(&key, KeyHint::Plain).await.unwrap(), Reencrypted::Rewritten);
        assert_eq!(one.reencrypt(&key, KeyHint::Key("k1")).await.unwrap(), Reencrypted::Current);
        assert!(!one.readable_without_key(&key).await.unwrap(), "SSE-C object must not be served without a key");
        // key change: k2 in front, k1 still known
        let two = Store::s3(&cfg(Some(&format!("{k2},{k1}")))).unwrap();
        assert_eq!(two.key_of(&key, KeyHint::Unknown).await.unwrap().as_deref(), Some("k1"));
        assert_eq!(two.get(&key, KeyHint::Key("k1")).await.unwrap(), Bytes::from_static(b"plain"));
        assert_eq!(two.reencrypt(&key, KeyHint::Key("k1")).await.unwrap(), Reencrypted::Rewritten);
        assert_eq!(two.key_of(&key, KeyHint::Key("k2")).await.unwrap().as_deref(), Some("k2"));
        two.delete(&key).await.unwrap();
        assert!(matches!(two.get(&key, KeyHint::Unknown).await, Err(Error::NotFound)));

        // with another client (e.g. in Node): an object it wrote with SSE-C, and one for it to read back
        if let (Ok(node_key), Ok(node_sse)) = (std::env::var("FUNDAMENT_TEST_S3_NODE_KEY"), std::env::var("FUNDAMENT_TEST_S3_NODE_SSE")) {
            let shared = Store::s3(&S3Config { prefix: String::new(), ..cfg(Some(&node_sse)) }).unwrap();
            assert_eq!(shared.get(&node_key, KeyHint::Unknown).await.unwrap(), Bytes::from_static(b"from Node"));
            shared.put("from-rust", Bytes::from_static(b"from Rust")).await.unwrap();
        }
    }
}
