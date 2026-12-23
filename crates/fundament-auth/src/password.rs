//! Passwords: scrypt with a random 16-byte salt.
//!
//! Two formats, and [`verify`] reads both for good:
//!
//! - [`Format::V1`]: `scrypt$<salt>$<hash>` in padded base64, N = 2^14, r = 8, p = 1 and 64 bytes. That is what
//!   Node's `crypto.scrypt(password, salt, 64)` gives with its defaults.
//! - [`Format::V2`]: `$scrypt$ln=14,r=8,p=5$<salt>$<hash>` in unpadded base64 (the PHC string format), 32 bytes. It
//!   carries its parameters, which are the OWASP minimum for scrypt; checking costs five times as much as `V1`.
//!
//! Services use [`Hasher`]: it writes the format you choose, limits how many hashes are computed at once and takes
//! as long for an unknown account as for a known one.
//!
//! # Changing to `V2`
//!
//! `V1` stays the default, because a version of your service with `fundament-auth` 0.5 or older can't read `V2`. Once
//! you no longer need to go back to such a version, create the [`Hasher`] with [`Format::V2`] and, after a good
//! sign-in, store a new hash if [`Hasher::needs_rehash`] says so.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use rand::RngCore;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

/// Format of new hashes, see the [module docs](self).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    /// p = 1, without parameters in the text. Every version reads it.
    #[default]
    V1,
    /// p = 5, with parameters in the text. Readable since 0.6.
    V2,
}

/// The cost of a hash. r is always 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cost {
    log_n: u8,
    p: u32,
}

impl Cost {
    /// Time in whole units of 2^14 blocks, i.e. of one `V1` hash. Rounded down: half a hash is not a hash, neither
    /// for the question whether to replace it nor for the time still to spend.
    fn units(self) -> u32 {
        self.blocks() >> 14
    }

    /// Time in blocks, N * p.
    fn blocks(self) -> u32 {
        (1u32 << self.log_n) * self.p
    }

    /// Less memory or less time than `other`.
    fn weaker_than(self, other: Self) -> bool {
        self.log_n < other.log_n || self.blocks() < other.blocks()
    }
}

impl Format {
    fn cost(self) -> Cost {
        match self {
            Self::V1 => Cost { log_n: 14, p: 1 },
            Self::V2 => Cost { log_n: 14, p: 5 },
        }
    }
}

/// Longest `V1` hash accepted, in bytes (guards against huge allocations from a corrupt record).
const MAX_HASH_LEN: usize = 128;

/// A stored hash, taken apart.
struct Stored {
    cost: Cost,
    salt: Vec<u8>,
    hash: Vec<u8>,
}

impl Stored {
    fn parse(text: &str) -> Option<Self> {
        let parts: Vec<&str> = text.split('$').collect();
        match parts[..] {
            ["scrypt", salt, hash] => {
                let (salt, hash) = (STANDARD.decode(salt).ok()?, STANDARD.decode(hash).ok()?);
                (!hash.is_empty() && hash.len() <= MAX_HASH_LEN).then_some(Self { cost: Format::V1.cost(), salt, hash })
            }
            ["", "scrypt", params, salt, hash] => {
                let cost = parse_cost(params)?;
                if salt.len() > 88 || hash.len() > 88 {
                    return None;
                }
                let (salt, hash) = (STANDARD_NO_PAD.decode(salt).ok()?, STANDARD_NO_PAD.decode(hash).ok()?);
                ((8..=64).contains(&salt.len()) && (32..=64).contains(&hash.len())).then_some(Self { cost, salt, hash })
            }
            _ => None,
        }
    }

    fn matches(&self, password: &str) -> bool {
        derive(password, &self.salt, self.cost, self.hash.len()).is_some_and(|actual| actual.ct_eq(&self.hash).into())
    }
}

/// `ln=14,r=8,p=5`. Takes N from 2^13 to 2^17 (128 MiB) and no more total work than 2^17 with p = 1, so a record
/// can't make a check arbitrarily expensive.
fn parse_cost(params: &str) -> Option<Cost> {
    let mut fields = params.split(',');
    let mut field = |name: &str| fields.next()?.strip_prefix(name)?.parse::<u32>().ok();
    let (log_n, r, p) = (field("ln=")?, field("r=")?, field("p=")?);
    let in_bounds = (13..=17).contains(&log_n) && r == 8 && (1..=10).contains(&p) && (1 << log_n) * p <= 1 << 17;
    // Written back it must be the same: no signs, leading zeros or further fields
    (in_bounds && params == format!("ln={log_n},r={r},p={p}")).then_some(Cost { log_n: log_n as u8, p })
}

fn derive(password: &str, salt: &[u8], cost: Cost, len: usize) -> Option<Vec<u8>> {
    let params = scrypt::Params::new(cost.log_n, 8, cost.p, len).ok()?;
    let mut out = vec![0u8; len];
    scrypt::scrypt(password.as_bytes(), salt, &params, &mut out).ok()?;
    Some(out)
}

/// A new hash with a fresh salt, in the format [`Format::V1`]. Blocks the thread: in async code use [`Hasher`].
pub fn hash(password: &str) -> String {
    hash_with(password, Format::V1)
}

/// [`hash`] in a format of your choice.
pub fn hash_with(password: &str, format: Format) -> String {
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let derive = |len| derive(password, &salt, format.cost(), len).expect("valid scrypt parameters");
    match format {
        Format::V1 => format!("scrypt${}${}", STANDARD.encode(salt), STANDARD.encode(derive(64))),
        Format::V2 => {
            let Cost { log_n, p } = format.cost();
            format!("$scrypt$ln={log_n},r=8,p={p}${}${}", STANDARD_NO_PAD.encode(salt), STANDARD_NO_PAD.encode(derive(32)))
        }
    }
}

/// Whether `password` matches `stored`, in either format. Anything that isn't a well-formed scrypt hash is `false`.
/// Blocks the thread: in async code use [`Hasher`].
pub fn verify(password: &str, stored: &str) -> bool {
    Stored::parse(stored).is_some_and(|s| s.matches(password))
}

/// Whether `stored` is weaker than a new hash in `format` would be (less memory or less time, as hashes brought in
/// from elsewhere can be), so that it should be replaced after a good sign-in. Never asks for a stronger hash to be
/// replaced by a weaker one.
pub fn needs_rehash(stored: &str, format: Format) -> bool {
    Stored::parse(stored).is_none_or(|s| s.cost.weaker_than(format.cost()))
}

/// A hash that no password matches in practice, to check against with [`verify`] when the account doesn't exist, so a
/// wrong address takes as long as a wrong password. That only holds if all your hashes have this `format`; with both
/// kinds in the database use [`Hasher::verify`], which evens out the difference.
pub fn dummy_hash(format: Format) -> &'static str {
    static V1: OnceLock<String> = OnceLock::new();
    static V2: OnceLock<String> = OnceLock::new();
    let cell = match format {
        Format::V1 => &V1,
        Format::V2 => &V2,
    };
    cell.get_or_init(|| hash_with(&generate(), format))
}

/// Work still to do so that checking against `stored` (`None`: no such account, or nothing readable) takes as long
/// as a hash in `format`.
fn missing_work(stored: Option<Cost>, format: Format) -> u32 {
    format.cost().units().saturating_sub(stored.map_or(0, Cost::units))
}

/// [`verify`], topped up to the cost of `format`.
fn verify_evenly(password: &str, stored: Option<&str>, format: Format) -> bool {
    let stored = stored.and_then(Stored::parse);
    let ok = stored.as_ref().is_some_and(|s| s.matches(password));
    let rest = missing_work(stored.map(|s| s.cost), format);
    if rest > 0 {
        std::hint::black_box(derive(password, b"only for the time", Cost { log_n: 14, p: rest }, 32));
    }
    ok
}

/// Too many passwords are being checked at the moment; nothing was compared. Answer with 503 (or 429) and
/// `Retry-After`, and take the attempt back with [`crate::throttle::Attempt::cancel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy;

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("too many passwords are being checked at the moment")
    }
}

impl std::error::Error for Busy {}

/// Hashes and checks passwords off the async threads, only so many at a time.
///
/// Each hash takes 16 MiB and tens of milliseconds of a CPU (`V2`: five times that long). Without a limit a flood of
/// sign-ins would use up the memory. Keep one `Hasher` for the whole service.
///
/// Every check takes as long as a hash in the chosen format, whether the account exists, has no password or still has
/// a `V1` hash. The limit of that: a hash that costs *more* than the chosen format takes longer. This happens when a
/// service goes back from `V2` to `V1` and keeps the hashes written in between; until those are gone, their accounts
/// can be told from unknown ones by the time.
#[derive(Debug, Clone)]
pub struct Hasher {
    format: Format,
    slots: Arc<Semaphore>,
    max_wait: Duration,
}

impl Default for Hasher {
    /// [`Format::V1`], see the [module docs](self).
    fn default() -> Self {
        Self::new(Format::V1)
    }
}

impl Hasher {
    /// Writes `format`; as many at a time as there are cores (at least 2, at most 8); others wait up to 5 seconds.
    pub fn new(format: Format) -> Self {
        let cores = std::thread::available_parallelism().map_or(2, usize::from);
        Self { format, slots: Arc::new(Semaphore::new(cores.clamp(2, 8))), max_wait: Duration::from_secs(5) }
    }

    /// How many to compute at once (at least 1).
    pub fn parallel(mut self, n: usize) -> Self {
        self.slots = Arc::new(Semaphore::new(n.clamp(1, Semaphore::MAX_PERMITS)));
        self
    }

    /// How long a call waits for its turn before it gives up with [`Busy`].
    pub fn max_wait(mut self, max_wait: Duration) -> Self {
        self.max_wait = max_wait;
        self
    }

    /// The format of new hashes.
    pub fn format(&self) -> Format {
        self.format
    }

    /// A new hash.
    pub async fn hash(&self, password: String) -> Result<String, Busy> {
        let format = self.format;
        self.run(move || hash_with(&password, format)).await
    }

    /// Whether `password` matches `stored`; `None` if there is no such account.
    pub async fn verify(&self, password: String, stored: Option<String>) -> Result<bool, Busy> {
        let format = self.format;
        self.run(move || verify_evenly(&password, stored.as_deref(), format)).await
    }

    /// Whether to replace `stored` after a good sign-in, see [`needs_rehash`].
    pub fn needs_rehash(&self, stored: &str) -> bool {
        needs_rehash(stored, self.format)
    }

    async fn run<T: Send + 'static>(&self, work: impl FnOnce() -> T + Send + 'static) -> Result<T, Busy> {
        let slot = tokio::time::timeout(self.max_wait, self.slots.clone().acquire_owned()).await;
        let slot = slot.map_err(|_| Busy)?.map_err(|_| Busy)?;
        // The slot goes along: the work also runs to its end when the caller is gone
        let task = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            work()
        });
        // Fails only while the runtime shuts down
        task.await.map_err(|_| Busy)
    }
}

/// A random password (24 characters, base64url), e.g. for an account an operator resets.
pub fn generate() -> String {
    let mut b = [0u8; 18];
    rand::rngs::OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Node: `scryptSync('test-password-123', Buffer.from([0..16]), 64)`
    const NODE_VECTOR: &str =
        "scrypt$AAECAwQFBgcICQoLDA0ODw==$zeXEwZOuQQegWa7uCY0uWBdduMnKUSbi3TPWP4mqsCwU4jIsuF6wUxxuMSIF7WdXyI07gHJuCXHtplE3BDDyRQ==";
    /// The same call in Node with a random salt
    const NODE_RANDOM_SALT: &str =
        "scrypt$guCsO4AYVFLmfgMW5goZHw==$XFB0Zn+fAPNwPNjaNGyFB68d5Tz+R1IhvoLsdaHFiD6XaOETA7mke2mH1+0PD3QXeD7vaJuQ8fcWWEa916UEPA==";

    #[test]
    fn verifies_hashes_made_by_node() {
        assert!(verify("test-password-123", NODE_VECTOR));
        assert!(!verify("test-password-124", NODE_VECTOR));
        assert!(verify("correct horse battery staple", NODE_RANDOM_SALT));
        assert!(!verify("correct horse battery stapler", NODE_RANDOM_SALT));
    }

    #[test]
    fn own_hashes_have_the_same_shape() {
        let h = hash("another secret");
        let parts: Vec<_> = h.split('$').collect();
        assert_eq!(
            (parts.len(), parts[0], STANDARD.decode(parts[1]).unwrap().len(), STANDARD.decode(parts[2]).unwrap().len()),
            (3, "scrypt", 16, 64)
        );
        assert!(verify("another secret", &h));
        assert_ne!(hash("another secret"), h, "salted");
    }

    #[test]
    fn malformed_hashes_never_match() {
        for bad in ["", "scrypt$", "bcrypt$a$b", "scrypt$!!$!!", "scrypt$AAAA$", "scrypt$AAAA$AAAA$extra"] {
            assert!(!verify("x", bad), "{bad}");
        }
        assert!(!verify("x", dummy_hash(Format::V1)) && !verify("x", dummy_hash(Format::V2)));
    }

    #[test]
    fn generated_passwords() {
        let (a, b) = (generate(), generate());
        assert_eq!(a.len(), 24);
        assert_ne!(a, b);
    }

    /// Node: `scryptSync('test-password-123', Buffer.from([0..16]), 32, { N: 16384, r: 8, p: 5 })`
    const V2_VECTOR: &str = "$scrypt$ln=14,r=8,p=5$AAECAwQFBgcICQoLDA0ODw$7vqcsursbS+4bVSPYLOi0W95nSVSLR1rU9V90V+7j9M";
    /// The same with N = 2^15, p = 3 and 64 bytes: parameters this version doesn't write
    const V2_OTHER: &str = "$scrypt$ln=15,r=8,p=3$AAECAwQFBgcICQoLDA0ODw$tQ4hlZ0DB6SwIR2gIlHaypmA9RFWpkhGyp8sC+b+pBegaO6MlCJkr5vkeCnhqtZNLxuOEIjgof/gy0KROzohmQ";

    #[test]
    fn reads_and_writes_the_format_with_parameters() {
        for vector in [V2_VECTOR, V2_OTHER] {
            assert!(verify("test-password-123", vector) && !verify("test-password-124", vector));
        }
        let h = hash_with("another secret", Format::V2);
        assert!(h.starts_with("$scrypt$ln=14,r=8,p=5$") && !h.ends_with('='), "{h}");
        assert_eq!(h.len(), V2_VECTOR.len());
        assert!(verify("another secret", &h) && !verify("another", &h));
        assert!(hash("x").starts_with("scrypt$"), "the default stays readable for older versions");
    }

    #[test]
    fn parameters_out_of_bounds_are_refused_before_any_work() {
        assert_eq!(parse_cost("ln=14,r=8,p=5"), Some(Cost { log_n: 14, p: 5 }));
        assert_eq!(parse_cost("ln=17,r=8,p=1"), Some(Cost { log_n: 17, p: 1 }));
        for bad in [
            "ln=18,r=8,p=1",
            "ln=63,r=8,p=1",
            "ln=12,r=8,p=5",
            "ln=17,r=8,p=2",
            "ln=14,r=8,p=0",
            "ln=13,r=8,p=11",
            "ln=14,r=16,p=5",
            "ln=14,r=8,p=4294967295",
            "ln=+14,r=8,p=5",
            "ln=014,r=8,p=5",
            "ln=14,r=8,p=5,x=1",
            "ln=14,r=8",
            "r=8,ln=14,p=5",
            "",
        ] {
            assert_eq!(parse_cost(bad), None, "{bad}");
        }
        let long = "A".repeat(1000);
        for bad in
            [format!("$scrypt$ln=14,r=8,p=5${long}$AAAA"), "$scrypt$ln=14,r=8,p=5$AAAAAAAAAAAAAAAA$AAAA".into(), format!("{V2_VECTOR}$")]
        {
            assert!(Stored::parse(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn weaker_hashes_need_a_new_one() {
        assert!(needs_rehash(NODE_VECTOR, Format::V2) && !needs_rehash(V2_VECTOR, Format::V2) && !needs_rehash(V2_OTHER, Format::V2));
        assert!(!needs_rehash(NODE_VECTOR, Format::V1) && !needs_rehash(V2_VECTOR, Format::V1), "never back to a weaker one");
        assert!(needs_rehash("", Format::V1));
        // brought in from elsewhere: half the memory, also where p makes up for the time
        let salt_hash = V2_VECTOR.rsplitn(3, '$').collect::<Vec<_>>();
        let weak = |params: &str| format!("$scrypt${params}${}${}", salt_hash[1], salt_hash[0]);
        assert!(needs_rehash(&weak("ln=13,r=8,p=1"), Format::V1) && needs_rehash(&weak("ln=13,r=8,p=10"), Format::V2));
        assert!(needs_rehash(&weak("ln=13,r=8,p=2"), Format::V1), "enough time, too little memory");
    }

    #[test]
    fn every_check_costs_the_same() {
        let cost = |stored: &str| Stored::parse(stored).map(|s| s.cost);
        for (stored, rest) in [(None, 5), (cost(""), 5), (cost(NODE_VECTOR), 4), (cost(dummy_hash(Format::V2)), 0)] {
            assert_eq!(missing_work(stored, Format::V2), rest);
            assert_eq!(stored.map_or(0, Cost::units) + rest, Format::V2.cost().units());
        }
        assert_eq!((missing_work(None, Format::V1), missing_work(cost(NODE_VECTOR), Format::V1)), (1, 0));
        assert_eq!(missing_work(cost(V2_VECTOR), Format::V1), 0, "the documented limit: these take longer");
        assert!(verify_evenly("test-password-123", Some(NODE_VECTOR), Format::V2));
        assert!(!verify_evenly("test-password-123", None, Format::V2) && !verify_evenly("", Some(""), Format::V1));
    }

    #[tokio::test]
    async fn hashes_and_checks_off_the_async_threads() {
        for format in [Format::V1, Format::V2] {
            let hasher = Hasher::new(format);
            let h = hasher.hash("pw-pw-pw-pw".into()).await.unwrap();
            assert!(!hasher.needs_rehash(&h));
            assert_eq!(hasher.verify("pw-pw-pw-pw".into(), Some(h)).await, Ok(true));
            assert_eq!(hasher.verify("pw-pw-pw-pw".into(), None).await, Ok(false));
        }
    }

    #[tokio::test]
    async fn no_more_at_once_than_allowed_and_no_endless_queue() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let hasher = Hasher::default().parallel(2).max_wait(Duration::from_millis(50));
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let work = || {
            let (now, most, release) = (now.clone(), most.clone(), release.clone());
            move || {
                most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                while !release.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                now.fetch_sub(1, Ordering::SeqCst);
            }
        };
        // Two callers that go away: their work still holds the slots
        for _ in 0..2 {
            assert!(tokio::time::timeout(Duration::from_millis(20), hasher.run(work())).await.is_err());
        }
        for _ in 0..5 {
            assert_eq!(hasher.run(work()).await, Err(Busy));
        }
        assert_eq!(hasher.hash("x".into()).await, Err(Busy));
        release.store(true, Ordering::SeqCst);
        let hasher = hasher.max_wait(Duration::from_secs(30));
        assert_eq!(hasher.run(work()).await, Ok(()));
        assert_eq!(most.load(Ordering::SeqCst), 2);
    }
}
