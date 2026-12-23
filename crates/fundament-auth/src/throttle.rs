//! In-memory limits for one process.
//!
//! - [`SignInThrottle`]: failed attempts per subject (an e-mail address) and per client (an IP address) within a
//!   window; after the window the count starts over. A success clears the subject's count, not the client's.
//! - [`RateLimit`]: requests per key in fixed one-minute windows, e.g. per API key.
//!
//! ```
//! # use fundament_auth::throttle::SignInThrottle;
//! # fn password_is_right() -> bool { true }
//! let throttle = SignInThrottle::default();
//! match throttle.attempt("ann@example.org", "192.0.2.1") {
//!     Err(wait) => println!("too many attempts, try again in {} s", wait.as_secs()),
//!     Ok(attempt) => {
//!         if password_is_right() {
//!             attempt.succeeded();
//!         } // else the dropped attempt counts as a failure
//!     }
//! }
//! ```
//!
//! An IPv6 client usually has a whole /64: pass the prefix, not the address. The number of stored keys is capped, so
//! many addresses at once can't grow memory without bound. Keys dropped for the cap are not forgiven: until their
//! windows end, every key without an entry starts from the highest count that was dropped. Under a flood of new keys
//! that can leave newcomers fewer attempts, and never gives anybody more.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Settings of a [`SignInThrottle`].
#[derive(Debug, Clone, Copy)]
pub struct ThrottleOptions {
    /// Failures per subject before it is blocked (default 5)
    pub max_per_subject: u32,
    /// Failures per client before it is blocked (default 30)
    pub max_per_client: u32,
    /// Length of the window (default 15 minutes)
    pub window: Duration,
    /// Most keys kept (default 20 000)
    pub max_keys: usize,
}

impl Default for ThrottleOptions {
    fn default() -> Self {
        Self { max_per_subject: 5, max_per_client: 30, window: Duration::from_secs(15 * 60), max_keys: 20_000 }
    }
}

/// How long to wait when only attempts still being checked are in the way: they are decided in a moment.
const UNDECIDED_WAIT: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct Entry {
    /// Tells this entry from a later one under the same key
    id: u64,
    /// Failures, and attempts not yet decided
    count: u32,
    /// Attempts not yet decided
    undecided: u32,
    /// The part of `count` taken over from forgotten keys when this entry began, not attempts of its own
    inherited: u32,
    reset_at: Instant,
}

impl Entry {
    /// How long the key is blocked; zero if it isn't.
    fn blocked(&self, max: u32, now: Instant) -> Duration {
        if self.reset_at <= now || self.count < max {
            Duration::ZERO
        } else if self.count - self.undecided < max {
            UNDECIDED_WAIT.min(self.reset_at - now)
        } else {
            self.reset_at - now
        }
    }
}

/// Which limit a key falls under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Kind {
    Client,
    Subject,
}

type Key = (Kind, String);

/// Long input is stored as its hash, so a key has a bounded size. A subject counts without its case and the space
/// around it: "A@x.org " is the account "a@x.org", and must not get attempts of its own.
fn key(kind: Kind, text: &str) -> Key {
    let folded;
    let text = match kind {
        Kind::Subject => {
            folded = text.trim().to_lowercase();
            folded.as_str()
        }
        Kind::Client => text,
    };
    (kind, if text.len() <= 128 { text.to_string() } else { format!("sha256:{}", hex::encode(Sha256::digest(text))) })
}

#[derive(Debug, Default)]
struct Hits {
    entries: HashMap<Key, Entry>,
    next_id: u64,
    /// What was forgotten to stay under the cap, per kind: the highest count of own attempts among the dropped keys
    /// and when the last of their windows ends. A key without an entry is taken to have that count until then, so
    /// making the throttle forget a key does not give it its attempts back.
    forgotten: [Option<(u32, Instant)>; 2],
}

fn slot(kind: Kind) -> usize {
    match kind {
        Kind::Client => 0,
        Kind::Subject => 1,
    }
}

impl Hits {
    /// The count a key of this kind without an entry is taken to have, and until when.
    fn floor(&self, kind: Kind, now: Instant) -> Option<(u32, Instant)> {
        self.forgotten[slot(kind)].filter(|(_, until)| *until > now)
    }

    /// Notes that an entry was dropped while it still counted.
    fn forget(&mut self, kind: Kind, count: u32, reset_at: Instant, now: Instant) {
        let (floor, until) = self.floor(kind, now).unwrap_or((0, now));
        self.forgotten[slot(kind)] = Some((floor.max(count), until.max(reset_at)));
    }

    /// Adds one to a key's count and returns its entry's id. An entry whose window has ended starts over, or where
    /// keys were forgotten, at what they had.
    fn count(&mut self, key: &Key, undecided: bool, now: Instant, window: Duration) -> u64 {
        if self.entries.get(key).is_none_or(|e| e.reset_at <= now) {
            self.next_id += 1;
            let (count, reset_at) = self.floor(key.0, now).unwrap_or((0, now + window));
            self.entries.insert(key.clone(), Entry { id: self.next_id, count, undecided: 0, inherited: count, reset_at });
        }
        let e = self.entries.get_mut(key).expect("inserted above");
        e.count = e.count.saturating_add(1);
        e.undecided += u32::from(undecided);
        e.id
    }

    /// Ends an undecided attempt; `give_back` takes it out of the count. Nothing happens if the entry is gone.
    fn decide(&mut self, key: &Key, id: u64, give_back: bool) {
        if let Some(e) = self.entries.get_mut(key).filter(|e| e.id == id) {
            e.undecided = e.undecided.saturating_sub(1);
            if give_back {
                e.count = e.count.saturating_sub(1);
                if e.count == 0 {
                    self.entries.remove(key);
                }
            }
        }
    }

    /// Forgets a key's failures. Attempts still being checked stay counted.
    fn clear_failures(&mut self, key: &Key) {
        if let Some(e) = self.entries.get_mut(key) {
            e.count = e.undecided;
            if e.count == 0 {
                self.entries.remove(key);
            }
        }
    }
}

/// Failed sign-ins per subject and per client.
#[derive(Debug, Default)]
pub struct SignInThrottle {
    options: ThrottleOptions,
    hits: Mutex<Hits>,
}

/// A sign-in attempt that [`SignInThrottle::attempt`] let through. It is counted from the start and counts as a
/// failure unless [`Attempt::succeeded`] or [`Attempt::cancel`] is called, so also when it is dropped by an early
/// return, a lost connection or a panic.
#[derive(Debug)]
#[must_use = "a dropped attempt counts as a failure"]
pub struct Attempt<'a> {
    throttle: &'a SignInThrottle,
    subject: (Key, u64),
    client: (Key, u64),
    decided: bool,
}

impl Attempt<'_> {
    /// The person signed in: clears the subject's failures and takes this attempt out of the client's count.
    pub fn succeeded(mut self) {
        self.decide(true);
        self.throttle.lock().clear_failures(&self.subject.0);
    }

    /// Nothing was checked, e.g. because the service is overloaded: takes the attempt out of both counts. Don't call
    /// it once the password or code has been compared.
    pub fn cancel(mut self) {
        self.decide(true);
    }

    fn decide(&mut self, give_back: bool) {
        self.decided = true;
        let mut hits = self.throttle.lock();
        for (key, id) in [&self.subject, &self.client] {
            hits.decide(key, *id, give_back);
        }
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if !self.decided {
            self.decide(false);
        }
    }
}

impl SignInThrottle {
    /// A throttle with `options`.
    pub fn new(options: ThrottleOptions) -> Self {
        Self { options, hits: Mutex::default() }
    }

    fn lock(&self) -> MutexGuard<'_, Hits> {
        self.hits.lock().expect("throttle lock")
    }

    fn max(&self, kind: Kind) -> u32 {
        match kind {
            Kind::Subject => self.options.max_per_subject,
            Kind::Client => self.options.max_per_client,
        }
    }

    fn blocked(&self, hits: &Hits, keys: [&Key; 2], now: Instant) -> Duration {
        keys.into_iter()
            .map(|k| match hits.entries.get(k).filter(|e| e.reset_at > now) {
                Some(e) => e.blocked(self.max(k.0), now),
                // no entry: it may have been forgotten
                None => hits.floor(k.0, now).filter(|(count, _)| *count >= self.max(k.0)).map_or(Duration::ZERO, |(_, until)| until - now),
            })
            .max()
            .unwrap_or_default()
    }

    /// Asks for an attempt and counts it, in one step: however many arrive at once, no more than the limit are being
    /// checked or have failed. `Err` says how long to wait.
    ///
    /// Attempts still being checked count too. If only they are in the way (somebody signs in from several tabs
    /// at once after a few typing errors), the wait is a second instead of the rest of the window.
    pub fn attempt(&self, subject: &str, client: &str) -> Result<Attempt<'_>, Duration> {
        self.attempt_at(subject, client, Instant::now())
    }

    /// [`Self::attempt`] at a given time (tests).
    pub fn attempt_at(&self, subject: &str, client: &str, now: Instant) -> Result<Attempt<'_>, Duration> {
        let (subject, client) = (key(Kind::Subject, subject), key(Kind::Client, client));
        let mut hits = self.lock();
        let wait = self.blocked(&hits, [&subject, &client], now);
        if !wait.is_zero() {
            return Err(wait);
        }
        let ids = [&subject, &client].map(|k| hits.count(k, true, now, self.options.window));
        self.evict(&mut hits, now);
        Ok(Attempt { throttle: self, subject: (subject, ids[0]), client: (client, ids[1]), decided: false })
    }

    /// How long until the next attempt is allowed; zero if allowed now. For display: to guard a check, use
    /// [`Self::attempt`], since between this call and [`Self::fail`] other attempts can pass.
    pub fn blocked_for(&self, subject: &str, client: &str) -> Duration {
        self.blocked_for_at(subject, client, Instant::now())
    }

    /// [`Self::blocked_for`] at a given time (tests).
    pub fn blocked_for_at(&self, subject: &str, client: &str, now: Instant) -> Duration {
        self.blocked(&self.lock(), [&key(Kind::Subject, subject), &key(Kind::Client, client)], now)
    }

    /// Count a failure that did not come from [`Self::attempt`].
    pub fn fail(&self, subject: &str, client: &str) {
        self.fail_at(subject, client, Instant::now());
    }

    /// [`Self::fail`] at a given time (tests).
    pub fn fail_at(&self, subject: &str, client: &str, now: Instant) {
        let mut hits = self.lock();
        for key in [key(Kind::Subject, subject), key(Kind::Client, client)] {
            hits.count(&key, false, now, self.options.window);
        }
        self.evict(&mut hits, now);
    }

    /// Above the cap: drop ended windows, then the keys with the most attempts left (oldest first), blocked ones
    /// and undecided attempts only if that is not enough. What is dropped is not lost: keys without an entry count
    /// from the highest count that was dropped (`Hits::forgotten`), so a flood of new keys cannot buy anybody new
    /// attempts or lift a block. A tenth of the space is freed at once, so a flood doesn't pay for the search with
    /// every request.
    fn evict(&self, hits: &mut Hits, now: Instant) {
        if hits.entries.len() <= self.options.max_keys {
            return;
        }
        hits.entries.retain(|_, e| e.reset_at > now || e.undecided > 0);
        let excess = hits.entries.len().saturating_sub(self.options.max_keys - self.options.max_keys / 10);
        if hits.entries.len() <= self.options.max_keys {
            return;
        }
        let mut order: Vec<(bool, std::cmp::Reverse<u32>, Instant, Key)> = hits
            .entries
            .iter()
            .map(|(k, e)| {
                let max = self.max(k.0);
                (e.undecided > 0 || !e.blocked(max, now).is_zero(), std::cmp::Reverse(max.saturating_sub(e.count)), e.reset_at, k.clone())
            })
            .collect();
        order.sort_unstable();
        for (.., key) in order.into_iter().take(excess) {
            if let Some(e) = hits.entries.remove(&key)
                && e.reset_at > now
            {
                // Only its own attempts: what it took over is in the note already. Counting that again would
                // raise the note with every round of a flood until no new key could sign in at all.
                hits.forget(key.0, e.count - e.inherited.min(e.count), e.reset_at, now);
            }
        }
    }

    /// A successful sign-in by another way (e.g. a link) clears the subject's failures.
    pub fn succeed(&self, subject: &str) {
        self.lock().clear_failures(&key(Kind::Subject, subject));
    }

    /// Forget everything (e.g. when a test server resets its state).
    pub fn clear(&self) {
        let mut hits = self.lock();
        hits.entries.clear();
        hits.forgotten = [None; 2];
    }

    /// Number of stored keys (tests, metrics).
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// Whether nothing is stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Most keys a [`RateLimit`] keeps.
const MAX_RATE_KEYS: usize = 10_000;

/// Requests per key in fixed one-minute windows. Of too many keys at once, those whose window ends first are dropped.
#[derive(Debug)]
pub struct RateLimit {
    per_minute: u32,
    windows: Mutex<HashMap<i64, (Instant, u32)>>,
}

impl RateLimit {
    /// At most `per_minute` requests per key and minute.
    pub fn new(per_minute: u32) -> Self {
        Self { per_minute, windows: Mutex::new(HashMap::new()) }
    }

    /// Count a request for `key`; `false` once the minute's budget is spent.
    pub fn hit(&self, key: i64) -> bool {
        self.hit_at(key, Instant::now())
    }

    /// [`Self::hit`] at a given time (tests).
    pub fn hit_at(&self, key: i64, now: Instant) -> bool {
        let mut w = self.windows.lock().expect("rate limit lock");
        match w.get_mut(&key) {
            Some((start, count)) if now.duration_since(*start) < Duration::from_secs(60) => {
                *count += 1;
                *count <= self.per_minute
            }
            _ => {
                if w.len() >= MAX_RATE_KEYS {
                    w.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(60));
                }
                if w.len() >= MAX_RATE_KEYS {
                    // Still full: the oldest tenth, whose windows end first
                    let mut order: Vec<(Instant, i64)> = w.iter().map(|(k, (start, _))| (*start, *k)).collect();
                    order.sort_unstable();
                    for (_, k) in order.into_iter().take(MAX_RATE_KEYS / 10) {
                        w.remove(&k);
                    }
                }
                w.insert(key, (now, 1));
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_a_subject_after_five_failures_until_the_window_ends() {
        let t = SignInThrottle::new(ThrottleOptions::default());
        let t0 = Instant::now();
        for _ in 0..4 {
            t.fail_at("a@x", "1.2.3.4", t0);
        }
        assert_eq!(t.blocked_for_at("a@x", "1.2.3.4", t0), Duration::ZERO);
        t.fail_at("a@x", "1.2.3.4", t0);
        assert_eq!(t.blocked_for_at("a@x", "9.9.9.9", t0), Duration::from_secs(900));
        assert_eq!(t.blocked_for_at("b@x", "1.2.3.4", t0), Duration::ZERO, "client still below 30");
        let later = t0 + Duration::from_secs(901);
        assert_eq!(t.blocked_for_at("a@x", "1.2.3.4", later), Duration::ZERO);
        t.fail_at("a@x", "1.2.3.4", later);
        assert_eq!(t.blocked_for_at("a@x", "1.2.3.4", later), Duration::ZERO, "window started over");
    }

    #[test]
    fn blocks_a_client_after_thirty_and_success_clears_the_subject() {
        let t = SignInThrottle::new(ThrottleOptions::default());
        let t0 = Instant::now();
        for i in 0..30 {
            t.fail_at(&format!("u{i}@x"), "5.5.5.5", t0);
        }
        assert!(t.blocked_for_at("new@x", "5.5.5.5", t0) > Duration::ZERO);
        for _ in 0..5 {
            t.fail_at("c@x", "6.6.6.6", t0);
        }
        t.succeed("c@x");
        assert_eq!(t.blocked_for_at("c@x", "6.6.6.6", t0), Duration::ZERO);
        t.clear();
        assert!(t.is_empty());
    }

    #[test]
    fn caps_stored_keys_and_keeps_blocks() {
        let t = SignInThrottle::new(ThrottleOptions { max_keys: 10, ..Default::default() });
        let t0 = Instant::now();
        for _ in 0..5 {
            t.fail_at("blocked@x", "1.1.1.1", t0);
        }
        let open = t.attempt_at("open@x", "2.2.2.2", t0).unwrap();
        for i in 0..200 {
            t.fail_at(&format!("s{i}@x"), &format!("10.0.0.{i}"), t0 + Duration::from_secs(1));
            assert!(t.len() <= 10);
        }
        assert!(t.blocked_for_at("blocked@x", "9.9.9.9", t0) > Duration::ZERO, "a block survives a flood");
        drop(open);
        assert_eq!(t.lock().entries[&key(Kind::Subject, "open@x")].count, 1, "and so does an undecided attempt");
    }

    /// Filling the throttle with new keys must not buy attempts: neither for an account with failures, nor for a
    /// blocked one, nor for the clients that flood.
    #[test]
    fn a_flood_of_keys_gives_nobody_new_attempts() {
        let t = SignInThrottle::new(ThrottleOptions { max_keys: 100, ..Default::default() });
        let t0 = Instant::now();
        for _ in 0..4 {
            t.fail_at("victim@x", "1.1.1.1", t0);
        }
        for _ in 0..5 {
            t.fail_at("blocked@x", "1.1.1.2", t0);
        }
        // many accounts with as many failures as the victim, from clients that stay below their limit
        for i in 0..2000 {
            t.fail_at(&format!("s{}@x", i / 4), &format!("10.0.{}.{}", i / 250, i % 250), t0 + Duration::from_secs(1));
            assert!(t.len() <= 100);
        }
        let later = t0 + Duration::from_secs(2);
        assert!(t.blocked_for_at("blocked@x", "9.9.9.9", later) > Duration::ZERO, "the block holds");
        // the victim had one attempt left, and has no more than that
        drop(t.attempt_at("victim@x", "9.9.9.9", later));
        assert!(t.attempt_at("victim@x", "9.9.9.8", later).is_err());
        // once the windows have ended, everything starts over
        let next = t0 + Duration::from_secs(16 * 60);
        for i in 0..4 {
            drop(t.attempt_at("victim@x", &format!("9.9.8.{i}"), next).expect("a new window"));
        }
    }

    /// Blocks and attempts being checked are dropped last; if they have to go, keys without an entry stay blocked
    #[test]
    fn a_dropped_block_is_not_lifted() {
        let t = SignInThrottle::new(ThrottleOptions { max_keys: 20, ..Default::default() });
        let t0 = Instant::now();
        for _ in 0..5 {
            t.fail_at("blocked@x", "1.1.1.1", t0);
        }
        let held: Vec<_> = (0..40).map(|i| t.attempt_at(&format!("s{i}@x"), &format!("10.0.0.{i}"), t0 + Duration::from_secs(1))).collect();
        assert!(t.len() <= 20);
        for a in held.into_iter().flatten() {
            a.cancel();
        }
        assert!(t.blocked_for_at("blocked@x", "9.9.9.9", t0 + Duration::from_secs(2)) > Duration::ZERO);
    }

    #[test]
    fn spellings_of_one_subject_share_its_attempts() {
        let t = SignInThrottle::default();
        for (i, spelling) in ["a@x.org", "A@x.org", " a@X.ORG", "a@x.org ", "\tA@X.org"].into_iter().enumerate() {
            t.fail(spelling, &format!("10.0.0.{i}"));
        }
        assert!(t.attempt("a@x.Org", "9.9.9.9").is_err());
        assert!(t.attempt("b@x.org", "9.9.9.9").is_ok());
    }

    #[test]
    fn long_keys_are_stored_short() {
        let t = SignInThrottle::default();
        let long = "x".repeat(100_000);
        for _ in 0..5 {
            t.fail(&long, "c");
        }
        assert!(t.attempt(&long, "c").is_err());
        assert!(t.attempt(&"x".repeat(100_001), "c").is_ok());
        assert!(t.lock().entries.keys().all(|k| k.1.len() < 130));
    }

    #[test]
    fn five_failed_attempts_one_after_the_other_then_blocked() {
        let t = SignInThrottle::default();
        let t0 = Instant::now();
        for _ in 0..5 {
            drop(t.attempt_at("a@x", "1.2.3.4", t0).unwrap());
        }
        assert_eq!(t.attempt_at("a@x", "9.9.9.9", t0).unwrap_err(), Duration::from_secs(900));
        assert_eq!(t.blocked_for_at("a@x", "9.9.9.9", t0), Duration::from_secs(900));
        assert!(t.attempt_at("a@x", "1.2.3.4", t0 + Duration::from_secs(901)).is_ok());
    }

    #[test]
    fn good_sign_ins_do_not_fill_a_shared_address() {
        let t = SignInThrottle::default();
        for i in 0..200 {
            t.attempt(&format!("u{i}@x"), "5.5.5.5").unwrap().succeeded();
        }
        assert!(t.is_empty());
        drop(t.attempt("a@x", "5.5.5.5"));
        t.attempt("a@x", "5.5.5.5").unwrap().succeeded();
        assert_eq!(t.lock().entries[&key(Kind::Client, "5.5.5.5")].count, 1, "the failure stays with the client");
        assert_eq!(t.len(), 1, "the subject starts afresh");
    }

    #[test]
    fn two_tabs_at_once_after_typing_errors() {
        let t = SignInThrottle::default();
        for _ in 0..4 {
            drop(t.attempt("a@x", "c"));
        }
        let first = t.attempt("a@x", "c").unwrap();
        assert_eq!(t.attempt("a@x", "c").unwrap_err(), UNDECIDED_WAIT, "not a quarter of an hour");
        first.succeeded();
        t.attempt("a@x", "c").unwrap().succeeded();
        // and without earlier errors both go through; one success does not forget the other attempt
        let (one, two) = (t.attempt("a@x", "c").unwrap(), t.attempt("a@x", "c").unwrap());
        one.succeeded();
        drop(two);
        assert_eq!(t.lock().entries[&key(Kind::Subject, "a@x")].count, 1);
    }

    #[test]
    fn a_cancelled_attempt_leaves_no_trace_and_a_late_one_hits_nobody_else() {
        let t = SignInThrottle::default();
        t.attempt("a@x", "c").unwrap().cancel();
        assert!(t.is_empty());
        let late = t.attempt("a@x", "c").unwrap();
        t.clear();
        t.fail("a@x", "c");
        late.cancel();
        assert_eq!(t.lock().entries[&key(Kind::Subject, "a@x")].count, 1, "a new entry under the same key");
    }

    #[test]
    fn many_parallel_attempts_reach_the_check_no_more_often_than_allowed() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicU32, Ordering};
        for (subjects, allowed) in [(1, 5), (64, 30)] {
            let t = SignInThrottle::default();
            let (checked, start) = (AtomicU32::new(0), Barrier::new(64));
            std::thread::scope(|s| {
                for i in 0..64 {
                    let (t, checked, start) = (&t, &checked, &start);
                    s.spawn(move || {
                        start.wait();
                        for _ in 0..20 {
                            if let Ok(_attempt) = t.attempt(&format!("u{}@x", i % subjects), "c") {
                                checked.fetch_add(1, Ordering::SeqCst);
                                std::thread::sleep(Duration::from_millis(1)); // the password check, which fails
                            }
                        }
                    });
                }
            });
            assert_eq!(checked.load(Ordering::SeqCst), allowed);
            assert!(t.attempt("u0@x", "c").unwrap_err() > Duration::from_secs(800));
        }
    }

    #[test]
    fn rate_limit_per_minute() {
        let r = RateLimit::new(2);
        let t0 = Instant::now();
        assert!(r.hit_at(1, t0) && r.hit_at(1, t0) && !r.hit_at(1, t0));
        assert!(r.hit_at(2, t0));
        assert!(r.hit_at(1, t0 + Duration::from_secs(60)));
    }

    #[test]
    fn a_full_rate_limit_forgets_only_the_oldest() {
        let r = RateLimit::new(1);
        let t0 = Instant::now();
        let (old, new) = (t0, t0 + Duration::from_secs(30));
        for k in 0..5_000 {
            r.hit_at(k, old);
        }
        for k in 5_000..10_000 {
            r.hit_at(k, new);
        }
        assert!(r.hit_at(10_000, new));
        assert_eq!(r.windows.lock().unwrap().len(), 9_001);
        assert!(!r.hit_at(9_999, new), "a newer key is still counted");
        // once their minute is over, only ended windows go
        for k in 20_000..20_999 {
            r.hit_at(k, new);
        }
        assert!(r.hit_at(30_000, t0 + Duration::from_secs(61)));
        assert!(!r.hit_at(9_999, t0 + Duration::from_secs(61)));
        assert!(r.windows.lock().unwrap().len() < 7_000);
    }
}
