//! The policy of a mail outbox: a mail is claimed for a while
//! before sending (two processes during a release send it once), tried again after 1, 2, 4 … minutes up
//! to 6 hours, given up after 8 attempts. Sent entries keep only recipient and subject; the body is
//! cleared at once, since it carries sign-in links and personal data.
//!
//! The table is the application's; this module gives the numbers and a single-flight runner.

use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::Notify;

/// Numbers for retries and cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Attempts before giving up.
    pub max_attempts: u32,
    /// How long a claimed mail counts as "being sent" (longer than any SMTP timeout).
    pub claim: Duration,
    /// Delay after the first failure; doubles each time.
    pub first_delay: Duration,
    /// Longest delay.
    pub max_delay: Duration,
    /// Remove sent entries after this.
    pub keep_sent: Duration,
    /// Remove given-up entries (with their content) after this.
    pub keep_failed: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 8,
            claim: Duration::from_secs(5 * 60),
            first_delay: Duration::from_secs(60),
            max_delay: Duration::from_secs(6 * 60 * 60),
            keep_sent: Duration::from_secs(30 * 24 * 60 * 60),
            keep_failed: Duration::from_secs(7 * 24 * 60 * 60),
        }
    }
}

impl RetryPolicy {
    /// The delay after `attempts` failed attempts (1 → first delay).
    pub fn backoff(&self, attempts: u32) -> Duration {
        let factor = 2u32.saturating_pow(attempts.saturating_sub(1).min(31));
        self.first_delay.saturating_mul(factor).min(self.max_delay)
    }

    /// May a mail with this many attempts be tried again?
    pub fn may_retry(&self, attempts: u32) -> bool {
        attempts < self.max_attempts
    }
}

/// Runs a flush at most once at a time. A call while one runs makes it run once more afterwards and waits
/// for that; so a mail queued during a run is never left for the next timer.
///
/// A run that is dropped halfway (a request cancelled by the client, a timeout) or panics counts as ended;
/// a waiting caller then does the work itself.
#[derive(Debug, Default)]
pub struct Flusher {
    state: Mutex<(bool, bool)>, // (running, again)
    done: Notify,
}

/// Wakes the waiting callers when a run is over, and ends it if its future was dropped or panicked.
struct Running<'a> {
    flusher: &'a Flusher,
    ended: bool,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        // After a regular end the next run may already be going: leave its state alone
        if !self.ended {
            let mut s = self.flusher.state.lock().expect("flusher lock");
            // Not running, and asked for again: whoever waited cannot know how far this run got
            *s = (false, true);
        }
        self.flusher.done.notify_waiters();
    }
}

impl Flusher {
    /// A runner with nothing running.
    pub fn new() -> Self {
        Self::default()
    }

    /// Run `f` (again, if one is running) and return when no run is left.
    pub async fn run<F, Fut>(&self, f: F)
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let mut asked = false;
        loop {
            // registered before looking, so a run ending in between is not missed
            let notified = self.done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut s = self.state.lock().expect("flusher lock");
                if !s.0 {
                    if asked && !s.1 {
                        // a whole run since we asked, and none left
                        return;
                    }
                    // Nobody at it, or the run was dropped before it got to our work: ours now
                    s.0 = true;
                    break;
                }
                if !asked {
                    s.1 = true;
                    asked = true;
                }
                // Otherwise the run going on began after we asked (another waiter took over): wait for its end
            }
            notified.await;
        }
        let mut running = Running { flusher: self, ended: false };
        loop {
            self.state.lock().expect("flusher lock").1 = false;
            f().await;
            let mut s = self.state.lock().expect("flusher lock");
            if !s.1 {
                // In the same step as the look, so a caller in between starts a run of its own
                s.0 = false;
                running.ended = true;
                break;
            }
        }
    }

    /// Is a run going on?
    pub fn is_running(&self) -> bool {
        self.state.lock().expect("flusher lock").0
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    #[test]
    fn backoff_doubles_up_to_the_limit() {
        let p = RetryPolicy::default();
        let mins: Vec<u64> = (1..=10).map(|a| p.backoff(a).as_secs() / 60).collect();
        assert_eq!(mins, [1, 2, 4, 8, 16, 32, 64, 128, 256, 360]);
        assert_eq!(p.backoff(100), p.max_delay);
        assert!(p.may_retry(7) && !p.may_retry(8));
    }

    #[tokio::test]
    async fn a_dropped_run_does_not_block_the_next() {
        let f = Arc::new(Flusher::new());
        let hanging = tokio::spawn({
            let f = f.clone();
            async move { f.run(std::future::pending::<()>).await }
        });
        while !f.is_running() {
            tokio::task::yield_now().await;
        }
        let runs = Arc::new(AtomicU32::new(0));
        let waiter = tokio::spawn({
            let (f, runs) = (f.clone(), runs.clone());
            async move {
                f.run(|| async {
                    runs.fetch_add(1, Ordering::SeqCst);
                })
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        hanging.abort();
        tokio::time::timeout(Duration::from_secs(5), waiter).await.expect("not stuck").unwrap();
        assert_eq!(runs.load(Ordering::SeqCst), 1, "the waiting caller did the work");
        assert!(!f.is_running());
    }

    /// The run a waiter asked for is dropped halfway: the waiter does the work, and a second waiter returns only
    /// when that is over
    #[tokio::test]
    async fn a_dropped_rerun_is_done_by_a_waiter() {
        let f = Arc::new(Flusher::new());
        let (runs, gate) = (Arc::new(AtomicU32::new(0)), Arc::new(tokio::sync::Semaphore::new(0)));
        let caller = |f: Arc<Flusher>, runs: Arc<AtomicU32>, gate: Arc<tokio::sync::Semaphore>| {
            tokio::spawn(async move {
                f.run(|| async {
                    runs.fetch_add(1, Ordering::SeqCst);
                    gate.acquire().await.unwrap().forget();
                })
                .await
            })
        };
        let first = caller(f.clone(), runs.clone(), gate.clone());
        while runs.load(Ordering::SeqCst) < 1 {
            tokio::task::yield_now().await;
        }
        let (b, c) = (caller(f.clone(), runs.clone(), gate.clone()), caller(f.clone(), runs.clone(), gate.clone()));
        tokio::time::sleep(Duration::from_millis(20)).await;
        gate.add_permits(1); // the first run ends, its rerun for b and c begins
        while runs.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
        first.abort(); // and is dropped halfway
        while runs.load(Ordering::SeqCst) < 3 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!b.is_finished() && !c.is_finished(), "one of them works, the other waits for it");
        gate.add_permits(1);
        tokio::time::timeout(Duration::from_secs(5), async { (b.await.unwrap(), c.await.unwrap()) }).await.expect("not stuck");
        assert_eq!(runs.load(Ordering::SeqCst), 3);
        assert!(!f.is_running());
    }

    #[tokio::test]
    async fn flusher_coalesces_and_reruns() {
        let f = Arc::new(Flusher::new());
        let runs = Arc::new(AtomicU32::new(0));
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let job = |runs: Arc<AtomicU32>, gate: Arc<tokio::sync::Semaphore>| {
            move || {
                let runs = runs.clone();
                let gate = gate.clone();
                async move {
                    runs.fetch_add(1, Ordering::SeqCst);
                    gate.acquire().await.unwrap().forget();
                }
            }
        };
        let first = tokio::spawn({
            let (f, j) = (f.clone(), job(runs.clone(), gate.clone()));
            async move { f.run(j).await }
        });
        while !f.is_running() {
            tokio::task::yield_now().await;
        }
        // two callers while running: one extra run, both wait for it
        let waiters: Vec<_> = (0..2)
            .map(|_| {
                let (f, j) = (f.clone(), job(runs.clone(), gate.clone()));
                tokio::spawn(async move { f.run(j).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(20)).await;
        gate.add_permits(2);
        first.await.unwrap();
        for w in waiters {
            w.await.unwrap();
        }
        assert_eq!(runs.load(Ordering::SeqCst), 2);
        assert!(!f.is_running());
    }
}
