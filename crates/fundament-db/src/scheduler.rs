//! Background jobs for a service that may run twice on one database.
//!
//! During a release the old and the new process run side by side for a moment. Only the holder of a
//! **lease** (a row in a table of the application's) runs jobs. It renews the lease every few seconds
//! and gives it up when it stops; if it dies, another process takes over once the lease has expired.
//! A holder that cannot renew (the database is locked or gone for a while) knows from its own clock
//! when its lease has run out, and starts no job from then on until it has the lease again. A run that
//! is already going is not interrupted.
//!
//! The lease table has three text columns, `name` (primary key), `holder` and `expires_at`. Times are
//! ISO 8601 in UTC with milliseconds (`2026-12-21T10:00:00.000Z`), the format of JavaScript's
//! `toISOString()`, so a Node service and a Rust service can share the table and compare times as text.
//!
//! Each job runs once as soon as this process holds the lease, then at its interval. A run that is
//! still going when the next one is due is not started twice. Jobs must be idempotent: after a crash or
//! a hand-over a run can repeat.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sqlx::SqlitePool;
use tokio::task::JoinSet;

/// What a job returns when it fails; the message goes to the log, never into health output.
pub type JobError = Box<dyn std::error::Error + Send + Sync>;

type JobFuture = Pin<Box<dyn Future<Output = Result<(), JobError>> + Send>>;
type JobFn = Arc<dyn Fn() -> JobFuture + Send + Sync>;

/// Intervals shorter than this (zero among them) are taken as this.
pub const SHORTEST_INTERVAL: Duration = Duration::from_millis(1);

/// A named job with its interval.
#[derive(Clone)]
pub struct Job {
    name: String,
    every: Duration,
    run: JobFn,
}

impl Job {
    /// A job that runs `run` every `every` (and once when this process takes the lease).
    pub fn new<F, Fut>(name: impl Into<String>, every: Duration, run: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), JobError>> + Send + 'static,
    {
        Self { name: name.into(), every, run: Arc::new(move || Box::pin(run())) }
    }

    /// The job's name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// A named lease in the application's table.
#[derive(Debug, Clone)]
pub struct Lease {
    table: String,
    name: String,
    holder: String,
    ttl: Duration,
}

impl Lease {
    /// A lease `name` in `table`, held as `holder` for `ttl` at a time. `table` is an SQL identifier
    /// from the application, not user input.
    pub fn new(table: impl Into<String>, name: impl Into<String>, holder: impl Into<String>, ttl: Duration) -> Self {
        Self { table: table.into(), name: name.into(), holder: holder.into(), ttl }
    }

    /// A holder name for this process: the process id and a random suffix, like `1234-9f2c4e1a`.
    pub fn process_holder() -> String {
        format!("{}-{}", std::process::id(), &uuid::Uuid::new_v4().simple().to_string()[..8])
    }

    /// The holder this lease is taken as.
    pub fn holder(&self) -> &str {
        &self.holder
    }

    /// Takes or renews the lease, atomically: only if it is free, expired or already ours.
    /// Returns whether this process holds it now.
    pub async fn acquire(&self, pool: &SqlitePool) -> Result<bool, sqlx::Error> {
        let ms = i64::try_from(self.ttl.as_millis()).unwrap_or(i64::MAX);
        let sql = format!(
            "INSERT INTO \"{t}\" (name, holder, expires_at) \
             VALUES (?1, ?2, strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?3)) \
             ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at \
             WHERE \"{t}\".expires_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now') OR \"{t}\".holder = ?2",
            t = self.table
        );
        let modifier = format!("+{}.{:03} seconds", ms / 1000, ms % 1000);
        let res = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(&self.name).bind(&self.holder).bind(modifier).execute(pool).await?;
        Ok(res.rows_affected() > 0)
    }

    /// Gives the lease up, if this process holds it.
    pub async fn release(&self, pool: &SqlitePool) -> Result<(), sqlx::Error> {
        let sql = format!("DELETE FROM \"{}\" WHERE name = ? AND holder = ?", self.table);
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(&self.name).bind(&self.holder).execute(pool).await?;
        Ok(())
    }
}

/// What health output shows about the scheduler.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// Has [`Scheduler::start`] been called (and not [`Scheduler::stop`])?
    pub started: bool,
    /// Does this process hold the lease?
    pub leader: bool,
    /// Jobs whose last run failed, in the order they were added.
    pub failing: Vec<String>,
}

struct State {
    started: bool,
    stopping: bool,
    leader: bool,
    /// When the lease this process last took or renewed runs out, by its own clock. Measured from
    /// before the statement was sent, so it is never later than the time in the table.
    held_until: Option<Instant>,
    last_ok: HashMap<String, bool>,
}

impl State {
    /// Does this process hold the lease at `now`? A lease that ran out without being renewed is given
    /// up here: another process may have taken it.
    fn leads(&mut self, now: Instant) -> bool {
        if self.leader && self.held_until.is_none_or(|until| now >= until) {
            self.leader = false;
            tracing::warn!("scheduler: lease ran out before it could be renewed, no jobs until it is back");
        }
        self.leader
    }
}

struct Inner {
    pool: SqlitePool,
    lease: Lease,
    renew_every: Duration,
    jobs: Vec<Job>,
    busy: Vec<AtomicBool>,
    state: Mutex<State>,
    running: Mutex<JoinSet<()>>,
    loops: Mutex<JoinSet<()>>,
}

/// Runs jobs while this process holds the lease. Cheap to clone.
#[derive(Clone)]
pub struct Scheduler {
    inner: Arc<Inner>,
}

impl Scheduler {
    /// A scheduler for `jobs`, taking `lease` on `pool` and renewing it every `renew_every`
    /// (well below the lease's time to live).
    pub fn new(pool: SqlitePool, lease: Lease, renew_every: Duration, jobs: Vec<Job>) -> Self {
        let busy = jobs.iter().map(|_| AtomicBool::new(false)).collect();
        Self {
            inner: Arc::new(Inner {
                pool,
                lease,
                renew_every,
                jobs,
                busy,
                state: Mutex::new(State { started: false, stopping: false, leader: false, held_until: None, last_ok: HashMap::new() }),
                running: Mutex::new(JoinSet::new()),
                loops: Mutex::new(JoinSet::new()),
            }),
        }
    }

    /// Starts the timers and tries to take the lease at once. Call within a Tokio runtime.
    pub async fn start(&self) {
        self.inner.state.lock().expect("scheduler state").started = true;
        self.check_leadership().await;
        if !self.status().leader {
            tracing::info!("scheduler: waiting, another process holds the lease");
        }
        let mut loops = self.inner.loops.lock().expect("scheduler loops");
        for (i, job) in self.inner.jobs.iter().enumerate() {
            let this = self.clone();
            // a timer with no interval panics, and would take the job with it unnoticed
            let every = job.every.max(SHORTEST_INTERVAL);
            loops.spawn(async move {
                let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tick.tick().await;
                    this.run_if_leader(i);
                }
            });
        }
        let this = self.clone();
        let renew = self.inner.renew_every.max(SHORTEST_INTERVAL);
        loops.spawn(async move {
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + renew, renew);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                this.check_leadership().await;
            }
        });
    }

    /// Stops: no new runs, waits for running ones (at most `timeout`), gives the lease up.
    pub async fn stop(&self, timeout: Duration) {
        let was_leader = {
            let mut s = self.inner.state.lock().expect("scheduler state");
            s.stopping = true;
            s.started = false;
            std::mem::replace(&mut s.leader, false)
        };
        self.inner.loops.lock().expect("scheduler loops").abort_all();
        let mut running = std::mem::take(&mut *self.inner.running.lock().expect("scheduler runs"));
        let wait = async { while running.join_next().await.is_some() {} };
        if tokio::time::timeout(timeout, wait).await.is_err() {
            tracing::warn!("scheduler: jobs still running at shutdown");
        }
        if was_leader && let Err(err) = self.inner.lease.release(&self.inner.pool).await {
            tracing::warn!(%err, "scheduler: lease not released");
        }
    }

    /// Started, leader, failing jobs.
    pub fn status(&self) -> Status {
        let mut s = self.inner.state.lock().expect("scheduler state");
        let leader = s.leads(Instant::now());
        let failing = self.inner.jobs.iter().filter(|j| s.last_ok.get(&j.name) == Some(&false)).map(|j| j.name.clone()).collect();
        Status { started: s.started, leader, failing }
    }

    /// Runs one job now and waits for it, whether or not this process holds the lease (tests, tools).
    /// Returns `None` for an unknown name.
    pub async fn run_now(&self, name: &str) -> Option<Result<(), String>> {
        let job = self.inner.jobs.iter().find(|j| j.name == name)?;
        Some(self.run_job(job).await.map_err(|e| e.to_string()))
    }

    async fn check_leadership(&self) {
        if self.inner.state.lock().expect("scheduler state").stopping {
            return;
        }
        let asked = Instant::now();
        let now = match self.inner.lease.acquire(&self.inner.pool).await {
            Ok(now) => now,
            Err(err) => {
                // e.g. the database briefly locked: try again next time. Until the lease runs out
                // this process still holds it.
                tracing::warn!(%err, "scheduler: lease not renewed");
                self.inner.state.lock().expect("scheduler state").leads(Instant::now());
                return;
            }
        };
        let became = {
            let mut s = self.inner.state.lock().expect("scheduler state");
            if s.stopping {
                return;
            }
            // what it was before this answer: a lease that ran out in between was lost
            let was = s.leads(asked);
            s.leader = now;
            s.held_until = now.then(|| asked + self.inner.lease.ttl);
            match (was, now) {
                (false, true) => true,
                (true, false) => {
                    tracing::warn!("scheduler: lease lost, another process runs the jobs");
                    false
                }
                _ => false,
            }
        };
        if became {
            tracing::info!("scheduler: took the lease, running jobs");
            for i in 0..self.inner.jobs.len() {
                self.run_if_leader(i);
            }
        }
    }

    fn run_if_leader(&self, i: usize) {
        {
            let mut s = self.inner.state.lock().expect("scheduler state");
            if s.stopping || !s.leads(Instant::now()) {
                return;
            }
        }
        if self.inner.busy[i].swap(true, Ordering::AcqRel) {
            return;
        }
        let run = Run { scheduler: self.clone(), job: i, finished: false };
        let mut running = self.inner.running.lock().expect("scheduler runs");
        // A set keeps finished runs until someone takes them out
        while running.try_join_next().is_some() {}
        running.spawn(async move {
            let mut run = run;
            let _ = run.scheduler.run_job(&run.scheduler.inner.jobs[i]).await;
            run.finished = true;
        });
    }

    async fn run_job(&self, job: &Job) -> Result<(), JobError> {
        let start = Instant::now();
        let result = (job.run)().await;
        let ok = result.is_ok();
        self.inner.state.lock().expect("scheduler state").last_ok.insert(job.name.clone(), ok);
        let ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        match &result {
            Ok(()) => tracing::debug!(job = %job.name, ms, "job done"),
            Err(err) => tracing::error!(job = %job.name, ms, %err, "job failed"),
        }
        result
    }
}

/// Frees a job for its next run, also when this run panics; then it counts as failed.
struct Run {
    scheduler: Scheduler,
    job: usize,
    finished: bool,
}

impl Drop for Run {
    fn drop(&mut self) {
        let inner = &self.scheduler.inner;
        if !self.finished {
            let name = &inner.jobs[self.job].name;
            tracing::error!(job = %name, "job ended halfway");
            inner.state.lock().expect("scheduler state").last_ok.insert(name.clone(), false);
        }
        inner.busy[self.job].store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    async fn pool() -> SqlitePool {
        let pool = crate::open_memory(&crate::PoolOptions::default()).await.unwrap();
        sqlx::query("CREATE TABLE job_leases (name text PRIMARY KEY NOT NULL, holder text NOT NULL, expires_at text NOT NULL)")
            .execute(&pool)
            .await
            .unwrap();
        pool
    }

    fn lease(holder: &str) -> Lease {
        Lease::new("job_leases", "scheduler", holder, Duration::from_secs(90))
    }

    #[tokio::test]
    async fn one_holder_at_a_time_until_released_or_expired() {
        let pool = pool().await;
        assert!(lease("a").acquire(&pool).await.unwrap());
        assert!(lease("a").acquire(&pool).await.unwrap(), "renewing our own lease");
        assert!(!lease("b").acquire(&pool).await.unwrap());
        lease("b").release(&pool).await.unwrap();
        assert!(!lease("b").acquire(&pool).await.unwrap(), "b can't release a's lease");
        lease("a").release(&pool).await.unwrap();
        assert!(lease("b").acquire(&pool).await.unwrap());

        // expired (written by another process, e.g. Node, in the same format)
        sqlx::query("UPDATE job_leases SET expires_at = '2000-01-01T00:00:00.000Z'").execute(&pool).await.unwrap();
        assert!(lease("c").acquire(&pool).await.unwrap());
        let (holder, expires): (String, String) =
            sqlx::query_as("SELECT holder, expires_at FROM job_leases").fetch_one(&pool).await.unwrap();
        assert_eq!(holder, "c");
        assert_eq!(expires.len(), "2026-12-21T10:00:00.000Z".len());
        assert!(expires.ends_with('Z') && expires.as_bytes()[10] == b'T' && expires.as_bytes()[19] == b'.');
    }

    #[tokio::test]
    async fn a_lease_that_cannot_be_renewed_runs_out() {
        let pool = pool().await;
        let runs = Arc::new(AtomicUsize::new(0));
        let r = runs.clone();
        let job = Job::new("count", Duration::from_millis(20), move || {
            let r = r.clone();
            async move {
                r.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        });
        let short = Lease::new("job_leases", "scheduler", "a", Duration::from_millis(300));
        let s = Scheduler::new(pool.clone(), short, Duration::from_millis(50), vec![job]);
        s.start().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(s.status().leader && runs.load(Ordering::SeqCst) > 1);

        // renewing fails from here on, as with a database that stays locked
        sqlx::query("ALTER TABLE job_leases RENAME TO away").execute(&pool).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(s.status().leader, "the lease it has is still good");
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!s.status().leader, "run out by its own clock");
        let then = runs.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(runs.load(Ordering::SeqCst), then, "no runs without the lease");

        // back: it takes the lease again and goes on
        sqlx::query("ALTER TABLE away RENAME TO job_leases").execute(&pool).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(s.status().leader);
        assert!(runs.load(Ordering::SeqCst) > then);
        s.stop(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn a_job_that_panics_is_reported_and_runs_again() {
        let pool = pool().await;
        let runs = Arc::new(AtomicUsize::new(0));
        let r = runs.clone();
        let job = Job::new("panics once", Duration::from_millis(50), move || {
            let r = r.clone();
            async move {
                assert!(r.fetch_add(1, Ordering::SeqCst) > 0, "the first run panics");
                Ok(())
            }
        });
        let s = Scheduler::new(pool, lease("a"), Duration::from_secs(15), vec![job]);
        s.start().await;
        while runs.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(s.status().failing, ["panics once"]);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(runs.load(Ordering::SeqCst) > 2);
        assert!(s.status().failing.is_empty());
        assert!(s.inner.running.lock().unwrap().len() <= 1, "finished runs are not kept");
        s.stop(Duration::from_secs(1)).await;
    }

    /// An interval of zero used to panic the job's timer; the job then never ran again and nothing said so
    #[tokio::test]
    async fn an_interval_of_zero_does_not_end_the_job() {
        let pool = pool().await;
        let runs = Arc::new(AtomicUsize::new(0));
        let r = runs.clone();
        let job = Job::new("often", Duration::ZERO, move || {
            let r = r.clone();
            async move {
                r.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        });
        let s = Scheduler::new(pool, lease("a"), Duration::ZERO, vec![job]);
        s.start().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(runs.load(Ordering::SeqCst) > 3 && s.status().leader);
        s.stop(Duration::from_secs(1)).await;
    }

    #[tokio::test]
    async fn the_leader_runs_jobs_at_once_and_reports_failures() {
        let pool = pool().await;
        let runs = Arc::new(AtomicUsize::new(0));
        let r = runs.clone();
        let jobs = vec![
            Job::new("count", Duration::from_secs(3600), move || {
                let r = r.clone();
                async move {
                    r.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            }),
            Job::new("broken", Duration::from_secs(3600), || async { Err("no".into()) }),
        ];
        let a = Scheduler::new(pool.clone(), lease("a"), Duration::from_secs(15), jobs.clone());
        let b = Scheduler::new(pool.clone(), lease("b"), Duration::from_secs(15), jobs);
        a.start().await;
        b.start().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(runs.load(Ordering::SeqCst), 1, "only the leader runs");
        assert_eq!(a.status(), Status { started: true, leader: true, failing: vec!["broken".into()] });
        assert_eq!(b.status(), Status { started: true, leader: false, failing: vec![] });

        assert_eq!(b.run_now("count").await, Some(Ok(())));
        assert_eq!(b.run_now("broken").await, Some(Err("no".into())));
        assert_eq!(b.run_now("missing").await, None);

        a.stop(Duration::from_secs(1)).await;
        assert!(!a.status().started);
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM job_leases").fetch_one(&pool).await.unwrap();
        assert_eq!(n, 0, "lease given up on stop");
        b.stop(Duration::from_secs(1)).await;
    }
}
