//! Opening a pool.

use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, Instant};

use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteLockingMode, SqlitePoolOptions, SqliteSynchronous};

/// Settings for [`open`]. The defaults suit a service that shares its file with a second version during a release.
#[derive(Debug, Clone)]
pub struct PoolOptions {
    /// Connections in the pool (default 4).
    pub max_connections: u32,
    /// How long a writer waits for the lock (default 5 s).
    pub busy_timeout: Duration,
    /// `FULL` (default, what SQLite and better-sqlite3 use) or `NORMAL` (faster in WAL, may lose the last
    /// transactions on power loss, never corrupts).
    pub synchronous: Synchronous,
    /// Enforce foreign keys (default on).
    pub foreign_keys: bool,
}

/// `PRAGMA synchronous`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Synchronous {
    /// Sync at every commit.
    Full,
    /// Sync at checkpoints only.
    Normal,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self { max_connections: 4, busy_timeout: Duration::from_secs(5), synchronous: Synchronous::Full, foreign_keys: true }
    }
}

fn synchronous(s: Synchronous) -> SqliteSynchronous {
    match s {
        Synchronous::Full => SqliteSynchronous::Full,
        Synchronous::Normal => SqliteSynchronous::Normal,
    }
}

/// Open (and create) the database file: WAL, normal locking, busy timeout. Missing parent folders are created.
pub async fn open(path: &Path, options: &PoolOptions) -> crate::Result<SqlitePool> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|source| crate::Error::Io { path: dir.display().to_string(), source })?;
    }
    let connect = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .locking_mode(SqliteLockingMode::Normal)
        .synchronous(synchronous(options.synchronous))
        .foreign_keys(options.foreign_keys)
        .busy_timeout(options.busy_timeout);
    // Two processes that open a new file at the same moment both switch it to WAL. SQLite refuses the loser at once,
    // without waiting for the busy timeout, so the wait is done here.
    let started = Instant::now();
    let mut pause = Duration::from_millis(20);
    loop {
        let pool = SqlitePoolOptions::new()
            .max_connections(options.max_connections.max(1))
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(connect.clone())
            .await;
        match pool {
            Ok(pool) => return Ok(pool),
            Err(err) if is_busy(&err) && started.elapsed() < options.busy_timeout => {
                tracing::debug!(%err, "database busy while opening, trying again");
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(Duration::from_millis(250));
            }
            Err(err) => return Err(err.into()),
        }
    }
}

/// Is this SQLite saying that another connection is in the way (`SQLITE_BUSY`, `SQLITE_LOCKED` and their extended
/// codes)? Then waiting helps.
pub(crate) fn is_busy(err: &sqlx::Error) -> bool {
    let Some(db) = err.as_database_error() else { return false };
    // the primary code is the low byte of an extended one
    db.code().and_then(|c| c.parse::<u32>().ok()).is_some_and(|c| matches!(c & 0xff, 5 | 6)) || db.message().contains("database is locked")
}

/// A fresh in-memory database, for tests. One connection: each in-memory connection would be its own database.
pub async fn open_memory(options: &PoolOptions) -> crate::Result<SqlitePool> {
    let connect = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(options.foreign_keys);
    let pool =
        SqlitePoolOptions::new().max_connections(1).min_connections(1).idle_timeout(None).max_lifetime(None).connect_with(connect).await?;
    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Many openers of one new file at once: each switches it to WAL, and none may fail
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn opening_a_new_file_together_does_not_fail() {
        let dir = std::env::temp_dir().join(format!("fundament-db-open-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for round in 0..40 {
            let file = dir.join(format!("{round}.db"));
            let opens: Vec<_> = (0..8)
                .map(|_| {
                    let file = file.clone();
                    tokio::spawn(async move { open(&file, &PoolOptions { max_connections: 1, ..PoolOptions::default() }).await })
                })
                .collect();
            for o in opens {
                let pool = o.await.unwrap().unwrap_or_else(|e| panic!("round {round}: {e}"));
                let (mode,): (String,) = sqlx::query_as("PRAGMA journal_mode").fetch_one(&pool).await.unwrap();
                assert_eq!(mode, "wal");
                pool.close().await;
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn busy_is_told_from_other_errors() {
        let dir = std::env::temp_dir().join(format!("fundament-db-busy-{}", std::process::id()));
        let quick = PoolOptions { busy_timeout: Duration::from_millis(1), ..PoolOptions::default() };
        let (a, b) = (open(&dir.join("a.db"), &quick).await.unwrap(), open(&dir.join("a.db"), &quick).await.unwrap());
        let mut held = a.acquire().await.unwrap();
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *held).await.unwrap();
        let busy = sqlx::query("BEGIN IMMEDIATE").execute(&b).await.unwrap_err();
        assert!(is_busy(&busy), "{busy}");
        let other = sqlx::query("SELECT * FROM missing").execute(&b).await.unwrap_err();
        assert!(!is_busy(&other), "{other}");
        assert!(!is_busy(&sqlx::Error::PoolTimedOut));
        sqlx::query("ROLLBACK").execute(&mut *held).await.unwrap();
        drop(held);
        a.close().await;
        b.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn file_pool_uses_wal_and_busy_timeout() {
        let dir = std::env::temp_dir().join(format!("fundament-db-pool-{}", std::process::id()));
        let pool = open(&dir.join("sub/test.db"), &PoolOptions::default()).await.unwrap();
        let (mode,): (String,) = sqlx::query_as("PRAGMA journal_mode").fetch_one(&pool).await.unwrap();
        let (busy,): (i64,) = sqlx::query_as("PRAGMA busy_timeout").fetch_one(&pool).await.unwrap();
        let (fk,): (i64,) = sqlx::query_as("PRAGMA foreign_keys").fetch_one(&pool).await.unwrap();
        let (locking,): (String,) = sqlx::query_as("PRAGMA locking_mode").fetch_one(&pool).await.unwrap();
        assert_eq!((mode.as_str(), busy, fk, locking.as_str()), ("wal", 5000, 1, "normal"));
        pool.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
