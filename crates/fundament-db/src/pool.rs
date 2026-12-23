//! Opening a pool.

use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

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
    let pool = SqlitePoolOptions::new()
        .max_connections(options.max_connections.max(1))
        .min_connections(1)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect_with(connect)
        .await?;
    Ok(pool)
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
