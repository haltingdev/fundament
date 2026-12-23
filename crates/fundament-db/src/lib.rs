//! SQLite for services that may run twice on one file.
//!
//! During a release the old and the new version of a service can run side by side on the same database
//! for a short while. So the defaults here are: WAL, a busy timeout, foreign keys on, no exclusive locks,
//! and migrations that let an **older** version start against a **newer** database.
//!
//! - [`pool`]: open a file or an in-memory database.
//! - [`drizzle`]: migrations from a Drizzle journal (`meta/_journal.json` + SQL files), compatible with
//!   databases migrated by drizzle (same record in `__drizzle_migrations`).
//! - [`sqlx_migrations`]: sqlx's own migrator (`_sqlx_migrations`), set to tolerate newer migrations.
//! - [`scheduler`]: background jobs run by the holder of a lease, so two processes don't both run them.

pub mod drizzle;
pub mod pool;
pub mod scheduler;
pub mod sqlx_migrations;

pub use pool::{PoolOptions, Synchronous, open, open_memory};

/// What can go wrong opening or migrating a database.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Reading migration files
    #[error("reading {path}: {source}")]
    Io {
        /// The file
        path: String,
        /// The cause
        source: std::io::Error,
    },
    /// A journal that isn't valid JSON
    #[error("reading the migration journal: {0}")]
    Journal(#[from] serde_json::Error),
    /// A migration statement failed
    #[error("migration {tag}: {source}")]
    Migration {
        /// The migration's tag
        tag: String,
        /// The cause
        source: sqlx::Error,
    },
    /// sqlx's migrator failed
    #[error("migrating: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// Any other database error
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
}

/// Result with [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
