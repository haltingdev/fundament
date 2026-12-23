//! sqlx's migrator, set up for two versions on one file.
//!
//! By default sqlx refuses to run when the database has a migration the binary doesn't know, which is exactly
//! the state an older version sees during a release. [`run`] turns that check off. A migration whose content
//! changed after it ran is still an error.

use sqlx::SqlitePool;
use sqlx::migrate::Migrator;

/// Apply `migrator` (e.g. `sqlx::migrate!()`), tolerating migrations that only a newer version knows.
pub async fn run(pool: &SqlitePool, mut migrator: Migrator) -> crate::Result<()> {
    migrator.set_ignore_missing(true);
    migrator.run(pool).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PoolOptions, open_memory};

    async fn migrator(files: &[(&str, &str)]) -> (Migrator, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("fundament-db-sqlx-{}-{}", std::process::id(), files.len()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, sql) in files {
            std::fs::write(dir.join(name), sql).unwrap();
        }
        (Migrator::new(dir.as_path()).await.unwrap(), dir)
    }

    #[tokio::test]
    async fn older_binary_runs_against_newer_database() {
        let pool = open_memory(&PoolOptions::default()).await.unwrap();
        let (newer, d1) = migrator(&[("1_a.sql", "CREATE TABLE a (id integer);"), ("2_b.sql", "CREATE TABLE b (id integer);")]).await;
        run(&pool, newer).await.unwrap();
        let (older, d2) = migrator(&[("1_a.sql", "CREATE TABLE a (id integer);")]).await;
        run(&pool, older).await.unwrap();
        let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM _sqlx_migrations").fetch_one(&pool).await.unwrap();
        assert_eq!(n, 2);
        let _ = (std::fs::remove_dir_all(d1), std::fs::remove_dir_all(d2));
    }
}
