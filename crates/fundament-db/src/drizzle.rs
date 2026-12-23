//! Migrations from a Drizzle journal, compatible with databases migrated by drizzle: applied in the same order and
//! recorded in the same table as its SQLite migrator does, so either can carry on where the other stopped.
//!
//! - Source: `meta/_journal.json` (entries with `tag` and `when`) and one `<tag>.sql` per entry, statements
//!   separated by `--> statement-breakpoint`.
//! - Record: table `__drizzle_migrations` with `hash` = SHA-256 (hex) of the file and `created_at` = `when`.
//! - New is every migration whose `when` is later than the latest recorded `created_at`; all of them run in
//!   one transaction.
//!
//! An older service against a newer database finds nothing later than the latest record and starts as is.

use std::path::Path;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{Connection, Executor, SqliteConnection, SqlitePool};

#[derive(Deserialize)]
struct Journal {
    entries: Vec<JournalEntry>,
}

#[derive(Deserialize)]
struct JournalEntry {
    tag: String,
    when: i64,
}

/// One migration.
#[derive(Debug, Clone)]
pub struct Migration {
    /// File name without `.sql`, e.g. `0003_add_notes`
    pub tag: String,
    /// The journal's timestamp (ms), also the order
    pub when: i64,
    /// SHA-256 of the file, hex
    pub hash: String,
    statements: Vec<String>,
}

impl Migration {
    /// A migration from its parts, for migrations embedded with `include_str!`.
    pub fn new(tag: impl Into<String>, when: i64, sql: &str) -> Self {
        Self {
            tag: tag.into(),
            when,
            hash: hex::encode(Sha256::digest(sql.as_bytes())),
            statements: sql.split("--> statement-breakpoint").map(String::from).collect(),
        }
    }
}

/// The migrations of a journal, in journal order.
#[derive(Debug, Clone, Default)]
pub struct Migrations {
    /// The list
    pub list: Vec<Migration>,
}

fn read(path: &Path) -> crate::Result<String> {
    std::fs::read_to_string(path).map_err(|source| crate::Error::Io { path: path.display().to_string(), source })
}

impl Migrations {
    /// Read the journal and SQL files from `dir` (the folder Drizzle Kit writes, with `meta/`).
    pub fn load(dir: &Path) -> crate::Result<Self> {
        let journal: Journal = serde_json::from_str(&read(&dir.join("meta/_journal.json"))?)?;
        let list = journal
            .entries
            .into_iter()
            .map(|e| Ok(Migration::new(&e.tag, e.when, &read(&dir.join(format!("{}.sql", e.tag)))?)))
            .collect::<crate::Result<_>>()?;
        Ok(Self { list })
    }

    /// The tag of the migration recorded with `when`, if this service knows it.
    pub fn tag_for(&self, when: i64) -> Option<&str> {
        self.list.iter().find(|m| m.when == when).map(|m| m.tag.as_str())
    }

    /// The migrations later than the latest recorded one.
    async fn pending(&self, conn: &mut SqliteConnection) -> crate::Result<Vec<&Migration>> {
        let last: Option<(Option<i64>,)> =
            sqlx::query_as(r#"SELECT created_at FROM "__drizzle_migrations" ORDER BY created_at DESC LIMIT 1"#)
                .fetch_optional(conn)
                .await?;
        let last = last.and_then(|r| r.0);
        Ok(self.list.iter().filter(|m| last.is_none_or(|l| l < m.when)).collect())
    }

    /// Apply the new migrations. Returns how many ran. Processes that start at the same time wait for each
    /// other (at most the busy timeout), and each migration runs once.
    pub async fn run(&self, pool: &SqlitePool) -> crate::Result<usize> {
        let mut conn = pool.acquire().await?;
        conn.execute(
            r#"CREATE TABLE IF NOT EXISTS "__drizzle_migrations" (id SERIAL PRIMARY KEY, hash text NOT NULL, created_at numeric)"#,
        )
        .await?;
        if self.pending(&mut conn).await?.is_empty() {
            return Ok(0);
        }
        // Take the write lock, then look again: another process may have migrated since, and running a
        // migration twice can change data twice
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let pending = self.pending(&mut tx).await?;
        if pending.is_empty() {
            return Ok(0);
        }
        for m in &pending {
            for stmt in m.statements.iter().filter(|s| !s.trim().is_empty()) {
                // the service's own migration files
                tx.execute(sqlx::raw_sql(sqlx::AssertSqlSafe(stmt.as_str())))
                    .await
                    .map_err(|source| crate::Error::Migration { tag: m.tag.clone(), source })?;
            }
            sqlx::query(r#"INSERT INTO "__drizzle_migrations" ("hash", "created_at") VALUES (?, ?)"#)
                .bind(&m.hash)
                .bind(m.when)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        tracing::info!(count = pending.len(), last = %pending.last().map_or("", |m| m.tag.as_str()), "migrated");
        Ok(pending.len())
    }
}

/// Number of recorded migrations and the `created_at` of the latest, e.g. for a health check.
pub async fn applied(pool: &SqlitePool) -> crate::Result<(i64, Option<i64>)> {
    Ok(sqlx::query_as(r#"SELECT count(*), max(created_at) FROM "__drizzle_migrations""#).fetch_one(pool).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PoolOptions, open_memory};

    fn two() -> Migrations {
        Migrations {
            list: vec![
                Migration::new(
                    "0000_init",
                    1000,
                    "CREATE TABLE a (id integer PRIMARY KEY);\n--> statement-breakpoint\nCREATE TABLE b (id integer PRIMARY KEY);",
                ),
                Migration::new("0001_more", 2000, "ALTER TABLE a ADD COLUMN note text DEFAULT '' NOT NULL;"),
            ],
        }
    }

    #[tokio::test]
    async fn applies_once_and_records_like_drizzle() {
        let pool = open_memory(&PoolOptions::default()).await.unwrap();
        assert_eq!(two().run(&pool).await.unwrap(), 2);
        assert_eq!(two().run(&pool).await.unwrap(), 0);
        let rows: Vec<(String, i64)> =
            sqlx::query_as(r#"SELECT hash, created_at FROM "__drizzle_migrations" ORDER BY created_at"#).fetch_all(&pool).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].0, hex::encode(Sha256::digest(b"ALTER TABLE a ADD COLUMN note text DEFAULT '' NOT NULL;")));
        assert_eq!(applied(&pool).await.unwrap(), (2, Some(2000)));
        assert_eq!(two().tag_for(2000), Some("0001_more"));
    }

    #[tokio::test]
    async fn older_service_starts_against_newer_database() {
        let pool = open_memory(&PoolOptions::default()).await.unwrap();
        two().run(&pool).await.unwrap();
        let older = Migrations { list: two().list.into_iter().take(1).collect() };
        assert_eq!(older.run(&pool).await.unwrap(), 0);
        assert_eq!(older.tag_for(2000), None);
    }

    #[tokio::test]
    async fn a_failing_migration_rolls_back_all_pending() {
        let pool = open_memory(&PoolOptions::default()).await.unwrap();
        let mut bad = two();
        bad.list.push(Migration::new("0002_bad", 3000, "CREATE TABLE a (id integer);"));
        let err = bad.run(&pool).await.unwrap_err();
        assert!(err.to_string().starts_with("migration 0002_bad"), "{err}");
        let (count, _) = applied(&pool).await.unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_processes_starting_together_migrate_once() {
        let dir = std::env::temp_dir().join(format!("fundament-db-drizzle-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("a.db");
        let (a, b) =
            (crate::open(&file, &PoolOptions::default()).await.unwrap(), crate::open(&file, &PoolOptions::default()).await.unwrap());
        let mut m = Migrations {
            list: vec![Migration::new("0", 1, "CREATE TABLE t (n integer);--> statement-breakpoint\nINSERT INTO t VALUES (0);")],
        };
        m.run(&a).await.unwrap();
        for round in 1..=20 {
            m.list.push(Migration::new(round.to_string(), round + 1, "UPDATE t SET n = n + 1;"));
            let run = |m: Migrations, pool: SqlitePool| tokio::spawn(async move { m.run(&pool).await.unwrap() });
            let (x, y) = (run(m.clone(), a.clone()), run(m.clone(), b.clone()));
            assert_eq!(x.await.unwrap() + y.await.unwrap(), 1);
            let n: i64 = sqlx::query_scalar("SELECT n FROM t").fetch_one(&a).await.unwrap();
            assert_eq!((n, applied(&a).await.unwrap().0), (round, round + 1));
        }
        a.close().await;
        b.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn loads_a_journal_folder() {
        let dir = std::env::temp_dir().join(format!("fundament-db-drizzle-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("meta")).unwrap();
        std::fs::write(
            dir.join("meta/_journal.json"),
            r#"{"version":"7","dialect":"sqlite","entries":[{"idx":0,"version":"6","when":5,"tag":"0000_x","breakpoints":true}]}"#,
        )
        .unwrap();
        std::fs::write(dir.join("0000_x.sql"), "CREATE TABLE x (id integer);").unwrap();
        let m = Migrations::load(&dir).unwrap();
        assert_eq!((m.list.len(), m.list[0].when, m.list[0].tag.as_str()), (1, 5, "0000_x"));
        assert!(Migrations::load(&dir.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
