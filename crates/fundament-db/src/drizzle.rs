//! Migrations from a Drizzle journal, compatible with databases migrated by drizzle: applied in the same order and
//! recorded in the same table as its SQLite migrator does, so either can carry on where the other stopped.
//!
//! - Source: `meta/_journal.json` (entries with `tag` and `when`) and one `<tag>.sql` per entry, statements
//!   separated by `--> statement-breakpoint`.
//! - Record: table `__drizzle_migrations` with `hash` = SHA-256 (hex) of the file and `created_at` = `when`.
//! - New is every migration whose `when` is later than the latest recorded `created_at`; all of them run in
//!   one transaction. An older one that was never recorded does not run; [`Migrations::run`] logs a warning and
//!   [`Migrations::skipped`] lists them.
//! - A migration with `PRAGMA foreign_keys=OFF` (a table rebuild) runs with foreign keys off, as it asks, and
//!   is refused if it leaves rows that refer to nothing.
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

/// How long [`Migrations::run`] waits for another process that holds the write lock, on top of the busy timeout.
pub const MIGRATION_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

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
    /// Whether a statement is `PRAGMA foreign_keys=OFF`, as Drizzle Kit writes before it rebuilds a table.
    fn turns_foreign_keys_off(&self) -> bool {
        self.statements.iter().any(|s| {
            let s: String = s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
            ["pragmaforeign_keys=off", "pragmaforeign_keys=0", "pragmaforeign_keys=false"].iter().any(|p| s.contains(p))
        })
    }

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

    /// Apply the new migrations. Returns how many ran. Looking for new ones and applying them is one write
    /// transaction, so of processes that start at the same time one migrates and the others find nothing left.
    /// They wait for it, also longer than the busy timeout (at most [`MIGRATION_WAIT`]): a migration may take
    /// its time, and a second process must not fail to start because of it.
    ///
    /// A migration must not end the transaction itself (`COMMIT`, `ROLLBACK`): then the rest is not atomic,
    /// and this returns an error at the end.
    pub async fn run(&self, pool: &SqlitePool) -> crate::Result<usize> {
        let mut conn = pool.acquire().await?;
        let started = std::time::Instant::now();
        loop {
            match self.run_once(&mut conn).await {
                Err(crate::Error::Sqlx(err)) if crate::pool::is_busy(&err) && started.elapsed() < MIGRATION_WAIT => {
                    tracing::debug!(%err, "database busy before migrating, another process may be migrating");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                other => return other,
            }
        }
    }

    /// One attempt; `Error::Sqlx` with a busy database only before anything was applied.
    async fn run_once(&self, conn: &mut SqliteConnection) -> crate::Result<usize> {
        // On its own, so that the record exists (and is empty) also after a migration that failed
        conn.execute(
            r#"CREATE TABLE IF NOT EXISTS "__drizzle_migrations" (id SERIAL PRIMARY KEY, hash text NOT NULL, created_at numeric)"#,
        )
        .await?;
        // A migration that rebuilds a table turns foreign keys off first, and SQLite ignores that inside a
        // transaction: dropping the old table would delete the rows that refer to it (`ON DELETE CASCADE`). So it
        // is done here, before the transaction, and undone after it.
        let rebuilds = self.pending(conn).await?.iter().any(|m| m.turns_foreign_keys_off());
        let enforced: i64 = sqlx::query_scalar("PRAGMA foreign_keys").fetch_one(&mut *conn).await?;
        if rebuilds && enforced != 0 {
            conn.execute("PRAGMA foreign_keys = OFF").await?;
        }
        let result = self.apply(conn, rebuilds).await;
        if rebuilds && enforced != 0 {
            // also after a failure: the connection goes back to the pool
            conn.execute("PRAGMA foreign_keys = ON").await?;
        }
        result
    }

    async fn apply(&self, conn: &mut SqliteConnection, check_foreign_keys: bool) -> crate::Result<usize> {
        // The write lock first, then the look and the work: nobody can migrate in between
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let pending = self.pending(&mut tx).await?;
        self.warn_about_skipped(&mut tx).await?;
        if pending.is_empty() {
            tx.commit().await?;
            return Ok(0);
        }
        let broken_before = if check_foreign_keys { broken_references(&mut tx).await? } else { 0 };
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
        if check_foreign_keys {
            // With foreign keys off nothing was checked: look now, before it is final
            let broken = broken_references(&mut tx).await?;
            if broken > broken_before {
                let tag = pending.last().map_or_else(String::new, |m| m.tag.clone());
                let source = sqlx::Error::Protocol(format!("{} rows refer to rows that are gone", broken - broken_before));
                return Err(crate::Error::Migration { tag, source });
            }
        }
        tx.commit().await?;
        tracing::info!(count = pending.len(), last = %pending.last().map_or("", |m| m.tag.as_str()), "migrated");
        Ok(pending.len())
    }

    /// A migration older than the latest recorded one that was never recorded does not run (as with drizzle): this
    /// happens when two branches each added one and the later was released first. It must not pass unnoticed.
    async fn warn_about_skipped(&self, conn: &mut SqliteConnection) -> crate::Result<()> {
        let recorded: Vec<(Option<i64>,)> = sqlx::query_as(r#"SELECT created_at FROM "__drizzle_migrations""#).fetch_all(conn).await?;
        let recorded: std::collections::HashSet<i64> = recorded.into_iter().filter_map(|r| r.0).collect();
        let Some(last) = recorded.iter().max() else { return Ok(()) };
        for m in self.list.iter().filter(|m| m.when < *last && !recorded.contains(&m.when)) {
            tracing::warn!(tag = %m.tag, "migration is older than the latest applied one and was never applied: it will not run");
        }
        Ok(())
    }

    /// The migrations that [`Self::run`] will never apply to this database, because a later one is recorded and
    /// they are not (see the warning it logs). For a health check or a test.
    pub async fn skipped(&self, pool: &SqlitePool) -> crate::Result<Vec<&Migration>> {
        let recorded: Vec<(Option<i64>,)> = sqlx::query_as(r#"SELECT created_at FROM "__drizzle_migrations""#).fetch_all(pool).await?;
        let recorded: std::collections::HashSet<i64> = recorded.into_iter().filter_map(|r| r.0).collect();
        let Some(last) = recorded.iter().max() else { return Ok(Vec::new()) };
        Ok(self.list.iter().filter(|m| m.when < *last && !recorded.contains(&m.when)).collect())
    }
}

/// Rows whose foreign key points nowhere.
async fn broken_references(conn: &mut SqliteConnection) -> crate::Result<usize> {
    Ok(sqlx::query("PRAGMA foreign_key_check").fetch_all(conn).await?.len())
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

    /// A migration of another process may hold the write lock for longer than the busy timeout
    #[tokio::test(flavor = "multi_thread")]
    async fn waits_for_a_writer_longer_than_the_busy_timeout() {
        let dir = std::env::temp_dir().join(format!("fundament-db-drizzle-wait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let quick = PoolOptions { busy_timeout: std::time::Duration::from_millis(50), ..PoolOptions::default() };
        let (a, b) = (crate::open(&dir.join("a.db"), &quick).await.unwrap(), crate::open(&dir.join("a.db"), &quick).await.unwrap());
        let mut held = a.acquire().await.unwrap();
        sqlx::query("BEGIN IMMEDIATE").execute(&mut *held).await.unwrap();
        let waiting = tokio::spawn(async move { two().run(&b).await.map(|n| (n, b)) });
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        assert!(!waiting.is_finished(), "still waiting for the lock");
        sqlx::query("COMMIT").execute(&mut *held).await.unwrap();
        drop(held);
        let (n, b) = waiting.await.unwrap().unwrap();
        assert_eq!((n, applied(&a).await.unwrap()), (2, (2, Some(2000))));
        a.close().await;
        b.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A migration that ends the transaction itself is an error, not a silent half
    #[tokio::test]
    async fn a_migration_that_commits_is_refused() {
        let pool = open_memory(&PoolOptions::default()).await.unwrap();
        let m =
            Migrations { list: vec![Migration::new("0000_commits", 1, "CREATE TABLE a (id integer);--> statement-breakpoint\nCOMMIT;")] };
        assert!(m.run(&pool).await.is_err());
    }

    /// What Drizzle Kit writes to change a column: the rows that refer to the table must survive
    #[tokio::test]
    async fn a_table_rebuild_keeps_the_rows_that_refer_to_it() {
        let dir = std::env::temp_dir().join(format!("fundament-db-drizzle-rebuild-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pool = crate::open(&dir.join("a.db"), &PoolOptions { max_connections: 1, ..PoolOptions::default() }).await.unwrap();
        let init = "CREATE TABLE parent (id integer PRIMARY KEY, name text);--> statement-breakpoint
            CREATE TABLE child (id integer PRIMARY KEY, parent_id integer NOT NULL REFERENCES parent(id) ON DELETE CASCADE);--> statement-breakpoint
            INSERT INTO parent VALUES (1, 'a');--> statement-breakpoint
            INSERT INTO child VALUES (1, 1), (2, 1), (3, 1);";
        let rebuild = |copy: &str| {
            format!(
                "PRAGMA foreign_keys=OFF;--> statement-breakpoint
                CREATE TABLE __new_parent (id integer PRIMARY KEY, name text NOT NULL);--> statement-breakpoint
                {copy}--> statement-breakpoint
                DROP TABLE parent;--> statement-breakpoint
                ALTER TABLE __new_parent RENAME TO parent;--> statement-breakpoint
                PRAGMA foreign_keys=ON;"
            )
        };
        let mut m = Migrations { list: vec![Migration::new("0000_init", 1, init)] };
        m.run(&pool).await.unwrap();
        let children = || async { sqlx::query_scalar::<_, i64>("SELECT count(*) FROM child").fetch_one(&pool).await.unwrap() };

        // a rebuild that loses the parent is refused, and nothing of it stays
        m.list.push(Migration::new("0001_loses", 2, &rebuild("SELECT 1;")));
        let err = m.run(&pool).await.unwrap_err().to_string();
        assert!(err.contains("0001_loses") && err.contains("3 rows refer to rows that are gone"), "{err}");
        assert_eq!((children().await, applied(&pool).await.unwrap().0), (3, 1));

        m.list[1] = Migration::new("0001_rebuild", 2, &rebuild("INSERT INTO __new_parent SELECT id, name FROM parent;"));
        assert_eq!(m.run(&pool).await.unwrap(), 1);
        assert_eq!(children().await, 3);
        // and the connection enforces foreign keys again
        let on: i64 = sqlx::query_scalar("PRAGMA foreign_keys").fetch_one(&pool).await.unwrap();
        assert_eq!(on, 1);
        assert!(sqlx::query("INSERT INTO child VALUES (9, 99)").execute(&pool).await.is_err());
        pool.close().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_older_migration_that_never_ran_is_reported() {
        let pool = open_memory(&PoolOptions::default()).await.unwrap();
        let mut m = two();
        m.run(&pool).await.unwrap();
        assert!(m.skipped(&pool).await.unwrap().is_empty());
        m.list.insert(1, Migration::new("0001_from_a_branch", 1500, "CREATE TABLE c (id integer);"));
        assert_eq!(m.run(&pool).await.unwrap(), 0);
        let skipped: Vec<_> = m.skipped(&pool).await.unwrap().into_iter().map(|m| m.tag.clone()).collect();
        assert_eq!(skipped, ["0001_from_a_branch"]);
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
