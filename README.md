# fundament

Building blocks for web services in Rust on [axum](https://github.com/tokio-rs/axum),
[sqlx](https://github.com/launchbadge/sqlx) (SQLite) and [tokio](https://tokio.rs): the parts every service needs and
nobody wants to write twice, such as sign-in, sending mail, storing files, migrations and a clean shutdown.

They are for small services that run as one process with one SQLite file, and whose operators replace that process
without downtime. If you use another web framework or database, the mail and files crates still work on their own.
None of the crates knows anything about a particular product.

| Crate | What it does |
|---|---|
| [`fundament-core`](#fundament-core) | Error type for handlers, settings from the environment, logging, serving with a clean shutdown |
| [`fundament-db`](#fundament-db) | SQLite pool, migrations, and background jobs that only one of several processes runs |
| [`fundament-auth`](#fundament-auth) | Passwords, tokens and codes, TOTP, session cookies, sign-in throttling, same-origin check |
| [`fundament-mail`](#fundament-mail) | Mail over SMTP, mailers for tests and development, retry policy of an outbox |
| [`fundament-files`](#fundament-files) | File storage (folder, memory, S3 with SSE-C), encryption, upload checks, virus scanning |

## Use

The crates are not on crates.io. Take them by git tag, each on its own:

```toml
[dependencies]
fundament-core = { git = "https://github.com/haltingdev/fundament", tag = "v0.6.0" }
fundament-db = { git = "https://github.com/haltingdev/fundament", tag = "v0.6.0" }
```

The examples below are compiled by the tests.

### fundament-core

`ApiError` renders as `{"error": message, "code"?: code}`; internal errors are logged with their cause and answered with
a generic message. `serve` answers the health check with 503 on SIGTERM, keeps serving for a few seconds so a proxy can
move traffic, then finishes the requests in flight and returns.

```rust
use axum::{Router, routing::get};
use fundament_core::{ApiError, ApiResult, Drain, Shutdown, config::Env, serve, telemetry};

async fn hello() -> ApiResult<&'static str> {
    Err(ApiError::not_found("nobody here").with_code("no-greeting"))
}

async fn run() -> std::io::Result<()> {
    telemetry::init(telemetry::LogFormat::Json);
    let shutdown = Shutdown::new();
    let health = shutdown.clone();
    let app = Router::new()
        .route("/", get(hello))
        .route("/health", get(move || async move { health.health_status(true) }));
    let listener = tokio::net::TcpListener::bind(Env::new().get_or("BIND", "127.0.0.1:3000")).await?;
    serve(listener, app, shutdown, Drain::default()).await
}
```

The feature `sqlx` adds `From<sqlx::Error> for ApiError`.

### fundament-db

`open` sets WAL, a busy timeout and foreign keys. Migrations come from sqlx's migrator or from a Drizzle journal
(compatible with databases migrated by drizzle), and both let an older version of the service start against a newer
database.

```rust
use std::{path::Path, time::Duration};
use fundament_db::{PoolOptions, drizzle::Migrations, scheduler::{Job, Lease, Scheduler}};

async fn start() -> fundament_db::Result<Scheduler> {
    let pool = fundament_db::open(Path::new("data/app.db"), &PoolOptions::default()).await?;
    Migrations::load(Path::new("migrations"))?.run(&pool).await?;

    // Of several processes on this file, only the holder of the lease runs the job.
    // `job_leases` is a table of yours: name (primary key), holder, expires_at.
    let lease = Lease::new("job_leases", "scheduler", Lease::process_holder(), Duration::from_secs(90));
    let cleanup = Job::new("cleanup", Duration::from_secs(3600), || async { Ok(()) });
    let scheduler = Scheduler::new(pool, lease, Duration::from_secs(15), vec![cleanup]);
    scheduler.start().await;
    Ok(scheduler)
}
```

### fundament-auth

Formats and checks only: which table holds a session or a sign-in link is up to the application.

```rust
use fundament_auth::{cookie::{Expiry, SessionCookie}, password::Hasher, throttle::SignInThrottle, token};

/// `stored` is the account's password hash, if there is such an account.
/// Returns the `Set-Cookie` value and the hash of the session token to store.
async fn sign_in(
    throttle: &SignInThrottle, hasher: &Hasher, email: &str, ip: &str, pw: String, stored: Option<String>,
) -> Option<(String, String)> {
    // Counts as a failure unless it is marked as succeeded.
    let attempt = throttle.attempt(email, ip).ok()?;
    // An unknown account (`None`) takes as long as a wrong password.
    match hasher.verify(pw, stored).await {
        Ok(true) => {}
        Ok(false) => return None,
        Err(_busy) => {
            attempt.cancel(); // nothing was checked; answer with 503
            return None;
        }
    }
    attempt.succeeded();
    let session = token::random(token::Encoding::Base64Url);
    let cookie = SessionCookie::new("session").host_prefixed(true).set(&session, Expiry::MaxAge(30 * 24 * 3600));
    Some((cookie, token::hash(&session)))
}
```

### fundament-mail

Each recipient gets a message of their own. STARTTLS is required for remote hosts, not merely tried.

```rust
use fundament_mail::{Mail, MailError, Mailer, SmtpMailer, smtp::SmtpConfig};

async fn invite() -> Result<(), MailError> {
    let config = SmtpConfig::from_url("smtp://user:password@smtp.example.org").map_err(MailError::Invalid)?;
    let mailer = SmtpMailer::new(config, "Example <app@example.org>");
    let mail = Mail {
        to: vec!["ann@example.org".into()],
        subject: "Welcome".into(),
        text: "Hello Ann".into(),
        ..Default::default()
    };
    mailer.send(&mail).await
}
```

### fundament-files

```rust
use fundament_files::{crypto::FileKeys, store::{KeyHint, Store, dated_key}};

async fn keep(document: &[u8]) -> fundament_files::Result<()> {
    // "k2:<base64>,k1:<base64>": the first key encrypts, all of them decrypt. Lose the key and the files are lost.
    let keys = FileKeys::parse(&FileKeys::new_spec("k1"), "FILE_KEYS")?;
    let store = Store::local("data/files")?;
    let key = dated_key(std::time::SystemTime::now());
    store.put(&key, keys.encrypt(document)).await?;
    let blob = store.get(&key, KeyHint::Unknown).await?;
    assert_eq!(keys.decrypt(&blob)?, document);
    Ok(())
}
```

## Rules the crates follow

- **Two versions on one database.** During a release the old and the new version may run side by side on the same
  SQLite file. So: WAL, a busy timeout, no exclusive locks, and migrations that let the older version start against
  the newer database.
- **Dynamic SQL is marked.** sqlx takes only literal queries; text put together at run time needs
  `sqlx::AssertSqlSafe`, and only identifiers and fragments from the code may go into it, never input.
- **No secrets in logs**, and as little personal data as possible.
- **Storage stays with the application**, and so do the messages people read. The crates carry stable codes.

## Limits

What the crates leave to you, or do only within bounds:

- **Sign-in throttle and rate limits count in one process.** Several processes each have their own counts, and a
  restart starts them over.
- **6-digit codes** are safe through what surrounds them, not by themselves: let them expire after a few minutes, limit
  the attempts per code, and use each once. For anything that lasts longer use a token.
- **Reading a session cookie under its old name** (`legacy_fallback`) is meant for a transition. Turn it off once the
  sessions from before have ended.
- **Encrypted files are not bound to a record.** The encryption shows that a file is intact, not which record it belongs
  to. Where that matters, keep the SHA-256 of the content with the record and compare it after decrypting.
- **A mail to several recipients** goes out as one message each. If one of them fails, `send` returns an error, and
  sending the same mail again also reaches those who already have it. An outbox should hold one entry per recipient.
- **`serve` is meant to stand behind a reverse proxy**, which handles TLS and limits connections.

## Stability

The version is 0.x: a new minor version (0.6 to 0.7) may change the public API, a patch version does not. Versions are
git tags, and [CHANGELOG.md](CHANGELOG.md) says what changed. Formats that end up in your data (password hashes,
encrypted files, migration records) stay readable by later versions.

The minimum Rust version is 1.95. Raising it takes a new minor version.

## Issues, contributions, security

Issues are welcome. Code contributions are not accepted yet; see [CONTRIBUTING.md](CONTRIBUTING.md). Please report
security problems privately, as described in [SECURITY.md](SECURITY.md).

## Development

```bash
scripts/setup.sh             # once per clone: git hooks and check tools
scripts/ci.sh                # everything CI checks
scripts/ci.sh fmt clippy     # or some: fmt | clippy | test | deny | unused | secrets | workflows | shell
```

The hooks check staged secrets and formatting before a commit and Clippy before a push. The tools have fixed versions
and checksums in `scripts/tools.sh`.

Some tests need a server and are skipped unless pointed at one:

- `FUNDAMENT_TEST_S3=http://127.0.0.1:9000` with `FUNDAMENT_TEST_S3_KEY` and `FUNDAMENT_TEST_S3_SECRET`: an
  S3 store (RustFS, MinIO) with a bucket `fundament-test`; checks SSE-C with a key change.
- `FUNDAMENT_TEST_SMTP=smtp://127.0.0.1:1025`: an SMTP server such as Mailpit.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
