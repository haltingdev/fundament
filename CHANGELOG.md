# Changelog

Versions are git tags. In 0.x a minor version may change the public API.

## 0.7.0

After a security review. No signature changed; what behaves differently is marked **changed**.

### fundament-db

- `drizzle`: looking for new migrations and applying them is one write transaction, and a process that finds the
  database busy waits for the one that migrates (`MIGRATION_WAIT`) instead of failing to start.
- `drizzle`: **changed** a migration with `PRAGMA foreign_keys=OFF` (a table rebuild as Drizzle Kit writes it) now
  runs with foreign keys off. Before, SQLite ignored the pragma inside the transaction and dropping the old table
  deleted the rows that referred to it (`ON DELETE CASCADE`). A rebuild that leaves rows referring to nothing is
  refused.
- `drizzle`: a migration older than the latest applied one that never ran is logged as a warning;
  `Migrations::skipped` lists them.
- `open`: waits when another process is switching a new file to WAL, instead of "database is locked".
- `scheduler`: a holder that cannot renew its lease stops running jobs when the lease ends. An interval of zero
  no longer ends a job's timer.

### fundament-auth

- `throttle`: filling the throttle with new keys no longer resets anybody's count or lifts a block. Keys dropped for
  the cap are remembered by their highest count; until their windows end, a key without an entry starts from it.
- `throttle`: **changed** a subject counts without its case and the space around it, so spellings of one address
  share its attempts.
- `totp`: **changed** `verify` refuses secrets shorter than 10 bytes (`MIN_SECRET_LEN`).
- `cookie`: one other cookie with a non-ASCII value no longer hides the session cookie. **changed** `set` writes
  an empty value for a token that could add cookie attributes.
- `password`: **changed** `needs_rehash` also says yes to a hash with less memory than the format (N = 2^13).
- `origin`: **changed** `client_ip` returns an entry with a port without it. New `client_key` (the /64 of an
  IPv6 address) for the throttle.

### fundament-mail

- `smtp`: **changed** only the reply codes 530, 534, 535 and 538 are `MailError::Auth`. Before, a refused
  recipient whose address or text contained "535" or "authentication" looked like a refused login.
- `smtp`: `send` gives up a mail after `SEND_TIMEOUT` (4 min), so it cannot outlast an outbox claim. The error
  for a bad address no longer contains it.
- `outbox`: a caller of `Flusher::run` whose rerun was dropped halfway does the work itself, and returns only
  when no run is left.

### fundament-files

- `store`: **changed** an object recorded as written with a key (`KeyHint::Key`) is never read without one.
- `upload`: **changed** `content_matches` checks `image/heic` (and now knows `image/heif`) by the file's brand;
  before, any content passed as HEIC.
- `crypto`: the key id read from a file is escaped and shortened in the error text.

## 0.6.0

First public version.
