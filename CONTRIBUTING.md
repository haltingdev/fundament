# Contributing

Issues are welcome: bugs, questions and ideas. For a bug, please add the version (git tag), what you did, what you
expected and what happened.

Code contributions are not accepted yet, so please don't put work into a pull request. This may change later.

Security problems don't belong in an issue; see [SECURITY.md](SECURITY.md).

## How the code is kept

- `scripts/ci.sh` has to pass. Don't bypass the git hooks, and silence a lint only with
  `#[expect(..., reason = "...")]`.
- Every public item has a doc comment. A breaking change needs a new minor version.
- No `unwrap()` outside tests: return an error, or `expect` with why it can't fail.
- Nothing in here knows about a product.
- Never commit keys or `.env` files.
