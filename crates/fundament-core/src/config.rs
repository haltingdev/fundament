//! Settings from the environment.
//!
//! Empty values count as unset, so `FOO=` in a compose file behaves like no `FOO` at all.
//! [`Env::prefixed`] reads `<PREFIX>_<NAME>`, for products that namespace their variables.

use std::str::FromStr;

/// Reads variables, optionally with a prefix.
#[derive(Debug, Clone, Default)]
pub struct Env {
    prefix: Option<String>,
}

impl Env {
    /// Variables as named.
    pub fn new() -> Self {
        Self { prefix: None }
    }

    /// Variables named `<prefix>_<name>`.
    pub fn prefixed(prefix: impl Into<String>) -> Self {
        Self { prefix: Some(prefix.into()) }
    }

    /// The full variable name for `name`.
    pub fn key(&self, name: &str) -> String {
        match &self.prefix {
            Some(p) => format!("{p}_{name}"),
            None => name.to_string(),
        }
    }

    /// The value, if set and not empty.
    pub fn get(&self, name: &str) -> Option<String> {
        std::env::var(self.key(name)).ok().filter(|v| !v.is_empty())
    }

    /// The value, or `default`.
    pub fn get_or(&self, name: &str, default: &str) -> String {
        self.get(name).unwrap_or_else(|| default.to_string())
    }

    /// `1`, `true`, `yes` or `on` (any case) is true; unset is false.
    pub fn flag(&self, name: &str) -> bool {
        self.get(name).is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
    }

    /// The value parsed, `default` when unset, an error naming the variable when it doesn't parse.
    /// The error leaves the value out, since it usually ends up in a log and the value may be a secret.
    pub fn parse_or<T: FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        match self.get(name) {
            None => Ok(default),
            Some(v) => v.parse().map_err(|_| format!("{}: the value cannot be read", self.key(name))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_and_key() {
        assert_eq!(Env::new().key("PORT"), "PORT");
        assert_eq!(Env::prefixed("APP").key("PORT"), "APP_PORT");
    }

    #[test]
    fn missing_values() {
        let env = Env::prefixed("FUNDAMENT_TEST_SURELY_UNSET");
        assert_eq!(env.get("X"), None);
        assert_eq!(env.get_or("X", "d"), "d");
        assert!(!env.flag("X"));
        assert_eq!(env.parse_or("X", 7u16), Ok(7));
    }

    #[test]
    fn an_unreadable_value_is_not_repeated() {
        // set by cargo for every test
        let err = Env::new().parse_or("CARGO_PKG_NAME", 7u16).unwrap_err();
        assert_eq!(err, "CARGO_PKG_NAME: the value cannot be read");
    }
}
