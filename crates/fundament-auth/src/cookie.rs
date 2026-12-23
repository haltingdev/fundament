//! The session cookie: written, cleared and read the same way every time.
//!
//! Attributes come in the order Hono and most frameworks use (`Max-Age`, `Path`, `Expires`, `HttpOnly`, `Secure`,
//! `SameSite`), so a service can replace another without visible differences.
//!
//! With [`SessionCookie::host_prefixed`] the name gets the `__Host-` prefix: HTTPS only, `Path=/`, no `Domain`,
//! so other subdomains of a shared domain can neither read nor overwrite it. [`SessionCookie::legacy_fallback`]
//! still reads the name without prefix, for moving existing sessions over. Turn it off once those sessions
//! have ended: the old name lacks the protection the prefix gives.

use axum::http::HeaderMap;
use axum::http::header::COOKIE;

/// `SameSite`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSite {
    /// Sent on top-level navigation from other sites (links into the app keep the session)
    Lax,
    /// Never sent from other sites
    Strict,
}

/// When the cookie ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    /// At a Unix time in milliseconds (`Expires=`)
    At(i64),
    /// After seconds (`Max-Age=`)
    MaxAge(i64),
}

/// A token found in the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The cookie's value
    pub token: String,
    /// Read from the old name without prefix: rewrite the cookie with [`SessionCookie::set`] and clear the old one.
    pub legacy: bool,
}

/// How a service names and writes its session cookie.
#[derive(Debug, Clone)]
pub struct SessionCookie {
    name: String,
    host_prefix: bool,
    secure: bool,
    same_site: SameSite,
    legacy_fallback: bool,
}

/// `toUTCString()` from JavaScript, e.g. `Wed, 20 Jan 2027 10:00:00 GMT`
pub fn http_date(ms: i64) -> String {
    let ts = jiff::Timestamp::from_millisecond(ms).unwrap_or(jiff::Timestamp::MAX);
    ts.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

impl SessionCookie {
    /// A cookie called `name`: `HttpOnly`, `Path=/`, `SameSite=Lax`, not `Secure`, no prefix.
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), host_prefix: false, secure: false, same_site: SameSite::Lax, legacy_fallback: false }
    }

    /// Use the `__Host-` prefix (implies `Secure`). Typically on in production, off on `http://localhost`.
    pub fn host_prefixed(mut self, on: bool) -> Self {
        self.host_prefix = on;
        self
    }

    /// Set `Secure` without the prefix.
    pub fn secure(mut self, on: bool) -> Self {
        self.secure = on;
        self
    }

    /// `SameSite` (default `Lax`).
    pub fn same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = same_site;
        self
    }

    /// With the prefix on, also read the name without it.
    pub fn legacy_fallback(mut self, on: bool) -> Self {
        self.legacy_fallback = on;
        self
    }

    /// The name on the wire, with prefix if any.
    pub fn wire_name(&self) -> String {
        if self.host_prefix { format!("__Host-{}", self.name) } else { self.name.clone() }
    }

    fn is_secure(&self) -> bool {
        self.host_prefix || self.secure
    }

    /// The `Set-Cookie` value for `token`.
    ///
    /// A token with characters that cannot be in a cookie value (`;`, `,`, `"`, `\`, spaces, control and non-ASCII
    /// characters) is written as an empty value: it could add attributes of its own, and no session matches an
    /// empty token. Tokens from [`crate::token::random`] are always fine.
    pub fn set(&self, token: &str, expiry: Expiry) -> String {
        let token = if token.bytes().all(is_cookie_octet) { token } else { "" };
        let mut out = format!("{}={token}", self.wire_name());
        if let Expiry::MaxAge(s) = expiry {
            out.push_str(&format!("; Max-Age={s}"));
        }
        out.push_str("; Path=/");
        if let Expiry::At(ms) = expiry {
            out.push_str(&format!("; Expires={}", http_date(ms)));
        }
        out.push_str("; HttpOnly");
        if self.is_secure() {
            out.push_str("; Secure");
        }
        out.push_str(match self.same_site {
            SameSite::Lax => "; SameSite=Lax",
            SameSite::Strict => "; SameSite=Strict",
        });
        out
    }

    /// The `Set-Cookie` values that remove the cookie: the name without prefix, and with the prefix if it is on.
    pub fn clear(&self) -> Vec<String> {
        let plain_secure = if self.secure && !self.host_prefix { "; Secure" } else { "" };
        let mut out = vec![format!("{}=; Max-Age=0; Path=/{plain_secure}", self.name)];
        if self.host_prefix {
            out.push(format!("__Host-{}=; Max-Age=0; Path=/; Secure", self.name));
        }
        out
    }

    /// The session token from the request's `Cookie` headers.
    pub fn read(&self, headers: &HeaderMap) -> Option<Found> {
        let value = |name: &str| {
            headers
                .get_all(COOKIE)
                .iter()
                // As bytes: one other cookie with a non-ASCII value (which a sibling subdomain can set) must not
                // hide the session cookie in the same header line
                .flat_map(|v| v.as_bytes().split(|b| *b == b';'))
                .filter_map(|kv| std::str::from_utf8(kv).ok()?.trim().split_once('='))
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
                .filter(|v| !v.is_empty())
        };
        if let Some(token) = value(&self.wire_name()) {
            return Some(Found { token, legacy: false });
        }
        if self.host_prefix && self.legacy_fallback {
            return value(&self.name).map(|token| Found { token, legacy: true });
        }
        None
    }
}

/// A byte that may be in a cookie value (RFC 6265, `cookie-octet`).
fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn another_cookie_cannot_hide_the_session() {
        let c = SessionCookie::new("s").host_prefixed(true);
        let mut h = HeaderMap::new();
        h.insert(COOKIE, HeaderValue::from_bytes("x=\u{e9}; __Host-s=tok; y=\u{fc}".as_bytes()).unwrap());
        assert_eq!(c.read(&h).map(|f| f.token).as_deref(), Some("tok"));
        h.insert(COOKIE, HeaderValue::from_bytes(b"x=\xff\xfe; __Host-s=tok").unwrap());
        assert_eq!(c.read(&h).map(|f| f.token).as_deref(), Some("tok"));
    }

    #[test]
    fn a_token_cannot_add_attributes() {
        let c = SessionCookie::new("s");
        for bad in ["a; Domain=evil.example", "a b", "a\r\nSet-Cookie: x=y", "a,b", "\u{e9}"] {
            assert!(c.set(bad, Expiry::MaxAge(60)).starts_with("s=; Max-Age=60; Path=/; HttpOnly"), "{bad:?}");
        }
        for encoding in [crate::token::Encoding::Hex, crate::token::Encoding::Base64Url] {
            let token = crate::token::random(encoding);
            assert!(c.set(&token, Expiry::MaxAge(60)).starts_with(&format!("s={token}; ")));
        }
    }

    fn jan_20_2027() -> i64 {
        1_800_439_200_000 // 2027-01-20T10:00:00Z
    }

    #[test]
    fn writes_like_hono() {
        let dev = SessionCookie::new("app_session");
        let prod = SessionCookie::new("app_session").host_prefixed(true).legacy_fallback(true);
        // Hono `setCookie(c, 'app_session', 'TOKEN', { httpOnly, sameSite: 'Lax', path: '/', expires, secure, prefix })`
        assert_eq!(
            dev.set("TOKEN", Expiry::At(jan_20_2027())),
            "app_session=TOKEN; Path=/; Expires=Wed, 20 Jan 2027 10:00:00 GMT; HttpOnly; SameSite=Lax"
        );
        assert_eq!(
            prod.set("TOKEN", Expiry::At(jan_20_2027())),
            "__Host-app_session=TOKEN; Path=/; Expires=Wed, 20 Jan 2027 10:00:00 GMT; HttpOnly; Secure; SameSite=Lax"
        );
        // Hono `deleteCookie` for both names
        assert_eq!(prod.clear(), ["app_session=; Max-Age=0; Path=/", "__Host-app_session=; Max-Age=0; Path=/; Secure"]);
        assert_eq!(dev.clear(), ["app_session=; Max-Age=0; Path=/"]);
    }

    #[test]
    fn other_policies() {
        let c = SessionCookie::new("s").secure(true).same_site(SameSite::Strict);
        assert_eq!(c.set("v", Expiry::MaxAge(60)), "s=v; Max-Age=60; Path=/; HttpOnly; Secure; SameSite=Strict");
        assert_eq!(c.clear(), ["s=; Max-Age=0; Path=/; Secure"]);
    }

    #[test]
    fn reads_prefixed_then_legacy() {
        let mut h = HeaderMap::new();
        h.append(COOKIE, HeaderValue::from_static("a=1; app_session=old"));
        let prod = SessionCookie::new("app_session").host_prefixed(true);
        assert_eq!(prod.read(&h), None, "no fallback unless asked");
        let prod = prod.legacy_fallback(true);
        assert_eq!(prod.read(&h), Some(Found { token: "old".into(), legacy: true }));
        h.append(COOKIE, HeaderValue::from_static("__Host-app_session=new"));
        assert_eq!(prod.read(&h), Some(Found { token: "new".into(), legacy: false }));
        assert_eq!(SessionCookie::new("app_session").read(&h), Some(Found { token: "old".into(), legacy: false }));
        let mut empty = HeaderMap::new();
        empty.append(COOKIE, HeaderValue::from_static("app_session="));
        assert_eq!(SessionCookie::new("app_session").read(&empty), None);
    }
}
