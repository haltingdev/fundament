//! Protection against requests from other sites (CSRF), and the client address.
//!
//! Under a shared domain other subdomains count as "same-site", so `SameSite=Lax` sends the session cookie on
//! form posts from them. The exact origin is checked instead, for every request that changes state:
//!
//! - `Origin` present: it must be the service's own (its public URL, or the request's own `Host`).
//! - no `Origin`, but `Sec-Fetch-Site`: only `same-origin` or `none` (started by the person themselves).
//! - neither: not a browser (or a very old one) (scripts, other services). Without a browser there is no foreign cookie to abuse.
//!
//! `GET` always passes, so a handler that changes something on `GET`, or opens a WebSocket, has to call
//! [`is_own_origin`] itself. Pass the public URL wherever you know it: only then is the scheme compared too.

use std::net::IpAddr;

use axum::http::{HeaderMap, Method};

fn origin_of(input: &str) -> Option<String> {
    url::Url::parse(input).ok().map(|u| u.origin().ascii_serialization()).filter(|o| o != "null")
}

fn scheme_of(origin: &str) -> Option<String> {
    origin.split_once("://").map(|(scheme, _)| scheme.to_ascii_lowercase())
}

/// The `host` of a URL as JavaScript's `new URL(…).host` gives it: lowercase host, `:port` unless default.
fn host_of(input: &str) -> Option<String> {
    let u = url::Url::parse(input).ok()?;
    let host = u.host_str()?.to_string();
    Some(match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host,
    })
}

/// Whether `origin` is the service's own: equal to the origin of `public_url`, or with the same host as the
/// request's `Host` header, for services reachable under several names.
///
/// With `public_url` the scheme has to be the same as there in both cases, so a page from `http://` is foreign to
/// a service on `https://`. Without it only the host is compared, because behind a proxy the request itself
/// arrives over plain HTTP and doesn't tell.
pub fn is_own_origin(origin: &str, host: Option<&str>, public_url: Option<&str>) -> bool {
    if let Some(own) = public_url.and_then(origin_of) {
        if own == origin {
            return true;
        }
        if scheme_of(&own) != scheme_of(origin) {
            return false;
        }
    }
    match (host, host_of(origin)) {
        (Some(h), Some(oh)) => !h.is_empty() && oh == h.to_ascii_lowercase(),
        _ => false,
    }
}

/// Whether a request may go on: safe methods always; others only from the own origin (see module docs).
pub fn same_origin_allowed(method: &Method, headers: &HeaderMap, public_url: Option<&str>) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return true;
    }
    // An unreadable value must not count as a missing one, which would let the request pass
    let header = |name: &str| headers.get(name).map(|v| v.to_str().unwrap_or("(unreadable)"));
    match (header("origin"), header("sec-fetch-site")) {
        (Some(origin), _) => is_own_origin(origin, header("host"), public_url),
        (None, Some(site)) => site == "same-origin" || site == "none",
        (None, None) => true,
    }
}

/// The client's address. With `trust_proxy_hops` > 0 the entry that many places from the end of
/// `X-Forwarded-For` (the one the outermost trusted proxy saw); otherwise, or if the header is too short, `peer`.
///
/// The number must be exact: with more hops than there are proxies, the client chooses its address itself.
pub fn client_ip(headers: &HeaderMap, peer: Option<IpAddr>, trust_proxy_hops: usize) -> Option<String> {
    if trust_proxy_hops > 0 {
        let list: Vec<&str> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if let Some(ip) = list.len().checked_sub(trust_proxy_hops).and_then(|i| list.get(i)) {
            return Some((*ip).to_string());
        }
    }
    peer.map(|p| p.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_static(v));
        }
        h
    }

    #[test]
    fn own_origin() {
        assert!(is_own_origin("https://a.example.org", None, Some("https://a.example.org/")));
        assert!(is_own_origin("https://a.example.org", Some("a.example.org"), None));
        assert!(is_own_origin("http://localhost:5173", Some("localhost:5173"), None));
        assert!(!is_own_origin("https://b.example.org", Some("a.example.org"), Some("https://a.example.org")));
        assert!(!is_own_origin("null", Some("a.example.org"), None));
        let own = Some("https://a.example.org");
        assert!(!is_own_origin("http://a.example.org", Some("a.example.org"), own), "same host, but http");
        assert!(is_own_origin("https://b.example.org", Some("b.example.org"), own), "a second name of the service");
        assert!(is_own_origin("http://localhost:5173", Some("localhost:5173"), Some("http://localhost:3000")));
        assert!(!is_own_origin("https://a.example.org", Some(""), None));
    }

    #[test]
    fn state_changing_requests() {
        let post = Method::POST;
        let url = Some("https://app.example.org");
        assert!(same_origin_allowed(&Method::GET, &headers(&[("origin", "https://evil.example")]), url));
        assert!(same_origin_allowed(&post, &headers(&[("origin", "https://app.example.org")]), url));
        assert!(!same_origin_allowed(&post, &headers(&[("origin", "https://other.example.org"), ("host", "app.example.org")]), url));
        assert!(same_origin_allowed(&post, &headers(&[("sec-fetch-site", "same-origin")]), url));
        assert!(same_origin_allowed(&post, &headers(&[("sec-fetch-site", "none")]), url));
        assert!(!same_origin_allowed(&post, &headers(&[("sec-fetch-site", "same-site")]), url));
        assert!(same_origin_allowed(&post, &HeaderMap::new(), url), "not a browser");
        for name in ["origin", "sec-fetch-site"] {
            let mut h = HeaderMap::new();
            h.insert(name, HeaderValue::from_bytes(b"https://app.example.org\xff").unwrap());
            assert!(!same_origin_allowed(&post, &h, url), "unreadable {name}");
        }
    }

    #[test]
    fn client_addresses() {
        let peer: Option<IpAddr> = "10.0.0.1".parse().ok();
        let h = headers(&[("x-forwarded-for", "1.1.1.1, 2.2.2.2"), ("x-forwarded-for", "3.3.3.3")]);
        assert_eq!(client_ip(&h, peer, 0).as_deref(), Some("10.0.0.1"));
        assert_eq!(client_ip(&h, peer, 1).as_deref(), Some("3.3.3.3"));
        assert_eq!(client_ip(&h, peer, 2).as_deref(), Some("2.2.2.2"));
        assert_eq!(client_ip(&h, peer, 9).as_deref(), Some("10.0.0.1"));
        assert_eq!(client_ip(&HeaderMap::new(), None, 1), None);
    }
}
