//! Small security helpers.

/// Constant-time equality for secrets. The length check may return early; the content comparison does not.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether `s` is a safe same-origin path to redirect to: one leading `/`, no backslash,
/// no control characters (browsers treat `/\host` like `//host`).
pub fn is_safe_relative_path(s: &str) -> bool {
    s.starts_with('/') && !s.starts_with("//") && !s.contains('\\') && !s.chars().any(char::is_control)
}

/// The `(scheme, host, port)` origin of an absolute http(s) URL; `None` for anything else or with userinfo.
pub fn http_origin(input: &str) -> Option<(String, String, u16)> {
    let parsed = url::Url::parse(input).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port_or_known_default()?;
    Some((parsed.scheme().to_string(), host, port))
}

/// Refuse a development mode (which may weaken authentication) on a non-loopback address.
/// `allow_remote` is for containers that bind `0.0.0.0` but publish the port only on the host's loopback.
pub fn check_dev_bind(addr: &str, dev: bool, allow_remote: bool) -> Result<(), String> {
    if !dev || allow_remote {
        return Ok(());
    }
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let loopback = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if loopback { Ok(()) } else { Err(format!("development mode with bind address {addr}: only loopback (127.0.0.1) is allowed")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_compares_content_and_length() {
        assert!(ct_eq(b"secret", b"secret"));
        assert!(!ct_eq(b"secret", b"secreT"));
        assert!(!ct_eq(b"secret", b"secret2"));
        assert!(!ct_eq(b"", b"x"));
    }

    #[test]
    fn relative_paths() {
        assert!(is_safe_relative_path("/a/b?c"));
        for bad in ["//evil", "/\\evil", "https://x", "a", "/a\nb"] {
            assert!(!is_safe_relative_path(bad), "{bad}");
        }
    }

    #[test]
    fn origins() {
        assert_eq!(http_origin("https://Example.org/x"), Some(("https".into(), "example.org".into(), 443)));
        assert_eq!(http_origin("http://a:8080"), Some(("http".into(), "a".into(), 8080)));
        assert_eq!(http_origin("https://u:p@a/"), None);
        assert_eq!(http_origin("ftp://a/"), None);
    }

    #[test]
    fn dev_mode_needs_loopback() {
        assert!(check_dev_bind("127.0.0.1:3000", true, false).is_ok());
        assert!(check_dev_bind("[::1]:3000", true, false).is_ok());
        assert!(check_dev_bind("0.0.0.0:3000", true, false).is_err());
        assert!(check_dev_bind("0.0.0.0:3000", true, true).is_ok());
        assert!(check_dev_bind("0.0.0.0:3000", false, false).is_ok());
    }
}
