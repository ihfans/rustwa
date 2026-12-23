//! Session cookies.

use axum::response::AppendHeaders;
use http::{HeaderMap, HeaderName, header};
use rustwa_auth::sessions::{ACCESS_TTL, IssuedTokens, REFRESH_TTL};
use rustwa_core::token::constant_time_eq;

pub const ACCESS: &str = "rw_access";
pub const REFRESH: &str = "rw_refresh";
pub const CSRF: &str = "rw_csrf";
pub const CSRF_HEADER: &str = "x-csrf-token";
const REFRESH_PATH: &str = "/v1/auth";

pub type SetCookies = AppendHeaders<[(HeaderName, String); 3]>;

/// First cookie called `name`, ignoring empty values.
pub fn get<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, v)| *n == name && !v.is_empty())
        .map(|(_, v)| v)
}

/// The CSRF token when header and cookie are both present and equal. The caller still has to
/// check that it belongs to the session.
pub fn csrf_pair(headers: &HeaderMap) -> Option<&str> {
    let header = headers.get(CSRF_HEADER)?.to_str().ok()?;
    let cookie = get(headers, CSRF)?;
    constant_time_eq(header.as_bytes(), cookie.as_bytes()).then_some(header)
}

fn cookie(name: &str, value: &str, path: &str, max_age: i64, flags: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{name}={value}; Path={path}; Max-Age={max_age}; {flags}{secure}")
}

fn all(access: (&str, i64), refresh: (&str, i64), csrf: (&str, i64), secure: bool) -> SetCookies {
    let c = header::SET_COOKIE;
    AppendHeaders([
        (
            c.clone(),
            cookie(
                ACCESS,
                access.0,
                "/",
                access.1,
                "HttpOnly; SameSite=Lax",
                secure,
            ),
        ),
        (
            c.clone(),
            cookie(
                REFRESH,
                refresh.0,
                REFRESH_PATH,
                refresh.1,
                "HttpOnly; SameSite=Strict",
                secure,
            ),
        ),
        // Readable by the dashboard, which echoes it in a header.
        (c, cookie(CSRF, csrf.0, "/", csrf.1, "SameSite=Lax", secure)),
    ])
}

pub fn issue(tokens: &IssuedTokens, secure: bool) -> SetCookies {
    let refresh = REFRESH_TTL.whole_seconds();
    all(
        (&tokens.access, ACCESS_TTL.whole_seconds()),
        (&tokens.refresh, refresh),
        (&tokens.csrf, refresh),
        secure,
    )
}

pub fn clear(secure: bool) -> SetCookies {
    all(("", 0), ("", 0), ("", 0), secure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            "a=1; rw_access=tok; rw_csrf=".parse().unwrap(),
        );
        h.append(header::COOKIE, "rw_csrf=abc".parse().unwrap());
        assert_eq!(get(&h, ACCESS), Some("tok"));
        assert_eq!(get(&h, CSRF), Some("abc"));
        assert_eq!(get(&h, "missing"), None);
        assert_eq!(csrf_pair(&h), None);
        h.insert(CSRF_HEADER, "abd".parse().unwrap());
        assert_eq!(csrf_pair(&h), None);
        h.insert(CSRF_HEADER, "abc".parse().unwrap());
        assert_eq!(csrf_pair(&h), Some("abc"));
    }

    #[test]
    fn attributes() {
        let tokens = IssuedTokens {
            session_id: uuid::Uuid::nil(),
            access: "A".into(),
            refresh: "R".into(),
            csrf: "C".into(),
        };
        let AppendHeaders(set) = issue(&tokens, true);
        assert_eq!(
            set.map(|(_, v)| v),
            [
                "rw_access=A; Path=/; Max-Age=600; HttpOnly; SameSite=Lax; Secure",
                "rw_refresh=R; Path=/v1/auth; Max-Age=604800; HttpOnly; SameSite=Strict; Secure",
                "rw_csrf=C; Path=/; Max-Age=604800; SameSite=Lax; Secure",
            ]
        );
        let AppendHeaders(set) = clear(false);
        assert!(
            set.iter()
                .all(|(_, v)| v.contains("Max-Age=0") && !v.contains("Secure"))
        );
    }
}
