//! Dashboard React tertanam (`rust-embed` dari `web/dist`), dengan SPA fallback.
//!
//! Bila `web/dist` belum ada saat build, build tetap berhasil (`allow_missing`) dan halaman
//! fallback sederhana (dengan badge by:sumberdev) disajikan.

use axum::extract::Request;
use axum::response::{Html, IntoResponse, Response};
use http::{HeaderValue, Method, StatusCode, header};
use rust_embed::RustEmbed;
use rustwa_core::ErrorCode;

use crate::ApiError;

#[derive(RustEmbed)]
#[folder = "../../web/dist/"]
#[allow_missing = true]
struct Assets;

/// CSP dashboard: tanpa `unsafe-inline`; semua script/style dari origin sendiri.
pub const DASHBOARD_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
    img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; \
    base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// CSP halaman fallback (tanpa script/style sama sekali).
const FALLBACK_CSP: &str = "default-src 'none'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const FALLBACK_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RustWa</title>
</head>
<body>
<main>
<h1>RustWa</h1>
<p>The API server is running, but the web dashboard was not included in this build.</p>
<p>Build it with <code>pnpm -C web install &amp;&amp; pnpm -C web build</code>, then rebuild the server.</p>
<ul>
<li><a href="/v1/health">/v1/health</a></li>
<li><a href="/v1/version">/v1/version</a></li>
<li><a href="/docs">/docs</a> (API reference)</li>
</ul>
</main>
<footer>
<a href="https://sumberdev.com/?ref=rustwa&amp;utm_source=badge" rel="noopener">by:sumberdev</a>
</footer>
</body>
</html>
"#;

/// Apakah dashboard ter-embed (ada `index.html`).
pub fn is_embedded() -> bool {
    Assets::get("index.html").is_some()
}

/// Fallback router: `/v1/*`, `/admin/v1/*`, dan `/metrics` → 404 JSON; GET/HEAD lainnya → aset atau `index.html` (SPA).
pub async fn fallback(req: Request) -> Response {
    let path = req.uri().path();
    if ["/v1", "/admin/v1", "/metrics"].iter().any(|api| {
        path.strip_prefix(api)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }) {
        return ApiError::new(ErrorCode::NotFound).into_response();
    }
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return ApiError::new(ErrorCode::NotFound).into_response();
    }
    let rel = path.trim_start_matches('/');
    if rel.contains("..") || rel.contains('\\') || rel.contains("//") {
        return ApiError::new(ErrorCode::NotFound).into_response();
    }
    let if_none_match = req
        .headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    if !rel.is_empty()
        && let Some(file) = Assets::get(rel)
    {
        let cache = if rel.starts_with("assets/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        return serve_file(rel, &file, cache, if_none_match.as_deref());
    }

    // Path dengan ekstensi file yang tidak ada → 404 (jangan sajikan index.html untuk aset).
    let last = rel.rsplit('/').next().unwrap_or_default();
    if last.contains('.') {
        return ApiError::new(ErrorCode::NotFound).into_response();
    }

    match Assets::get("index.html") {
        Some(index) => serve_file("index.html", &index, "no-cache", if_none_match.as_deref()),
        None => (
            [
                (header::CONTENT_SECURITY_POLICY, FALLBACK_CSP),
                (header::CACHE_CONTROL, "no-cache"),
            ],
            Html(FALLBACK_HTML),
        )
            .into_response(),
    }
}

fn serve_file(
    path: &str,
    file: &rust_embed::EmbeddedFile,
    cache_control: &'static str,
    if_none_match: Option<&str>,
) -> Response {
    let etag = format!("\"{}\"", hex::encode(&file.metadata.sha256_hash()[..16]));
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let is_html = mime.essence_str() == "text/html";
    let mut response = if if_none_match.is_some_and(|v| v.split(',').any(|t| t.trim() == etag)) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        (StatusCode::OK, file.data.clone().into_owned()).into_response()
    };
    let headers = response.headers_mut();
    if let Ok(v) = HeaderValue::from_str(mime.as_ref()) {
        headers.insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&etag) {
        headers.insert(header::ETAG, v);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    if is_html {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(DASHBOARD_CSP),
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_html_contains_badge() {
        assert!(FALLBACK_HTML.contains("by:sumberdev"));
        assert!(FALLBACK_HTML.contains("https://sumberdev.com/"));
        assert!(FALLBACK_HTML.contains("rel=\"noopener\""));
    }
}
