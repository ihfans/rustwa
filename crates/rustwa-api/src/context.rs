//! Konteks per-request (request ID & locale) yang tersedia lewat task-local, sehingga
//! [`crate::ApiError`] bisa menyertakan `request_id` dan pesan terlokalisasi tanpa
//! meneruskan konteks secara manual.

use std::future::Future;

use rustwa_i18n::Locale;

/// Konteks request.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub request_id: String,
    pub locale: Locale,
}

tokio::task_local! {
    static CURRENT: RequestContext;
}

/// Konteks request aktif (bila dipanggil di dalam penanganan request).
pub fn current() -> Option<RequestContext> {
    CURRENT.try_with(Clone::clone).ok()
}

/// Jalankan `f` dengan konteks `ctx`.
pub async fn scope<F: Future>(ctx: RequestContext, f: F) -> F::Output {
    CURRENT.scope(ctx, f).await
}
